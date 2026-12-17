# SPDX-License-Identifier: GPL-3.0-or-later
"""Capture one powered-off device control without domain management capabilities."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, perf_counter_ns
from typing import Never
from uuid import uuid4

from . import boot_artifacts, libvirt_control
from .config import ConfigurationError
from .controller import Budget, Controller, ExperimentBackend, RecoveryRequired, RunSpec
from .device_refusal import DEVICE_SEQUENCE, DEVICE_SOCKET, REFUSAL_REASONS, DeviceControl, render_device_definition
from .device_refusal_evidence import (
    DeviceProviderIdentity, encode_device_control, require_device_socket_id, validate_reviewed_provider,
)
from .device_refusal_provider import pin_device_provider
from .direct_log_provider import _private_monolithic_socket
from .host_link_identity import _boot_id, _calling_proc_thread, _open_directory, _open_proc_namespace, _require_procfs
from .libvirt_control import BoundLibvirtControl, CommandRunner
from .linux_file_publication import private_receipt_output
from .paired_admission import _read_only_provider
from .paired_lab_assembly import _BASELINE_FIELDS, _fragment
from .paired_lab_config import _read_reference, _require_linux, load_refusal_endpoint
from .smoke_backend import smoke_run_spec
from .smoke_cli import _fields
from .storage import StoragePolicy
from .virtualization import LabBinding, PreflightError, _DIGEST, _MAX_XML_BYTES, _canonical_path
from .worlds import validate_world


_URI = f"qemu+unix:///system?mode=legacy&socket={DEVICE_SOCKET.as_posix()}"
type _Namespaces = dict[str, tuple[int, int]]


class _AdmissionOnly(ExperimentBackend):
    """Exercise the real controller's idle gate with no path to a provider mutation."""

    def __init__(self, spec: RunSpec, control: BoundLibvirtControl) -> None:
        self.spec = spec
        self.control = control
        self.failure: tuple[str, str] | None = None

    def validate(self, spec: RunSpec, budget: Budget) -> None:
        budget.check()
        if spec != self.spec:
            raise PreflightError("Unexpected device control specification")

    def verify_idle(self, budget: Budget) -> bool:
        try:
            self.control.inspect_idle(budget)
        except PreflightError as exc:
            self.failure = (budget.run_id, str(exc))
            raise
        return True

    def _forbidden(self, *args: object, **kwargs: object) -> Never:
        raise PreflightError("A device refusal must precede restore")

    restore = apply_world = prepare_collection = prepare_start = observe = stop = finalize = reset = _forbidden


def _require_rejected(
    binding: LabBinding, policy: StoragePolicy, read: CommandRunner, reason: str,
) -> dict[str, object]:
    spec = smoke_run_spec(validate_world({
        "name": "blackout", "version": 1,
        "network": {"external_access": False, "dns": {"mode": "disabled"}, "http": {"enabled": False}},
        "experiment": {"timeout_seconds": 60, "restore_snapshot": True},
    }))
    completed = []

    def observe(argv: tuple[str, ...], limit: int, budget: Budget) -> bytes:
        raw = read(argv, limit, budget)
        completed.append((budget.run_id, argv[len(libvirt_control._READ_VIRSH)]))
        return raw

    backend = _AdmissionOnly(spec, BoundLibvirtControl(binding, policy, runner=observe))
    with TemporaryDirectory() as directory:
        controller = Controller(
            Path(directory) / "controller.sqlite3", "idle-devices", backend, lab_binding_sha256=binding.sha256,
        )
        record = controller.run(spec)
        if completed != [(record.run_id, command) for command in ("snapshot-current", "dominfo", "dumpxml")]:
            raise PreflightError("The admission refusal requires a complete inactive definition read")
        if backend.failure != (record.run_id, reason) or not record.recovery_required:
            raise PreflightError("The controller did not quarantine the expected refusal")
        phases = [(event.phase, event.error) for event in controller.events(record.run_id)]
        try:
            controller.run(spec)
        except RecoveryRequired:
            pass
        else:
            raise PreflightError("The device refusal did not block the second run")
        return {
            "run_id": record.run_id, "binding_sha256": record.lab_binding_sha256, "reason": backend.failure[1],
            "outcome": record.outcome, "cleanup": record.cleanup, "recovery_required": record.recovery_required,
            "phases": phases, "retry_blocked": True,
        }


def _pin_observer(stack: ExitStack) -> tuple[str, _Namespaces]:
    """Hold both namespaces used for provider paths and monotonic timestamps."""
    proc = _open_directory(stack, "/proc")
    _require_procfs(proc)
    thread = _calling_proc_thread(proc, stack)
    return _boot_id(proc), {name: _open_proc_namespace(proc, thread, name, stack)[1] for name in ("mnt", "time")}


def _pin_private_share(path: str, stack: ExitStack) -> Callable[[], None]:
    flags, _ = boot_artifacts._linux_flags()
    chain = boot_artifacts._directory_chain(path, os.geteuid(), flags, stack)
    directory = chain[-1]
    if stat.S_IMODE(directory.initial.st_mode) != 0o700:
        raise PreflightError("The device control share requires operator mode 0700")

    def verify() -> None:
        boot_artifacts._check_chain(chain)
        with os.scandir(directory.fd) as entries:
            if next(entries, None) is not None:
                raise PreflightError("The device control share must be empty")
        boot_artifacts._check_chain(chain)

    verify()
    return verify


def _pin_provider(stack: ExitStack, socket_id: str) -> Callable[[], None]:
    flags, _ = boot_artifacts._linux_flags()
    chain = boot_artifacts._directory_chain(str(DEVICE_SOCKET.parent), 0, flags, stack)

    def check_socket() -> None:
        boot_artifacts._check_chain(chain)
        entry = _private_monolithic_socket(chain[-1].fd, DEVICE_SOCKET.name)
        if f"{entry.device}:{entry.inode}" != socket_id:
            raise PreflightError("The private provider socket changed")

    check_socket()
    return check_socket


def _observe(
    control: DeviceControl, query: CommandRunner, *, boot_id: str, socket_id: str, namespaces: _Namespaces,
    daemon: DeviceProviderIdentity | None = None,
) -> bytes:
    control.require_distinct_identities(socket_id, namespaces)
    provider = _read_only_provider(_URI, query)
    commands = control.commands()
    budget = Budget(uuid4().hex, monotonic() + 60)
    trace: list[tuple[str, str, bytes]] = []
    with ExitStack() as stack:
        check_share = _pin_private_share(control.share_path, stack) if control.share_path is not None else None
        started = perf_counter_ns()

        def read(argv: tuple[str, ...], limit: int, operation: Budget) -> bytes:
            if argv not in commands.values():
                raise PreflightError("Unexpected provider operation in a device check")
            deadline = min(budget.deadline, operation.deadline)
            if check_share is not None:
                check_share()
            raw = provider(argv, limit, replace(operation, deadline=deadline))
            if check_share is not None:
                check_share()
            command = control.require_response(argv, raw, limit)
            trace.append((operation.run_id, command, raw))
            return raw

        binding, policy = control.binding, control.policy
        readings = [control.observe(read, libvirt_control.inspect_storage, budget)]
        refusals = []
        if control.case == "clean":
            readings.append(BoundLibvirtControl(binding, policy, runner=read).inspect_idle(budget))
        else:
            reviewed = replace(binding, domain_xml_sha256=control.domain_sha256)
            refusals.append(_require_rejected(binding, policy, read, REFUSAL_REASONS[0]))
            refusals.append(_require_rejected(
                reviewed, replace(policy, lab_binding_sha256=reviewed.sha256), read, REFUSAL_REASONS[1],
            ))
        readings.append(control.observe(read, libvirt_control.inspect_storage, budget))
        budget.check()
        # Replay every original reply before accepting a receipt. A provider
        # exception with the expected error text cannot replace a completed read.
        return encode_device_control(
            control, boot_id=boot_id, socket_id=socket_id, namespaces=namespaces,
            observation_id=budget.run_id, start_ns=started, end_ns=perf_counter_ns(),
            queries=trace, readings=readings, rejected=refusals, provider=daemon,
        )


def _load_baseline(baseline_path: str, endpoint_path: str) -> DeviceControl:
    label = "device control baseline"
    data = _fields(_fragment(baseline_path, label), _BASELINE_FIELDS, label)
    if type(data["binding"]) is not dict or type(data["storage"]) is not dict:
        raise PreflightError("Expected baseline binding and storage objects")
    binding = LabBinding.from_mapping(data["binding"])
    return DeviceControl(
        endpoint=load_refusal_endpoint(Path(endpoint_path)), binding=binding,
        policy=StoragePolicy.from_mapping(data["storage"]),
        baseline_xml=_read_reference(data["baseline_xml"], limit=_MAX_XML_BYTES, label=label),
        case="clean", domain_sha256=binding.domain_xml_sha256, share_path=None,
    )


def render_device_refusal(
    *, baseline_path: str, endpoint_path: str, case: str, share_path: str | None,
) -> bytes:
    """Check protected inputs and the empty share locally without contacting libvirt."""
    _require_linux()
    if not all(_canonical_path(path) for path in (baseline_path, endpoint_path)):
        raise ConfigurationError("Expected canonical absolute baseline and endpoint paths")
    try:
        baseline = _load_baseline(baseline_path, endpoint_path)
        raw = render_device_definition(baseline, case=case, share_path=share_path)
        if share_path is not None:
            with ExitStack() as stack:
                _pin_private_share(share_path, stack)
        return raw
    except (OSError, RuntimeError, ValueError, TypeError):
        raise ConfigurationError("Could not verify device definition inputs") from None


def check_device_refusal(
    *, baseline_path: str, endpoint_path: str, socket_id: str, case: str, domain_sha256: str,
    share_path: str | None, receipt_path: str, operator_authorized: bool,
    reviewed_provider: tuple[int, int, str, str] | None = None,
) -> dict[str, object]:
    """Save one verified private receipt and return only its public observation summary."""
    if operator_authorized is not True:
        raise ConfigurationError("Explicit operator authorization is required for device checks")
    _require_linux()
    if (
        type(case) is not str or case not in DEVICE_SEQUENCE
        or type(domain_sha256) is not str or not _DIGEST.fullmatch(domain_sha256)
        or (case == "read-only-share") != (share_path is not None)
        or share_path is not None and not _canonical_path(share_path)
        or not all(_canonical_path(path) for path in (baseline_path, endpoint_path, receipt_path))
    ):
        raise ConfigurationError("Check the device case, XML digest, share and canonical absolute file paths")
    stage = "provider socket identity"
    try:
        require_device_socket_id(socket_id)
        if reviewed_provider is not None:
            stage = "reviewed provider identity"
            validate_reviewed_provider(reviewed_provider)
        stage = "protected baseline and endpoint"
        control = replace(
            _load_baseline(baseline_path, endpoint_path), case=case, domain_sha256=domain_sha256, share_path=share_path,
        )
        stage = "private receipt destination"
        with private_receipt_output(Path(receipt_path), excluded_directory=share_path) as publish, ExitStack() as stack:
            stage = "provider and observer identity"
            boot, namespaces = _pin_observer(stack)
            check_socket = _pin_provider(stack, socket_id)
            daemon = None
            check_daemon = None
            if reviewed_provider is not None:
                daemon, check_daemon = pin_device_provider(
                    stack, reviewed_provider, boot_id=boot, socket_id=socket_id, mount_namespace=namespaces["mnt"],
                    budget=Budget(uuid4().hex, monotonic() + 60),
                )
                daemon.require_distinct_identities(control, socket_id, namespaces)

            def check_endpoint() -> None:
                check_socket()
                if check_daemon is not None:
                    check_daemon()

            def query(argv: tuple[str, ...], limit: int, budget: Budget) -> bytes:
                check_endpoint()
                budget.check()
                result = libvirt_control._run_virsh(argv, limit, budget)
                check_endpoint()
                return result

            stage = "powered-off domain, device policy and storage"
            receipt = _observe(control, query, boot_id=boot, socket_id=socket_id, namespaces=namespaces, daemon=daemon)
            stage = "final provider and observer identity"
            check_endpoint()
            if _pin_observer(stack) != (boot, namespaces):
                raise PreflightError("The observer changed during the check")
            stage = "private receipt publication"
            publish(receipt)
        return {
            "ok": True, "schema_version": 1, "scope": "powered-off-device-capture", "case": case,
            "receipt_sha256": sha256(receipt).hexdigest(), "domain_sha256": domain_sha256,
            **({"reviewed_provider_verified": True} if daemon is not None else {}),
            "live_containment_verified": False,
        }
    except (OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError, ValueError, TypeError):
        raise ConfigurationError(f"Device check could not verify {stage}") from None
