# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only admission checks on a separately provisioned, powered-off domain."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from time import monotonic, perf_counter_ns
import unittest
from uuid import uuid4

from chameleon import boot_artifacts, libvirt_control
from chameleon.controller import Budget, CleanupStatus, Controller, Outcome, Phase, RecoveryRequired
from chameleon.device_refusal import DeviceControl, REFUSAL_REASONS
from chameleon.direct_log_provider import _private_monolithic_socket
from chameleon.host_link_identity import _boot_id, _calling_proc_thread, _open_directory, _open_proc_namespace, _require_procfs
from chameleon.libvirt_control import BoundLibvirtControl, _READ_VIRSH
from chameleon.paired_admission import _read_only_provider
from chameleon.paired_lab_assembly import _BASELINE_FIELDS, _fragment
from chameleon.paired_lab_config import _read_reference, load_refusal_endpoint
from chameleon.smoke_backend import smoke_run_spec
from chameleon.smoke_cli import _fields
from chameleon.storage import StoragePolicy
from chameleon.virtualization import LabBinding, PreflightError, _MAX_XML_BYTES, _canonical_path
from chameleon.worlds import load_world
from test_smoke_evidence import WORLD


_SOCKET = Path("/run/libvirt/libvirt-sock-ro")
_URI = f"qemu+unix:///system?mode=legacy&socket={_SOCKET.as_posix()}"


def _require_rejected(case, binding, policy, read, reason):
    # The controller can only reach the real idle adapter. This backend has no
    # provider mutation, fixture execution, evidence publication or reset path.
    spec = smoke_run_spec(load_world(WORLD))
    completed = []

    def observe(argv, limit, budget):
        raw = read(argv, limit, budget)
        completed.append((budget.run_id, argv[len(_READ_VIRSH)]))
        return raw

    control = BoundLibvirtControl(binding, policy, runner=observe)
    failures = []

    class AdmissionOnly:
        def validate(self, request, budget):
            budget.check()
            case.assertEqual(request, spec)

        def verify_idle(self, budget):
            try:
                control.inspect_idle(budget)
            except PreflightError as error:
                failures.append((budget.run_id, str(error)))
                raise
            return True

        def restore(self, request, budget):
            case.fail("Device refusal must precede restore")

    with TemporaryDirectory() as directory:
        controller = Controller(
            Path(directory) / "controller.sqlite3", "idle-devices", AdmissionOnly(), lab_binding_sha256=binding.sha256,
        )
        record = controller.run(spec)
        # A provider exception can have the same wording as a policy error.
        case.assertEqual(completed, [(record.run_id, command) for command in ("snapshot-current", "dominfo", "dumpxml")])
        case.assertEqual(failures, [(record.run_id, reason)])
        case.assertEqual((record.outcome, record.cleanup), (Outcome.REJECTED, CleanupStatus.FAILED))
        case.assertTrue(record.recovery_required)
        phases = [(event.phase, event.error) for event in controller.events(record.run_id)]
        case.assertEqual(phases, [
            (Phase.VALIDATE, None), (Phase.VERIFY_IDLE, None), (Phase.VERIFY_IDLE, "PreflightError"), (Phase.FINISH, None),
        ])
        with case.assertRaises(RecoveryRequired):
            controller.run(spec)
        return {
            "run_id": record.run_id, "binding_sha256": record.lab_binding_sha256, "reason": failures[0][1],
            "outcome": record.outcome, "cleanup": record.cleanup, "recovery_required": record.recovery_required,
            "phases": phases, "retry_blocked": True,
        }


def _pin_observer(stack: ExitStack) -> tuple[str, dict[str, tuple[int, int]]]:
    """Hold both namespaces used for provider paths and monotonic timestamps."""
    proc = _open_directory(stack, "/proc")
    _require_procfs(proc)
    thread = _calling_proc_thread(proc, stack)
    return _boot_id(proc), {name: _open_proc_namespace(proc, thread, name, stack)[1] for name in ("mnt", "time")}


def _pin_private_share(path: str, stack: ExitStack) -> Callable[[], None]:
    """Keep the disposable source pinned and empty while the domain stays off."""
    if not _canonical_path(path):
        raise PreflightError("The device control requires a canonical share path")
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


def _verify_device_case(
    case, *, endpoint, binding, policy, baseline_xml, expected, domain_sha256, query, share_path=None, receipt_scope=None,
):
    control = DeviceControl(
        endpoint=endpoint, binding=binding, policy=policy, baseline_xml=baseline_xml,
        case=expected, domain_sha256=domain_sha256, share_path=share_path,
    )
    reviewed = replace(binding, domain_xml_sha256=domain_sha256)
    provider = _read_only_provider(_URI, query)
    budget = Budget(uuid4().hex, monotonic() + 60)
    check_share = _pin_private_share(share_path, case.enterContext(ExitStack())) if share_path is not None else None
    started = perf_counter_ns()
    trace = []

    def read(argv, limit, operation):
        case.assertIn(argv, control.commands().values())
        budget.check()
        if check_share is not None:
            check_share()
        raw = provider(argv, limit, operation)
        if check_share is not None:
            check_share()
        command = control.require_response(argv, raw, limit)
        trace.append((operation.run_id, command, raw))
        return raw

    before = control.observe(read, libvirt_control.inspect_storage, budget)
    checks = []
    rejected = []
    if expected == "clean":
        checks.append(BoundLibvirtControl(binding, policy, runner=read).inspect_idle(budget))
    else:
        rejected.append(_require_rejected(case, binding, policy, read, REFUSAL_REASONS[0]))
        rejected.append(_require_rejected(
            case, reviewed, replace(policy, lab_binding_sha256=reviewed.sha256), read, REFUSAL_REASONS[1],
        ))
    checks.append(control.observe(read, libvirt_control.inspect_storage, budget))
    for measured in checks:
        case.assertTrue(before == replace(measured, checked_at_utc=before.checked_at_utc), "Offline storage changed")
    budget.check()
    if receipt_scope is not None:
        from chameleon.device_refusal_evidence import encode_device_control

        boot_id, socket_id, namespaces = receipt_scope
        return encode_device_control(
            control, boot_id=boot_id, socket_id=socket_id, namespaces=namespaces,
            observation_id=budget.run_id, start_ns=started,
            end_ns=perf_counter_ns(), queries=trace, readings=[before, *checks], rejected=rejected,
        )


@unittest.skipUnless(
    sys.platform == "linux" and os.environ.get("CHAMELEON_NATIVE_DEVICE_BASELINE"),
    "requires one authorized powered-off domain on a private monolithic provider",
)
class NativeDeviceRefusalTests(unittest.TestCase):
    def test_enrolled_device_case(self):
        label = "device control baseline"
        data = _fields(_fragment(os.environ["CHAMELEON_NATIVE_DEVICE_BASELINE"], label), _BASELINE_FIELDS, label)
        endpoint = load_refusal_endpoint(Path(os.environ["CHAMELEON_NATIVE_DEVICE_ENDPOINT"]))
        self.assertIsInstance(data["binding"], dict)
        self.assertIsInstance(data["storage"], dict)
        expected_socket = os.environ["CHAMELEON_NATIVE_DEVICE_SOCKET_ID"]
        stack = self.enterContext(ExitStack())
        flags, _ = boot_artifacts._linux_flags()
        chain = boot_artifacts._directory_chain(str(_SOCKET.parent), 0, flags, stack)

        def check_socket():
            boot_artifacts._check_chain(chain)
            entry = _private_monolithic_socket(chain[-1].fd, _SOCKET.name)
            self.assertTrue(f"{entry.device}:{entry.inode}" == expected_socket, "Unexpected provider socket")

        def query(argv, limit, budget):
            check_socket()
            raw = libvirt_control._run_virsh(argv, limit, budget)
            check_socket()
            return raw

        retain = os.environ.get("CHAMELEON_NATIVE_DEVICE_RECEIPT") == "1"
        scope = None
        if retain:
            self.assertFalse(sys.stdout.isatty(), "Redirect the private receipt to a protected file")
            boot_id, namespaces = _pin_observer(stack)
            scope = (boot_id, expected_socket, namespaces)
        receipt = _verify_device_case(
            self, endpoint=endpoint, binding=LabBinding.from_mapping(data["binding"]),
            policy=StoragePolicy.from_mapping(data["storage"]),
            baseline_xml=_read_reference(data["baseline_xml"], limit=_MAX_XML_BYTES, label=label),
            expected=os.environ["CHAMELEON_NATIVE_DEVICE_CASE"],
            domain_sha256=os.environ["CHAMELEON_NATIVE_DEVICE_XML_SHA256"], query=query,
            share_path=os.environ.get("CHAMELEON_NATIVE_DEVICE_SHARE"),
            receipt_scope=scope,
        )
        if retain:
            check_socket()
            self.assertEqual(_pin_observer(stack), (boot_id, namespaces))
            sys.stdout.buffer.write(receipt)
