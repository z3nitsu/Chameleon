# SPDX-License-Identifier: GPL-3.0-or-later
"""Serialize private application runs and retain partial evidence on failure."""

from collections.abc import Callable
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import sys
from threading import Event
from time import monotonic, time_ns
from uuid import uuid4

from . import boot_artifacts as boot
from .application_channel import ServiceChannel
from .application_guest import SERIAL_LIMIT, GuestImage, input_plan_pin, parse_console, prepare_guest
from .application_integrity import JournalDamage, StorageQuarantined, checked, journal_digest, protected
from .application_packets import PACKET_COLLECTOR, SERVICE_COLLECTORS
from .application_quarantine import guard_storage
from .application_registry import _present
from .application_witness import watch_root
from .application_services import SHARED_COLLECTOR, ServicePolicy, tls_summary
from .application_recovery import (
    ACTIVE as _ACTIVE, CHECKPOINTS, TLS_CHECKPOINTS, STAGES as _STAGES, _read, _validate_prefix, lock_root,
    check_installed, checkpoint_records, journal_names, partial_services, publish_record, reconcile, recovery_error,
)
from .application_vm import provision
from .application_worlds import SERVICE_COLLECTOR
from .config import ConfigurationError, decode_json_object
from .controller import Budget, RunCancelled
from .evidence_manifest import canonical_json
from .linux_file_publication import rename_noreplace
from .operator_files import private_path, read_operator_file
from .qemu_native_firmware import QemuNativeFirmwareError
from .run_cancellation import cancellation_signals

_RECEIPT_FIELDS = {
    "schema_version", "run_id", "plan_sha256", "console_lease", "ok", "outcome", "cleanup", "result",
    "console_bytes", "console_sha256", "stages", "started_ns", "finished_ns",
}


def _guest_outcome(raw: bytes, plan: bytes = b"{}", *, service_attempts: int = 0,
                   run_id: str = "") -> tuple[str, dict[str, object] | None]:
    if raw in (b"CHAMELEON REFUSED 1\n", b"CHAMELEON REFUSED 1\r\n"):
        return "guest-refused", None
    try:
        settings = decode_json_object(plan)
        collector = settings.get("collector")
        inputs_sha256 = input_plan_pin(settings)
        if inputs_sha256 is not None:
            from .application_console import parse_input_trace

            result = parse_input_trace(raw, run_id, inputs_sha256, version=settings.get("inputs_version", 1),
                                       timeout_seconds=settings.get("timeout_seconds", 3)).result
        elif collector == PACKET_COLLECTOR:
            from .application_console import parse_packet_trace

            trace = parse_packet_trace(raw, ServicePolicy(**settings["service"]))
            queue = dict(zip(("sent", "dropped", "queued"), trace.queue, strict=True))
            if service_attempts and not queue["sent"]:
                raise ConfigurationError("Service observations contradict the loopback counters")
            result = {**trace.result, "packet_queue": queue}
        elif collector == SHARED_COLLECTOR:
            from .application_console import parse_shared_trace

            result = parse_shared_trace(raw).result
        elif collector == SERVICE_COLLECTOR:
            from .application_console import parse_world_trace

            result = parse_world_trace(raw, settings.get("world")).result
        else:
            result = parse_console(raw, require_trace=collector == "application-console-v2")
    except ConfigurationError:
        return "invalid-console", None
    if result["kind"] == "exit":
        return ("completed" if result["code"] == 0 else "guest-nonzero"), result
    return f"guest-{result['kind']}", result


def _capture(directory: int, writer: int, flags: int) -> bytes:
    os.fsync(writer)
    before = os.fstat(writer)
    if (
        not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != os.geteuid()
        or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > SERIAL_LIMIT
    ):
        raise ConfigurationError("Unexpected console file state")
    expected = boot._state(before, exact=True)
    fd = os.open("console.raw", flags, dir_fd=directory)
    try:
        if boot._state(os.fstat(fd), exact=True) != expected:
            raise ConfigurationError("Console was replaced")
        raw = os.read(fd, SERIAL_LIMIT + 1)
        if len(raw) != before.st_size or boot._state(os.fstat(fd), exact=True) != expected:
            raise ConfigurationError("Console changed while collecting")
        return raw
    finally:
        os.close(fd)


def run_application(
    profile: Path, store: Path, pin: str, *, plan_sha256: str, authorized: bool, world: str | None = None,
) -> dict[str, object]:
    if authorized is not True or sys.platform != "linux":
        raise ConfigurationError("Explicit authorization for a Linux guest run is required")
    image = prepare_guest(profile, store, pin, world=world)
    if plan_sha256 != image.digest:
        raise ConfigurationError("The reviewed guest plan does not match")
    with cancellation_signals() as cancel:
        return _run_prepared(image, store, cancel)


def _run_prepared(image: GuestImage, store: Path, cancel, channel: ServiceChannel | None = None) -> dict:
    plan_sha256 = image.digest
    root = image.runs
    if root.is_relative_to(store.absolute()) or store.absolute().is_relative_to(root):
        raise ConfigurationError("Keep the guest run directory separate from the application store")
    import fcntl

    run_id = uuid4().hex
    uid = os.geteuid()
    with ExitStack() as stack:
        try:
            ticket = stack.enter_context(watch_root(root, "launch"))
            chain, dirs, flags = lock_root(stack, root)
            parent = chain[-1]
            if os.path.samestat(parent.initial, store.stat()):
                raise ConfigurationError("Choose a separate private guest run directory")
            with guard_storage(root, parent.fd, flags, witness=ticket) as prior:
                recovered = reconcile(chain, dirs, flags, _validate_receipt, prior)
            guard = stack.enter_context(guard_storage(root, parent.fd, flags, witness=ticket))
            # Only make a run active after its plan, initial identity and empty
            # locked console are durable. A staging directory can never launch.
            current = ".starting-" + run_id
            os.mkdir(current, 0o700, dir_fd=parent.fd)
            directory = os.open(current, dirs, dir_fd=parent.fd)
            stack.callback(os.close, directory)
            identity = os.fstat(directory)
            if stat.S_IMODE(identity.st_mode) != 0o700 or identity.st_uid != uid:
                raise ConfigurationError("Unsafe guest run directory")
        except StorageQuarantined:
            raise
        except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
            raise ConfigurationError("Guest run storage is unavailable, busy or has an unresolved active run") from exc

        def recheck() -> None:
            boot._check_chain(chain, exact_private=False)
            if boot._identity(boot._entry_stat(current, parent.fd)) != boot._identity(identity):
                raise JournalDamage("Guest run directory changed")

        journal_failed = Event()
        intended: dict[str, bytes] = {}

        def save(name: str, data: bytes) -> None:
            try:
                recheck()
                publish_record(directory, flags, name, data)
                intended[name] = data
                recheck()
            except (OSError, ValueError):
                # A rename may be visible even though its directory sync failed.
                # Let teardown record retirement, then reconcile from disk.
                journal_failed.set()
                try:
                    boot._entry_stat(name, directory)
                except FileNotFoundError:
                    pass
                else:
                    intended[name] = data
                raise

        stages: dict[str, dict[str, object]] = {}

        def record(stage: str, facts: dict[str, object]) -> None:
            if stage in stages or (stage != "retired" and stage != _STAGES[len(stages)]):
                raise ConfigurationError("Invalid guest lifecycle transition")
            event = {"run_id": run_id, "stage": stage, "time_ns": time_ns(), "facts": facts}
            if stage == "retired":
                # The writer has exited. Flush its final bytes before committing
                # retirement, even if power fails before the receipt is built.
                try:
                    os.fsync(serial)
                except OSError:
                    # Preserve proof of retirement but never certify this run.
                    journal_failed.set()
                try:
                    intended["console.raw"] = _read(directory, flags, "console.raw")
                except (OSError, ValueError):
                    # Preserve the cleanup fact even when the evidence cannot
                    # be bound. An unbound retirement cannot authorize reuse.
                    journal_failed.set()
                    event["journal_sha256"] = None
                else:
                    event["journal_sha256"] = journal_digest(intended)
            event = protected(event)
            save(stage + ".json", canonical_json(event))
            stages[stage] = event

        try:
            save("plan.json", image.manifest)
            started = time_ns()
            serial = os.open("console.raw", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC |
                             os.O_NOFOLLOW, 0o600, dir_fd=directory)
            stack.callback(os.close, serial)
            fcntl.flock(serial, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.fsync(serial)
            info = os.fstat(serial)
            lease = {"device": info.st_dev, "inode": info.st_ino}
            binding = {"service_session": {"version": 1, "session": channel.identity["session"],
                                           "group_sha256": channel.identity["group_sha256"]}} if channel else {}
            save("start.json", canonical_json(protected({
                "run_id": run_id, "plan_sha256": plan_sha256, "time_ns": started, "console_lease": lease, **binding,
            })))
            rename_noreplace(parent.fd, current, _ACTIVE)
            guard.identify(run_id)
            current = _ACTIVE
            os.fsync(parent.fd)
            recheck()
            if ticket:
                ticket.record_run(run_id)
            budget = Budget(run_id, monotonic() + 45, cancel)
            outcome = "completed"
            provider_hint = None
            try:
                if channel:
                    channel.checkpoint = lambda item: save(
                        CHECKPOINTS[item["attempt"] - 1], canonical_json(protected({"run_id": run_id, "observation": item}))
                    )
                    channel.tls_checkpoint = lambda index, item: save(
                        TLS_CHECKPOINTS[index - 1], canonical_json(protected({"run_id": run_id, "tls_start": item}))
                    )
                    provision(image, serial, budget, record, channel)
                else:
                    provision(image, serial, budget, record)
                budget.check()
            except RunCancelled:
                outcome = "cancelled"
            except TimeoutError:
                outcome = "deadline"
            except (OSError, RuntimeError, ValueError) as exc:
                outcome = "provider-error"
                if isinstance(exc, QemuNativeFirmwareError):
                    provider_hint = (
                        "Check the x86-64 Linux boot image. Verify that each of the three firmware ROMs "
                        "has the enrolled name, SHA-256 digest and owner, one hard link and mode 0444."
                    )
            raw = _capture(directory, serial, flags)
            if journal_failed.is_set():
                raise JournalDamage("Journal publication failed during guest execution")
            if intended.setdefault("console.raw", raw) != raw:
                raise JournalDamage("Console differs from the retired output")
            check_installed(directory, flags, intended)
            result = None
            retired = "retired" in stages
            if tuple(stages) == _STAGES and outcome == "completed":
                attempts = stages["retired"]["facts"].get("services", {}).get("attempts", [])
                outcome, result = _guest_outcome(raw, image.manifest, service_attempts=len(attempts), run_id=run_id)
            elif outcome == "completed":
                outcome = "incomplete"
            ok = result is not None and result["kind"] == "exit" and result["code"] == 0
            cleanup = "retired" if retired else ("unconfirmed" if "dispatch" in stages else "not-started")
            receipt = {
                "schema_version": 2, "run_id": run_id, "plan_sha256": plan_sha256, "console_lease": lease,
                "ok": ok, "outcome": outcome, "cleanup": cleanup, "result": result,
                "console_bytes": len(raw), "console_sha256": sha256(raw).hexdigest(),
                "stages": stages, "started_ns": started, "finished_ns": time_ns(), **binding,
            }
            data = canonical_json(protected(receipt))
            save("receipt.json", data)
            guard.identify(run_id, sha256(data).hexdigest())
            check_installed(directory, flags, intended)
            if cleanup != "unconfirmed":
                rename_noreplace(parent.fd, _ACTIVE, run_id)
                os.fsync(parent.fd)
                boot._check_chain(chain, exact_private=False)
                if boot._identity(boot._entry_stat(run_id, parent.fd)) != boot._identity(identity):
                    raise JournalDamage("Published run identity changed")
                check_installed(directory, flags, intended)
                if ticket:
                    ticket.finalized = True
            return {
                **{k: v for k, v in receipt.items() if k != "console_lease"},
                **({"provider_hint": provider_hint} if provider_hint else {}),
                "recovered": recovered, "stages": list(stages), "receipt_sha256": sha256(data).hexdigest(),
                "result": None if result is None else {k: v for k, v in result.items() if k != "output_hex"},
            }
        except (OSError, ValueError) as exc:
            raise ConfigurationError("Could not finalize the run. Preserve the private run directory for recovery") from exc


def recover_application(runs: Path, *, idle_incident: str | None = None) -> dict[str, object]:
    """Reconcile a run without access to the application, kernel or emulator."""
    if sys.platform != "linux":
        raise ConfigurationError("Guest recovery requires Linux")
    try:
        with ExitStack() as stack:
            root = private_path(runs, "application runs")
            ticket = stack.enter_context(watch_root(root, "recover", idle_incident=idle_incident))
            chain, dirs, flags = lock_root(stack, root)
            guard = stack.enter_context(guard_storage(root, chain[-1].fd, flags, verify=verify_quarantined, witness=ticket))
            if ticket and ticket.existing and not ticket.run_id and not _present(chain[-1].fd, _ACTIVE):
                if idle_incident != ticket.pin:
                    raise StorageQuarantined("Verify the idle incident independently or recover the pinned session")
            elif idle_incident is not None:
                raise StorageQuarantined("Idle confirmation requires an outstanding incident without an active run")
            return {"ok": True, "recovered": reconcile(chain, dirs, flags, _validate_receipt, guard)}
    except StorageQuarantined:
        raise
    except (OSError, TypeError, KeyError, ValueError, RecursionError) as exc:
        raise recovery_error(exc, "Guest recovery remains blocked. Preserve the private run directory") from exc


def verify_quarantined(directory: Path, pin: str | None) -> None:
    if pin is None:
        raw = read_operator_file(directory / "receipt.json", limit=32768, label="guest receipt", private=True)
        pin = sha256(raw).hexdigest()
    read_verified_run(directory, pin)


def _validate_receipt(run_id: str, receipt: dict, read: Callable[[str], bytes]) -> None:
    version, stages = receipt["schema_version"], receipt["stages"]
    if (
        not re.fullmatch("[0-9a-f]{32}", run_id) or receipt["run_id"] != run_id
        or type(version) is not int or version not in (1, 2)
        or type(stages) is not dict or stages.keys() - set(_STAGES)
        or type(receipt["started_ns"]) is not int or receipt["started_ns"] <= 0
        or type(receipt["finished_ns"]) is not int or receipt["finished_ns"] <= 0
    ):
        raise ValueError
    plan_bytes = read("plan.json")
    plan_data = decode_json_object(plan_bytes)
    if ({"http_outage", "dns_response"}.intersection(plan_data.get("service", {}))
            and (version != 2 or "service_session" not in receipt)):
        raise ConfigurationError("The response policy requires a bound shared session")
    if version == 1 and input_plan_pin(plan_data) is not None:
        raise ConfigurationError("Guest input evidence requires a version two receipt")
    plan = sha256(plan_bytes).hexdigest()
    start = {"run_id": run_id, "plan_sha256": plan, "time_ns": receipt["started_ns"]}
    if version == 2:
        lease = receipt["console_lease"]
        fields = _RECEIPT_FIELDS
        sealed = "integrity" in checked(read("start.json"))
        if sealed or "integrity" in receipt:
            checked(canonical_json(receipt), required=True)
            fields = fields | {"integrity"}
        if "service_session" in receipt:
            fields = fields | {"service_session"}
            binding = receipt["service_session"]
            if (plan_data.get("collector") not in SERVICE_COLLECTORS
                    or type(binding) is not dict or binding.keys() != {"version", "session", "group_sha256"}
                    or type(binding["version"]) is not int or binding["version"] != 1
                    or not re.fullmatch("[a-f0-9]{32}", binding["session"])
                    or not re.fullmatch("[a-f0-9]{64}", binding["group_sha256"])):
                raise ValueError
            start["service_session"] = binding
        if "partial_services" in receipt:
            fields = fields | {"partial_services"}
            partial = receipt["partial_services"]
            saved = partial_services(read, run_id, len(partial["attempts"]), len(partial.get("tls_starts", [])))
            if (receipt["outcome"] != "interrupted" or "retired" in stages or "admitted" not in stages
                    or canonical_json(partial) != canonical_json(saved)):
                raise ValueError
        if (
            receipt.keys() != fields or type(lease) is not dict or lease.keys() != {"device", "inode"}
            or any(type(value) is not int or value < 0 for value in lease.values())
            or type(receipt["console_bytes"]) is not int
        ):
            raise ValueError
        start["console_lease"] = lease
        if sealed:
            start = protected(start)
        observed = _validate_prefix(read, {name + ".json" for name in stages}, run_id)
        if canonical_json(observed) != canonical_json(stages):
            raise ValueError
        if "service_session" in start and "admitted" in observed:
            facts = observed["admitted"]["facts"]
            if any(start["service_session"][k] != facts[k] for k in ("session", "group_sha256")):
                raise ValueError
            services = observed.get("retired", {}).get("facts", {}).get("services", receipt.get("partial_services"))
            if services and "tls_starts" not in services and any(a["protocol"] == "https" for a in services["attempts"]):
                raise ValueError
    if plan != receipt["plan_sha256"] or read("start.json") != canonical_json(start):
        raise ValueError
    if version == 1:
        # Legacy receipts predate the full guard identity and immutable admission record.
        for index, stage in enumerate(_STAGES):
            if stage not in stages:
                continue
            event = stages[stage]
            if (
                (stage != "retired" and not all(s in stages for s in _STAGES[:index]))
                or event["run_id"] != run_id or event["stage"] != stage
                or read(stage + ".json") != canonical_json(event)
            ):
                raise ValueError
    raw = read("console.raw")
    if len(raw) != receipt["console_bytes"] or sha256(raw).hexdigest() != receipt["console_sha256"]:
        raise ValueError
    interrupted = receipt["outcome"] == "interrupted" and version == 2
    if interrupted:
        expected = "retired" if "retired" in stages else ("absent" if "owner" in stages else "not-started")
        if receipt["cleanup"] != expected or ("retired" in stages and "dispatch" not in stages):
            raise ValueError
    elif (
        receipt["cleanup"] not in ("not-started", "retired")
        or (receipt["cleanup"] == "retired") != ("retired" in stages)
        or ("dispatch" in stages) != ("retired" in stages)
    ):
        raise ValueError
    if interrupted or receipt["outcome"] in ("cancelled", "deadline", "provider-error", "incomplete"):
        if receipt["result"] is not None or receipt["ok"] is not False:
            raise ValueError
    else:
        count = 0
        if decode_json_object(read("plan.json")).get("collector") in SERVICE_COLLECTORS:
            if version != 2 or stages["retired"]["facts"]["services"]["complete"] is not True:
                raise ValueError
            count = len(stages["retired"]["facts"]["services"]["attempts"])
        outcome, result = _guest_outcome(raw, read("plan.json"), service_attempts=count, run_id=run_id)
        if (
            stages.keys() != set(_STAGES) or receipt["outcome"] != outcome
            or receipt["ok"] is not (outcome == "completed")
            or canonical_json(receipt["result"]) != canonical_json(result)
        ):
            raise ValueError


def _check_journal(directory: Path, receipt: dict) -> None:
    # Check installed checkpoints separately from the records exported in a trace.
    dirs, flags = boot._linux_flags()
    with ExitStack() as stack:
        chain = boot._directory_chain(str(directory.absolute()), os.geteuid(), dirs, stack)
        fd = chain[-1].fd
        names = journal_names(fd)
        stages = receipt["stages"]
        if any((stage + ".json" in names) != (stage in stages) for stage in _STAGES):
            raise ConfigurationError("Receipt differs from installed guest lifecycle records")
        extra = checkpoint_records(lambda name: _read(fd, flags, name), names, directory.name, stages)
        if extra.get("partial_services") != receipt.get("partial_services"):
            raise ConfigurationError("Receipt differs from installed service checkpoints")
        boot._check_chain(chain)


def read_verified_run(directory: Path, receipt_sha256: str) -> tuple[dict, dict[str, bytes]]:
    """Keep the exact bytes verified against the external pin, without reopening files for export."""
    if sys.platform != "linux" or not re.fullmatch("[0-9a-f]{64}", receipt_sha256):
        raise ConfigurationError("Guest verification requires Linux and a trusted lowercase receipt digest")
    records = {}

    def read(name: str) -> bytes:
        if name not in records:
            console = name == "console.raw"
            records[name] = read_operator_file(directory / name, limit=SERIAL_LIMIT if console else 32768,
                                               label="guest record", private=True, allow_empty=console)
        return records[name]

    encoded = read("receipt.json")
    if sha256(encoded).hexdigest() != receipt_sha256:
        raise ConfigurationError("The guest receipt does not match the supplied digest")
    try:
        receipt = checked(encoded)
        if canonical_json(receipt) != encoded:
            raise ValueError
        _validate_receipt(directory.name, receipt, read)
        if receipt["schema_version"] == 2:
            _check_journal(directory, receipt)
        return receipt, records
    except (KeyError, OSError, TypeError, ValueError, RecursionError) as exc:
        raise ConfigurationError("The guest run records are incomplete or inconsistent") from exc


def verify_run(directory: Path, receipt_sha256: str) -> dict[str, object]:
    """Check retained records without opening the store, boot files or KVM."""
    receipt, _ = read_verified_run(directory, receipt_sha256)
    result = receipt["result"] or {}
    services = receipt["stages"].get("retired", {}).get("facts", {}).get("services", receipt.get("partial_services"))
    return {
        "ok": True, "run_id": directory.name, "receipt_sha256": receipt_sha256, "plan_sha256": receipt["plan_sha256"],
        "run_ok": receipt["ok"], "outcome": receipt["outcome"], "cleanup": receipt["cleanup"],
        **({"packet_queue": result["packet_queue"]} if "packet_queue" in result else {}),
        **({"service_session": receipt["service_session"]} if "service_session" in receipt else {}),
        **({"service_complete": "resumed" in receipt["stages"] and services["complete"],
            **tls_summary(services)} if services else {}),
    }
