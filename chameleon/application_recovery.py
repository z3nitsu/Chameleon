# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile a diskless guest journal without interacting with a live process."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass
import errno
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from time import monotonic, time_ns
from uuid import uuid4

from . import boot_artifacts as boot
from .application_guest import SERIAL_LIMIT, scheduler_from_plan
from .application_leases import pool_path
from .application_packets import SERVICE_COLLECTORS, journal_policy
from .application_services import MAX_EXCHANGES, validate_attempts
from .config import ConfigurationError, decode_json_object
from .controller import Budget
from .evidence_manifest import canonical_json
from .linux_file_publication import rename_noreplace, write_private_file
from .qemu_guard_identity import QemuGuardIdentity
from .qemu_guard_retirement import prove_qemu_guard_absent

STAGES = ("dispatch", "owner", "admitted", "resumed", "retired")
ACTIVE = "active"
CHECKPOINTS = tuple(f"service-{i}.json" for i in range(1, MAX_EXCHANGES + 1))
TLS_CHECKPOINTS = tuple(f"tls-start-{i}.json" for i in range(1, MAX_EXCHANGES + 1))


def partial_services(read: Callable[[str], bytes], run_id: str, count: int, tls_count: int = 0) -> dict:
    plan = decode_json_object(read("plan.json"))
    if (plan.get("collector") not in SERVICE_COLLECTORS or not 1 <= max(count, tls_count) <= MAX_EXCHANGES
            or min(count, tls_count) < 0):
        raise ConfigurationError("Unexpected service checkpoints")
    attempts = []
    for name in CHECKPOINTS[:count]:
        data = read(name)
        attempt = decode_json_object(data)["observation"]
        if data != canonical_json({"run_id": run_id, "observation": attempt}) or "finished_ns" not in attempt:
            raise ConfigurationError("Invalid service checkpoint")
        attempts.append(attempt)
    partial = {"complete": False, "attempts": attempts}
    if tls_count:
        starts = []
        for name in TLS_CHECKPOINTS[:tls_count]:
            data = read(name)
            start = decode_json_object(data)["tls_start"]
            if data != canonical_json({"run_id": run_id, "tls_start": start}):
                raise ConfigurationError("Invalid TLS checkpoint")
            starts.append(start)
        partial["tls_starts"] = starts
    validate_attempts(journal_policy(plan), partial)
    return partial


def recovery_error(exc: Exception, fallback: str) -> ConfigurationError:
    """Explain actionable storage failures without exposing paths or raw OS errors."""
    if isinstance(exc, OSError):
        reason = {
            errno.EIO: "Journal I/O failed. Check storage and verify retained evidence before retrying",
            errno.EROFS: "Journal filesystem is read-only. Restore writable storage before retrying",
            errno.ENOSPC: "Journal storage is full. Restore free blocks and inodes before retrying",
            getattr(errno, "EDQUOT", -1): "Journal quota exhausted. Restore block and inode quota before retrying",
        }.get(exc.errno)
        if reason:
            return ConfigurationError(f"{fallback}. {reason}")
    return ConfigurationError(fallback)


def _discard_staging(directory: int, pending: str, fd: int, failure: Exception) -> None:
    # Keep the inode open through cleanup so a replacement cannot reuse its
    # number. Never sweep leftovers from a different publication.
    try:
        current = boot._entry_stat(pending, directory)
        if current.st_nlink == 1 and os.path.samestat(current, os.fstat(fd)):
            os.unlink(pending, dir_fd=directory)
            os.fsync(directory)
    except FileNotFoundError:
        pass
    except OSError as cleanup:
        failure.add_note(f"Staged journal cleanup failed (errno {cleanup.errno})")


@contextmanager
def _stage_record(directory: int, flags: int, name: str, raw: bytes) -> Iterator[Callable[[], None]]:
    # A killed publisher may leave an uncommitted private temporary file.
    pending = f".writing-{uuid4().hex}"
    with ExitStack() as handles:
        pinned = None

        def created(fd: int) -> None:
            nonlocal pinned
            try:
                pinned = os.dup(fd)
            except OSError as failure:
                # Only the creator still holds the file if the descriptor limit was reached.
                _discard_staging(directory, pending, fd, failure)
                raise
            handles.callback(os.close, pinned)

        try:
            written = write_private_file(directory, flags, pending, raw, os.geteuid(), on_create=created)
            os.fsync(directory)

            def install() -> None:
                nonlocal pinned
                current = boot._entry_stat(pending, directory)
                if boot._state(current, exact=True) != boot._state(written, exact=True):
                    raise ConfigurationError("Staged guest journal changed")
                rename_noreplace(directory, pending, name)
                pinned = None
                handles.close()
                os.fsync(directory)

            yield install
        except (OSError, ValueError) as failure:
            if pinned is not None:
                _discard_staging(directory, pending, pinned, failure)
            raise


def publish_record(directory: int, flags: int, name: str, raw: bytes) -> None:
    with _stage_record(directory, flags, name, raw) as install:
        install()


def lock_root(stack: ExitStack, root: Path) -> tuple[list[boot._Directory], int, int]:
    import fcntl

    if root.is_relative_to(pool_path(os.geteuid())):
        raise ConfigurationError("Keep guest journals outside the shared reservation directory")
    dirs, flags = boot._linux_flags()
    chain = boot._directory_chain(str(root), os.geteuid(), dirs, stack)
    if stat.S_IMODE(chain[-1].initial.st_mode) != 0o700:
        raise ConfigurationError("Require an exclusive private guest run directory")
    fcntl.flock(chain[-1].fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    boot._check_chain(chain)
    return chain, dirs, flags


def _read(directory: int, flags: int, name: str) -> bytes:
    maximum = SERIAL_LIMIT if name == "console.raw" else 32768
    before = boot._entry_stat(name, directory)
    if (
        not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1
        or before.st_dev != os.fstat(directory).st_dev or stat.S_IMODE(before.st_mode) != 0o600
        or before.st_size > maximum
    ):
        raise ConfigurationError("Invalid recovery record")
    fd = os.open(name, flags, dir_fd=directory)
    try:
        expected = boot._state(before, exact=True)
        if boot._state(os.fstat(fd), exact=True) != expected:
            raise ConfigurationError("Recovery record changed")
        data = os.read(fd, maximum + 1)
        if len(data) != before.st_size or boot._state(boot._entry_stat(name, directory), exact=True) != expected:
            raise ConfigurationError("Recovery record changed")
        return data
    finally:
        os.close(fd)


def _validate_prefix(read: Callable[[str], bytes], names: set[str], run_id: str) -> dict[str, dict]:
    plan = decode_json_object(read("plan.json"))
    scheduler_from_plan(plan)
    shared = plan.get("collector") in SERVICE_COLLECTORS
    stages = {}
    for index, name in enumerate(STAGES):
        if f"{name}.json" not in names:
            continue
        raw = read(f"{name}.json")
        event = decode_json_object(raw)
        if (
            event.keys() != {"run_id", "stage", "time_ns", "facts"} or event["run_id"] != run_id
            or event["stage"] != name or type(event["time_ns"]) is not int or event["time_ns"] <= 0
            or type(event["facts"]) is not dict or canonical_json(event) != raw
            or (name != "retired" and len(stages) != index)
        ):
            raise ConfigurationError("Invalid guest lifecycle journal")
        facts = event["facts"]
        if name == "dispatch":
            if facts.keys() != {"argv_sha256"} or not re.fullmatch("[0-9a-f]{64}", facts["argv_sha256"]):
                raise ConfigurationError("Invalid dispatch identity")
        elif name == "owner":
            QemuGuardIdentity(**facts)
        elif name == "admitted":
            extra = {}
            if shared:
                if not re.fullmatch("[a-f0-9]{32}", facts["session"]) or not re.fullmatch("[a-f0-9]{64}", facts["group_sha256"]):
                    raise ConfigurationError("Invalid service group admission")
                extra = {"service_channels": 1, "session": facts["session"], "group_sha256": facts["group_sha256"]}
            if canonical_json(facts) != canonical_json({
                "qmp": "prelaunch", "block_devices": 0, "nics": 0, "monitor_sockets": 1,
                "socket_creation": "denied", "loopback_connect": "denied-ipv4-ipv6",
                **extra,
            }):
                raise ConfigurationError("Invalid guest admission")
        elif name == "resumed":
            if canonical_json(facts) != b'{"acknowledged":true}':
                raise ConfigurationError("Invalid guest resume acknowledgement")
        elif shared and stages and facts.keys() == {"reaped", "services"} and facts["reaped"] is True:
            validate_attempts(journal_policy(plan), facts["services"])
            if "admitted" not in stages and facts["services"] != {"complete": False, "attempts": []}:
                raise ConfigurationError("Service activity requires guest admission")
        elif not stages or canonical_json(facts) != b'{"reaped":true}' or (shared and "resumed" in stages):
            raise ConfigurationError("Invalid guest retirement")
        stages[name] = event
    return stages


def journal_names(directory: int) -> set[str]:
    allowed = {"plan.json", "start.json", "receipt.json", "console.raw",
               *CHECKPOINTS, *TLS_CHECKPOINTS, *(s + ".json" for s in STAGES)}
    names = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name not in allowed and not re.fullmatch(r"\.writing-[0-9a-f]{32}", entry.name):
                raise ConfigurationError("Unexpected recovery inventory")
            names.add(entry.name)
            # The finalized directory must still fit after installing a receipt.
            if len(names) + int("receipt.json" not in names) > 32:
                raise ConfigurationError("Guest journal exceeds the recovery inventory limit")
    return names


def checkpoint_records(read: Callable[[str], bytes], names: set[str], run_id: str, stages: dict) -> dict:
    """Check the entire installed prefix, even when retirement has a later observation."""
    saved = names.intersection(CHECKPOINTS)
    tls = names.intersection(TLS_CHECKPOINTS)
    extra = {}
    if saved or tls:
        if ("admitted" not in stages or saved != set(CHECKPOINTS[:len(saved)])
                or tls != set(TLS_CHECKPOINTS[:len(tls)])):
            raise ConfigurationError("Unexpected service checkpoint sequence")
        partial = partial_services(read, run_id, len(saved), len(tls))
        if "retired" in stages:
            services = stages["retired"]["facts"]["services"]
            if (canonical_json(services["attempts"][:len(saved)]) != canonical_json(partial["attempts"])
                    or canonical_json(services.get("tls_starts", [])[:len(tls)])
                    != canonical_json(partial.get("tls_starts", []))):
                raise ConfigurationError("Service checkpoints differ from retirement")
        else:
            extra["partial_services"] = partial
    return extra


@dataclass(frozen=True)
class PendingRecovery:
    plan: bytes
    receipt: dict
    digest: str
    directory_fd: int
    new_receipt_bytes: int
    stage: Callable[[], AbstractContextManager[Callable[[], None]]]


def _require_writable(parent: int) -> None:
    if os.fstatvfs(parent).f_flag & os.ST_RDONLY:
        raise OSError(errno.EROFS, "Read-only guest run root")


@contextmanager
def prepare_recovery(
    chain: list[boot._Directory], dirs: int, flags: int, validate: Callable[[str, dict, Callable[[str], bytes]], None],
) -> Iterator[PendingRecovery | None]:
    """Hold the console lock until the caller has checked the entire session."""
    import fcntl

    parent = chain[-1].fd
    _require_writable(parent)
    try:
        initial = boot._entry_stat(ACTIVE, parent)
    except FileNotFoundError:
        # A previous final rename may have succeeded before its parent sync failed.
        os.fsync(parent)
        yield None
        _require_writable(parent)
        return
    with ExitStack() as stack:
        directory = os.open(ACTIVE, dirs, dir_fd=parent)
        stack.callback(os.close, directory)
        if (
            not os.path.samestat(initial, os.fstat(directory)) or initial.st_uid != os.geteuid()
            or initial.st_dev != os.fstat(parent).st_dev or stat.S_IMODE(initial.st_mode) != 0o700
        ):
            raise ConfigurationError("Unsafe recovery directory")
        names = journal_names(directory)

        def read(name: str) -> bytes:
            return _read(directory, flags, name)

        start = decode_json_object(read("start.json"))
        run_id = start["run_id"]
        manifest = read("plan.json")
        plan = sha256(manifest).hexdigest()
        if not re.fullmatch("[0-9a-f]{32}", run_id) or plan != start["plan_sha256"]:
            raise ConfigurationError("Recovery plan identity differs")
        serial = os.open("console.raw", flags, dir_fd=directory)
        stack.callback(os.close, serial)
        fcntl.flock(serial, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(serial)
        lease = {"device": info.st_dev, "inode": info.st_ino}
        if canonical_json(start["console_lease"]) != canonical_json(lease):
            raise ConfigurationError("Recovery console identity differs")
        stages = _validate_prefix(read, names, run_id)
        extra = checkpoint_records(read, names, run_id, stages)
        if "owner" in stages and "retired" not in stages:
            identity = QemuGuardIdentity(**stages["owner"]["facts"])
            if prove_qemu_guard_absent(identity, Budget(run_id, monotonic() + 5)) is not True:
                raise ConfigurationError("The recorded guest PID is still occupied")
        os.fsync(serial)
        raw = read("console.raw")
        if not os.path.samestat(info, boot._entry_stat("console.raw", directory)):
            raise ConfigurationError("Recovery console changed")
        if "receipt.json" in names:
            data = read("receipt.json")
            receipt = decode_json_object(data)
            if (canonical_json(receipt) != data or canonical_json(receipt["stages"]) != canonical_json(stages)
                    or extra and receipt.get("partial_services") != extra["partial_services"]):
                raise ConfigurationError("Incomplete final guest receipt")
            validate(run_id, receipt, read)
            # A visible receipt may be the result of an interrupted directory sync.
            os.fsync(directory)
        else:
            cleanup = "retired" if "retired" in stages else ("absent" if "owner" in stages else "not-started")
            receipt = {
                "schema_version": 2, "run_id": run_id, "plan_sha256": plan,
                "ok": False, "outcome": "interrupted", "cleanup": cleanup, "result": None,
                "console_bytes": len(raw), "console_sha256": sha256(raw).hexdigest(), "console_lease": lease,
                "stages": stages, "started_ns": start["time_ns"], "finished_ns": time_ns(), **extra,
                **({"service_session": start["service_session"]} if "service_session" in start else {}),
            }
            validate(run_id, receipt, read)
            data = canonical_json(receipt)

        def check_active() -> None:
            boot._check_chain(chain, exact_private=False)
            if boot._identity(initial) != boot._identity(boot._entry_stat(ACTIVE, parent)):
                raise ConfigurationError("Active run identity changed")

        @contextmanager
        def stage() -> Iterator[Callable[[], None]]:
            check_active()
            with ExitStack() as staged:
                install = None
                if "receipt.json" not in names:
                    install = staged.enter_context(_stage_record(directory, flags, "receipt.json", data))

                def publish() -> None:
                    check_active()
                    if install is not None:
                        install()
                        check_active()
                    rename_noreplace(parent, ACTIVE, run_id)
                    os.fsync(parent)
                    if not os.path.samestat(initial, boot._entry_stat(run_id, parent)):
                        raise ConfigurationError("Recovered run identity changed")

                yield publish

        required = 0 if "receipt.json" in names else len(data)
        yield PendingRecovery(manifest, receipt, sha256(data).hexdigest(), directory, required, stage)
        # A filesystem may have switched to read-only during a sync or
        # while a different member of this roster was being published.
        _require_writable(parent)


def reconcile(
    chain: list[boot._Directory], dirs: int, flags: int, validate: Callable[[str, dict, Callable[[str], bytes]], None],
) -> dict[str, object] | None:
    """Only the run-root lease holder may publish the interrupted attempt."""
    with prepare_recovery(chain, dirs, flags, validate) as pending:
        if pending is None:
            return None
        with pending.stage() as publish:
            publish()
        receipt = pending.receipt
        return {
            "run_id": receipt["run_id"], "outcome": receipt["outcome"], "cleanup": receipt["cleanup"],
            "run_ok": receipt["ok"], "receipt_sha256": pending.digest,
        }
