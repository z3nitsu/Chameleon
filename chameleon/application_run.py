# SPDX-License-Identifier: GPL-3.0-or-later
"""Serialize private application runs and retain partial evidence on failure."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import sys
from time import monotonic, time_ns
from uuid import uuid4

from . import boot_artifacts as boot
from .application_guest import SERIAL_LIMIT, parse_console, prepare_guest
from .application_vm import provision
from .config import ConfigurationError, decode_json_object
from .controller import Budget, RunCancelled
from .evidence_manifest import canonical_json
from .linux_file_publication import rename_noreplace, write_private_file
from .operator_files import read_operator_file
from .run_cancellation import cancellation_signals

_STAGES = ("dispatch", "owner", "admitted", "resumed", "retired")
_ACTIVE = "active"


def _guest_outcome(raw: bytes) -> tuple[str, dict[str, object] | None]:
    if raw in (b"CHAMELEON REFUSED 1\n", b"CHAMELEON REFUSED 1\r\n"):
        return "guest-refused", None
    try:
        result = parse_console(raw)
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
    profile: Path, store: Path, pin: str, *, plan_sha256: str, authorized: bool,
) -> dict[str, object]:
    if authorized is not True or sys.platform != "linux":
        raise ConfigurationError("Explicit authorization for a Linux guest run is required")
    image = prepare_guest(profile, store, pin)
    if plan_sha256 != image.digest:
        raise ConfigurationError("The reviewed guest plan does not match")
    root = image.runs
    if root.is_relative_to(store.absolute()) or store.absolute().is_relative_to(root):
        raise ConfigurationError("Keep the guest run directory separate from the application store")
    import fcntl

    run_id = uuid4().hex
    uid = os.geteuid()
    with cancellation_signals() as cancel, ExitStack() as stack:
        try:
            dirs, flags = boot._linux_flags()
            chain = boot._directory_chain(str(root), uid, dirs, stack)
            parent = chain[-1]
            if stat.S_IMODE(parent.initial.st_mode) != 0o700 or os.path.samestat(parent.initial, store.stat()):
                raise ConfigurationError("Choose a separate private guest run directory")
            fcntl.flock(parent.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # An interrupted run keeps the fixed name and blocks further dispatch.
            os.mkdir(_ACTIVE, 0o700, dir_fd=parent.fd)
            os.fsync(parent.fd)
            directory = os.open(_ACTIVE, dirs, dir_fd=parent.fd)
            stack.callback(os.close, directory)
            identity = os.fstat(directory)
            if stat.S_IMODE(identity.st_mode) != 0o700 or identity.st_uid != uid:
                raise ConfigurationError("Unsafe guest run directory")
        except (OSError, boot.BootArtifactError) as exc:
            raise ConfigurationError("Guest run storage is unavailable, busy or has an unresolved active run") from exc

        def recheck() -> None:
            boot._check_chain(chain, exact_private=False)
            if boot._identity(boot._entry_stat(_ACTIVE, parent.fd)) != boot._identity(identity):
                raise ConfigurationError("Guest run directory changed")

        def save(name: str, data: bytes) -> None:
            recheck()
            write_private_file(directory, flags, name, data, uid)
            os.fsync(directory)
            recheck()

        stages: dict[str, dict[str, object]] = {}

        def record(stage: str, facts: dict[str, object]) -> None:
            if stage in stages or (stage != "retired" and stage != _STAGES[len(stages)]):
                raise ConfigurationError("Invalid guest lifecycle transition")
            event = {"run_id": run_id, "stage": stage, "time_ns": time_ns(), "facts": facts}
            save(stage + ".json", canonical_json(event))
            stages[stage] = event

        try:
            save("plan.json", image.manifest)
            started = time_ns()
            save("start.json", canonical_json({"run_id": run_id, "plan_sha256": plan_sha256, "time_ns": started}))
            serial = os.open("console.raw", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC |
                             os.O_NOFOLLOW, 0o600, dir_fd=directory)
            stack.callback(os.close, serial)
            os.fsync(directory)
            budget = Budget(run_id, monotonic() + 45, cancel)
            outcome = "completed"
            try:
                provision(image, serial, budget, record)
                budget.check()
            except RunCancelled:
                outcome = "cancelled"
            except TimeoutError:
                outcome = "deadline"
            except (OSError, RuntimeError, ValueError):
                outcome = "provider-error"
            raw = _capture(directory, serial, flags)
            result = None
            retired = "retired" in stages
            if tuple(stages) == _STAGES and outcome == "completed":
                outcome, result = _guest_outcome(raw)
            elif outcome == "completed":
                outcome = "incomplete"
            ok = result is not None and result["kind"] == "exit" and result["code"] == 0
            cleanup = "retired" if retired else ("unconfirmed" if "dispatch" in stages else "not-started")
            receipt = {
                "schema_version": 1, "run_id": run_id, "plan_sha256": plan_sha256,
                "ok": ok, "outcome": outcome, "cleanup": cleanup, "result": result,
                "console_bytes": len(raw), "console_sha256": sha256(raw).hexdigest(),
                "stages": stages, "started_ns": started, "finished_ns": time_ns(),
            }
            data = canonical_json(receipt)
            save("receipt.json", data)
            if cleanup != "unconfirmed":
                rename_noreplace(parent.fd, _ACTIVE, run_id)
                os.fsync(parent.fd)
                boot._check_chain(chain, exact_private=False)
                if boot._identity(boot._entry_stat(run_id, parent.fd)) != boot._identity(identity):
                    raise ConfigurationError("Published run identity changed")
            return {
                **receipt, "stages": list(stages), "receipt_sha256": sha256(data).hexdigest(),
                "result": None if result is None else {"kind": result["kind"], "code": result["code"]},
            }
        except (OSError, ValueError) as exc:
            raise ConfigurationError("Could not finalize the run. Preserve the private run directory for recovery") from exc


def verify_run(directory: Path, receipt_sha256: str) -> dict[str, object]:
    """Check retained records without opening the store, boot files or KVM."""
    if sys.platform != "linux" or not re.fullmatch("[0-9a-f]{64}", receipt_sha256):
        raise ConfigurationError("Guest verification requires Linux and a trusted lowercase receipt digest")

    def read(name: str) -> bytes:
        console = name == "console.raw"
        return read_operator_file(directory / name, limit=SERIAL_LIMIT if console else 32768,
                                  label="guest record", private=True, allow_empty=console)

    encoded = read("receipt.json")
    if sha256(encoded).hexdigest() != receipt_sha256:
        raise ConfigurationError("The guest receipt does not match the supplied digest")
    try:
        receipt = decode_json_object(encoded)
        run_id = receipt["run_id"]
        stages = receipt["stages"]
        if (
            not re.fullmatch("[0-9a-f]{32}", run_id) or directory.name != run_id
            or type(receipt["schema_version"]) is not int or receipt["schema_version"] != 1
            or canonical_json(receipt) != encoded or type(stages) is not dict or stages.keys() - set(_STAGES)
            or receipt["cleanup"] not in ("not-started", "retired")
            or (receipt["cleanup"] == "retired") != ("retired" in stages)
            or ("dispatch" in stages) != ("retired" in stages)
        ):
            raise ValueError
        plan = sha256(read("plan.json")).hexdigest()
        start = {"run_id": run_id, "plan_sha256": plan, "time_ns": receipt["started_ns"]}
        if plan != receipt["plan_sha256"] or read("start.json") != canonical_json(start):
            raise ValueError
        for stage, event in stages.items():
            if event["run_id"] != run_id or event["stage"] != stage or read(stage + ".json") != canonical_json(event):
                raise ValueError
        raw = read("console.raw")
        if len(raw) != receipt["console_bytes"] or sha256(raw).hexdigest() != receipt["console_sha256"]:
            raise ValueError
        if receipt["outcome"] in ("cancelled", "deadline", "provider-error", "incomplete"):
            if receipt["result"] is not None or receipt["ok"] is not False:
                raise ValueError
        else:
            outcome, result = _guest_outcome(raw)
            if (
                stages.keys() != set(_STAGES) or receipt["outcome"] != outcome
                or receipt["ok"] is not (outcome == "completed")
                or canonical_json(receipt["result"]) != canonical_json(result)
            ):
                raise ValueError
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ConfigurationError("The guest run records are incomplete or inconsistent") from exc
    return {
        "ok": True, "run_id": run_id, "receipt_sha256": receipt_sha256, "plan_sha256": plan,
        "run_ok": receipt["ok"], "outcome": receipt["outcome"], "cleanup": receipt["cleanup"],
    }
