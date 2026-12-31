# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain a single Windows guest export from an operator-owned, output-only Linux pipe."""

from collections.abc import Callable
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import select
import stat

from . import boot_artifacts as boot
from . import windows_snapshot as cold
from .application_storage import _available
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .evidence_manifest import EvidenceError
from .windows_deployment import require_operator
from .windows_export_channel import FrameBoundary, HEADER, MAX_FRAME_BYTES
from .windows_export_frame import ExportBinding, inspect_frame
from .windows_export_writer import ExportWriter
from .windows_inspection_journal import InspectionJournal
from .windows_installer_files import _check_budget
from .windows_supervisor_pipe import _pipe


_ERROR = "Cannot confirm the Windows export transfer. Preserve all original and partial files"
_RAW = "frame.bin"
_CHUNK = 64 * 1024


def _require(ok: bool) -> None:
    if not ok:
        raise EvidenceError(_ERROR)


def _capture(
    reader: int, journal: InspectionJournal, budget: Budget, *, framed: bool = False, name: str = _RAW,
) -> cold._File:
    _require((framed and name in ("before.bin", "trial.bin")) or (not framed and name == _RAW))
    boundary = FrameBoundary() if framed else None
    identity = _pipe(reader, os.O_RDONLY)
    poll = select.poll()
    poll.register(reader, select.POLLIN)
    root = journal.chain[-1]
    _, flags = boot._linux_flags()
    flags = (flags & ~os.O_ACCMODE) | os.O_RDWR | os.O_CREAT | os.O_EXCL
    journal.check()
    fd = cold._open(journal.stack, root.fd, name, flags)
    original = os.fstat(fd)
    _require(stat.S_ISREG(original.st_mode) and stat.S_IMODE(original.st_mode) == 0o600
             and original.st_uid == os.geteuid() and original.st_dev == root.initial.st_dev
             and original.st_nlink == 1 and original.st_size == 0)
    os.fsync(root.fd)
    digest = sha256()
    count = 0

    def check_target() -> None:
        journal._check_pins()
        current = os.fstat(fd)
        _require(boot._identity(current) == boot._identity(original) and current.st_nlink == 1
                 and current.st_size == count and os.path.samestat(current, boot._entry_stat(name, root.fd)))

    try:
        while True:
            budget.check()
            check_target()
            _require(_pipe(reader, os.O_RDONLY) == identity)
            ready = poll.poll(25)
            if not ready:
                continue
            budget.check()
            _require(len(ready) == 1 and ready[0][0] == reader
                     and ready[0][1] in (select.POLLIN, select.POLLHUP, select.POLLIN | select.POLLHUP))
            _require(_pipe(reader, os.O_RDONLY) == identity)
            # At the limit, consume only an EOF probe. Never store an oversized frame.
            chunk = os.read(reader, min(_CHUNK, MAX_FRAME_BYTES - count) or 1)
            if not chunk:
                _require(boundary is None and ready[0][1] & select.POLLHUP and count > 0)
                break
            _require(count + len(chunk) <= MAX_FRAME_BYTES)
            # Finish the bounded chunk already consumed before honouring cancellation.
            pending = memoryview(chunk)
            while pending:
                check_target()
                written = os.write(fd, pending)
                _require(0 < written <= len(pending))
                count += written
                pending = pending[written:]
            digest.update(chunk)
            if boundary is not None and boundary.feed(chunk):
                break
    finally:
        # A timeout or cancellation can still leave useful evidence.
        os.fsync(fd)
    item = cold._File(fd, os.fstat(fd))
    _require(boot._identity(original) == boot._identity(item.info) and item.info.st_nlink == 1
             and item.info.st_size == count and item.digest(budget) == digest.hexdigest())
    journal.records[name] = item
    journal.digests[name] = digest.hexdigest()
    journal.check()
    return item


def _extract(
    raw: cold._File, journal: InspectionJournal, binding: ExportBinding, budget: Budget,
) -> None:
    root = journal.chain[-1]
    _, flags = boot._linux_flags()
    stem = "before" if binding.prelaunch is None else "trial"
    os.lseek(raw.fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(raw.fd), "rb") as stream:
        size, digest, line = inspect_frame(stream, binding=binding, check=budget.check)

    def archive(fd: int) -> None:
        offset = 0
        while offset < size:
            budget.check()
            chunk = os.pread(raw.fd, min(_CHUNK, size - offset), HEADER.size + offset)
            _require(bool(chunk))
            cold._write_bytes(fd, chunk, budget)
            offset += len(chunk)

    outputs = {
        stem + ".evtx": cold._Output(size, archive, digest),
        stem + ".json": cold._Output(len(line), lambda fd: cold._write_bytes(fd, line, budget), sha256(line).hexdigest()),
    }
    for name, output in outputs.items():
        journal.check()
        budget.check()
        item = cold._write_file(journal.stack, root.fd, flags, name, output, 0o600)
        _require(item.digest(budget) == output.expected_sha256)
        journal.records[name] = item
        journal.digests[name] = output.expected_sha256
    os.fsync(root.fd)
    journal.check()


def _receipt(common: dict, artifacts: dict) -> dict:
    return {
        "ok": True, "schema_version": 1, **common, "artifacts": artifacts,
        "live_verified": False, "guest_started": False, "execution_allowed": False,
        "sender_verified": False, "archive_rendered": False, "coverage_status": "partial",
    }


def _session_receipt(common: dict, artifacts: dict, handoff_sha256: str | None) -> dict:
    result = _receipt(common, artifacts)
    result.update(kind="windows-export-session", prelaunch_receipt_sha256=artifacts["before.json"]["sha256"],
                  trial_receipt_sha256=artifacts["trial.json"]["sha256"])
    if handoff_sha256 is not None:
        result.update(schema_version=2, handoff_sha256=handoff_sha256)
    return result


def _receive(
    *, reader: int | ExportWriter, destination: Path, binding: ExportBinding, budget: Budget, operator_authorized: bool,
    pair: Callable[[int, InspectionJournal, ExportBinding, Budget, Callable[[], None]], None] | None,
) -> dict:
    """Share descriptor custody, admission and final publication across both receiver protocols."""
    publishing = False
    try:
        require_operator()
        _check_budget(budget)
        _require(operator_authorized is True and type(binding) is ExportBinding)
        expected = binding.expected()
        common, _, _ = expected
        _require(budget.run_id == common["experiment_id"])
        handoff = reader if type(reader) is ExportWriter else None
        if handoff is not None:
            _require(pair is not None and handoff.run_id == budget.run_id)
            handoff.check_controller()
            reader = handoff.reader
        budget.check()
        with ExitStack() as stack:
            identity = _pipe(reader, os.O_RDONLY)
            held = os.dup(reader)
            stack.callback(os.close, held)
            _require(_pipe(held, os.O_RDONLY) == identity)
            if handoff is not None:
                _require(handoff.reader_identity == identity)
            journal = InspectionJournal.open_empty(stack, destination)
            free, inodes, unit = _available(journal.chain[-1].fd)
            frames = 1 if pair is None else 2
            _require(free >= frames * (2 * MAX_FRAME_BYTES + 8 * unit + _CHUNK) and inodes >= 3 * frames + 2)

            def check() -> None:
                budget.check()
                _require(_pipe(reader, os.O_RDONLY) == identity and _pipe(held, os.O_RDONLY) == identity)
                journal.check()

            if pair is None:
                raw = _capture(held, journal, budget)
                check()
                _extract(raw, journal, binding, budget)
            else:
                pair(held, journal, binding, budget, check)
            check()
            _require(binding.expected() == expected)
            artifacts = {
                name: {"bytes": item.info.st_size, "sha256": journal.digests[name]}
                for name, item in journal.records.items()
            }
            if pair is None:
                result = _receipt(common, artifacts)
                result.update(
                    kind="windows-export-transfer", phase="prelaunch" if binding.prelaunch is None else "trial",
                    prelaunch_receipt_sha256=None if binding.prelaunch is None else binding.prelaunch[1],
                )
            else:
                result = _session_receipt(common, artifacts, handoff.handoff_sha256 if handoff else None)
            check()
            publishing = True
            journal.publish("transfer.json" if pair is None else "session.json", result, budget)
            check()
        return result
    except Exception as exc:
        if publishing:
            raise RecoveryRequired(
                "Windows transfer receipt publication is uncertain. Preserve and reconcile the directory"
            ) from exc
        if isinstance(exc, TimeoutError):
            raise
        if isinstance(exc, (OSError, ValueError, OverflowError, boot.BootArtifactError, ContainmentRejected)):
            raise EvidenceError(_ERROR) from None
        raise


def receive_guest_export(
    *, reader: int, destination: Path, binding: ExportBinding, budget: Budget, operator_authorized: bool,
) -> dict:
    """Borrow one pipe through EOF. Only publish a transport receipt after readback and trial rechecks."""
    return _receive(reader=reader, destination=destination, binding=binding, budget=budget,
                    operator_authorized=operator_authorized, pair=None)
