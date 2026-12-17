# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect the existing controller journal and report sampled lease observations."""

from __future__ import annotations

import os
import re
import sqlite3
import stat
import subprocess
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from time import monotonic
from typing import Literal

from .controller import (
    MAX_TERMINAL_LIFECYCLE_ROWS, STORAGE_CAPACITY_EXHAUSTED, CleanupStatus, EvidenceStatus, LifecycleEvent, Outcome,
    Phase, RunRecord, RunSpec, _SHA256, _exclusive_event_span, _is_journal_utc, _require_lab_id,
)
from .controller_lease_observation import observe_controller_lease
from .evidence import _read_regular
from .evidence_manifest import EvidenceError, _utc, experiment_id
from .paused_report import MAX_PAUSED_REPORT_BYTES, PausedReportError, decode_paused_report

_CONTROLLER_DB = "controller.sqlite3"
_JOURNAL_LIMIT = 64 * 1024 * 1024
_ROW_LIMIT = 64 * 1024
_QUERY_SECONDS = 0.5
_HEADER_SECONDS = 1
_SQLITE_HEADER = b"SQLite format 3\x00"
_HEADER_READER = """
import os
import sys

flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0)
if os.name == 'posix':
    flags |= os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
fd = os.open(sys.argv[1], flags)
with os.fdopen(fd, 'rb', buffering=0) as stream:
    info = os.fstat(stream.fileno())
    identity = (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink)
    if identity != tuple(map(int, sys.argv[2:])):
        sys.exit(1)
    sys.stdout.buffer.write(stream.read(100))
"""
_ERROR_TYPE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_COLUMNS = (
    "run_id, fixture_id, fixture_sha256, world_sha256, timeout_seconds, start_utc, end_utc, "
    "outcome, exit_code, evidence, cleanup, pending, reset_required, collection_attempted"
)
_PAUSED_PHASES = (
    Phase.VALIDATE, Phase.VERIFY_IDLE, Phase.RESTORE, Phase.APPLY_WORLD, Phase.VERIFY_PAUSED,
    Phase.STOP, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH,
)

type StatusLabel = Literal[
    "in-progress", "pending", "recovery-required", "publication-pending", "finished", "no-pending-run",
]
type LeaseLabel = Literal["observed", "not-observed", "unavailable"]


class ControllerStatusError(ValueError):
    """The requested controller status could not be read safely."""


@dataclass(frozen=True, slots=True)
class JournalEntry:
    sequence: int
    event: LifecycleEvent


@dataclass(frozen=True, slots=True)
class ControllerStatus:
    status: StatusLabel
    lease: LeaseLabel
    record: RunRecord | None
    latest_event: LifecycleEvent | None
    history: tuple[JournalEntry, ...] | None = None

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "status": self.status,
            "lease": self.lease,
            "record": None if self.record is None else asdict(self.record),
            "latest_event": None if self.latest_event is None else asdict(self.latest_event),
        }
        if self.history is not None:
            result["history"] = [{"sequence": entry.sequence, **asdict(entry.event)} for entry in self.history]
        return result


@dataclass(frozen=True, slots=True)
class RetainedPausedReport:
    record: RunRecord
    observation: dict[str, object]
    sha256: str


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink


def _file_revision(info: os.stat_result) -> tuple[int, ...]:
    """Include in-place changes when bracketing independent journal snapshots."""
    return (*_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _operator_path(info: os.stat_result) -> bool:
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return os.name != "posix" or (info.st_uid == os.geteuid() and not info.st_mode & 0o022)


def _no_sidecars(database: Path) -> None:
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            database.with_name(database.name + suffix).lstat()
        except FileNotFoundError:
            continue
        raise ControllerStatusError("Controller status is unavailable while journal sidecars are present.")


def _read_header_in_child(database: Path, initial: os.stat_result) -> bytes:
    """Read without closing a raw descriptor in the process that may hold SQLite locks."""
    argv = (sys.executable, "-I", "-S", "-B", "-c", _HEADER_READER, str(database), *map(str, _identity(initial)))
    try:
        result = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd="/", env={}, timeout=_HEADER_SECONDS, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise ControllerStatusError("Controller journal header was unavailable.") from None
    return result.stdout


def _read_header(database: Path, initial: os.stat_result, *, max_file_bytes: int) -> bytes:
    if os.name == "posix":
        # A raw descriptor closed in this process can release its existing
        # POSIX SQLite locks on the same inode, including another thread's lock.
        return _read_header_in_child(database, initial)
    with _read_regular(database, max_file_bytes) as stream:
        if _identity(os.fstat(stream.fileno())) != _identity(initial):
            raise ControllerStatusError("Controller journal changed during inspection.")
        return stream.read(100)


def _journal_directory(state: Path) -> os.stat_result:
    directory = state.lstat()
    if not stat.S_ISDIR(directory.st_mode) or not _operator_path(directory) or state.resolve(strict=True) != state:
        raise ControllerStatusError("Controller state must be an existing protected directory.")
    return directory


def _journal_file(database: Path, directory: os.stat_result, *, max_file_bytes: int | None) -> os.stat_result:
    initial = database.lstat()
    if (
        not _operator_path(initial) or not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1
        or initial.st_dev != directory.st_dev or initial.st_size < 100
        or (max_file_bytes is not None and initial.st_size > max_file_bytes)
    ):
        raise ControllerStatusError("Controller journal must be a protected local file.")
    _no_sidecars(database)
    return initial


@contextmanager
def _controller_database(
    state: Path, *, name: str = _CONTROLLER_DB, max_file_bytes: int | None = _JOURNAL_LIMIT,
) -> Iterator[Path]:
    """Pin one known private journal path while its read-only inspection is active."""
    directory = _journal_directory(state)
    database = state / name
    initial = _journal_file(database, directory, max_file_bytes=max_file_bytes)
    header = _read_header(database, initial, max_file_bytes=initial.st_size if max_file_bytes is None else max_file_bytes)
    if len(header) != 100 or not header.startswith(_SQLITE_HEADER) or header[18:20] != b"\x01\x01":
        raise ControllerStatusError("Controller status requires a rollback-journal SQLite database.")
    if _identity(database.lstat()) != _identity(initial):
        raise ControllerStatusError("Controller journal changed during inspection.")
    _no_sidecars(database)
    yield database
    final = database.lstat()
    if (
        not _operator_path(final) or _identity(final) != _identity(initial)
        or (max_file_bytes is not None and final.st_size > max_file_bytes)
        or _identity(state.lstat()) != _identity(directory) or state.resolve(strict=True) != state
    ):
        raise ControllerStatusError("Controller state or journal changed during inspection.")
    _no_sidecars(database)


@contextmanager
def _read_database(database: Path) -> Iterator[sqlite3.Connection]:
    with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=0.05)) as db:
        db.row_factory = sqlite3.Row
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _ROW_LIMIT)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA query_only=ON")
        deadline = monotonic() + _QUERY_SECONDS
        db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        db.execute("BEGIN")
        if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
            raise ControllerStatusError("Controller status requires a rollback-journal SQLite database.")
        yield db


def _lab(db: sqlite3.Connection) -> tuple[str, str]:
    rows = tuple(db.execute("SELECT singleton, lab_id, lab_binding_sha256 FROM lab LIMIT 2"))
    if len(rows) != 1 or type(rows[0][0]) is not int or rows[0][0] != 1:
        raise ControllerStatusError("Controller journal has an invalid lab record.")
    lab_id, digest = rows[0][1:]
    _require_lab_id(lab_id)
    if type(digest) is not str or _SHA256.fullmatch(digest) is None:
        raise ControllerStatusError("Controller journal has an invalid lab binding digest.")
    return lab_id, digest


def _run(db: sqlite3.Connection, run_id: str | None) -> sqlite3.Row | None:
    has_publication = db.execute(
        "SELECT 1 FROM pragma_table_info('runs') WHERE name = 'publication_pending'",
    ).fetchone() is not None
    publication = "publication_pending" if has_publication else "0 AS publication_pending"
    columns = f"{_COLUMNS}, {publication}"
    if run_id is None:
        condition = "pending IS NOT 0 OR publication_pending IS NOT 0" if has_publication else "pending IS NOT 0"
        rows = tuple(db.execute(f"SELECT {columns} FROM runs WHERE {condition} LIMIT 2"))
    else:
        rows = tuple(db.execute(f"SELECT {columns} FROM runs WHERE run_id = ? LIMIT 2", (run_id,)))
    if len(rows) > 1:
        raise ControllerStatusError("Controller journal has conflicting run records.")
    if not rows and run_id is not None:
        raise ControllerStatusError("Requested recorded run was not found.")
    return rows[0] if rows else None


def _flag(value: object) -> bool:
    if type(value) is not int or value not in (0, 1):
        raise ControllerStatusError("Controller journal has invalid lifecycle flags.")
    return bool(value)


def _event(row: sqlite3.Row | None) -> LifecycleEvent | None:
    return None if row is None else _decode_event(row)


def _decode_event(row: sqlite3.Row) -> LifecycleEvent:
    error = row["error"]
    if error is not None and (type(error) is not str or (
        error != STORAGE_CAPACITY_EXHAUSTED and _ERROR_TYPE.fullmatch(error) is None
    )):
        raise ControllerStatusError("Controller journal has an invalid lifecycle diagnostic.")
    return LifecycleEvent(Phase(row["phase"]), _utc(row["timestamp_utc"]), error)


def _history(
    db: sqlite3.Connection, record: RunRecord, *, limit: int = MAX_TERMINAL_LIFECYCLE_ROWS,
) -> tuple[JournalEntry, ...]:
    """Return all retained rows for one run, including publication and recovery attempts."""
    rows = db.execute(
        "SELECT sequence, run_id, phase, timestamp_utc, error FROM events WHERE run_id = ? ORDER BY sequence LIMIT ?",
        (record.run_id, limit + 1),
    )
    entries: list[JournalEntry] = []
    previous = 0
    for row in rows:
        if len(entries) == limit:
            raise ControllerStatusError("Controller history exceeds the lifecycle row limit.")
        sequence = row["sequence"]
        if (
            type(sequence) is not int or sequence <= previous or row["run_id"] != record.run_id
            or not _is_journal_utc(row["timestamp_utc"])
        ):
            raise ControllerStatusError("Controller journal has an invalid lifecycle history.")
        entries.append(JournalEntry(sequence, _decode_event(row)))
        previous = sequence
    if entries and not _exclusive_event_span(db, record.run_id, entries[0].sequence, None if record.pending else previous):
        raise ControllerStatusError("Another run overlaps the selected controller history.")
    return tuple(entries)


def _record(db: sqlite3.Connection, row: sqlite3.Row, lab: tuple[str, str]) -> RunRecord:
    run_id = experiment_id(row["run_id"])
    pending = _flag(row["pending"])
    reset_required = _flag(row["reset_required"])
    collecting = _flag(row["collection_attempted"])
    publication = _flag(row["publication_pending"])
    cleanup = CleanupStatus(row["cleanup"])
    evidence = EvidenceStatus(row["evidence"])
    outcome = None if row["outcome"] is None else Outcome(row["outcome"])
    ended = None if row["end_utc"] is None else _utc(row["end_utc"])
    if (
        (outcome is None) != (ended is None)
        or (ended is None and (not pending or cleanup is not CleanupStatus.NOT_REQUIRED))
        or (ended is not None and pending != (cleanup is CleanupStatus.FAILED or publication))
        or (publication and (not pending or not collecting))
        or (collecting and not reset_required)
        or (evidence is not EvidenceStatus.UNAVAILABLE and not collecting)
    ):
        raise ControllerStatusError("Controller journal has inconsistent lifecycle state.")
    exit_code = row["exit_code"]
    if exit_code is not None and (type(exit_code) is not int or not -(2**31) <= exit_code < 2**31):
        raise ControllerStatusError("Controller journal has an invalid fixture exit status.")
    last_diagnostic = _event(db.execute(
        "SELECT phase, timestamp_utc, error FROM events WHERE run_id = ? AND (phase = ? OR error IS NOT NULL) "
        "ORDER BY sequence DESC LIMIT 1",
        (run_id, Phase.RECOVER),
    ).fetchone())
    capacity = last_diagnostic.phase if last_diagnostic and last_diagnostic.error == STORAGE_CAPACITY_EXHAUSTED else None
    return RunRecord(
        run_id, *lab, RunSpec(row["fixture_id"], row["fixture_sha256"], row["world_sha256"], row["timeout_seconds"]),
        _utc(row["start_utc"]), ended, outcome, exit_code, evidence, cleanup, pending, publication, capacity,
    )


def _status(record: RunRecord | None, lease: LeaseLabel) -> StatusLabel:
    if record is None:
        return "no-pending-run"
    if not record.pending:
        return "finished"
    if record.end_utc is None:
        return "in-progress" if lease == "observed" else "pending"
    if record.publication_pending and record.cleanup is CleanupStatus.VERIFIED:
        return "publication-pending"
    return "recovery-required"


def inspect_controller_status(
    state: Path, *, run_id: str | None = None, include_history: bool = False,
) -> ControllerStatus:
    """Read one journal snapshot and bracket it with read-only lease observations."""
    if type(include_history) is not bool:
        raise ControllerStatusError("Controller history selection must be boolean.")
    if run_id is not None:
        try:
            run_id = experiment_id(run_id)
        except EvidenceError:
            raise ControllerStatusError("Invalid recorded run ID.") from None
    try:
        with _controller_database(state.absolute()) as database:
            lease_path = database.with_name(database.name + ".lease")
            before = observe_controller_lease(lease_path)
            with _read_database(database) as db:
                lab = _lab(db)
                row = _run(db, run_id)
                record = None if row is None else _record(db, row, lab)
                history = None
                event = None
                if include_history:
                    history = () if record is None else _history(db, record)
                    if history:
                        event = history[-1].event
                elif record is not None:
                    event = _event(db.execute(
                        "SELECT phase, timestamp_utc, error FROM events WHERE run_id = ? ORDER BY sequence DESC LIMIT 1",
                        (record.run_id,),
                    ).fetchone())
            after = observe_controller_lease(lease_path)
    except ControllerStatusError:
        raise
    except (OSError, RuntimeError, sqlite3.Error, ValueError):
        raise ControllerStatusError("Controller journal status is unavailable or invalid.") from None
    lease: LeaseLabel = "unavailable"
    if before == after:
        if before[0] == "observed" and before[1] is not None:
            lease = "observed"
        elif before == ("not-observed", None):
            lease = "not-observed"
    return ControllerStatus(_status(record, lease), lease, record, event, history)


def _paused_row(db: sqlite3.Connection, run_id: str | None) -> tuple[str, bytes, str] | None:
    table = db.execute("SELECT name, type FROM sqlite_schema WHERE name = 'paused_reports' COLLATE NOCASE").fetchone()
    if table is None:
        return None
    if tuple(table) != ("paused_reports", "table"):
        raise ControllerStatusError("The retained paused report table is invalid.")
    if run_id is None:
        newest = db.execute(
            "SELECT CASE WHEN typeof(run_id) = 'text' AND length(CAST(run_id AS BLOB)) = 32 THEN run_id END "
            "FROM paused_reports ORDER BY rowid DESC LIMIT 1",
        ).fetchone()
        if newest is None:
            return None
        run_id = experiment_id(newest[0])
    rows = tuple(db.execute(
        "SELECT run_id, CASE WHEN typeof(report_json) = 'blob' AND length(report_json) BETWEEN 1 AND ? THEN report_json END, "
        "CASE WHEN typeof(report_sha256) = 'text' AND length(CAST(report_sha256 AS BLOB)) = 64 THEN report_sha256 END "
        "FROM paused_reports WHERE run_id = ? LIMIT 2",
        (MAX_PAUSED_REPORT_BYTES, run_id),
    ))
    if not rows:
        return None
    if len(rows) != 1 or rows[0][0] != run_id or type(rows[0][1]) is not bytes or type(rows[0][2]) is not str:
        raise ControllerStatusError("The retained paused report payload or digest is invalid.")
    return run_id, rows[0][1], rows[0][2]


def _require_completed_pause(db: sqlite3.Connection, row: sqlite3.Row, record: RunRecord) -> None:
    if (
        record.outcome is not Outcome.COMPLETED or record.cleanup is not CleanupStatus.VERIFIED
        or record.pending or record.publication_pending or record.exit_code is not None
        or record.evidence is not EvidenceStatus.UNAVAILABLE or _flag(row["collection_attempted"])
        or not _flag(row["reset_required"])
    ):
        raise ControllerStatusError("The retained report does not belong to a completed paused qualification.")
    history = _history(db, record, limit=len(_PAUSED_PHASES))
    if len(history) != len(_PAUSED_PHASES) or any(
        entry.event.phase is not phase or entry.event.error is not None
        for entry, phase in zip(history, _PAUSED_PHASES, strict=True)
    ):
        raise ControllerStatusError("The retained report lacks a successful paused qualification lifecycle.")
    if history[-1].event.timestamp_utc != record.end_utc:
        raise ControllerStatusError("The retained report lacks a successful paused qualification lifecycle.")


def inspect_paused_report(state: Path, *, run_id: str | None = None) -> RetainedPausedReport | None:
    """Read one verified historical paused qualification from existing state."""
    if run_id is not None:
        try:
            run_id = experiment_id(run_id)
        except EvidenceError:
            raise ControllerStatusError("Invalid recorded run ID.") from None
    try:
        with _controller_database(state.absolute()) as database, _read_database(database) as db:
            lab = _lab(db)
            retained = _paused_row(db, run_id)
            if retained is None:
                return None
            selected_id, raw, digest = retained
            row = _run(db, selected_id)
            if row is None:
                raise ControllerStatusError("The retained paused report has no recorded run.")
            record = _record(db, row, lab)
            _require_completed_pause(db, row, record)
            try:
                observation = decode_paused_report(raw, digest)
            except PausedReportError:
                raise ControllerStatusError("The retained paused observation failed verification.") from None
            if (
                observation.get("scope"), observation.get("run_id"), observation.get("deployment_sha256"),
                observation.get("world_sha256"),
            ) != ("paired-paused-qualification", record.run_id, record.lab_binding_sha256, record.spec.world_sha256):
                raise ControllerStatusError("The retained paused observation differs from its recorded run.")
            return RetainedPausedReport(record, observation, digest)
    except ControllerStatusError:
        raise
    except (OSError, RuntimeError, sqlite3.Error, ValueError):
        raise ControllerStatusError("The retained paused report is unavailable or invalid.") from None
