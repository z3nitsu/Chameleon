# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable experiment orchestration for a single provisioned lab."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from threading import Event
from time import monotonic
from typing import Literal, Protocol, TypeVar
from uuid import uuid4

from .paused_report import PausedReportError, decode_paused_report, encode_paused_report
from .storage_capacity import is_storage_capacity_error

STORAGE_CAPACITY_EXHAUSTED = "storage-capacity-exhausted"
SYNTHETIC_COMPARISON_FIXTURE = "synthetic-comparison-demo"
MAX_TERMINAL_LIFECYCLE_ROWS = 256
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _require_lab_id(lab_id: str) -> None:
    if not isinstance(lab_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", lab_id):
        raise ValueError("lab ID must be a bounded provisioned identifier")


class LabBusy(RuntimeError):
    """Another controller is operating on the same lab journal."""


class RecoveryRequired(RuntimeError):
    """The lab has a durable pending run that must be reconciled."""


class ContainmentRejected(RuntimeError):
    """The backend could not affirm the containment required for execution."""


class RunCancelled(RuntimeError):
    """A user cancellation interrupted the operation."""


class Outcome(StrEnum):
    COMPLETED = "completed"
    REJECTED = "rejected"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed-out"
    INTERRUPTED = "interrupted"


class EvidenceStatus(StrEnum):
    UNAVAILABLE = "unavailable"
    PARTIAL = "partial"
    COMPLETE = "complete"


class CleanupStatus(StrEnum):
    NOT_REQUIRED = "not-required"
    VERIFIED = "verified"
    FAILED = "failed"


class Phase(StrEnum):
    VALIDATE = "validate"
    VERIFY_IDLE = "verify-idle"
    RESTORE = "restore"
    APPLY_WORLD = "apply-world"
    PREPARE_COLLECTION = "prepare-collection"
    VERIFY_PAUSED = "verify-paused"
    VERIFY_LIVE = "verify-live"
    EXECUTE = "execute"
    STOP = "stop"
    FINALIZE = "finalize"
    RESET = "reset"
    RECOVER = "recover"
    FINISH = "finish"
    PUBLISH = "publish"


@dataclass(frozen=True)
class RunSpec:
    fixture_id: str
    fixture_sha256: str
    world_sha256: str
    timeout_seconds: int = 60

    def __post_init__(self) -> None:
        if not isinstance(self.fixture_id, str) or not re.fullmatch(
            r"[a-z0-9][a-z0-9_-]{0,63}", self.fixture_id
        ):
            raise ValueError("fixture ID must be a bounded inventory identifier")
        for digest in (self.fixture_sha256, self.world_sha256):
            if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
                raise ValueError("expected lowercase SHA-256 digest")
        if type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= 3600:
            raise ValueError("execution timeout must be an integer between 1 and 3600 seconds")


@dataclass(frozen=True)
class Budget:
    """Deadline in the host monotonic clock domain and cooperative cancellation."""

    run_id: str
    deadline: float
    cancellation: Event | None = None

    def check(self) -> None:
        if self.cancellation is not None and self.cancellation.is_set():
            raise RunCancelled("cancellation requested")
        if monotonic() >= self.deadline:
            raise TimeoutError("stage deadline elapsed")


@dataclass(frozen=True)
class ContainmentReceipt:
    run_id: str
    lab_id: str
    lab_binding_sha256: str
    fixture_sha256: str
    world_sha256: str
    verified: bool


class ExperimentBackend(Protocol):
    """Trusted backend for one dedicated lab, with bounded cooperative operations.

    Validate is read-only. Restore and world setup preserve a blocked guest
    execution state. Prepare start verifies effective containment while that
    state still holds, and binds its receipt to the verified deployment digest.
    Observe consumes the fresh receipt, enforces the final
    startup gate, starts the reviewed fixture and returns its observed exit status.
    Stop and reset are idempotent and recheck ownership before any mutation,
    including during recovery. Stop confirms the dedicated guest is powered off
    before returning. Finalize is idempotent and only reads or publishes
    run-scoped, host-owned artifacts. After interruption it may confirm partial
    evidence based on retained artifacts. A missing preparation returns unavailable.
    """

    def validate(self, spec: RunSpec, budget: Budget) -> None: ...
    def verify_idle(self, budget: Budget) -> bool: ...
    def restore(self, spec: RunSpec, budget: Budget) -> None: ...
    def apply_world(self, spec: RunSpec, budget: Budget) -> None: ...
    def prepare_collection(self, spec: RunSpec, budget: Budget) -> None: ...
    def prepare_start(self, spec: RunSpec, budget: Budget) -> ContainmentReceipt: ...
    def observe(self, spec: RunSpec, receipt: ContainmentReceipt, budget: Budget) -> int: ...
    def stop(self, spec: RunSpec, budget: Budget) -> None: ...
    def finalize(self, spec: RunSpec, budget: Budget, *, interrupted: bool) -> EvidenceStatus: ...
    def reset(self, spec: RunSpec, budget: Budget) -> None: ...


@dataclass(frozen=True)
class RunRecord:
    run_id: str
    lab_id: str
    lab_binding_sha256: str
    spec: RunSpec
    start_utc: str
    end_utc: str | None
    outcome: Outcome | None
    exit_code: int | None
    evidence: EvidenceStatus
    cleanup: CleanupStatus
    pending: bool
    publication_pending: bool = False
    storage_capacity_failure: Phase | None = None

    @property
    def recovery_required(self) -> bool:
        return self.pending and self.end_utc is not None


class TerminalEvidencePublisher(Protocol):
    """Publish the durable post-cleanup record without mutating the lab.

    The same pending record can be supplied again after an exception, a timeout,
    or controller death. Use the run ID and persisted facts for idempotency.
    A run can reach this operation with an incomplete evidence reservation.
    Return PARTIAL only to reconcile independently verified staged evidence
    after finalization left the run's evidence status unavailable.
    """

    def publish_terminal(self, record: RunRecord, budget: Budget) -> Literal[EvidenceStatus.PARTIAL] | None: ...


@dataclass(frozen=True)
class LifecycleEvent:
    phase: Phase
    timestamp_utc: str
    error: str | None


@dataclass(frozen=True, slots=True)
class TerminalLifecycleRow:
    sequence: int
    phase: Phase
    timestamp_utc: str
    error: str | None


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _failure_outcome(error: Exception, *, default: Outcome = Outcome.FAILED) -> Outcome:
    if isinstance(error, RunCancelled):
        return Outcome.CANCELLED
    if isinstance(error, TimeoutError):
        return Outcome.TIMED_OUT
    if isinstance(error, ContainmentRejected):
        return Outcome.REJECTED
    return default


def _is_journal_utc(value: object) -> bool:
    if type(value) is not str or not 25 <= len(value) <= 32 or not value.endswith("+00:00"):
        return False
    try:
        return datetime.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def _require_memory_temp_store(db: sqlite3.Connection) -> None:
    """Refuse transient indexes that could spill retained journal data to disk."""
    # A build with TEMP_STORE=0 ignores the connection's temp_store setting.
    if (
        db.execute("PRAGMA temp_store").fetchone()[0] != 2
        or db.execute("SELECT sqlite_compileoption_used('TEMP_STORE=0')").fetchone()[0]
    ):
        raise sqlite3.OperationalError("Journal inspection requires memory-only temporary storage")


def _exclusive_event_span(db: sqlite3.Connection, run_id: str, first: int, last: int | None) -> bool:
    """Allow numbering gaps, but no other run while this reservation owns the journal."""
    # A pending run owns the tail across lease releases, including recovery
    # and publication retries. A settled run ends with its last recorded row.
    end = (1 << 63) - 1 if last is None else last
    if db.execute(
        "SELECT 1 FROM events WHERE sequence BETWEEN ? AND ? AND run_id IS NOT ? LIMIT 1",
        (first, end, run_id),
    ).fetchone() is not None:
        return False
    if last is None:
        return True
    # A settled span can also sit entirely inside another run. Match earlier
    # owners against later events and the indexed, still-open reservation.
    _require_memory_temp_store(db)
    return db.execute(
        "SELECT 1 FROM events WHERE sequence < ? AND run_id IN ("
        "SELECT run_id FROM events WHERE sequence > ? UNION ALL SELECT run_id FROM runs WHERE pending = 1"
        ") LIMIT 1",
        (first, last),
    ).fetchone() is None


_SCHEMA = """
CREATE TABLE IF NOT EXISTS lab (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    lab_id TEXT NOT NULL,
    lab_binding_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    fixture_id TEXT NOT NULL,
    fixture_sha256 TEXT NOT NULL,
    world_sha256 TEXT NOT NULL,
    timeout_seconds INTEGER NOT NULL,
    start_utc TEXT NOT NULL,
    end_utc TEXT,
    outcome TEXT,
    exit_code INTEGER,
    evidence TEXT NOT NULL DEFAULT 'unavailable',
    cleanup TEXT NOT NULL DEFAULT 'not-required',
    pending INTEGER NOT NULL DEFAULT 1 CHECK (pending IN (0, 1)),
    reset_required INTEGER NOT NULL DEFAULT 0 CHECK (reset_required IN (0, 1)),
    collection_attempted INTEGER NOT NULL DEFAULT 0 CHECK (collection_attempted IN (0, 1)),
    publication_pending INTEGER NOT NULL DEFAULT 0 CHECK (publication_pending IN (0, 1))
);
CREATE UNIQUE INDEX IF NOT EXISTS one_pending_run ON runs (pending) WHERE pending = 1;
CREATE TABLE IF NOT EXISTS events (
    sequence INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs (run_id),
    phase TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    error TEXT
);
CREATE TABLE IF NOT EXISTS paused_reports (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
    report_json BLOB NOT NULL,
    report_sha256 TEXT NOT NULL
);
"""


T = TypeVar("T")


class Controller:
    """Run and reconcile experiments using a private local journal per lab.

    The journal and its sibling lease file require one stable path per provisioned
    lab. Keep both on the same trusted local filesystem. The SQLite writer lock
    is exclusive across processes and operating-system released on process death.
    The journal tracks possibly unfinished mutations across process restarts.
    """

    def __init__(
        self,
        journal_path: Path,
        lab_id: str,
        backend: ExperimentBackend,
        *,
        lab_binding_sha256: str,
        operation_timeout_seconds: float = 30,
        cleanup_timeout_seconds: float = 30,
        publisher: TerminalEvidencePublisher | None = None,
        paused_observer: Callable[[RunSpec, Budget], dict[str, object]] | None = None,
        paused_cleanup_observer: Callable[[RunSpec, Budget], dict[str, object]] | None = None,
    ) -> None:
        _require_lab_id(lab_id)
        if not isinstance(lab_binding_sha256, str) or not _SHA256.fullmatch(lab_binding_sha256):
            raise ValueError("lab binding must have a lowercase SHA-256 digest")
        for duration in (operation_timeout_seconds, cleanup_timeout_seconds):
            if type(duration) not in (float, int) or not 0 < duration <= 3600:
                raise ValueError("operation and cleanup budgets must be between 0 and 3600 seconds")
        if paused_observer is not None and not callable(paused_observer):
            raise ValueError("paused qualification requires a callable observer")
        if paused_cleanup_observer is not None and (paused_observer is None or not callable(paused_cleanup_observer)):
            raise ValueError("paused cleanup reporting requires both a paused observer and a callable cleanup observer")
        self._journal = Path(journal_path).resolve()
        self._lock_path = self._journal.with_name(f"{self._journal.name}.lease")
        self._lab_id = lab_id
        self._lab_binding_sha256 = lab_binding_sha256
        self._backend = backend
        self._operation_timeout = operation_timeout_seconds
        self._cleanup_timeout = cleanup_timeout_seconds
        self._publisher = publisher
        self._paused_observer = paused_observer
        self._paused_cleanup_observer = paused_cleanup_observer
        with self._database() as db:
            db.executescript(_SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT OR IGNORE INTO lab (singleton, lab_id, lab_binding_sha256) VALUES (1, ?, ?)",
                (lab_id, lab_binding_sha256),
            )
            identity = db.execute("SELECT lab_id, lab_binding_sha256 FROM lab").fetchone()
            if identity["lab_id"] != lab_id:
                raise ValueError("journal is bound to a different lab")
            if identity["lab_binding_sha256"] != lab_binding_sha256:
                raise ValueError("journal is bound to a different deployment identity")
            if "publication_pending" not in {row["name"] for row in db.execute("PRAGMA table_info(runs)")}:
                db.execute(
                    "ALTER TABLE runs ADD COLUMN publication_pending INTEGER NOT NULL DEFAULT 0 "
                    "CHECK (publication_pending IN (0, 1))"
                )

    @contextmanager
    def _database(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self._journal)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous = FULL")
            db.execute("PRAGMA foreign_keys = ON")
            yield db

    @contextmanager
    def _lease(self) -> Iterator[None]:
        with closing(sqlite3.connect(self._lock_path, timeout=0)) as lock:
            try:
                lock.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                if exc.sqlite_errorcode in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                    raise LabBusy("lab already has a controller operation in progress") from exc
                raise
            yield

    def _pending(self) -> sqlite3.Row | None:
        with self._database() as db:
            return db.execute("SELECT * FROM runs WHERE pending = 1").fetchone()

    def _record_event(self, run_id: str, phase: Phase, error: str | None = None) -> None:
        with self._database() as db:
            db.execute(
                "INSERT INTO events (run_id, phase, timestamp_utc, error) VALUES (?, ?, ?, ?)",
                (run_id, phase, _now(), error),
            )

    def _stage(self, phase: Phase, budget: Budget, operation: Callable[[Budget], T]) -> T:
        self._record_event(budget.run_id, phase)
        return self._checked_operation(phase, budget, operation)

    def _checked_operation(self, phase: Phase, budget: Budget, operation: Callable[[Budget], T]) -> T:
        try:
            budget.check()
            result = operation(budget)
            budget.check()
            return result
        except Exception as exc:
            error = STORAGE_CAPACITY_EXHAUSTED if is_storage_capacity_error(exc) else type(exc).__name__
            try:
                self._record_event(budget.run_id, phase, error)
            except (OSError, sqlite3.Error) as journal_error:
                if not is_storage_capacity_error(journal_error):
                    raise
                exc.add_note("Storage capacity prevented recording the lifecycle failure.")
            raise

    def _budget(self, run_id: str, cancellation: Event | None = None) -> Budget:
        return Budget(run_id, monotonic() + self._operation_timeout, cancellation)

    def _cleanup_budget(self, run_id: str) -> Budget:
        return Budget(run_id, monotonic() + self._cleanup_timeout)

    @staticmethod
    def _spec(row: sqlite3.Row) -> RunSpec:
        return RunSpec(row["fixture_id"], row["fixture_sha256"], row["world_sha256"], row["timeout_seconds"])

    def _record(self, db: sqlite3.Connection, row: sqlite3.Row) -> RunRecord:
        outcome = row["outcome"]
        # A recovery marker ends the previous attempt for reporting purposes.
        latest = db.execute(
            "SELECT phase, error FROM events WHERE run_id = ? AND (phase = ? OR error IS NOT NULL) "
            "ORDER BY sequence DESC LIMIT 1",
            (row["run_id"], Phase.RECOVER),
        ).fetchone()
        capacity_failure = Phase(latest["phase"]) if latest is not None and latest["error"] == STORAGE_CAPACITY_EXHAUSTED else None
        return RunRecord(
            row["run_id"],
            self._lab_id,
            self._lab_binding_sha256,
            self._spec(row),
            row["start_utc"],
            row["end_utc"],
            Outcome(outcome) if outcome is not None else None,
            row["exit_code"],
            EvidenceStatus(row["evidence"]),
            CleanupStatus(row["cleanup"]),
            bool(row["pending"]),
            bool(row["publication_pending"]),
            capacity_failure,
        )

    def get(self, run_id: str) -> RunRecord | None:
        with self._database() as db:
            row = db.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            return self._record(db, row) if row is not None else None

    def events(self, run_id: str) -> tuple[LifecycleEvent, ...]:
        with self._database() as db:
            events = db.execute(
                "SELECT phase, timestamp_utc, error FROM events WHERE run_id = ? ORDER BY sequence",
                (run_id,),
            ).fetchall()
        return tuple(LifecycleEvent(Phase(row["phase"]), row["timestamp_utc"], row["error"]) for row in events)

    def terminal_lifecycle(
        self, record: RunRecord, check_budget: Callable[[], None],
    ) -> tuple[TerminalLifecycleRow, ...] | None:
        """Snapshot the terminal publication's original rows under the caller's existing lease.

        The cutoff is the last successful FINISH, even when recovery kept an
        earlier run end timestamp. Publication-only retries add no export rows.
        An over-limit optional export is omitted in its entirety.
        """
        check_budget()
        if (
            type(record) is not RunRecord or type(record.run_id) is not str
            or not re.fullmatch(r"[0-9a-f]{32}", record.run_id)
            or record.lab_id != self._lab_id or record.lab_binding_sha256 != self._lab_binding_sha256
            or type(record.spec) is not RunSpec or type(record.outcome) is not Outcome
            or type(record.evidence) is not EvidenceStatus or record.cleanup is not CleanupStatus.VERIFIED
            or record.pending is not True or record.publication_pending is not True
            or not _is_journal_utc(record.start_utc) or not _is_journal_utc(record.end_utc)
            or (record.exit_code is not None and (
                type(record.exit_code) is not int or not -(2**31) <= record.exit_code < 2**31
            ))
        ):
            raise RecoveryRequired("Lifecycle export requires the exact verified terminal record pending publication")

        interrupted: Exception | None = None

        def check_sqlite_progress() -> int:
            nonlocal interrupted
            try:
                check_budget()
            except Exception as exc:
                interrupted = exc
                return 1
            return 0

        try:
            with closing(sqlite3.connect(self._journal.as_uri() + "?mode=ro", uri=True, timeout=0)) as db:
                db.set_progress_handler(check_sqlite_progress, 256)
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("BEGIN")
                if not self._matches_terminal_lifecycle_record(db, record):
                    raise RecoveryRequired("Lifecycle export record differs from the controller journal")
                result = self._terminal_lifecycle_rows(db, record.run_id, check_budget)
        except sqlite3.Error as exc:
            if interrupted is not None:
                raise interrupted from exc
            raise RecoveryRequired("Could not read the terminal controller lifecycle journal") from exc
        check_budget()
        return result

    @staticmethod
    def _matches_terminal_lifecycle_record(db: sqlite3.Connection, record: RunRecord) -> bool:
        # Compare stored fields in SQLite without loading unbounded journal text
        # or the later diagnostic read by _record().
        return db.execute(
            "SELECT 1 FROM runs, lab WHERE runs.run_id = ? AND lab.singleton = 1 "
            "AND lab.lab_id = ? AND lab.lab_binding_sha256 = ? "
            "AND fixture_id = ? AND fixture_sha256 = ? AND world_sha256 = ? AND timeout_seconds = ? "
            "AND start_utc = ? AND end_utc = ? AND outcome = ? AND exit_code IS ? "
            "AND evidence = ? AND cleanup = ? AND pending = 1 AND publication_pending = 1",
            (
                record.run_id, record.lab_id, record.lab_binding_sha256,
                record.spec.fixture_id, record.spec.fixture_sha256, record.spec.world_sha256, record.spec.timeout_seconds,
                record.start_utc, record.end_utc, record.outcome, record.exit_code, record.evidence, record.cleanup,
            ),
        ).fetchone() is not None

    @staticmethod
    def _terminal_lifecycle_rows(
        db: sqlite3.Connection, run_id: str, check_budget: Callable[[], None],
    ) -> tuple[TerminalLifecycleRow, ...] | None:
        cutoff = db.execute(
            "SELECT sequence FROM events WHERE run_id = ? AND phase = ? AND error IS NULL "
            "ORDER BY sequence DESC LIMIT 1",
            (run_id, Phase.FINISH),
        ).fetchone()
        if cutoff is None or type(cutoff[0]) is not int or cutoff[0] <= 0:
            raise RecoveryRequired("Terminal controller lifecycle lacks a successful finish")
        rows = db.execute(
            "SELECT sequence, "
            "CASE WHEN length(CAST(phase AS BLOB)) <= 32 THEN phase END, "
            "CASE WHEN length(CAST(timestamp_utc AS BLOB)) <= 32 THEN timestamp_utc END, "
            "CASE WHEN length(CAST(error AS BLOB)) <= 256 THEN error END, "
            "(length(CAST(phase AS BLOB)) > 32 OR length(CAST(timestamp_utc AS BLOB)) > 32 "
            "OR COALESCE(length(CAST(error AS BLOB)) > 256, 0)) "
            "FROM events WHERE run_id = ? AND sequence <= ? ORDER BY sequence LIMIT ?",
            (run_id, cutoff[0], MAX_TERMINAL_LIFECYCLE_ROWS + 1),
        )
        observed = []
        previous = 0
        for sequence, phase, timestamp, error, oversized in rows:
            check_budget()
            if len(observed) == MAX_TERMINAL_LIFECYCLE_ROWS or oversized:
                return None
            if (
                type(sequence) is not int or sequence <= previous or type(phase) is not str
                or not _is_journal_utc(timestamp)
                or (error is not None and (type(error) is not str or (
                    error != STORAGE_CAPACITY_EXHAUSTED and not error.isidentifier()
                )))
            ):
                raise RecoveryRequired("Invalid terminal controller lifecycle row")
            try:
                observed_phase = Phase(phase)
            except ValueError as exc:
                raise RecoveryRequired("Unknown terminal controller lifecycle phase") from exc
            if observed_phase is Phase.PUBLISH or (observed_phase is Phase.FINISH and error is not None):
                raise RecoveryRequired("Invalid phase before the terminal controller lifecycle cutoff")
            observed.append(TerminalLifecycleRow(sequence, observed_phase, timestamp, error))
            previous = sequence
        if not observed or previous != cutoff[0] or observed[-1].phase is not Phase.FINISH:
            raise RecoveryRequired("Terminal controller lifecycle did not reach the durable finish")
        if not _exclusive_event_span(db, run_id, observed[0].sequence, None):
            raise RecoveryRequired("Another run overlaps the pending controller lifecycle")
        return tuple(observed)

    def _require_idle(self, budget: Budget) -> None:
        if self._backend.verify_idle(budget) is not True:
            raise ContainmentRejected("idle containment could not be verified")

    def _require_receipt(self, spec: RunSpec, budget: Budget) -> ContainmentReceipt:
        receipt = self._backend.prepare_start(spec, budget)
        expected = ContainmentReceipt(
            budget.run_id,
            self._lab_id,
            self._lab_binding_sha256,
            spec.fixture_sha256,
            spec.world_sha256,
            True,
        )
        if type(receipt) is not ContainmentReceipt or receipt.verified is not True or receipt != expected:
            raise ContainmentRejected("live containment receipt is absent or does not match the run")
        return receipt

    def _finish(
        self, run_id: str, outcome: Outcome, cleanup: CleanupStatus, *, evidence: EvidenceStatus | None,
        paused_report: tuple[bytes, str] | None = None,
    ) -> RunRecord:
        with self._database() as db:
            timestamp = _now()
            db.execute(
                "UPDATE runs SET outcome = ?, cleanup = ?, evidence = COALESCE(?, evidence), "
                "pending = (? OR publication_pending), "
                "end_utc = COALESCE(end_utc, ?) WHERE run_id = ?",
                (outcome, cleanup, evidence, cleanup is CleanupStatus.FAILED, timestamp, run_id),
            )
            if paused_report is not None and outcome is Outcome.COMPLETED and cleanup is CleanupStatus.VERIFIED:
                payload, digest = paused_report
                db.execute(
                    "INSERT INTO paused_reports (run_id, report_json, report_sha256) VALUES (?, ?, ?)",
                    (run_id, payload, digest),
                )
            db.execute(
                "INSERT INTO events (run_id, phase, timestamp_utc) VALUES (?, ?, ?)",
                (run_id, Phase.FINISH, timestamp),
            )
            row = db.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            record = self._record(db, row)
        return self._publish(record)

    def _publish(self, record: RunRecord) -> RunRecord:
        if not record.publication_pending or record.cleanup is not CleanupStatus.VERIFIED:
            return record
        publisher = self._publisher
        if publisher is None:
            self._record_event(record.run_id, Phase.PUBLISH, "PublisherUnavailable")
            return replace(record, storage_capacity_failure=None)

        def publish(budget: Budget) -> EvidenceStatus:
            reported = publisher.publish_terminal(record, budget)
            if reported is None:
                return record.evidence
            if record.evidence is EvidenceStatus.UNAVAILABLE and reported is EvidenceStatus.PARTIAL:
                return reported
            raise ValueError("Publisher returned an invalid evidence reconciliation")

        try:
            evidence = self._stage(Phase.PUBLISH, self._budget(record.run_id), publish)
        except Exception as exc:
            # The durable run stays reserved for retry, even if the receipt was lost.
            return replace(record, storage_capacity_failure=Phase.PUBLISH if is_storage_capacity_error(exc) else None)
        try:
            with self._database() as db:
                db.execute(
                    "UPDATE runs SET evidence = ?, publication_pending = 0, pending = 0 WHERE run_id = ?",
                    (evidence, record.run_id),
                )
                row = db.execute("SELECT * FROM runs WHERE run_id = ?", (record.run_id,)).fetchone()
                published = self._record(db, row)
        except (OSError, sqlite3.Error) as exc:
            if not is_storage_capacity_error(exc):
                raise
            # The bundle can already be sealed, while the journal still needs acknowledgement.
            return replace(record, storage_capacity_failure=Phase.PUBLISH)
        return published

    def _cleanup(
        self,
        spec: RunSpec,
        run_id: str,
        *,
        collect: bool,
        evidence: EvidenceStatus = EvidenceStatus.UNAVAILABLE,
        interrupted: bool = False,
    ) -> tuple[CleanupStatus, EvidenceStatus]:
        try:
            self._stage(Phase.STOP, self._cleanup_budget(run_id), lambda budget: self._backend.stop(spec, budget))
        except Exception:
            return CleanupStatus.FAILED, evidence
        if collect and evidence is not EvidenceStatus.COMPLETE:
            try:
                reported = self._stage(
                    Phase.FINALIZE,
                    self._cleanup_budget(run_id),
                    lambda budget: self._finalize(spec, budget, interrupted=interrupted),
                )
            except Exception:
                pass
            else:
                if reported is not EvidenceStatus.UNAVAILABLE:
                    evidence = reported
            try:
                with self._database() as db:
                    db.execute("UPDATE runs SET evidence = ? WHERE run_id = ?", (evidence, run_id))
            except (OSError, sqlite3.Error) as exc:
                if not is_storage_capacity_error(exc):
                    raise
                # The terminal transaction can retry this status write after the journaled reset.
        try:
            self._stage(Phase.RESET, self._cleanup_budget(run_id), lambda budget: self._backend.reset(spec, budget))
            self._stage(Phase.VERIFY_IDLE, self._cleanup_budget(run_id), self._require_idle)
        except Exception:
            return CleanupStatus.FAILED, evidence
        return CleanupStatus.VERIFIED, evidence

    def _finalize(self, spec: RunSpec, budget: Budget, *, interrupted: bool) -> EvidenceStatus:
        evidence = self._backend.finalize(spec, budget, interrupted=interrupted)
        if not isinstance(evidence, EvidenceStatus):
            raise TypeError("backend must return an explicit evidence status")
        if interrupted and evidence is EvidenceStatus.COMPLETE:
            raise ValueError("interrupted collection requires previously recorded complete evidence")
        return evidence

    def _observe(self, spec: RunSpec, receipt: ContainmentReceipt, budget: Budget) -> int:
        exit_code = self._backend.observe(spec, receipt, budget)
        if type(exit_code) is not int or not -(2**31) <= exit_code < 2**31:
            raise TypeError("backend must return a bounded observed exit status")
        return exit_code

    def _reserve(self, spec: RunSpec) -> str:
        if self._pending() is not None:
            raise RecoveryRequired("reconcile the pending run before starting another")
        if spec.fixture_id == SYNTHETIC_COMPARISON_FIXTURE:
            raise ValueError("The synthetic comparison fixture is reserved for offline examples")
        run_id = uuid4().hex
        with self._database() as db:
            db.execute(
                "INSERT INTO runs (run_id, fixture_id, fixture_sha256, world_sha256, timeout_seconds, start_utc) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (run_id, spec.fixture_id, spec.fixture_sha256, spec.world_sha256, spec.timeout_seconds, _now()),
            )
        return run_id

    def run(self, spec: RunSpec, *, cancellation: Event | None = None) -> RunRecord:
        if self._paused_observer is not None:
            raise ValueError("a paused qualification controller cannot execute a fixture")
        with self._lease():
            record, _ = self._run(spec, self._reserve(spec), cancellation)
            return record

    def qualify_paused(
        self, spec: RunSpec, *, cancellation: Event | None = None,
    ) -> tuple[RunRecord, dict[str, object] | None]:
        """Observe paused admission and return the report after verified cleanup.

        The trusted observer starts the enrolled guests paused and must never
        resume them. Stop and reset use the ordinary durable recovery path.
        An optional read-only cleanup observer supplies the reserved cleanup
        object after verified reset. Both observations commit together with
        the successful terminal run record.
        """
        if self._paused_observer is None:
            raise ValueError("paused qualification requires a configured observer")
        with self._lease():
            return self._run(spec, self._reserve(spec), cancellation)

    def _complete_paused_report(
        self, spec: RunSpec, run_id: str, cancellation: Event | None, original: tuple[bytes, str],
    ) -> tuple[bytes, str]:
        observer = self._paused_cleanup_observer
        if observer is None:
            return original

        def complete(current: Budget) -> tuple[bytes, str]:
            report = decode_paused_report(*original)
            if "cleanup" in report:
                raise PausedReportError("Paused observation already contains a cleanup field")
            cleanup = observer(spec, current)
            if type(cleanup) is not dict:
                raise PausedReportError("Paused cleanup observation must be a JSON object")
            report["cleanup"] = cleanup
            return encode_paused_report(report)

        # Keep reporting diagnostics with the final idle inspection. Its cleanup
        # result stands even if the read-only report cannot be completed.
        return self._checked_operation(Phase.VERIFY_IDLE, self._budget(run_id, cancellation), complete)

    def _run(
        self, spec: RunSpec, run_id: str, cancellation: Event | None,
    ) -> tuple[RunRecord, dict[str, object] | None]:
        phase = Phase.VALIDATE
        collecting = False
        reset_required = False
        outcome = Outcome.FAILED
        cleanup = CleanupStatus.NOT_REQUIRED
        evidence: EvidenceStatus | None = None
        encoded_report = None
        paused_observer = self._paused_observer
        try:
            self._stage(phase, self._budget(run_id, cancellation), lambda budget: self._backend.validate(spec, budget))
            phase = Phase.VERIFY_IDLE
            self._stage(phase, self._budget(run_id, cancellation), self._require_idle)
            phase = Phase.RESTORE
            with self._database() as db:
                db.execute("UPDATE runs SET reset_required = 1 WHERE run_id = ?", (run_id,))
            reset_required = True
            self._stage(phase, self._budget(run_id, cancellation), lambda budget: self._backend.restore(spec, budget))
            phase = Phase.APPLY_WORLD
            self._stage(phase, self._budget(run_id, cancellation), lambda budget: self._backend.apply_world(spec, budget))
            if paused_observer is not None:
                phase = Phase.VERIFY_PAUSED

                encoded_report = self._stage(
                    phase, self._budget(run_id, cancellation),
                    lambda budget: encode_paused_report(paused_observer(spec, budget)),
                )
            else:
                phase = Phase.PREPARE_COLLECTION
                with self._database() as db:
                    db.execute(
                        "UPDATE runs SET collection_attempted = 1, publication_pending = ? WHERE run_id = ?",
                        (self._publisher is not None, run_id),
                    )
                collecting = True
                self._stage(
                    phase, self._budget(run_id, cancellation), lambda budget: self._backend.prepare_collection(spec, budget)
                )
                phase = Phase.VERIFY_LIVE
                receipt = self._stage(
                    phase, self._budget(run_id, cancellation), lambda budget: self._require_receipt(spec, budget)
                )
                phase = Phase.EXECUTE
                exit_code = self._stage(
                    phase,
                    Budget(run_id, monotonic() + spec.timeout_seconds, cancellation),
                    lambda budget: self._observe(spec, receipt, budget),
                )
                with self._database() as db:
                    db.execute("UPDATE runs SET exit_code = ? WHERE run_id = ?", (exit_code, run_id))
            outcome = Outcome.COMPLETED
        except Exception as exc:
            fallback = Outcome.REJECTED if phase in (Phase.VALIDATE, Phase.VERIFY_IDLE) else Outcome.FAILED
            outcome = _failure_outcome(exc, default=fallback)

        if reset_required:
            cleanup, evidence = self._cleanup(
                spec, run_id, collect=collecting, interrupted=outcome is not Outcome.COMPLETED
            )
            if outcome is Outcome.COMPLETED and (
                cleanup is CleanupStatus.FAILED or (paused_observer is None and evidence is not EvidenceStatus.COMPLETE)
            ):
                outcome = Outcome.FAILED
        elif phase is Phase.VERIFY_IDLE:
            # An idle result never arrived. Require explicit reconciliation.
            cleanup = CleanupStatus.FAILED
        if encoded_report is not None and outcome is Outcome.COMPLETED and cleanup is CleanupStatus.VERIFIED:
            try:
                encoded_report = self._complete_paused_report(spec, run_id, cancellation, encoded_report)
            except Exception as exc:
                outcome = _failure_outcome(exc)
        record = self._finish(run_id, outcome, cleanup, evidence=evidence, paused_report=encoded_report)
        if record.pending or record.outcome is not Outcome.COMPLETED or record.cleanup is not CleanupStatus.VERIFIED:
            encoded_report = None
        return record, decode_paused_report(*encoded_report) if encoded_report is not None else None

    def recover(
        self, *, expected_spec: RunSpec | None = None, expected_run_id: str | None = None,
        expected_publication: RunRecord | None = None, verify_publication: Callable[[], None] | None = None,
    ) -> RunRecord | None:
        """Reconcile a pending run. A pinned publication can never dispatch VM cleanup."""
        if verify_publication is not None and (expected_publication is None or not callable(verify_publication)):
            raise ValueError("Publication input verification requires a pinned terminal record")
        if expected_publication is not None and (
            type(expected_publication) is not RunRecord or expected_publication.pending is not True
            or expected_publication.publication_pending is not True
            or expected_publication.cleanup is not CleanupStatus.VERIFIED
            or expected_publication.end_utc is None or expected_publication.outcome is None
        ):
            raise ValueError("A publication retry requires a terminal pending record with verified cleanup")
        if expected_run_id is not None and (
            type(expected_run_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", expected_run_id)
        ):
            raise ValueError("Expected recovery run ID must be lowercase 32-digit hexadecimal")
        with self._lease():
            row = self._pending()
            if row is None:
                return None
            run_id = row["run_id"]
            if expected_run_id is not None and expected_run_id != run_id:
                raise RecoveryRequired("Recovery requires the expected pending run ID")
            spec = self._spec(row)
            if expected_spec is not None and expected_spec != spec:
                raise RecoveryRequired("Recovery requires the original run specification")
            if expected_publication is not None:
                # Recheck after acquiring the lease, before even recording a recovery
                # attempt. A new diagnostic or cleanup requirement invalidates the pin.
                with self._database() as db:
                    if row["publication_pending"] != 1 or self._record(db, row) != expected_publication:
                        raise RecoveryRequired("Recovery requires the original pending publication")
                if verify_publication is not None:
                    budget = self._budget(run_id)
                    verify_publication()
                    budget.check()
            self._record_event(run_id, Phase.RECOVER)
            if row["publication_pending"] and row["cleanup"] == CleanupStatus.VERIFIED:
                with self._database() as db:
                    record = self._record(db, row)
                return self._publish(record)
            evidence = None
            if row["reset_required"]:
                cleanup, evidence = self._cleanup(
                    spec,
                    run_id,
                    collect=bool(row["collection_attempted"]),
                    evidence=EvidenceStatus(row["evidence"]),
                    interrupted=True,
                )
            else:
                try:
                    self._stage(Phase.VERIFY_IDLE, self._cleanup_budget(run_id), self._require_idle)
                    cleanup = CleanupStatus.VERIFIED
                except Exception:
                    cleanup = CleanupStatus.FAILED
            outcome = Outcome(row["outcome"]) if row["outcome"] is not None else Outcome.INTERRUPTED
            return self._finish(run_id, outcome, cleanup, evidence=evidence)
