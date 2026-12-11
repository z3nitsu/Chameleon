# SPDX-License-Identifier: GPL-3.0-or-later
"""Durable ownership and mutation records for one dedicated direct-boot lab."""

from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from pathlib import Path
import re
import sqlite3
from uuid import UUID

from .console_capture import LogIdentity
from .controller import RecoveryRequired
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES


_DIGEST = re.compile("[0-9a-f]{64}")
_RUN_ID = re.compile("[0-9a-f]{32}")
_UNSIGNED_TEXT = re.compile(r"0|[1-9][0-9]{0,19}")
_MAX_ACKNOWLEDGED_OPERATIONS = 32
_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS deployment (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mutations (
    sequence INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    started_utc TEXT NOT NULL,
    acknowledged_utc TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS one_unacknowledged_call
    ON mutations ((1)) WHERE acknowledged_utc IS NULL;
CREATE TABLE IF NOT EXISTS enrollments (
    run_id TEXT PRIMARY KEY,
    output_device TEXT NOT NULL,
    output_inode TEXT NOT NULL,
    directory_device TEXT NOT NULL,
    directory_inode TEXT NOT NULL,
    definition_sha256 TEXT,
    active_id INTEGER,
    pid INTEGER,
    start_ticks TEXT,
    CHECK (
        (active_id IS NULL AND pid IS NULL AND start_ticks IS NULL) OR
        (definition_sha256 IS NOT NULL AND active_id IS NOT NULL AND pid IS NOT NULL AND start_ticks IS NOT NULL)
    )
);
-- Keep the original table name for host boot bindings shared by direct-boot roles.
CREATE TABLE IF NOT EXISTS simulator_host_boots (
    run_id TEXT PRIMARY KEY,
    boot_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS simulator_ready_records (
    run_id TEXT PRIMARY KEY,
    boot_enrollment_sha256 TEXT NOT NULL,
    world_sha256 TEXT NOT NULL,
    prefix BLOB NOT NULL CHECK (
        typeof(prefix) = 'blob' AND length(prefix) BETWEEN 1 AND {MAX_SIMULATOR_STARTUP_BYTES}
    ),
    prefix_sha256 TEXT NOT NULL,
    frame_offset INTEGER NOT NULL CHECK (frame_offset >= 0),
    frame_length INTEGER NOT NULL CHECK (frame_length > 0 AND frame_offset + frame_length <= length(prefix))
);
"""


class Mutation(StrEnum):
    RESTORE = "restore"
    DEFINE_SMOKE = "define-smoke"
    DEFINE_SIMULATOR_PROBE = "define-simulator-probe"
    DEFINE_NETWORK_SMOKE = "define-network-smoke"
    START_PAUSED = "start-paused"
    RESUME = "resume"
    STOP = "stop"
    DEFINE_BLANK = "define-blank"
    RESET = "reset"


_SIMULATOR_READY_SEQUENCE = (Mutation.RESTORE, Mutation.DEFINE_SIMULATOR_PROBE, Mutation.START_PAUSED, Mutation.RESUME)


@dataclass(frozen=True, slots=True)
class MutationIntent:
    sequence: int
    run_id: str
    operation: Mutation


@dataclass(frozen=True, slots=True)
class ProcessGeneration:
    active_id: int
    pid: int
    start_ticks: int

    def __post_init__(self) -> None:
        for value, limit in ((self.active_id, 2**31 - 1), (self.pid, 2**31 - 1), (self.start_ticks, 2**64 - 1)):
            if type(value) is not int or not 0 < value <= limit:
                raise ValueError("Invalid Blackout process generation")


@dataclass(frozen=True, slots=True)
class SmokeRunIdentity:
    output: LogIdentity
    directory: LogIdentity
    definition_sha256: str | None
    process: ProcessGeneration | None


@dataclass(frozen=True, slots=True)
class SimulatorReadyRecord:
    """The first retained startup prefix and frame range for one simulator run."""

    run_id: str
    boot_enrollment_sha256: str
    world_sha256: str
    prefix: bytes = field(repr=False)
    offset: int
    length: int
    prefix_sha256: str = field(init=False)

    def __post_init__(self) -> None:
        _run(self.run_id)
        _digest(self.boot_enrollment_sha256)
        _digest(self.world_sha256)
        if type(self.prefix) is not bytes or not 0 < len(self.prefix) <= MAX_SIMULATOR_STARTUP_BYTES:
            raise ValueError("Simulator readiness requires a bounded startup byte prefix")
        if type(self.offset) is not int or type(self.length) is not int or not (
            0 <= self.offset < len(self.prefix) and 0 < self.length <= len(self.prefix) - self.offset
        ):
            raise ValueError("Simulator readiness frame range is outside the startup prefix")
        object.__setattr__(self, "prefix_sha256", sha256(self.prefix).hexdigest())


def _run(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
        raise ValueError("Invalid Blackout controller run ID")
    return run_id


def _digest(digest: str) -> str:
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError("Expected a lowercase SHA-256 digest")
    return digest


def _host_boot_id(boot_id: str) -> str:
    if type(boot_id) is str and len(boot_id) == 36:
        try:
            parsed = UUID(boot_id)
        except ValueError:
            pass
        else:
            if parsed.int and str(parsed) == boot_id:
                return boot_id
    raise ValueError("Host boot ID must be a canonical nonzero UUID")


def _acknowledged_operations(db: sqlite3.Connection, run_id: str) -> tuple[Mutation, ...]:
    rows = db.execute(
        "SELECT operation FROM mutations WHERE run_id = ? AND acknowledged_utc IS NOT NULL ORDER BY sequence LIMIT ?",
        (run_id, _MAX_ACKNOWLEDGED_OPERATIONS + 1),
    ).fetchall()
    if len(rows) > _MAX_ACKNOWLEDGED_OPERATIONS:
        raise RecoveryRequired("The run exceeds its acknowledged mutation inspection limit")
    try:
        return tuple(Mutation(row["operation"]) for row in rows)
    except ValueError as exc:
        raise RecoveryRequired("The durable run contains an unrecognized mutation") from exc


def _read_simulator_ready(db: sqlite3.Connection, run_id: str) -> SimulatorReadyRecord | None:
    row = db.execute(
        "SELECT boot_enrollment_sha256, world_sha256, prefix_sha256, frame_offset, frame_length, "
        "CASE WHEN typeof(prefix) = 'blob' AND length(prefix) <= ? THEN prefix END AS prefix "
        "FROM simulator_ready_records WHERE run_id = ?",
        (MAX_SIMULATOR_STARTUP_BYTES, run_id),
    ).fetchone()
    if row is None:
        return None
    try:
        record = SimulatorReadyRecord(
            run_id, row["boot_enrollment_sha256"], row["world_sha256"], row["prefix"],
            row["frame_offset"], row["frame_length"],
        )
    except ValueError as exc:
        raise RecoveryRequired("The durable simulator readiness record is invalid") from exc
    if record.prefix_sha256 != row["prefix_sha256"]:
        raise RecoveryRequired("The durable simulator readiness prefix differs from its recorded digest")
    return record


def _require_simulator_ready_phase(db: sqlite3.Connection, run_id: str) -> None:
    boot = db.execute("SELECT boot_id FROM simulator_host_boots WHERE run_id = ?", (run_id,)).fetchone()
    if boot is None:
        raise RecoveryRequired("Simulator readiness requires a bound host boot")
    try:
        _host_boot_id(boot["boot_id"])
    except ValueError as exc:
        raise RecoveryRequired("The durable simulator host boot binding is invalid") from exc
    if db.execute("SELECT 1 FROM mutations WHERE acknowledged_utc IS NULL").fetchone() is not None:
        raise RecoveryRequired("Simulator readiness requires all provider calls to be acknowledged")
    if _acknowledged_operations(db, run_id) != _SIMULATOR_READY_SEQUENCE:
        raise RecoveryRequired("Simulator readiness requires the reviewed startup mutation sequence")

    row = db.execute(
        "SELECT definition_sha256, active_id, pid, start_ticks FROM enrollments WHERE run_id = ?", (run_id,),
    ).fetchone()
    if row is None or row["active_id"] is None:
        raise RecoveryRequired("Simulator readiness requires a pinned run generation")
    try:
        _digest(row["definition_sha256"])
        ProcessGeneration(row["active_id"], row["pid"], int(row["start_ticks"]))
    except (TypeError, ValueError) as exc:
        raise RecoveryRequired("The durable simulator run generation is invalid") from exc


def _read_retained_run_identity(db: sqlite3.Connection, run_id: str, *, directory: LogIdentity) -> SmokeRunIdentity:
    """Validate the complete role identity without opening the original console or process."""
    rows = db.execute(
        "SELECT run_id, output_device, output_inode, directory_device, directory_inode, "
        "definition_sha256, active_id, pid, start_ticks FROM enrollments WHERE run_id = ? LIMIT 2",
        (run_id,),
    ).fetchall()
    if len(rows) != 1 or rows[0][0] != run_id:
        raise RecoveryRequired("The paused run lacks its original unique role identity")
    _, output_device, output_inode, directory_device, directory_inode, definition, active_id, pid, ticks = rows[0]
    fields = (output_device, output_inode, directory_device, directory_inode, ticks)
    if any(type(value) is not str or _UNSIGNED_TEXT.fullmatch(value) is None for value in fields):
        raise RecoveryRequired("The paused run contains a malformed role identity")
    numbers = tuple(int(value) for value in fields)
    if any(value >= 2**64 for value in numbers):
        raise RecoveryRequired("The paused run contains an out-of-range role identity")
    try:
        output = LogIdentity(*numbers[:2])
        saved_directory = LogIdentity(*numbers[2:4])
        process = ProcessGeneration(active_id, pid, numbers[4])
        digest = _digest(definition)
    except (TypeError, ValueError) as exc:
        raise RecoveryRequired("The paused run contains an incomplete role identity") from exc
    if saved_directory != directory or output.device != directory.device or output == directory:
        raise RecoveryRequired("The paused run console differs from the enrolled role directory")
    return SmokeRunIdentity(output, saved_directory, digest, process)


class SmokeJournal:
    """Linearize provider RPC intent and acknowledgement across process restarts.

    The caller holds the lab lease, uses a private local journal path, and
    acknowledges a call only after the provider returns success. An intent
    left unsettled quarantines the deployment. A read-only state observation
    alone cannot settle a call that may still execute on the server.
    """

    def __init__(self, path: Path, *, deployment_sha256: str) -> None:
        self._deployment_sha256 = _digest(deployment_sha256)
        self._path = Path(path)
        with self._database() as db:
            db.executescript(_SCHEMA)
            db.execute("INSERT OR IGNORE INTO deployment VALUES (1, ?)", (self._deployment_sha256,))
            recorded = db.execute("SELECT sha256 FROM deployment WHERE singleton = 1").fetchone()
            if recorded["sha256"] != self._deployment_sha256:
                raise ValueError("Blackout mutation journal belongs to a different deployment")

    @contextmanager
    def _database(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self._path)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous = FULL")
            yield db

    @property
    def deployment_sha256(self) -> str:
        return self._deployment_sha256

    def pending(self) -> MutationIntent | None:
        with self._database() as db:
            row = db.execute(
                "SELECT sequence, run_id, operation FROM mutations WHERE acknowledged_utc IS NULL"
            ).fetchone()
        return None if row is None else MutationIntent(row["sequence"], _run(row["run_id"]), Mutation(row["operation"]))

    def require_settled(self) -> None:
        pending = self.pending()
        if pending is not None:
            raise RecoveryRequired(f"Blackout libvirt call remains unacknowledged ({pending.operation})")

    def begin(self, run_id: str, operation: Mutation) -> MutationIntent:
        _run(run_id)
        if not isinstance(operation, Mutation):
            raise ValueError("Explicit Blackout mutation operation required")
        self.require_settled()
        try:
            with self._database() as db:
                row = db.execute(
                    "INSERT INTO mutations (run_id, operation, started_utc) VALUES (?, ?, ?)",
                    (run_id, operation, datetime.now(UTC).isoformat()),
                )
                sequence = row.lastrowid
        except sqlite3.IntegrityError as exc:
            raise RecoveryRequired("A Blackout libvirt call is already unacknowledged") from exc
        if sequence is None:
            raise RecoveryRequired("Could not persist the Blackout libvirt call")
        return MutationIntent(sequence, run_id, operation)

    def acknowledge(self, intent: MutationIntent) -> None:
        with self._database() as db:
            updated = db.execute(
                "UPDATE mutations SET acknowledged_utc = ? WHERE sequence = ? AND run_id = ? "
                "AND operation = ? AND acknowledged_utc IS NULL",
                (datetime.now(UTC).isoformat(), intent.sequence, intent.run_id, intent.operation),
            ).rowcount
            if updated != 1:
                raise RecoveryRequired("Blackout libvirt acknowledgement does not match its durable intent")

    def acknowledged(self, run_id: str, operation: Mutation) -> bool:
        with self._database() as db:
            return db.execute(
                "SELECT 1 FROM mutations WHERE run_id = ? AND operation = ? "
                "AND acknowledged_utc IS NOT NULL LIMIT 1",
                (_run(run_id), operation),
            ).fetchone() is not None

    def acknowledged_operations(self, run_id: str) -> tuple[Mutation, ...]:
        """Return the run's acknowledged mutations in order within the fixed inspection limit."""
        with self._database() as db:
            return _acknowledged_operations(db, _run(run_id))

    def bind_host_boot(self, run_id: str, boot_id: str) -> None:
        """Persist the observed original host boot for an enrolled run."""
        run, boot = _run(run_id), _host_boot_id(boot_id)
        with self._database() as db:
            db.execute("INSERT OR IGNORE INTO simulator_host_boots VALUES (?, ?)", (run, boot))
            row = db.execute("SELECT boot_id FROM simulator_host_boots WHERE run_id = ?", (run,)).fetchone()
            if row is None or row["boot_id"] != boot:
                raise RecoveryRequired("The run is already bound to a different host boot")

    def require_host_boot(self, run_id: str, boot_id: str) -> None:
        """Require an existing run binding to the observed current host boot."""
        run, boot = _run(run_id), _host_boot_id(boot_id)
        with self._database() as db:
            row = db.execute("SELECT boot_id FROM simulator_host_boots WHERE run_id = ?", (run,)).fetchone()
            if row is None or row["boot_id"] != boot:
                raise RecoveryRequired("The run lacks a binding to this host boot")

    def record_simulator_ready(
        self, run_id: str, *, boot_enrollment_sha256: str, world_sha256: str, prefix: bytes, offset: int, length: int,
    ) -> None:
        """Persist the first caller-verified readiness frame and its original prefix."""
        record = SimulatorReadyRecord(run_id, boot_enrollment_sha256, world_sha256, prefix, offset, length)
        with self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            recorded = _read_simulator_ready(db, run_id)
            if recorded is not None:
                if recorded != record:
                    raise RecoveryRequired("The simulator run already has a different readiness observation")
                return
            _require_simulator_ready_phase(db, run_id)
            db.execute(
                "INSERT INTO simulator_ready_records "
                "(run_id, boot_enrollment_sha256, world_sha256, prefix, prefix_sha256, frame_offset, frame_length) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, boot_enrollment_sha256, world_sha256, prefix, record.prefix_sha256, offset, length),
            )

    def simulator_ready(self, run_id: str) -> SimulatorReadyRecord | None:
        """Read the immutable startup observation, checking its retained bytes."""
        with self._database() as db:
            return _read_simulator_ready(db, _run(run_id))

    def enroll(self, run_id: str, *, output: LogIdentity, directory: LogIdentity) -> None:
        _run(run_id)
        if not isinstance(output, LogIdentity) or not isinstance(directory, LogIdentity):
            raise ValueError("Blackout run enrollment requires exact console and directory identities")
        if output.device != directory.device or output == directory:
            raise ValueError("Blackout console must be distinct and share the enrolled directory filesystem")
        try:
            with self._database() as db:
                db.execute(
                    "INSERT INTO enrollments (run_id, output_device, output_inode, directory_device, directory_inode) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (run_id, str(output.device), str(output.inode), str(directory.device), str(directory.inode)),
                )
        except sqlite3.IntegrityError as exc:
            raise RecoveryRequired("Blackout console identity is already enrolled for this run") from exc

    def identity(self, run_id: str) -> SmokeRunIdentity | None:
        _run(run_id)
        with self._database() as db:
            row = db.execute("SELECT * FROM enrollments WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            return None
        return SmokeRunIdentity(
            LogIdentity(int(row["output_device"]), int(row["output_inode"])),
            LogIdentity(int(row["directory_device"]), int(row["directory_inode"])),
            row["definition_sha256"],
            None if row["active_id"] is None else ProcessGeneration(row["active_id"], row["pid"], int(row["start_ticks"])),
        )

    def pin_definition(self, run_id: str, digest: str) -> None:
        with self._database() as db:
            updated = db.execute(
                "UPDATE enrollments SET definition_sha256 = ? WHERE run_id = ? AND definition_sha256 IS NULL",
                (_digest(digest), _run(run_id)),
            ).rowcount
            if updated != 1:
                raise RecoveryRequired("Blackout definition requires an unpinned run enrollment")

    def pin_process(self, run_id: str, process: ProcessGeneration) -> None:
        with self._database() as db:
            updated = db.execute(
                "UPDATE enrollments SET active_id = ?, pid = ?, start_ticks = ? "
                "WHERE run_id = ? AND definition_sha256 IS NOT NULL AND active_id IS NULL",
                (process.active_id, process.pid, str(process.start_ticks), _run(run_id)),
            ).rowcount
            if updated != 1:
                raise RecoveryRequired("Blackout process requires a pinned definition and an unclaimed generation")
