# SPDX-License-Identifier: GPL-3.0-or-later
"""Durable ownership and mutation records for one dedicated Blackout lab."""

from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
import re
import sqlite3

from .console_capture import LogIdentity
from .controller import RecoveryRequired


_DIGEST = re.compile("[0-9a-f]{64}")
_RUN_ID = re.compile("[0-9a-f]{32}")
_SCHEMA = """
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
"""


class Mutation(StrEnum):
    RESTORE = "restore"
    DEFINE_SMOKE = "define-smoke"
    START_PAUSED = "start-paused"
    RESUME = "resume"
    STOP = "stop"
    DEFINE_BLANK = "define-blank"
    RESET = "reset"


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


def _run(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
        raise ValueError("Invalid Blackout controller run ID")
    return run_id


def _digest(digest: str) -> str:
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError("Expected a lowercase SHA-256 digest")
    return digest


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
