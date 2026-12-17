# SPDX-License-Identifier: GPL-3.0-or-later
"""Durable launch ownership and provider mutation intents for an enrolled QEMU batch."""

from collections.abc import Callable, Iterable, Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
from typing import Literal
from uuid import UUID, uuid4

from .controller import RecoveryRequired
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity
from .network_attribution import _LOGICAL_ID
from .network_environment import MAX_MACHINES
from .paused_report import MAX_PAUSED_REPORT_BYTES, PausedReportError, decode_paused_report
from .qemu_guard_identity import QemuGuardIdentity


_HEX_ID = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DECIMAL_TICKS = re.compile(r"[1-9][0-9]{0,19}")
_DECIMAL_U64 = re.compile(r"(?:0|[1-9][0-9]{0,19})")
_MAX_U64 = 2**64 - 1
_MAX_RECORD_BYTES = 64 * 1024
NATIVE_PAUSED_REPORT_SCOPE = "native-qemu-batch-paused-qualification"

_SCHEMA = (
    """CREATE TABLE batch_enrollment (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        version INTEGER NOT NULL CHECK (version = 1),
        deployment_sha256 TEXT NOT NULL,
        roster BLOB NOT NULL
    )""",
    """CREATE TABLE batch_runs (
        run_id TEXT PRIMARY KEY NOT NULL,
        boot_id TEXT NOT NULL,
        finished INTEGER NOT NULL DEFAULT 0 CHECK (finished IN (0, 1))
    )""",
    "CREATE UNIQUE INDEX one_active_batch ON batch_runs (finished) WHERE finished = 0",
    """CREATE TABLE batch_members (
        run_id TEXT NOT NULL REFERENCES batch_runs(run_id),
        instance_id TEXT NOT NULL,
        machine_id TEXT NOT NULL,
        domain_uuid TEXT NOT NULL,
        launch_id TEXT NOT NULL UNIQUE,
        phase TEXT NOT NULL DEFAULT 'reserved' CHECK (phase IN ('reserved', 'paused', 'running', 'retired')),
        pending TEXT CHECK (
            pending IS NULL OR (pending = 'start-paused' AND phase = 'reserved')
            OR (pending = 'resume' AND phase = 'paused') OR (pending = 'stop' AND phase IN ('paused', 'running'))
        ),
        pid INTEGER,
        start_ticks TEXT,
        argv_sha256 TEXT,
        PRIMARY KEY (run_id, instance_id, machine_id),
        CHECK ((pid IS NULL) = (start_ticks IS NULL) AND (pid IS NULL) = (argv_sha256 IS NULL)),
        CHECK (
            (phase = 'reserved' AND pid IS NULL) OR (phase IN ('paused', 'running') AND pid IS NOT NULL)
            OR phase = 'retired'
        )
    )""",
    "CREATE UNIQUE INDEX distinct_live_batch_pid ON batch_members (run_id, pid) WHERE phase IN ('paused', 'running')",
)
_START_DISPATCH_SCHEMA = """CREATE TABLE IF NOT EXISTS batch_start_dispatch (
    launch_id TEXT PRIMARY KEY NOT NULL REFERENCES batch_members(launch_id),
    run_id TEXT NOT NULL REFERENCES batch_runs(run_id),
    claimed INTEGER NOT NULL DEFAULT 0 CHECK (claimed IN (0, 1))
)"""
_NATIVE_GUARD_SCHEMA = """CREATE TABLE IF NOT EXISTS batch_native_guard_dispatch (
    launch_id TEXT PRIMARY KEY NOT NULL REFERENCES batch_start_dispatch(launch_id),
    run_id TEXT NOT NULL REFERENCES batch_runs(run_id),
    protocol INTEGER NOT NULL CHECK (protocol = 1),
    identity BLOB,
    argv_sha256 TEXT,
    CHECK ((identity IS NULL) = (argv_sha256 IS NULL))
)"""
_NATIVE_RESERVATIONS = "batch_native_launch_reservations"
_NATIVE_RESERVATION_SQL = f"""CREATE TABLE {_NATIVE_RESERVATIONS} (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES batch_runs(run_id),
    protocol INTEGER NOT NULL CHECK (protocol = 1)
)"""
# SQLite appends a column immediately before the closing parenthesis during ALTER TABLE.
_NAMESPACE_COLUMN = "namespace_sha256 TEXT"
_SCOPED_RESERVATION_SQL = _NATIVE_RESERVATION_SQL[:-1] + f", {_NAMESPACE_COLUMN})"
_NATIVE_NAMESPACES = "batch_native_network_namespaces"
_NATIVE_NAMESPACE_INDEX = f"sqlite_autoindex_{_NATIVE_NAMESPACES}_1"
_NATIVE_NAMESPACE_SQL = f"""CREATE TABLE {_NATIVE_NAMESPACES} (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES {_NATIVE_RESERVATIONS}(run_id),
    protocol INTEGER NOT NULL CHECK (protocol = 1),
    namespace_device TEXT NOT NULL,
    namespace_inode TEXT NOT NULL
)"""
_PAUSED_TABLE = "batch_paused_qualifications"
_PAUSED_TRIGGER = "batch_paused_qualification_no_resume"
_PAUSED_TABLE_SQL = f"""CREATE TABLE {_PAUSED_TABLE} (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES batch_runs(run_id),
    report_json BLOB,
    report_sha256 TEXT,
    CHECK ((report_json IS NULL) = (report_sha256 IS NULL))
)"""
_PAUSED_TRIGGER_SQL = f"""CREATE TRIGGER {_PAUSED_TRIGGER}
BEFORE UPDATE OF pending, phase ON batch_members
WHEN (NEW.pending = 'resume' OR NEW.phase = 'running')
    AND EXISTS (SELECT 1 FROM {_PAUSED_TABLE} WHERE run_id = NEW.run_id)
BEGIN
    SELECT RAISE(ABORT, 'Paused-only QEMU batch forbids resume');
END"""
_PAUSED_ENROLLMENTS = "batch_paused_enrollments"
_PAUSED_ENROLLMENT_INDEX = f"sqlite_autoindex_{_PAUSED_ENROLLMENTS}_1"
_PAUSED_ENROLLMENT_SQL = f"""CREATE TABLE {_PAUSED_ENROLLMENTS} (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES {_PAUSED_TABLE}(run_id),
    protocol INTEGER NOT NULL CHECK (protocol = 1),
    enrollment_sha256 TEXT NOT NULL
)"""
_PacketKind = Literal["DNS", "isolation", "UDP batch", "UDP probe"]
_LEGACY_DNS_PACKET_PUBLICATIONS = "batch_dns_packet_publications"
_PACKET_PUBLICATION_TABLES = {
    "DNS": "batch_dns_packet_publications_v2",
    "isolation": "batch_isolation_packet_publications",
    "UDP batch": "batch_udp_batch_packet_publications",
    "UDP probe": "batch_udp_probe_packet_publications",
}
_PACKET_PUBLICATION_SQL = """CREATE TABLE {table} (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES batch_runs(run_id),
    protocol INTEGER NOT NULL CHECK (protocol = {protocol}),
    manifest_sha256 TEXT NOT NULL,
    directory_device TEXT NOT NULL,
    directory_inode TEXT NOT NULL,
    generations_sha256 TEXT NOT NULL
)"""


@dataclass(frozen=True, slots=True)
class DnsPacketPublicationReceipt:
    """Retained DNS packet binding and the enrollment scope it establishes."""

    manifest_sha256: str
    directory_device: int
    directory_inode: int
    enrollment_verification: Literal["exact-enrollment", "legacy-generations-only"]


def _require_format(value: str, pattern: re.Pattern[str], label: str) -> None:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise ValueError(f"Invalid QEMU batch {label}")


def _require_uuid(value: str, label: str) -> None:
    if type(value) is str and len(value) == 36:
        try:
            parsed = UUID(value)
        except ValueError:
            pass
        else:
            if parsed.int and str(parsed) == value:
                return
    raise ValueError(f"Invalid QEMU batch {label}")


@dataclass(frozen=True, slots=True, order=True)
class BatchMember:
    """Stable enrollment of one logical machine on one owned domain."""

    instance_id: str
    machine_id: str
    domain_uuid: str

    def __post_init__(self) -> None:
        _require_format(self.instance_id, _LOGICAL_ID, "instance ID")
        _require_format(self.machine_id, _LOGICAL_ID, "machine ID")
        _require_uuid(self.domain_uuid, "domain UUID")


@dataclass(frozen=True, slots=True)
class BatchGeneration:
    pid: int
    start_ticks: int
    argv_sha256: str

    def __post_init__(self) -> None:
        if type(self.pid) is not int or not 1 <= self.pid <= 2**31 - 1:
            raise ValueError("Invalid QEMU batch process PID")
        if type(self.start_ticks) is not int or not 1 <= self.start_ticks <= 2**64 - 1:
            raise ValueError("Invalid QEMU batch process start ticks")
        _require_format(self.argv_sha256, _SHA256, "argv digest")


def common_native_scope(identities: Iterable[QemuGuardIdentity], network: NetworkNamespaceIdentity | None = None) -> bool:
    """Guest PIDs and start ticks must share a single, unambiguous namespace pair."""
    scopes = set()
    for identity in identities:
        pid = identity.pid_namespace_device, identity.pid_namespace_inode
        time = identity.time_namespace_device, identity.time_namespace_inode
        if pid == time or (network is not None and (network.device, network.inode) in (pid, time)):
            return False
        scopes.add((pid, time))
    return len(scopes) == 1


def native_starts_in_order(launches: Iterable[tuple[BatchMember, BatchGeneration]]) -> bool:
    """Paused starts follow reservation order. Several processes may start in one kernel tick."""
    previous = 0
    for _, generation in sorted(launches, key=lambda item: item[0]):
        if generation.start_ticks < previous:
            return False
        previous = generation.start_ticks
    return True


def distinct_native_arguments(generations: Iterable[BatchGeneration]) -> bool:
    """Each direct QEMU command includes its unique launch ID in the guest name."""
    seen = set()
    for generation in generations:
        if generation.argv_sha256 in seen:
            return False
        seen.add(generation.argv_sha256)
    return True


@dataclass(frozen=True, slots=True)
class BatchOwner:
    run_id: str
    boot_id: str
    member: BatchMember
    launch_id: str

    def __post_init__(self) -> None:
        _require_format(self.run_id, _HEX_ID, "run ID")
        _require_uuid(self.boot_id, "host boot ID")
        if type(self.member) is not BatchMember:
            raise ValueError("QEMU batch owner requires an enrolled member")
        _require_format(self.launch_id, _HEX_ID, "launch ID")


class BatchOperation(StrEnum):
    START_PAUSED = "start-paused"
    RESUME = "resume"
    STOP = "stop"


class BatchPhase(StrEnum):
    RESERVED = "reserved"
    PAUSED = "paused"
    RUNNING = "running"
    RETIRED = "retired"


_ELIGIBLE = {
    BatchOperation.START_PAUSED: (BatchPhase.RESERVED,),
    BatchOperation.RESUME: (BatchPhase.PAUSED,),
    BatchOperation.STOP: (BatchPhase.PAUSED, BatchPhase.RUNNING),
}
_NEXT_PHASE = {
    BatchOperation.START_PAUSED: BatchPhase.PAUSED,
    BatchOperation.RESUME: BatchPhase.RUNNING,
    BatchOperation.STOP: BatchPhase.RETIRED,
}


@dataclass(frozen=True, slots=True)
class BatchIntent:
    owner: BatchOwner
    operation: BatchOperation
    generation: BatchGeneration | None

    def __post_init__(self) -> None:
        if type(self.owner) is not BatchOwner or type(self.operation) is not BatchOperation:
            raise ValueError("QEMU batch intent requires an exact owner and operation")
        if self.operation is BatchOperation.START_PAUSED:
            if self.generation is not None:
                raise ValueError("QEMU batch start intent cannot already have a process generation")
        elif type(self.generation) is not BatchGeneration:
            raise ValueError("QEMU batch mutation requires a pinned process generation")


@dataclass(frozen=True, slots=True)
class BatchMemberState:
    owner: BatchOwner
    generation: BatchGeneration | None
    pending: BatchIntent | None
    phase: BatchPhase


@dataclass(frozen=True, slots=True)
class BatchRunSnapshot:
    """The selected reservation and active run as recorded in one read transaction."""

    active_run_id: str | None
    run_id: str | None
    finished: bool
    paused_only: bool | None
    members: tuple[BatchMemberState, ...]


@dataclass(frozen=True, slots=True)
class NativeGuardDispatch:
    """An exact guarded dispatch with an optional durable pre-exec receipt."""

    identity: QemuGuardIdentity | None
    argv_sha256: str | None


@dataclass(frozen=True, slots=True)
class NativeRunSnapshot:
    """One consistent view of the batch, ordered launch receipts and reserved network."""

    run: BatchRunSnapshot
    dispatches: tuple[NativeGuardDispatch | None, ...]
    namespace: NetworkNamespaceIdentity | None


def _guard_identity_bytes(identity: QemuGuardIdentity) -> bytes:
    return json.dumps(asdict(identity), sort_keys=True, separators=(",", ":")).encode("ascii")


def _row_generation(row: sqlite3.Row) -> BatchGeneration | None:
    pid, ticks, digest = row["pid"], row["start_ticks"], row["argv_sha256"]
    if (pid, ticks, digest) == (None, None, None):
        return None
    _require_format(ticks, _DECIMAL_TICKS, "process start ticks")
    return BatchGeneration(pid, int(ticks), digest)


def _member_state(run_id: str, boot_id: str, row: sqlite3.Row) -> BatchMemberState:
    member = BatchMember(row["instance_id"], row["machine_id"], row["domain_uuid"])
    owner = BatchOwner(run_id, boot_id, member, row["launch_id"])
    phase = BatchPhase(row["phase"])
    generation = _row_generation(row)
    operation = BatchOperation(row["pending"]) if row["pending"] is not None else None
    if (
        (phase is BatchPhase.RESERVED and generation is not None)
        or (phase in (BatchPhase.PAUSED, BatchPhase.RUNNING) and generation is None)
        or (operation is not None and phase not in _ELIGIBLE[operation])
    ):
        raise ValueError("QEMU batch member has inconsistent phase or generation")
    pending = None if operation is None else BatchIntent(owner, operation, generation)
    return BatchMemberState(owner, generation, pending, phase)


class QemuBatchJournal:
    """Record provider mutation intent before effects and pin their exact acknowledgements.

    The caller holds the deployment lease and supplies a protected local SQLite
    path. This journal records already checked provider observations. In
    particular, it cannot infer the outcome of an unacknowledged call. Recovery
    must open the original enrollment with ``existing_only=True``. To permit
    SQLite to roll back an interrupted write, also opt in explicitly and supply
    a storage verifier that checks the held exclusive lease, journal identity,
    and supported rollback storage and sidecars. It must keep any descriptors
    for the database open throughout operations so it cannot release SQLite's
    process-level locks by closing another descriptor for the same file.
    """

    def __init__(
        self, path: Path, *, deployment_sha256: str, members: tuple[BatchMember, ...], existing_only: bool = False,
        recover_interrupted_write: bool = False, verify_storage: Callable[[], None] | None = None,
    ) -> None:
        _require_format(deployment_sha256, _SHA256, "deployment digest")
        if type(existing_only) is not bool or type(recover_interrupted_write) is not bool:
            raise ValueError("QEMU batch journal requires explicit Boolean recovery modes")
        if verify_storage is not None and not callable(verify_storage):
            raise ValueError("QEMU batch journal storage verifier must be callable")
        if recover_interrupted_write and (not existing_only or verify_storage is None):
            raise ValueError("Interrupted SQLite write recovery requires existing enrollment and a verified storage lease")
        if (
            type(members) is not tuple or not 1 <= len(members) <= MAX_MACHINES
            or any(type(member) is not BatchMember for member in members)
            or len({(member.instance_id, member.machine_id) for member in members}) != len(members)
            or len({member.domain_uuid for member in members}) != len(members)
        ):
            raise ValueError("QEMU batch requires a bounded roster with distinct member and domain identities")
        self._members = tuple(sorted(members))
        self._deployment_sha256 = deployment_sha256
        self._roster = json.dumps([asdict(member) for member in self._members], sort_keys=True, separators=(",", ":")).encode()
        self._uri = Path(path).absolute().as_uri()
        self._verify_storage = verify_storage
        with self._database(write=not existing_only, create=not existing_only, recover=recover_interrupted_write) as db:
            if existing_only:
                return  # The enrollment has already been checked without application writes.
            if db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone() is None:
                for statement in _SCHEMA:
                    db.execute(statement)
                db.execute("INSERT INTO batch_enrollment VALUES (1, 1, ?, ?)", (self._deployment_sha256, self._roster))
            self._require_enrollment(db)

    @property
    def members(self) -> tuple[BatchMember, ...]:
        return self._members

    @property
    def deployment_sha256(self) -> str:
        return self._deployment_sha256

    def recheck_storage(self) -> None:
        """Require the caller's storage and lease pins to remain valid."""
        if self._verify_storage is not None and self._verify_storage() is not None:
            raise RecoveryRequired("QEMU batch storage verifier did not complete its check")

    @contextmanager
    def _database(self, *, write: bool = False, create: bool = False, recover: bool = False) -> Iterator[sqlite3.Connection]:
        mode = "rwc" if create else "rw" if write or recover else "ro"
        self.recheck_storage()
        try:
            with closing(sqlite3.connect(f"{self._uri}?mode={mode}", uri=True, timeout=1.0)) as db, db:
                db.row_factory = sqlite3.Row
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_RECORD_BYTES)
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("PRAGMA foreign_keys = ON")
                db.execute("PRAGMA synchronous = FULL")
                if not write:
                    db.execute("PRAGMA query_only = ON")
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                if not create:
                    self._require_enrollment(db)
                self.recheck_storage()
                yield db
                if write:
                    self.recheck_storage()
        except sqlite3.Error as exc:
            raise RecoveryRequired("Could not safely access the QEMU batch journal") from exc
        finally:
            # This is outside SQLite's commit/rollback and closes before returning to the caller.
            self.recheck_storage()

    def _require_enrollment(self, db: sqlite3.Connection) -> None:
        records = db.execute(
            "SELECT singleton, version, deployment_sha256, roster FROM batch_enrollment LIMIT 2",
        ).fetchall()
        if [tuple(record) for record in records] != [(1, 1, self._deployment_sha256, self._roster)]:
            raise RecoveryRequired("QEMU batch journal deployment or roster differs from enrollment")

    @staticmethod
    def _active_run(db: sqlite3.Connection) -> str | None:
        rows = db.execute("SELECT run_id FROM batch_runs WHERE finished = 0 LIMIT 2").fetchall()
        if not rows:
            return None
        if len(rows) != 1:
            raise RecoveryRequired("QEMU batch journal has competing active runs")
        run_id = rows[0]["run_id"]
        try:
            _require_format(run_id, _HEX_ID, "run ID")
        except ValueError as exc:
            raise RecoveryRequired("QEMU batch journal has an invalid active run") from exc
        return run_id

    @staticmethod
    def _paused_schema(db: sqlite3.Connection) -> bool:
        rows = db.execute(
            "SELECT type, name, sql FROM sqlite_schema WHERE name IN (?, ?) LIMIT 3", (_PAUSED_TABLE, _PAUSED_TRIGGER),
        ).fetchall()
        if not rows:
            return False
        if {tuple(row) for row in rows} != {
            ("table", _PAUSED_TABLE, _PAUSED_TABLE_SQL), ("trigger", _PAUSED_TRIGGER, _PAUSED_TRIGGER_SQL),
        }:
            raise RecoveryRequired("The QEMU paused qualification journal or its resume fence differs from enrollment")
        return True

    @classmethod
    def _paused_marker(cls, db: sqlite3.Connection, run_id: str) -> sqlite3.Row | None:
        if not cls._paused_schema(db):
            return None
        return db.execute(
            f"SELECT report_json IS NOT NULL AS has_report FROM {_PAUSED_TABLE} WHERE run_id = ?", (run_id,),
        ).fetchone()

    @staticmethod
    def _paused_enrollment_schema(db: sqlite3.Connection) -> bool:
        entries = db.execute(
            "SELECT type, name, sql FROM sqlite_schema WHERE name = ? COLLATE NOCASE OR tbl_name = ? COLLATE NOCASE LIMIT 3",
            (_PAUSED_ENROLLMENTS, _PAUSED_ENROLLMENTS),
        ).fetchall()
        if not entries:
            return False
        if {tuple(entry) for entry in entries} != {
            ("table", _PAUSED_ENROLLMENTS, _PAUSED_ENROLLMENT_SQL), ("index", _PAUSED_ENROLLMENT_INDEX, None),
        }:
            raise RecoveryRequired("The QEMU paused enrollment journal schema differs from its expected format")
        return True

    @classmethod
    def _paused_enrollment(cls, db: sqlite3.Connection, run_id: str) -> str | None:
        if not cls._paused_enrollment_schema(db):
            return None
        row = db.execute(
            "SELECT protocol, CASE WHEN typeof(enrollment_sha256) = 'text' "
            "AND length(CAST(enrollment_sha256 AS BLOB)) = 64 THEN enrollment_sha256 END "
            f"FROM {_PAUSED_ENROLLMENTS} WHERE run_id = ?", (run_id,),
        ).fetchone()
        if row is None:
            return None
        protocol, digest = row
        if type(protocol) is not int or protocol != 1 or type(digest) is not str or _SHA256.fullmatch(digest) is None:
            raise RecoveryRequired("The stored QEMU paused enrollment digest is invalid")
        return digest

    @staticmethod
    def _native_reservation_schema(db: sqlite3.Connection) -> int:
        entries = db.execute(
            "SELECT type, name, sql FROM sqlite_schema WHERE tbl_name = ? COLLATE NOCASE LIMIT 3",
            (_NATIVE_RESERVATIONS,),
        ).fetchall()
        if not entries:
            return 0
        for version, sql in enumerate((_NATIVE_RESERVATION_SQL, _SCOPED_RESERVATION_SQL), 1):
            if {tuple(entry) for entry in entries} == {
                ("table", _NATIVE_RESERVATIONS, sql), ("index", f"sqlite_autoindex_{_NATIVE_RESERVATIONS}_1", None),
            }:
                return version
        raise RecoveryRequired("The native QEMU launch reservation schema differs from enrollment")

    @classmethod
    def _native_reservation(cls, db: sqlite3.Connection, run_id: str) -> bool:
        if not cls._native_reservation_schema(db):
            return False
        row = db.execute(f"SELECT protocol FROM {_NATIVE_RESERVATIONS} WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            return False
        if type(row[0]) is not int or row[0] != 1:
            raise RecoveryRequired("The native QEMU launch reservation protocol is invalid")
        return True

    @staticmethod
    def _native_namespace_schema(db: sqlite3.Connection) -> bool:
        entries = db.execute(
            "SELECT type, name, sql FROM sqlite_schema WHERE name = ? COLLATE NOCASE OR tbl_name = ? COLLATE NOCASE LIMIT 3",
            (_NATIVE_NAMESPACES, _NATIVE_NAMESPACES),
        ).fetchall()
        if not entries:
            return False
        if {tuple(entry) for entry in entries} != {
            ("table", _NATIVE_NAMESPACES, _NATIVE_NAMESPACE_SQL), ("index", _NATIVE_NAMESPACE_INDEX, None),
        }:
            raise RecoveryRequired("The native QEMU network namespace journal schema differs from enrollment")
        return True

    @staticmethod
    def _namespace_digest(run_id: str, network: NetworkNamespaceIdentity) -> str:
        identity = (run_id, network.boot_id, network.device, network.inode)
        payload = json.dumps(identity, separators=(",", ":")).encode("ascii")
        return sha256(b"native-network-reservation-v1\0" + payload).hexdigest()

    @classmethod
    def _native_namespace(cls, db: sqlite3.Connection, run_id: str, boot_id: str) -> NetworkNamespaceIdentity | None:
        network = cls._stored_namespace(db, run_id, boot_id)
        if cls._native_reservation_schema(db) == 2:
            row = db.execute(
                f"SELECT namespace_sha256 FROM {_NATIVE_RESERVATIONS} WHERE run_id = ?", (run_id,),
            ).fetchone()
            if row is not None and row[0] is not None and (
                network is None or row[0] != cls._namespace_digest(run_id, network)
            ):
                raise RecoveryRequired("Native QEMU requires the original reserved network namespace")
        return network

    @classmethod
    def _stored_namespace(cls, db: sqlite3.Connection, run_id: str, boot_id: str) -> NetworkNamespaceIdentity | None:
        if not cls._native_namespace_schema(db):
            return None
        row = db.execute(
            "SELECT protocol, CASE WHEN typeof(namespace_device) = 'text' "
            "AND length(CAST(namespace_device AS BLOB)) BETWEEN 1 AND 20 THEN namespace_device END, "
            "CASE WHEN typeof(namespace_inode) = 'text' "
            "AND length(CAST(namespace_inode AS BLOB)) BETWEEN 1 AND 20 THEN namespace_inode END "
            f"FROM {_NATIVE_NAMESPACES} WHERE run_id = ?", (run_id,),
        ).fetchone()
        if row is None:
            return None
        protocol, device, inode = row
        if (
            type(protocol) is not int or protocol != 1
            or any(type(value) is not str or _DECIMAL_U64.fullmatch(value) is None for value in (device, inode))
            or not cls._native_reservation(db, run_id)
        ):
            raise RecoveryRequired("The stored native QEMU network namespace is invalid")
        try:
            return NetworkNamespaceIdentity(boot_id=boot_id, device=int(device), inode=int(inode))
        except LinkTopologyError as exc:
            raise RecoveryRequired("The stored native QEMU network namespace is invalid") from exc

    @classmethod
    def _require_native_namespace(
        cls, db: sqlite3.Connection, run_id: str, boot_id: str, observed: NetworkNamespaceIdentity | None,
        *, allow_unscoped_cleanup: bool = False,
    ) -> None:
        if observed is not None and observed.boot_id != boot_id:
            raise RecoveryRequired("Native QEMU requires the original host boot")
        reserved = cls._native_namespace(db, run_id, boot_id)
        # A pre-namespace active run predates the table, which can only be created while reserving a new run.
        if reserved is None and allow_unscoped_cleanup:
            if not cls._native_namespace_schema(db) or not cls._native_reservation(db, run_id):
                return
            raise RecoveryRequired("Native QEMU requires the original reserved network namespace")
        if reserved != observed:
            raise RecoveryRequired("Native QEMU requires the original reserved network namespace")

    def _states(self, db: sqlite3.Connection, run_id: str) -> tuple[bool, tuple[BatchMemberState, ...]]:
        runs = db.execute("SELECT boot_id, finished FROM batch_runs WHERE run_id = ? LIMIT 2", (run_id,)).fetchall()
        if len(runs) != 1 or type(runs[0]["finished"]) is not int or runs[0]["finished"] not in (0, 1):
            raise RecoveryRequired("QEMU batch journal has no exact enrolled run")
        boot_id, finished = runs[0]
        rows = db.execute(
            "SELECT instance_id, machine_id, domain_uuid, launch_id, phase, pending, pid, start_ticks, argv_sha256 "
            "FROM batch_members WHERE run_id = ? ORDER BY instance_id, machine_id LIMIT ?",
            (run_id, len(self._members) + 1),
        ).fetchall()
        try:
            states = tuple(_member_state(run_id, boot_id, row) for row in rows)
        except ValueError as exc:
            raise RecoveryRequired("QEMU batch journal has an invalid member record") from exc
        live_pids = [state.generation.pid for state in states
                     if state.generation is not None and state.phase is not BatchPhase.RETIRED]
        if (
            tuple(state.owner.member for state in states) != self._members
            or len({state.owner.launch_id for state in states}) != len(states)
            or len(set(live_pids)) != len(live_pids)
            or (finished and any(state.phase is not BatchPhase.RETIRED for state in states))
        ):
            raise RecoveryRequired("QEMU batch journal roster or generation state is inconsistent")
        marker = self._paused_marker(db, run_id)
        if marker is not None:
            if any(
                state.phase is BatchPhase.RUNNING or (state.pending is not None and state.pending.operation is BatchOperation.RESUME)
                for state in states
            ):
                raise RecoveryRequired("The durable paused-only QEMU batch contains a resume state")
            if marker["has_report"] and (not finished or any(state.generation is None for state in states)):
                raise RecoveryRequired("The paused QEMU report lacks the original fully retired generation roster")
        return bool(finished), states

    def active_run_id(self) -> str | None:
        with self._database() as db:
            run_id = self._active_run(db)
            if run_id is not None:
                self._states(db, run_id)
            return run_id

    def run_snapshot(self, run_id: str | None = None) -> BatchRunSnapshot:
        """Read the requested run, the active reservation or the latest retained reservation."""
        if run_id is not None:
            _require_format(run_id, _HEX_ID, "run ID")
        with self._database() as db:
            active = self._active_run(db)
            selected = run_id if run_id is not None else active
            if selected is None:
                # Reservations are inserted once into this rowid table and never removed.
                latest = db.execute("SELECT run_id FROM batch_runs ORDER BY rowid DESC LIMIT 1").fetchone()
                if latest is None:
                    return BatchRunSnapshot(None, None, False, None, ())
                selected = latest[0]
                try:
                    _require_format(selected, _HEX_ID, "run ID")
                except ValueError as exc:
                    raise RecoveryRequired("The QEMU batch journal has an invalid retained run ID") from exc
            return self._run_snapshot(db, selected, active)

    def _run_snapshot(self, db: sqlite3.Connection, selected: str, active: str | None) -> BatchRunSnapshot:
        finished, states = self._states(db, selected)
        if finished == (selected == active):
            raise RecoveryRequired("The QEMU batch journal has an inconsistent run status")
        if active is not None and selected != active:
            self._states(db, active)
        paused_only = self._paused_marker(db, selected) is not None
        return BatchRunSnapshot(active, selected, finished, paused_only, states)

    def native_run_snapshot(self, run_id: str) -> NativeRunSnapshot:
        """Read an exact native run and all of its evidence in a single SQLite transaction."""
        _require_format(run_id, _HEX_ID, "run ID")
        with self._database() as db:
            run = self._run_snapshot(db, run_id, self._active_run(db))
            network = self._native_namespace(db, run_id, run.members[0].owner.boot_id)
            guards = tuple(self._native_guard_dispatch(db, state) for state in run.members)
            return NativeRunSnapshot(run, guards, network)

    def require_idle_launch_storage(self) -> None:
        """Check the enrolled idle journal's core tables without making a reservation."""
        with self._database() as db:
            if self._active_run(db) is not None:
                raise RecoveryRequired("Retire the existing QEMU batch before preparing another launch")
            self._paused_schema(db)
            self._paused_enrollment_schema(db)
            self._native_reservation_schema(db)
            self._native_namespace_schema(db)
            db.execute("SELECT run_id, boot_id, finished FROM batch_runs LIMIT 0")
            db.execute(
                "SELECT run_id, instance_id, machine_id, domain_uuid, launch_id, phase, pending, pid, start_ticks, argv_sha256 "
                "FROM batch_members LIMIT 0",
            )

    def states(self, run_id: str) -> tuple[BatchMemberState, ...]:
        _require_format(run_id, _HEX_ID, "run ID")
        with self._database() as db:
            _, states = self._states(db, run_id)
            return states

    def native_namespace(self, run_id: str) -> NetworkNamespaceIdentity | None:
        """Read the original native namespace pin if the existing run recorded one."""
        _require_format(run_id, _HEX_ID, "run ID")
        with self._database() as db:
            _, states = self._states(db, run_id)
            return self._native_namespace(db, run_id, states[0].owner.boot_id)

    def reserve(
        self, run_id: str, boot_id: str, *, paused_only: bool = False, native_guard_required: bool = False,
        enrollment_sha256: str | None = None, native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> tuple[BatchOwner, ...]:
        """Atomically assign launch identities to the entire roster before any effect."""
        _require_format(run_id, _HEX_ID, "run ID")
        _require_uuid(boot_id, "host boot ID")
        if type(paused_only) is not bool or type(native_guard_required) is not bool:
            raise ValueError("QEMU batch launch modes must be explicit")
        if enrollment_sha256 is not None:
            _require_format(enrollment_sha256, _SHA256, "paused enrollment digest")
            if not paused_only:
                raise ValueError("A QEMU enrollment digest requires paused-only mode")
        if native_namespace is not None and (
            type(native_namespace) is not NetworkNamespaceIdentity or not native_guard_required
            or native_namespace.boot_id != boot_id
        ):
            raise ValueError("A native QEMU network namespace requires a guarded reservation on the original host boot")
        with self._database(write=True) as db:
            active = self._active_run(db)
            if active == run_id:
                _, states = self._states(db, run_id)
                if states[0].owner.boot_id != boot_id:
                    raise RecoveryRequired("QEMU batch is already bound to a different host boot")
                if (
                    (self._paused_marker(db, run_id) is not None) is not paused_only
                    or self._native_reservation(db, run_id) is not native_guard_required
                ):
                    raise RecoveryRequired("QEMU batch is already bound to a different launch mode")
                if self._paused_enrollment(db, run_id) != enrollment_sha256:
                    raise RecoveryRequired("QEMU batch is already bound to a different paused enrollment")
                if self._native_namespace(db, run_id, boot_id) != native_namespace:
                    raise RecoveryRequired("QEMU batch is already bound to a different native network namespace")
                return tuple(state.owner for state in states)
            if active is not None:
                raise RecoveryRequired("Resolve the active QEMU batch before reserving another run")
            if db.execute("SELECT 1 FROM batch_runs WHERE run_id = ? LIMIT 1", (run_id,)).fetchone() is not None:
                raise RecoveryRequired("A finished QEMU batch run ID cannot be reused")
            has_paused_schema = self._paused_schema(db)
            has_enrollment_schema = self._paused_enrollment_schema(db)
            has_namespace_schema = self._native_namespace_schema(db)
            if has_namespace_schema and db.execute(
                f"SELECT 1 FROM {_NATIVE_NAMESPACES} WHERE run_id = ?", (run_id,),
            ).fetchone() is not None:
                raise RecoveryRequired("A native QEMU network namespace has no original run reservation")
            owners = tuple(BatchOwner(run_id, boot_id, member, uuid4().hex) for member in self._members)
            db.execute("INSERT INTO batch_runs (run_id, boot_id) VALUES (?, ?)", (run_id, boot_id))
            if native_guard_required:
                schema = self._native_reservation_schema(db)
                if not schema:
                    db.execute(_SCOPED_RESERVATION_SQL)
                elif schema == 1:
                    db.execute(f"ALTER TABLE {_NATIVE_RESERVATIONS} ADD COLUMN {_NAMESPACE_COLUMN}")
                    if self._native_reservation_schema(db) != 2:
                        raise RecoveryRequired("Could not verify the upgraded QEMU launch reservation schema")
                db.execute(
                    f"INSERT INTO {_NATIVE_RESERVATIONS} (run_id, protocol, namespace_sha256) VALUES (?, 1, ?)",
                    (run_id, self._namespace_digest(run_id, native_namespace) if native_namespace is not None else None),
                )
                if native_namespace is not None:
                    if not has_namespace_schema:
                        db.execute(_NATIVE_NAMESPACE_SQL)
                    db.execute(
                        f"INSERT INTO {_NATIVE_NAMESPACES} (run_id, protocol, namespace_device, namespace_inode) "
                        "VALUES (?, 1, ?, ?)",
                        (run_id, str(native_namespace.device), str(native_namespace.inode)),
                    )
            if paused_only:
                if not has_paused_schema:
                    db.execute(_PAUSED_TABLE_SQL)
                    db.execute(_PAUSED_TRIGGER_SQL)
                db.execute(f"INSERT INTO {_PAUSED_TABLE} (run_id) VALUES (?)", (run_id,))
                if enrollment_sha256 is not None:
                    if not has_enrollment_schema:
                        db.execute(_PAUSED_ENROLLMENT_SQL)
                    db.execute(
                        f"INSERT INTO {_PAUSED_ENROLLMENTS} (run_id, protocol, enrollment_sha256) VALUES (?, 1, ?)",
                        (run_id, enrollment_sha256),
                    )
            db.executemany(
                "INSERT INTO batch_members (run_id, instance_id, machine_id, domain_uuid, launch_id) VALUES (?, ?, ?, ?, ?)",
                [(run_id, owner.member.instance_id, owner.member.machine_id, owner.member.domain_uuid, owner.launch_id)
                 for owner in owners],
            )
            db.execute(_START_DISPATCH_SCHEMA)
            db.executemany(
                "INSERT INTO batch_start_dispatch (launch_id, run_id) VALUES (?, ?)",
                [(owner.launch_id, run_id) for owner in owners],
            )
            return owners

    def _owner_state(
        self, db: sqlite3.Connection, owner: BatchOwner,
    ) -> tuple[BatchMemberState, tuple[BatchMemberState, ...]]:
        finished, states = self._states(db, owner.run_id)
        if not finished:
            for state in states:
                if state.owner == owner:
                    return state, states
        raise RecoveryRequired("QEMU batch mutation requires the exact active member owner")

    @staticmethod
    def _store_state(db: sqlite3.Connection, state: BatchMemberState) -> None:
        owner, generation, pending = state.owner, state.generation, state.pending
        process = (None, None, None) if generation is None else (generation.pid, str(generation.start_ticks), generation.argv_sha256)
        updated = db.execute(
            "UPDATE batch_members SET phase = ?, pending = ?, pid = ?, start_ticks = ?, argv_sha256 = ? "
            "WHERE run_id = ? AND instance_id = ? AND machine_id = ? AND domain_uuid = ? AND launch_id = ?",
            (state.phase.value, None if pending is None else pending.operation.value, *process,
             owner.run_id, owner.member.instance_id, owner.member.machine_id, owner.member.domain_uuid, owner.launch_id),
        )
        if updated.rowcount != 1:
            raise RecoveryRequired("Could not persist the exact QEMU batch member transition")

    def begin(
        self, owner: BatchOwner, operation: BatchOperation, *, native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> BatchIntent:
        """Persist the permitted transition before any call affecting the guest."""
        if type(owner) is not BatchOwner or type(operation) is not BatchOperation:
            raise ValueError("QEMU batch mutation requires a typed owner and operation")
        if native_namespace is not None and (
            operation is not BatchOperation.RESUME or type(native_namespace) is not NetworkNamespaceIdentity
        ):
            raise ValueError("Only native resume accepts a pinned network namespace")
        with self._database(write=True) as db:
            state, states = self._owner_state(db, owner)
            if operation is BatchOperation.RESUME and self._paused_marker(db, owner.run_id) is not None:
                raise RecoveryRequired("Paused-only QEMU batch forbids resume")
            if state.pending is not None or state.phase not in _ELIGIBLE[operation]:
                raise RecoveryRequired("QEMU batch member has an unsettled mutation or ineligible phase")
            # A known sibling may be stopped even when another operation is uncertain.
            if operation is not BatchOperation.STOP:
                phases = (
                    (BatchPhase.RESERVED, BatchPhase.PAUSED) if operation is BatchOperation.START_PAUSED
                    else (BatchPhase.PAUSED, BatchPhase.RUNNING)
                )
                if any(member.pending is not None or member.phase not in phases for member in states):
                    raise RecoveryRequired("QEMU batch launch requires every member settled in its eligible phase")
            if operation is BatchOperation.RESUME:
                self._require_native_roster(db, states, expected=native_namespace)
            intent = BatchIntent(state.owner, operation, state.generation)
            self._store_state(db, replace(state, pending=intent))
            return intent

    def require_native_admission(
        self, run_id: str, launches: tuple[tuple[BatchOwner, BatchGeneration], ...], *, native_namespace: NetworkNamespaceIdentity,
    ) -> None:
        """Match every paused port to the guarded reservation before opening its broker."""
        if type(native_namespace) is not NetworkNamespaceIdentity:
            raise ValueError("Native admission requires a pinned network namespace")
        _require_format(run_id, _HEX_ID, "run ID")
        with self._database() as db:
            finished, states = self._states(db, run_id)
            if (
                finished or self._active_run(db) != run_id or len(launches) != len(states)
                or any(state.phase is not BatchPhase.PAUSED or state.pending is not None for state in states)
                or set(launches) != {(state.owner, state.generation) for state in states}
            ):
                raise RecoveryRequired("Native admission requires the exact settled paused roster")
            self._require_native_roster(db, states, expected=native_namespace)

    def _require_native_roster(
        self, db: sqlite3.Connection, states: tuple[BatchMemberState, ...], *, expected: NetworkNamespaceIdentity | None = None,
        receipt: Literal["exact", "legacy"] | None = None,
    ) -> None:
        """Recheck positive claims without making cleanup depend on a successful launch."""
        if self._verify_native_guards(db, states, expected=expected, receipt=receipt):
            self._verified_generations(states, "Native QEMU admission")

    def _verify_native_guards(
        self, db: sqlite3.Connection, states: tuple[BatchMemberState, ...], *, expected: NetworkNamespaceIdentity | None = None,
        receipt: Literal["exact", "legacy"] | None = None,
    ) -> bool:
        owner = states[0].owner
        network = self._native_namespace(db, owner.run_id, owner.boot_id)
        # Historical plan-only and manifest-pinned receipts may predate namespace reservations.
        if expected is not None and type(expected) is not NetworkNamespaceIdentity:
            raise ValueError("Native verification requires an exact network namespace identity")
        if network != expected and not (receipt == "legacy" and network is None):
            raise RecoveryRequired("Native verification requires the original reserved network namespace")
        marked = self._native_reservation(db, owner.run_id)
        # Guarded dispatch also exists in journals that predate native reservation markers.
        guards = tuple(self._native_guard_dispatch(db, state) for state in states)
        if not marked and not any(guards):
            return False
        if receipt == "exact" and network is None:
            raise RecoveryRequired("Native verification requires the original reserved network namespace")
        identities = [guard.identity for guard in guards if guard is not None and guard.identity is not None]
        if len(identities) != len(states):
            raise RecoveryRequired("Native QEMU requires every original native guard receipt")
        if not common_native_scope(identities, network):
            raise RecoveryRequired("Native QEMU requires common PID and time namespaces distinct from the network namespace")
        return True

    def claim_start_dispatch(
        self, intent: BatchIntent, *, native_guard_required: bool = False,
        native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> None:
        """Consume the launch's durable dispatch claim before a provider effect.

        The marked native launch mode requires the guard protocol. Older
        reservations can still use the guarded dispatch and receipt path.
        """
        if type(intent) is not BatchIntent:
            raise ValueError("QEMU batch START dispatch requires a typed intent")
        if type(native_guard_required) is not bool:
            raise ValueError("QEMU batch START dispatch requires an explicit guard protocol selection")
        if native_namespace is not None and (
            type(native_namespace) is not NetworkNamespaceIdentity or not native_guard_required
        ):
            raise ValueError("A native QEMU network namespace requires guarded dispatch")
        if intent.operation is not BatchOperation.START_PAUSED:
            raise RecoveryRequired("QEMU batch START dispatch requires an exact pending start")
        with self._database(write=True) as db:
            state, _ = self._owner_state(db, intent.owner)
            if state.pending != intent:
                raise RecoveryRequired("QEMU batch START dispatch differs from the durable pending intent")
            if self._native_reservation(db, state.owner.run_id) and not native_guard_required:
                raise RecoveryRequired("The native QEMU launch reservation requires a guarded dispatch")
            if native_guard_required:
                self._require_native_namespace(db, state.owner.run_id, state.owner.boot_id, native_namespace)
            if db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name = 'batch_start_dispatch' AND type = 'table' LIMIT 1",
            ).fetchone() is None:
                raise RecoveryRequired("QEMU batch launch has no durable START dispatch claim")
            updated = db.execute(
                "UPDATE batch_start_dispatch SET claimed = 1 WHERE run_id = ? AND launch_id = ? AND claimed = 0",
                (state.owner.run_id, state.owner.launch_id),
            )
            if updated.rowcount != 1:
                raise RecoveryRequired("QEMU batch launch START dispatch claim is absent or already consumed")
            if native_guard_required:
                db.execute(_NATIVE_GUARD_SCHEMA)
                db.execute(
                    "INSERT INTO batch_native_guard_dispatch (launch_id, run_id, protocol) VALUES (?, ?, 1)",
                    (state.owner.launch_id, state.owner.run_id),
                )

    def retire_undispatched_native_start(self, intent: BatchIntent) -> bool:
        """Retire a native START and fence its unused dispatch in one transaction."""
        if type(intent) is not BatchIntent or intent.operation is not BatchOperation.START_PAUSED:
            raise ValueError("Undispatched QEMU retirement requires an exact pending START intent")
        with self._database(write=True) as db:
            state, _ = self._owner_state(db, intent.owner)
            if state.pending != intent:
                raise RecoveryRequired("Undispatched retirement differs from the durable pending QEMU START")
            if not self._native_reservation(db, state.owner.run_id):
                return False
            claim = db.execute(
                "SELECT run_id, claimed FROM batch_start_dispatch WHERE launch_id = ?", (state.owner.launch_id,),
            ).fetchone()
            if claim is None or claim["run_id"] != state.owner.run_id or type(claim["claimed"]) is not int or claim["claimed"] != 0:
                return False
            if self._native_guard_dispatch(db, state) is not None:
                raise RecoveryRequired("The unused native QEMU dispatch already has a guard marker")
            self._store_state(db, replace(state, phase=BatchPhase.RETIRED, pending=None))
            return True

    @staticmethod
    def _native_guard_dispatch(db: sqlite3.Connection, state: BatchMemberState) -> NativeGuardDispatch | None:
        if db.execute(
            "SELECT 1 FROM sqlite_schema WHERE name = 'batch_native_guard_dispatch' AND type = 'table' LIMIT 1",
        ).fetchone() is None:
            return None
        rows = db.execute(
            "SELECT guard.protocol, guard.run_id, claim.run_id AS claim_run, claim.claimed, "
            "CASE WHEN length(CAST(guard.identity AS BLOB)) > 1024 THEN X'' ELSE guard.identity END AS identity, "
            "CASE WHEN length(CAST(guard.argv_sha256 AS BLOB)) > 64 THEN '' ELSE guard.argv_sha256 END AS argv_sha256 "
            "FROM batch_native_guard_dispatch AS guard LEFT JOIN batch_start_dispatch AS claim USING (launch_id) "
            "WHERE guard.launch_id = ? LIMIT 2",
            (state.owner.launch_id,),
        ).fetchall()
        if not rows:
            return None
        if len(rows) != 1:
            raise RecoveryRequired("QEMU batch journal has competing native guard receipts")
        row = rows[0]
        raw, digest = row["identity"], row["argv_sha256"]
        if (row["protocol"], row["run_id"], row["claim_run"], row["claimed"]) != (
            1, state.owner.run_id, state.owner.run_id, 1,
        ):
            raise RecoveryRequired("QEMU native guard marker does not match the exact dispatch claim")
        if raw is None and digest is None and state.generation is None:
            return NativeGuardDispatch(None, None)
        try:
            _require_format(digest, _SHA256, "native guard argv digest")
            if type(raw) is not bytes or len(raw) > 1024:
                raise ValueError("Invalid native guard identity bytes")
            identity = QemuGuardIdentity(**json.loads(raw))
            if identity.boot_id != state.owner.boot_id or _guard_identity_bytes(identity) != raw:
                raise ValueError("Noncanonical or mismatched guard identity")
            if state.generation is not None and state.generation != BatchGeneration(identity.pid, identity.start_ticks, digest):
                raise ValueError("Native guard identity does not match the acknowledged generation")
        except (TypeError, ValueError) as exc:
            raise RecoveryRequired("QEMU batch journal has an invalid native guard receipt") from exc
        return NativeGuardDispatch(identity, digest)

    def native_guard_dispatch(self, owner: BatchOwner) -> NativeGuardDispatch | None:
        """Read the guard marker and any receipt for the exact active owner."""
        if type(owner) is not BatchOwner:
            raise ValueError("QEMU native guard inspection requires a typed owner")
        with self._database() as db:
            state, _ = self._owner_state(db, owner)
            return self._native_guard_dispatch(db, state)

    def retired_native_guard_dispatches(self, run_id: str) -> tuple[NativeGuardDispatch | None, ...]:
        """Read the original guard receipts in the roster order of a finished run."""
        snapshot = self.native_run_snapshot(run_id)
        if not snapshot.run.finished:
            raise RecoveryRequired("Retired QEMU guard receipts require a finished run")
        return snapshot.dispatches

    def record_native_guard(self, intent: BatchIntent, *, identity: QemuGuardIdentity, argv_sha256: str) -> None:
        """Commit the exact guard receipt before releasing its private exec pipe."""
        if type(intent) is not BatchIntent or type(identity) is not QemuGuardIdentity:
            raise ValueError("QEMU native guard recording requires a typed intent and identity")
        _require_format(argv_sha256, _SHA256, "native guard argv digest")
        with self._database(write=True) as db:
            state, _ = self._owner_state(db, intent.owner)
            if (
                intent.operation is not BatchOperation.START_PAUSED or state.pending != intent
                or identity.boot_id != state.owner.boot_id
            ):
                raise RecoveryRequired("QEMU native guard receipt requires the exact pending start and host boot")
            if self._native_guard_dispatch(db, state) != NativeGuardDispatch(None, None):
                raise RecoveryRequired("QEMU native guard dispatch is absent or already has a receipt")
            updated = db.execute(
                "UPDATE batch_native_guard_dispatch SET identity = ?, argv_sha256 = ? "
                "WHERE run_id = ? AND launch_id = ? AND identity IS NULL AND argv_sha256 IS NULL",
                (_guard_identity_bytes(identity), argv_sha256, state.owner.run_id, state.owner.launch_id),
            )
            if updated.rowcount != 1:
                raise RecoveryRequired("Could not persist the exact QEMU native guard receipt")

    def acknowledge(self, intent: BatchIntent, *, generation: BatchGeneration | None = None) -> None:
        """Commit exactly one current provider acknowledgement and any new generation."""
        if type(intent) is not BatchIntent:
            raise ValueError("QEMU batch acknowledgement requires a typed intent")
        if intent.operation is BatchOperation.START_PAUSED:
            if type(generation) is not BatchGeneration:
                raise ValueError("QEMU batch start acknowledgement requires a verified process generation")
        elif generation is not None:
            raise ValueError("Only a QEMU batch start acknowledgement can pin a new generation")
        with self._database(write=True) as db:
            state, states = self._owner_state(db, intent.owner)
            if state.pending != intent:
                raise RecoveryRequired("QEMU batch acknowledgement differs from the durable pending intent")
            if generation is not None:
                guard = self._native_guard_dispatch(db, state)
                if (guard is not None or self._native_reservation(db, state.owner.run_id)) and (
                    guard is None or guard.identity is None or guard.argv_sha256 is None
                    or generation != BatchGeneration(guard.identity.pid, guard.identity.start_ticks, guard.argv_sha256)
                ):
                    raise RecoveryRequired("QEMU batch start acknowledgement differs from its durable native guard receipt")
            if generation is not None and any(
                member.generation is not None and member.generation.pid == generation.pid
                and member.phase is not BatchPhase.RETIRED for member in states
            ):
                raise RecoveryRequired("QEMU batch member reused another live process PID")
            self._store_state(db, replace(
                state, phase=_NEXT_PHASE[intent.operation], pending=None,
                generation=state.generation if generation is None else generation,
            ))

    def mark_retired(self, observed: BatchMemberState) -> None:
        """Settle an exact record after the provider verifies terminal ownership and fencing.

        Simple process absence cannot establish that an in-flight provider
        effect has ended. The caller must positively establish the original
        owner's terminal state and exclude a later effect before calling this.
        """
        if (
            type(observed) is not BatchMemberState or type(observed.owner) is not BatchOwner
            or type(observed.phase) is not BatchPhase
            or (observed.generation is not None and type(observed.generation) is not BatchGeneration)
            or (observed.pending is not None and type(observed.pending) is not BatchIntent)
        ):
            raise ValueError("QEMU batch settlement requires a typed observed member state")
        with self._database(write=True) as db:
            state, _ = self._owner_state(db, observed.owner)
            if state != observed:
                raise RecoveryRequired("QEMU batch settlement differs from the durable member state")
            if state.phase is not BatchPhase.RETIRED:
                self._store_state(db, replace(state, phase=BatchPhase.RETIRED, pending=None))

    def _verify_paused_report(
        self, run_id: str, payload: bytes, digest: str, *, enrollment_sha256: str | None,
    ) -> dict[str, object]:
        try:
            report = decode_paused_report(payload, digest)
        except PausedReportError as exc:
            raise RecoveryRequired("The QEMU paused qualification report is invalid") from exc
        fields = {"version", "scope", "run_id", "deployment_sha256", "instances"}
        version = 1
        if enrollment_sha256 is not None:
            fields.add("enrollment_sha256")
            version = 2
        if (
            report.keys() != fields or type(report["version"]) is not int or report["version"] != version
            or report.get("enrollment_sha256") != enrollment_sha256
            or report["scope"] != NATIVE_PAUSED_REPORT_SCOPE or report["run_id"] != run_id
            or report["deployment_sha256"] != self._deployment_sha256
        ):
            raise RecoveryRequired("The QEMU paused qualification report differs from the original run or deployment enrollment")
        roster: dict[str, list[str]] = {}
        for member in self._members:
            roster.setdefault(member.instance_id, []).append(member.machine_id)
        instances = report["instances"]
        if type(instances) is not list or len(instances) != len(roster):
            raise RecoveryRequired("The QEMU paused qualification report differs from the original roster")
        for instance, (instance_id, machines) in zip(instances, roster.items(), strict=True):
            if (
                type(instance) is not dict or instance.keys() != {"instance_id", "environment_sha256", "machine_ids"}
                or instance["instance_id"] != instance_id or instance["machine_ids"] != machines
                or type(instance["environment_sha256"]) is not str or _SHA256.fullmatch(instance["environment_sha256"]) is None
            ):
                raise RecoveryRequired("The QEMU paused qualification report differs from the original roster")
        return report

    @staticmethod
    def _stored_paused_report(db: sqlite3.Connection, run_id: str) -> tuple[bytes, str]:
        row = db.execute(
            "SELECT CASE WHEN typeof(report_json) = 'blob' AND length(report_json) BETWEEN 1 AND ? THEN report_json END, "
            "CASE WHEN typeof(report_sha256) = 'text' AND length(CAST(report_sha256 AS BLOB)) = 64 THEN report_sha256 END "
            f"FROM {_PAUSED_TABLE} WHERE run_id = ?", (MAX_PAUSED_REPORT_BYTES, run_id),
        ).fetchone()
        if row is None or type(row[0]) is not bytes or type(row[1]) is not str:
            raise RecoveryRequired("The stored QEMU paused qualification report is invalid")
        return row[0], row[1]

    def paused_report(
        self, run_id: str, *, native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> tuple[dict[str, object], str] | None:
        """Verify a retained report from a finished paused-only run, if present."""
        _require_format(run_id, _HEX_ID, "run ID")
        with self._database() as db:
            finished, states = self._states(db, run_id)
            if not finished:
                raise RecoveryRequired("The QEMU paused qualification report requires the original finished run")
            marker = self._paused_marker(db, run_id)
            enrollment_sha256 = self._paused_enrollment(db, run_id)
            if enrollment_sha256 is not None and marker is None:
                raise RecoveryRequired("A QEMU paused enrollment lacks its original paused-only reservation")
            if marker is None or not marker["has_report"]:
                return None
            self._require_native_roster(
                db, states, expected=native_namespace, receipt="legacy" if enrollment_sha256 is None else "exact",
            )
            payload, digest = self._stored_paused_report(db, run_id)
            report = self._verify_paused_report(run_id, payload, digest, enrollment_sha256=enrollment_sha256)
            return report, digest

    @staticmethod
    def _packet_publication_schema(db: sqlite3.Connection, table: str, kind: _PacketKind, *, protocol: int = 1) -> bool:
        entries = db.execute(
            "SELECT type, name, sql FROM sqlite_schema WHERE name = ? COLLATE NOCASE OR tbl_name = ? COLLATE NOCASE LIMIT 3",
            (table, table),
        ).fetchall()
        if not entries:
            return False
        if {tuple(entry) for entry in entries} != {
            ("table", table, _PACKET_PUBLICATION_SQL.format(table=table, protocol=protocol)),
            ("index", f"sqlite_autoindex_{table}_1", None),
        }:
            raise RecoveryRequired(f"The {kind} packet publication journal schema differs from enrollment")
        return True

    def _require_packet_publication_run(
        self, db: sqlite3.Connection, run_id: str, kind: _PacketKind, *,
        native_namespace: NetworkNamespaceIdentity | None, legacy: bool = False,
    ) -> tuple[BatchMemberState, ...]:
        if self._active_run(db) is not None:
            raise RecoveryRequired(f"{kind} packet publication requires an idle QEMU batch journal")
        finished, states = self._states(db, run_id)
        if (
            not finished or any(state.phase is not BatchPhase.RETIRED or state.pending is not None for state in states)
            or self._paused_marker(db, run_id) is not None
        ):
            raise RecoveryRequired(f"{kind} packet publication requires the original finished run without a paused-only reservation")
        if kind == "UDP probe" and len(states) != 2:
            raise RecoveryRequired("UDP probe packet publication requires exactly two retired guests")
        self._verify_native_guards(db, states, expected=native_namespace, receipt="legacy" if legacy else "exact")
        return states

    @staticmethod
    def _verified_generations(
        states: tuple[BatchMemberState, ...], purpose: str,
    ) -> tuple[tuple[BatchOwner, BatchGeneration], ...]:
        generations = []
        pids = set()
        for state in states:
            if state.generation is None or state.generation.pid in pids:
                raise RecoveryRequired(f"{purpose} requires distinct original guest generations")
            pids.add(state.generation.pid)
            generations.append((state.owner, state.generation))
        if not distinct_native_arguments(generation for _, generation in generations):
            raise RecoveryRequired(f"{purpose} requires distinct guest argument digests")
        if not native_starts_in_order((owner.member, generation) for owner, generation in generations):
            raise RecoveryRequired(f"{purpose} has start ticks inconsistent with launch order")
        return tuple(generations)

    @staticmethod
    def _packet_publication_generation_digest(
        generations: tuple[tuple[BatchOwner, BatchGeneration], ...], enrollment_sha256: str | None, *, kind: _PacketKind,
    ) -> str:
        roster = [(asdict(owner), asdict(generation)) for owner, generation in generations]
        value = roster if enrollment_sha256 is None else {"enrollment_sha256": enrollment_sha256, "generations": roster}
        digest = sha256()
        if kind == "DNS" and enrollment_sha256 is not None:
            digest.update(b"dns-packet-publication-v2\x00")
        elif kind == "UDP batch":
            digest.update(b"udp-batch-packet-publication-v1\x00")
        elif kind == "UDP probe":
            digest.update(b"udp-probe-packet-publication-v1\x00")
        digest.update(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii"))
        return digest.hexdigest()

    @staticmethod
    def _stored_packet_publication(
        db: sqlite3.Connection, run_id: str, table: str, kind: _PacketKind, *, protocol: int = 1,
    ) -> tuple[str, int, int, str] | None:
        row = db.execute(
            "SELECT protocol, "
            "CASE WHEN length(CAST(manifest_sha256 AS BLOB)) = 64 THEN manifest_sha256 END, "
            "CASE WHEN length(CAST(directory_device AS BLOB)) BETWEEN 1 AND 20 THEN directory_device END, "
            "CASE WHEN length(CAST(directory_inode AS BLOB)) BETWEEN 1 AND 20 THEN directory_inode END, "
            "CASE WHEN length(CAST(generations_sha256 AS BLOB)) = 64 THEN generations_sha256 END "
            f"FROM {table} WHERE run_id = ?", (run_id,),
        ).fetchone()
        if row is None:
            return None
        stored_protocol, manifest, device, inode, generations = row
        if (
            type(stored_protocol) is not int or stored_protocol != protocol
            or any(type(digest) is not str or _SHA256.fullmatch(digest) is None for digest in (manifest, generations))
            or any(type(value) is not str or _DECIMAL_U64.fullmatch(value) is None for value in (device, inode))
        ):
            raise RecoveryRequired(f"The stored {kind} packet publication receipt is invalid")
        device, inode = int(device), int(inode)
        if not 0 <= device <= _MAX_U64 or not 0 < inode <= _MAX_U64:
            raise RecoveryRequired(f"The stored {kind} packet publication directory identity is invalid")
        return manifest, device, inode, generations

    @classmethod
    def _has_dns_packet_publication(cls, db: sqlite3.Connection, run_id: str, table: str, *, protocol: int) -> bool:
        return cls._packet_publication_schema(db, table, "DNS", protocol=protocol) and db.execute(
            f"SELECT 1 FROM {table} WHERE run_id = ? LIMIT 1", (run_id,),
        ).fetchone() is not None

    def record_dns_packet_publication(
        self, run_id: str, *, manifest_sha256: str, directory_device: int, directory_inode: int,
        generations: tuple[tuple[BatchOwner, BatchGeneration], ...], enrollment_sha256: str,
        native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> None:
        """Bind one exact DNS packet to the retired guests and reviewed enrollment under the held lease."""
        _require_format(enrollment_sha256, _SHA256, "DNS enrollment digest")
        self._record_packet_publication(
            run_id, kind="DNS", manifest_sha256=manifest_sha256, directory_device=directory_device,
            directory_inode=directory_inode, generations=generations, enrollment_sha256=enrollment_sha256,
            native_namespace=native_namespace,
        )

    def record_isolation_packet_publication(
        self, run_id: str, *, manifest_sha256: str, directory_device: int, directory_inode: int,
        generations: tuple[tuple[BatchOwner, BatchGeneration], ...], enrollment_sha256: str,
        native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> None:
        """Bind the exact isolation packet, retired roster and reviewed enrollment under the held lease."""
        _require_format(enrollment_sha256, _SHA256, "isolation enrollment digest")
        self._record_packet_publication(
            run_id, kind="isolation", manifest_sha256=manifest_sha256, directory_device=directory_device,
            directory_inode=directory_inode, generations=generations, enrollment_sha256=enrollment_sha256,
            native_namespace=native_namespace,
        )

    def record_udp_batch_packet_publication(
        self, run_id: str, *, manifest_sha256: str, directory_device: int, directory_inode: int,
        generations: tuple[tuple[BatchOwner, BatchGeneration], ...], enrollment_sha256: str,
        native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> None:
        """Bind the exact UDP batch packet, retired roster and reviewed enrollment under the held lease."""
        _require_format(enrollment_sha256, _SHA256, "UDP batch enrollment digest")
        self._record_packet_publication(
            run_id, kind="UDP batch", manifest_sha256=manifest_sha256, directory_device=directory_device,
            directory_inode=directory_inode, generations=generations, enrollment_sha256=enrollment_sha256,
            native_namespace=native_namespace,
        )

    def record_udp_probe_packet_publication(
        self, run_id: str, *, manifest_sha256: str, directory_device: int, directory_inode: int,
        generations: tuple[tuple[BatchOwner, BatchGeneration], ...], enrollment_sha256: str,
        native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> None:
        """Bind the exact single UDP probe packet, retired pair and reviewed enrollment under the held lease."""
        _require_format(enrollment_sha256, _SHA256, "UDP probe enrollment digest")
        self._record_packet_publication(
            run_id, kind="UDP probe", manifest_sha256=manifest_sha256, directory_device=directory_device,
            directory_inode=directory_inode, generations=generations, enrollment_sha256=enrollment_sha256,
            native_namespace=native_namespace,
        )

    def _record_packet_publication(
        self, run_id: str, *, kind: _PacketKind, manifest_sha256: str, directory_device: int, directory_inode: int,
        generations: tuple[tuple[BatchOwner, BatchGeneration], ...], enrollment_sha256: str,
        native_namespace: NetworkNamespaceIdentity | None,
    ) -> None:
        _require_format(run_id, _HEX_ID, "run ID")
        _require_format(manifest_sha256, _SHA256, f"{kind} packet manifest SHA-256")
        if (
            type(directory_device) is not int or not 0 <= directory_device <= _MAX_U64
            or type(directory_inode) is not int or not 0 < directory_inode <= _MAX_U64
        ):
            raise ValueError(f"{kind} packet publication requires a bounded directory identity")
        if (
            type(generations) is not tuple or len(generations) != len(self._members)
            or any(type(entry) is not tuple or len(entry) != 2
                   or type(entry[0]) is not BatchOwner or type(entry[1]) is not BatchGeneration for entry in generations)
        ):
            raise ValueError(f"{kind} packet publication requires the exact typed guest generation roster")
        table = _PACKET_PUBLICATION_TABLES[kind]
        protocol = 2 if kind == "DNS" else 1
        with self._database(write=True) as db:
            states = self._require_packet_publication_run(db, run_id, kind, native_namespace=native_namespace)
            expected = self._verified_generations(states, f"{kind} packet publication")
            if set(generations) != set(expected):
                raise RecoveryRequired(f"The {kind} packet guest generations differ from the original finished run")
            if kind == "DNS" and self._has_dns_packet_publication(db, run_id, _LEGACY_DNS_PACKET_PUBLICATIONS, protocol=1):
                raise RecoveryRequired("A legacy DNS packet publication is already bound to this run")
            roster_digest = self._packet_publication_generation_digest(expected, enrollment_sha256, kind=kind)
            if not self._packet_publication_schema(db, table, kind, protocol=protocol):
                db.execute(_PACKET_PUBLICATION_SQL.format(table=table, protocol=protocol))
            stored = self._stored_packet_publication(db, run_id, table, kind, protocol=protocol)
            if stored is not None:
                if stored != (manifest_sha256, directory_device, directory_inode, roster_digest):
                    raise RecoveryRequired(f"A different {kind} packet publication is already bound to this run")
                return
            db.execute(
                f"INSERT INTO {table} (run_id, protocol, manifest_sha256, directory_device, directory_inode, "
                "generations_sha256) VALUES (?, ?, ?, ?, ?, ?)",
                (run_id, protocol, manifest_sha256, str(directory_device), str(directory_inode), roster_digest),
            )

    def dns_packet_publication(
        self, run_id: str, *, enrollment_sha256: str, legacy_manifest_sha256: str | None = None,
        native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> DnsPacketPublicationReceipt | None:
        """Verify the exact enrollment, or a legacy receipt using its explicit manifest pin."""
        _require_format(run_id, _HEX_ID, "run ID")
        _require_format(enrollment_sha256, _SHA256, "DNS enrollment digest")
        if legacy_manifest_sha256 is not None:
            _require_format(legacy_manifest_sha256, _SHA256, "legacy DNS packet manifest SHA-256")
        bound_table, legacy_table = _PACKET_PUBLICATION_TABLES["DNS"], _LEGACY_DNS_PACKET_PUBLICATIONS
        with self._database() as db:
            bound = self._has_dns_packet_publication(db, run_id, bound_table, protocol=2)
            legacy = self._has_dns_packet_publication(db, run_id, legacy_table, protocol=1)
            if bound and legacy:
                raise RecoveryRequired("The run has conflicting DNS packet publication receipts")
            states = self._require_packet_publication_run(
                db, run_id, "DNS", native_namespace=native_namespace, legacy=legacy,
            )
            if not bound and not legacy:
                return None
            if legacy:
                if legacy_manifest_sha256 is None:
                    raise RecoveryRequired("The legacy DNS packet publication requires its explicit original manifest SHA-256 pin")
                stored = self._stored_packet_publication(db, run_id, legacy_table, "DNS", protocol=1)
                verification: Literal["exact-enrollment", "legacy-generations-only"] = "legacy-generations-only"
                digest_enrollment = None
            else:
                if legacy_manifest_sha256 is not None:
                    raise RecoveryRequired("A legacy manifest pin cannot select an enrollment-bound DNS packet publication")
                stored = self._stored_packet_publication(db, run_id, bound_table, "DNS", protocol=2)
                verification = "exact-enrollment"
                digest_enrollment = enrollment_sha256
            if stored is None:
                raise RecoveryRequired("The DNS packet publication receipt disappeared during readback")
            manifest, device, inode, roster_digest = stored
            expected = self._verified_generations(states, "DNS packet publication")
            if roster_digest != self._packet_publication_generation_digest(expected, digest_enrollment, kind="DNS"):
                identity = "original guest generations" if legacy else "original guest generations or enrollment"
                raise RecoveryRequired(f"The stored DNS packet publication differs from its {identity}")
            if legacy and manifest != legacy_manifest_sha256:
                raise RecoveryRequired("The legacy DNS packet manifest differs from its explicit SHA-256 pin")
            return DnsPacketPublicationReceipt(manifest, device, inode, verification)

    def isolation_packet_publication(
        self, run_id: str, *, enrollment_sha256: str, native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> tuple[str, int, int] | None:
        """Read a retained isolation binding for the exact reviewed enrollment without changing state."""
        _require_format(enrollment_sha256, _SHA256, "isolation enrollment digest")
        return self._packet_publication(
            run_id, kind="isolation", enrollment_sha256=enrollment_sha256, native_namespace=native_namespace,
        )

    def udp_batch_packet_publication(
        self, run_id: str, *, enrollment_sha256: str, native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> tuple[str, int, int] | None:
        """Read a retained UDP batch binding for the exact reviewed enrollment without changing state."""
        _require_format(enrollment_sha256, _SHA256, "UDP batch enrollment digest")
        return self._packet_publication(
            run_id, kind="UDP batch", enrollment_sha256=enrollment_sha256, native_namespace=native_namespace,
        )

    def udp_probe_packet_publication(
        self, run_id: str, *, enrollment_sha256: str, native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> tuple[str, int, int] | None:
        """Read a retained single UDP probe binding for the exact reviewed enrollment without changing state."""
        _require_format(enrollment_sha256, _SHA256, "UDP probe enrollment digest")
        return self._packet_publication(
            run_id, kind="UDP probe", enrollment_sha256=enrollment_sha256, native_namespace=native_namespace,
        )

    def _packet_publication(
        self, run_id: str, *, kind: _PacketKind, enrollment_sha256: str, native_namespace: NetworkNamespaceIdentity | None,
    ) -> tuple[str, int, int] | None:
        _require_format(run_id, _HEX_ID, "run ID")
        table = _PACKET_PUBLICATION_TABLES[kind]
        with self._database() as db:
            states = self._require_packet_publication_run(db, run_id, kind, native_namespace=native_namespace)
            if not self._packet_publication_schema(db, table, kind):
                return None
            stored = self._stored_packet_publication(db, run_id, table, kind)
            if stored is None:
                return None
            manifest, device, inode, roster_digest = stored
            expected = self._verified_generations(states, f"{kind} packet publication")
            if roster_digest != self._packet_publication_generation_digest(expected, enrollment_sha256, kind=kind):
                raise RecoveryRequired(f"The stored {kind} packet publication differs from its original guest generations or enrollment")
            return manifest, device, inode

    def require_finished_run(self, run_id: str, *, native_namespace: NetworkNamespaceIdentity | None = None) -> None:
        """Verify a repeated cleanup without writing the journal or reissuing a stop."""
        _require_format(run_id, _HEX_ID, "run ID")
        if native_namespace is not None and type(native_namespace) is not NetworkNamespaceIdentity:
            raise ValueError("Native QEMU cleanup requires an exact network namespace identity")
        with self._database() as db:
            finished, states = self._states(db, run_id)
            if not finished or self._active_run(db) is not None or any(state.pending is not None for state in states):
                raise RecoveryRequired("QEMU Ethernet cleanup requires the original finished run and idle journal")
            self._require_native_namespace(
                db, run_id, states[0].owner.boot_id, native_namespace, allow_unscoped_cleanup=True,
            )

    def finish(
        self, run_id: str, *, paused_report: tuple[bytes, str] | None = None,
        native_namespace: NetworkNamespaceIdentity | None = None,
    ) -> None:
        """Release the active run and any paused report after exact roster retirement."""
        _require_format(run_id, _HEX_ID, "run ID")
        if paused_report is not None and (type(paused_report) is not tuple or len(paused_report) != 2):
            raise ValueError("QEMU paused qualification requires exact report bytes and their digest")
        if native_namespace is not None and type(native_namespace) is not NetworkNamespaceIdentity:
            raise ValueError("Native QEMU finish requires an exact network namespace identity")
        with self._database(write=True) as db:
            finished, states = self._states(db, run_id)
            if any(state.phase is not BatchPhase.RETIRED or state.pending is not None for state in states):
                raise RecoveryRequired("QEMU batch cannot finish until every member is retired and settled")
            # Old journals can retire without a network record. This exception never authorizes a start or report.
            self._require_native_namespace(
                db, run_id, states[0].owner.boot_id, native_namespace, allow_unscoped_cleanup=paused_report is None,
            )
            if paused_report is not None:
                marker = self._paused_marker(db, run_id)
                if marker is None or any(state.generation is None for state in states):
                    raise RecoveryRequired("A QEMU paused qualification report requires every original paused generation")
                enrollment_sha256 = self._paused_enrollment(db, run_id)
                self._require_native_roster(db, states, expected=native_namespace)
                self._verify_paused_report(run_id, *paused_report, enrollment_sha256=enrollment_sha256)
                if finished:
                    if not marker["has_report"] or self._stored_paused_report(db, run_id) != paused_report:
                        raise RecoveryRequired("A finished QEMU run cannot acquire a different paused qualification report")
                    return
                updated = db.execute(
                    f"UPDATE {_PAUSED_TABLE} SET report_json = ?, report_sha256 = ? WHERE run_id = ? AND report_json IS NULL",
                    (*paused_report, run_id),
                )
                if updated.rowcount != 1:
                    raise RecoveryRequired("Could not persist the exact QEMU paused qualification report")
            if not finished:
                updated = db.execute("UPDATE batch_runs SET finished = 1 WHERE run_id = ? AND finished = 0", (run_id,))
                if updated.rowcount != 1:
                    raise RecoveryRequired("Could not finish the exact QEMU batch run")
