# SPDX-License-Identifier: GPL-3.0-or-later
"""Durable startup gates for two role journals under one controller lease.

The caller holds the same exclusive lease across role journal writes, these
checks, observations and provider calls. These checks never acknowledge a
pending provider call or replace fresh host observations. Keep the three
journals under the enrolled private state root.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from pathlib import Path

from .config import decode_json_object
from .connected_link_observation import ConnectedLinkPreCaptureFacts
from .console_capture import ActiveConsolePrefix, LogIdentity
from .controller import RecoveryRequired, _require_memory_temp_store
from .evidence_manifest import _utc, canonical_json
from .network_smoke_direct_logs import NetworkSmokeDirectProvider
from .network_smoke_paired_observation import PairedNetworkSmokeEnrollment, PausedPairedNetworkSmokeFacts
from .paired_launch_record import PairedLaunchRecord
from .simulator_boot import SimulatorBootEnrollment
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_link import LinkRole
from .simulator_paired_console import PairedSimulatorConsoleReadiness, SimulatorPairedConsoleError, find_paired_simulator_readiness
from .simulator_paired_observation import PairedSimulatorEnrollment, PairedSimulatorStartupPoll, PausedPairedSimulatorFacts
from .simulator_peer_enrollment import SimulatorPeerEnrollment
from .smoke_journal import (
    Mutation, ProcessGeneration, SmokeJournal, SmokeRunIdentity, _digest, _host_boot_id, _read_retained_run_identity, _run,
)

_MAX_LAUNCH_RECORD = 1024
_MUTATION_KEY_BUDGET = 64 * 1024 * 1024
_ANALYSIS_PAUSED = (Mutation.RESTORE, Mutation.DEFINE_NETWORK_SMOKE, Mutation.START_PAUSED)
_SIMULATOR_PAUSED = (Mutation.RESTORE, Mutation.DEFINE_SIMULATOR_PROBE, Mutation.START_PAUSED)
_SIMULATOR_RUNNING = (*_SIMULATOR_PAUSED, Mutation.RESUME)
_PAUSED_CLEANUP_PREFIXES = ((), (Mutation.STOP,), (Mutation.DEFINE_BLANK,), (Mutation.STOP, Mutation.DEFINE_BLANK))

# Recovery of an older deployment must not allocate pages for a new launch.
_LAUNCH_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS paired_launch_qualification (
    run_id TEXT PRIMARY KEY REFERENCES paired_before_start(run_id),
    record BLOB NOT NULL CHECK (typeof(record) = 'blob' AND length(record) BETWEEN 1 AND {_MAX_LAUNCH_RECORD})
);
"""

_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS paired_deployment (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    deployment_sha256 TEXT NOT NULL,
    analysis_sha256 TEXT NOT NULL,
    simulator_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS paired_before_start (
    run_id TEXT PRIMARY KEY,
    deployment_sha256 TEXT NOT NULL,
    host_boot_id TEXT NOT NULL,
    world_sha256 TEXT NOT NULL,
    provider_sha256 TEXT NOT NULL,
    link_sha256 TEXT NOT NULL,
    host_policy_sha256 TEXT NOT NULL,
    link_policy_sha256 TEXT NOT NULL,
    simulator_boot_sha256 TEXT NOT NULL,
    simulator_peer_sha256 TEXT NOT NULL,
    observation_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS paired_simulator_ready (
    run_id TEXT PRIMARY KEY REFERENCES paired_before_start(run_id),
    before_start_sha256 TEXT NOT NULL,
    analysis_identity_sha256 TEXT NOT NULL,
    simulator_identity_sha256 TEXT NOT NULL,
    prefix BLOB NOT NULL CHECK (typeof(prefix) = 'blob' AND length(prefix) BETWEEN 1 AND {MAX_SIMULATOR_STARTUP_BYTES}),
    prefix_sha256 TEXT NOT NULL,
    observed_size_bytes INTEGER NOT NULL CHECK (observed_size_bytes BETWEEN length(prefix) AND {MAX_SIMULATOR_STARTUP_BYTES}),
    link_offset INTEGER NOT NULL CHECK (link_offset >= 0),
    link_length INTEGER NOT NULL CHECK (link_length > 0),
    service_offset INTEGER NOT NULL CHECK (service_offset >= link_offset + link_length),
    service_length INTEGER NOT NULL CHECK (service_length > 0 AND service_offset + service_length <= length(prefix)),
    observation_sha256 TEXT NOT NULL
);
"""


def _facts_sha256(facts: PairedBeforeStart | NetworkSmokeDirectProvider | ConnectedLinkPreCaptureFacts | SmokeRunIdentity) -> str:
    fields = facts.to_dict() if type(facts) is PairedBeforeStart else asdict(facts)
    return sha256(canonical_json(fields)).hexdigest()


def _check_readiness_ranges(
    prefix_bytes: int, observed_size_bytes: int, frame_ranges: tuple[int, int, int, int],
) -> None:
    if (
        type(prefix_bytes) is not int or type(observed_size_bytes) is not int
        or type(frame_ranges) is not tuple or len(frame_ranges) != 4
        or any(type(value) is not int for value in frame_ranges)
        or not 0 < prefix_bytes <= observed_size_bytes <= MAX_SIMULATOR_STARTUP_BYTES
    ):
        raise ValueError("Paired readiness has an invalid bounded prefix or frame ranges")
    link_offset, link_length, service_offset, service_length = frame_ranges
    if (
        link_length <= 0 or service_length <= 0
        or not 0 <= link_offset < link_offset + link_length <= service_offset
        or service_offset + service_length > prefix_bytes
    ):
        raise ValueError("Paired readiness has an invalid bounded prefix or frame ranges")


def _readiness_sha256(
    *, run_id: str, before_start_sha256: str, analysis_identity_sha256: str, simulator_identity_sha256: str,
    prefix_sha256: str, observed_size_bytes: int, frame_ranges: tuple[int, int, int, int],
) -> str:
    return sha256(canonical_json([
        run_id, before_start_sha256, analysis_identity_sha256, simulator_identity_sha256,
        prefix_sha256, observed_size_bytes, *frame_ranges,
    ])).hexdigest()


def _host_policy_sha256(link: ConnectedLinkPreCaptureFacts) -> str:
    topology = asdict(link.topology)
    del topology["before_ns"], topology["after_ns"]
    stable = {
        "view": asdict(link.view), "topology": topology, "firewall": asdict(link.firewall),
        "firewall_generation": link.ruleset_generation, "hooks": asdict(link.hooks), "qdiscs": asdict(link.qdiscs),
        "tcx": asdict(link.tcx), "packet_namespaces": [asdict(link.packet_sockets_before.namespace), asdict(link.packet_sockets_after.namespace)],
    }
    return sha256(canonical_json(stable)).hexdigest()


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedBeforeStart:
    """Exact pre-start attribution and reviewed world for a paired run."""

    run_id: str
    deployment_sha256: str
    host_boot_id: str
    world_sha256: str
    provider_sha256: str
    link_sha256: str
    host_policy_sha256: str
    link_policy_sha256: str
    simulator_boot_sha256: str
    simulator_peer_sha256: str
    qualification: PairedLaunchRecord | None = None

    def __post_init__(self) -> None:
        _run(self.run_id)
        _host_boot_id(self.host_boot_id)
        if self.qualification is not None and (
            type(self.qualification) is not PairedLaunchRecord or self.run_id in self.qualification.run_ids
            or self.qualification.finished.clock.boot_id != self.host_boot_id
        ):
            raise ValueError("Paired launch qualification differs from the host boot or reuses a run ID")
        for digest in (
            self.deployment_sha256, self.world_sha256, self.provider_sha256, self.link_sha256, self.host_policy_sha256,
            self.link_policy_sha256, self.simulator_boot_sha256, self.simulator_peer_sha256,
        ):
            _digest(digest)

    @property
    def sha256(self) -> str:
        return _facts_sha256(self)

    def to_dict(self) -> dict[str, object]:
        fields = asdict(self)
        if self.qualification is None:
            # Historical observations and paused-only checks use the original digest.
            del fields["qualification"]
        return fields

    @classmethod
    def from_mapping(cls, value: object) -> PairedBeforeStart:
        if type(value) is not dict:
            raise ValueError("Expected a paired before-start record")
        fields = dict(value)
        if "qualification" in fields:
            fields["qualification"] = PairedLaunchRecord.decode(fields["qualification"], fields.get("host_boot_id"))
        return cls(**fields)

    def matches_host(self, provider: NetworkSmokeDirectProvider, link: ConnectedLinkPreCaptureFacts) -> bool:
        """Compare the provider and stable link policy across independently timed inspections."""
        return (
            type(provider) is NetworkSmokeDirectProvider and type(link) is ConnectedLinkPreCaptureFacts
            and _facts_sha256(provider) == self.provider_sha256 and _host_policy_sha256(link) == self.host_policy_sha256
        )

    @classmethod
    def from_observations(
        cls, run_id: str, *, deployment_sha256: str, provider: NetworkSmokeDirectProvider,
        link: ConnectedLinkPreCaptureFacts, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment,
        qualification: PairedLaunchRecord | None = None,
    ) -> PairedBeforeStart:
        if (
            type(provider) is not NetworkSmokeDirectProvider or type(link) is not ConnectedLinkPreCaptureFacts
            or type(boot) is not SimulatorBootEnrollment or type(peer) is not SimulatorPeerEnrollment
            or link.run_id != run_id or provider.config.host_boot_id != link.topology.namespace.boot_id
            or peer.boot_enrollment_sha256 != boot.sha256 or peer.link_policy_sha256 != link.topology.link_policy_sha256
        ):
            raise RecoveryRequired("The pre-start provider, host link and simulator do not belong to one paired run")
        if qualification is not None:
            if type(qualification) is not PairedLaunchRecord or (
                qualification.link_started_ns != link.tap_channels.before.analysis.observed_at_ns
            ):
                raise RecoveryRequired("The qualified inspection differs from the observed pre-start link")
            qualification.finished.clock.require_link_scope(link.topology.namespace)
        return cls(
            run_id=run_id, deployment_sha256=deployment_sha256, host_boot_id=link.topology.namespace.boot_id,
            qualification=qualification,
            world_sha256=boot.world.sha256, provider_sha256=_facts_sha256(provider), link_sha256=_facts_sha256(link),
            host_policy_sha256=_host_policy_sha256(link),
            link_policy_sha256=peer.link_policy_sha256, simulator_boot_sha256=boot.sha256, simulator_peer_sha256=peer.sha256,
        )


def _read_launch_record(db: sqlite3.Connection, run_id: str) -> dict[str, object] | None:
    # Old read-only backups predate the extension table. A qualified row cannot
    # silently fall back to the old format because its digest covers the record.
    if db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'paired_launch_qualification'").fetchone() is None:
        return None
    rows = db.execute(
        "SELECT CASE WHEN typeof(record) = 'blob' AND length(record) BETWEEN 1 AND ? THEN record END "
        "FROM paired_launch_qualification WHERE run_id = ? LIMIT 2", (_MAX_LAUNCH_RECORD, run_id),
    ).fetchall()
    if not rows:
        return None
    if len(rows) != 1 or type(rows[0][0]) is not bytes:
        raise RecoveryRequired("Invalid paired launch qualification journal entry")
    raw = rows[0][0]
    fields = decode_json_object(raw)
    if canonical_json(fields) != raw:
        raise RecoveryRequired("Noncanonical paired launch qualification journal entry")
    return fields


def _read_before_start(db: sqlite3.Connection, run_id: str, deployment_sha256: str) -> PairedBeforeStart | None:
    cursor = db.execute("SELECT * FROM paired_before_start WHERE run_id = ? LIMIT 2", (run_id,))
    rows = cursor.fetchall()
    if not rows:
        return None
    if len(rows) != 1:
        raise RecoveryRequired("The paired run has duplicate before-start records")
    columns = (column[0] for column in cursor.description)
    values = dict(zip(columns, rows[0], strict=True))
    digest = values.pop("observation_sha256", None)
    try:
        if "qualification" in values:
            raise RecoveryRequired("Unexpected qualification column in the before-start journal")
        qualification = _read_launch_record(db, run_id)
        if qualification is not None:
            values["qualification"] = qualification
        before = PairedBeforeStart.from_mapping(values)
    except (TypeError, ValueError) as exc:
        raise RecoveryRequired("The durable paired before-start record is invalid") from exc
    if before.run_id != run_id or before.deployment_sha256 != deployment_sha256 or before.sha256 != digest:
        raise RecoveryRequired("The durable paired before-start record differs from its enrolled digest")
    return before


def read_retained_before_start(
    db: sqlite3.Connection, run_id: str, *, deployment_sha256: str, analysis_sha256: str, simulator_sha256: str,
) -> PairedBeforeStart:
    """Read the selected run's before-start record in the caller's read snapshot."""
    run_id = _run(run_id)
    expected = (1, _digest(deployment_sha256), _digest(analysis_sha256), _digest(simulator_sha256))
    try:
        deployments = db.execute(
            "SELECT singleton, deployment_sha256, analysis_sha256, simulator_sha256 FROM paired_deployment LIMIT 2",
        ).fetchall()
        if len(deployments) != 1 or type(deployments[0][0]) is not int or tuple(deployments[0]) != expected:
            raise RecoveryRequired("The paired run journal differs from the enrolled deployment and role journals")
        before = _read_before_start(db, run_id, deployment_sha256)
        if before is None:
            raise RecoveryRequired("The paired run lacks its original before-start record")
    except sqlite3.Error as exc:
        raise RecoveryRequired("Could not verify the paired before-start journal") from exc
    return before


def read_paused_before_start(
    db: sqlite3.Connection, run_id: str, *, deployment_sha256: str, analysis_sha256: str, simulator_sha256: str,
) -> PairedBeforeStart:
    """A paused-only qualification cannot include simulator readiness."""
    before = read_retained_before_start(
        db, run_id, deployment_sha256=deployment_sha256, analysis_sha256=analysis_sha256, simulator_sha256=simulator_sha256,
    )
    try:
        if db.execute("SELECT 1 FROM paired_simulator_ready WHERE run_id = ? LIMIT 1", (run_id,)).fetchone() is not None:
            raise RecoveryRequired("The paused run unexpectedly contains paired simulator readiness")
    except sqlite3.Error as exc:
        raise RecoveryRequired("Could not verify the paused before-start journal") from exc
    return before


def _require_exclusive_mutations(db: sqlite3.Connection, run_id: str, first: int, last: int) -> None:
    """Check both directions of overlap in one role's independent sequence space."""
    if db.execute(
        "SELECT 1 FROM mutations WHERE sequence BETWEEN ? AND ? AND run_id IS NOT ? LIMIT 1",
        (first, last, run_id),
    ).fetchone() is not None:
        raise RecoveryRequired("The paired role journal contains another run between restore and reset")
    if db.execute(
        "SELECT 1 FROM mutations WHERE acknowledged_utc IS NULL AND sequence < ? LIMIT 1", (first,),
    ).fetchone() is not None:
        raise RecoveryRequired("The paired role has an unacknowledged operation before restore")
    if db.execute("SELECT 1 FROM mutations WHERE sequence < ? LIMIT 1", (first,)).fetchone() is None:
        return

    # Role databases may contain large readiness blobs. Bound only the keys
    # going into the in-memory membership check, including a per-row allowance.
    key_bytes = db.execute(
        "SELECT SUM(32 + length(CAST(run_id AS BLOB))) FROM mutations WHERE sequence > ?", (last,),
    ).fetchone()[0]
    if key_bytes is None:
        return
    if key_bytes > _MUTATION_KEY_BUDGET:
        raise RecoveryRequired("The paired role exceeds the mutation history inspection budget")
    _require_memory_temp_store(db)
    if db.execute(
        "SELECT 1 FROM mutations WHERE sequence < ? "
        "AND run_id IN (SELECT run_id FROM mutations WHERE sequence > ?) LIMIT 1",
        (first, last),
    ).fetchone() is not None:
        raise RecoveryRequired("Another run spans the paired role's restore and reset")


def read_retained_role_journal(
    db: sqlite3.Connection, run_id: str, *, role: LinkRole, deployment_sha256: str, host_boot_id: str,
    directory: LogIdentity,
) -> tuple[SmokeRunIdentity, tuple[Mutation, ...]]:
    """Read one settled historical startup/reset sequence and the original role generation."""
    if type(role) is not LinkRole or type(directory) is not LogIdentity:
        raise ValueError("Paused role inspection requires an exact role and console directory")
    run_id, host_boot_id = _run(run_id), _host_boot_id(host_boot_id)
    expected = (1, _digest(deployment_sha256))
    try:
        deployments = db.execute("SELECT singleton, sha256 FROM deployment LIMIT 2").fetchall()
        if len(deployments) != 1 or type(deployments[0][0]) is not int or tuple(deployments[0]) != expected:
            raise RecoveryRequired("The paused role journal differs from its enrolled deployment")
        boots = db.execute("SELECT run_id, boot_id FROM simulator_host_boots WHERE run_id = ? LIMIT 2", (run_id,)).fetchall()
        if len(boots) != 1 or tuple(boots[0]) != (run_id, host_boot_id):
            raise RecoveryRequired("The paused role journal differs from the original host boot")

        # At most seven mutations including a possible resume. Read one extra
        # to reject excess history, including unacknowledged mutations.
        rows = db.execute(
            "SELECT run_id, sequence, operation, started_utc, acknowledged_utc "
            "FROM mutations WHERE run_id = ? ORDER BY sequence LIMIT 8",
            (run_id,),
        ).fetchall()
        previous = 0
        operations = []
        for selected, sequence, operation, started, acknowledged in rows:
            if selected != run_id or type(sequence) is not int or sequence <= previous or acknowledged is None:
                raise RecoveryRequired("The paused role contains an invalid or unacknowledged mutation")
            try:
                operations.append(Mutation(operation))
                _utc(started)
                _utc(acknowledged)
            except ValueError as exc:
                raise RecoveryRequired("The paused role contains an invalid mutation record") from exc
            previous = sequence
        history = tuple(operations)
        prefix = _ANALYSIS_PAUSED if role is LinkRole.ANALYSIS else _SIMULATOR_PAUSED
        if Mutation.RESUME in history:
            prefix = (*prefix, Mutation.RESUME)
        if (
            history[:len(prefix)] != prefix or history[len(prefix):-1] not in _PAUSED_CLEANUP_PREFIXES
            or history[-1:] != (Mutation.RESET,)
        ):
            raise RecoveryRequired("The paused role lacks its exact paused start and acknowledged reset sequence")
        _require_exclusive_mutations(db, run_id, rows[0][1], rows[-1][1])
        if db.execute("SELECT 1 FROM simulator_ready_records WHERE run_id = ? LIMIT 1", (run_id,)).fetchone() is not None:
            raise RecoveryRequired("The paused role unexpectedly contains simulator readiness")
        identity = _read_retained_run_identity(db, run_id, directory=directory)
    except sqlite3.Error as exc:
        raise RecoveryRequired("Could not verify the paused role journal") from exc
    return identity, history


def read_paused_role_journal(
    db: sqlite3.Connection, run_id: str, *, role: LinkRole, deployment_sha256: str, host_boot_id: str,
    directory: LogIdentity,
) -> tuple[SmokeRunIdentity, tuple[Mutation, ...]]:
    """Require a settled paired role that never received a resume operation."""
    identity, history = read_retained_role_journal(
        db, run_id, role=role, deployment_sha256=deployment_sha256, host_boot_id=host_boot_id, directory=directory,
    )
    if Mutation.RESUME in history:
        raise RecoveryRequired("The paused role lacks its exact paused start and acknowledged reset sequence")
    return identity, history


def require_paired_start_order(analysis_ticks: int, simulator_ticks: int, *, provider_ticks: int | None) -> None:
    """The enrolled provider starts analysis paused before preparing the simulator."""
    # Distinct processes can start during the same kernel clock tick.
    if analysis_ticks > simulator_ticks or (provider_ticks is not None and provider_ticks > analysis_ticks):
        raise ValueError("Process generations contradict the paired provider and guest start order")


def _require_role_identities(
    analysis: SmokeRunIdentity, simulator: SmokeRunIdentity, *, provider_generation: tuple[int, int] | None = None,
    blank_definitions: tuple[str, ...] = (),
) -> None:
    """Reject contradictory simultaneous identities even if their individual digests match."""
    for identity in (analysis, simulator):
        if (
            type(identity) is not SmokeRunIdentity or type(identity.process) is not ProcessGeneration
            or type(identity.output) is not LogIdentity or type(identity.directory) is not LogIdentity
            or identity.output.device != identity.directory.device or type(identity.definition_sha256) is not str
        ):
            raise ValueError("Paired startup requires two pinned role generations")
        if provider_generation is not None and identity.process.pid == provider_generation[0]:
            raise ValueError("A paired QEMU process cannot share the enrolled provider daemon PID")
        if _digest(identity.definition_sha256) in blank_definitions:
            raise ValueError("A paired fixture definition matches an enrolled blank domain")
    if analysis.definition_sha256 == simulator.definition_sha256:
        raise ValueError("Paired domains with distinct UUIDs require distinct fixture definitions")
    directories = (analysis.directory, simulator.directory)
    if (
        analysis.process.pid == simulator.process.pid or analysis.process.active_id == simulator.process.active_id
        or analysis.output == simulator.output or analysis.output in directories or simulator.output in directories
    ):
        raise ValueError("Paired startup requires distinct role processes and console files")
    require_paired_start_order(
        analysis.process.start_ticks, simulator.process.start_ticks,
        provider_ticks=provider_generation[1] if provider_generation is not None else None,
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedSimulatorReady:
    """First verified prefix with both raw ranges and durable role identities."""

    run_id: str
    before_start_sha256: str
    analysis: SmokeRunIdentity
    simulator: SmokeRunIdentity
    prefix: bytes = field(repr=False)
    observed_size_bytes: int
    link_offset: int
    link_length: int
    service_offset: int
    service_length: int
    prefix_sha256: str = field(init=False)

    def __post_init__(self) -> None:
        _run(self.run_id)
        _digest(self.before_start_sha256)
        _require_role_identities(self.analysis, self.simulator)
        if type(self.prefix) is not bytes:
            raise ValueError("Paired readiness has an invalid bounded prefix or frame ranges")
        _check_readiness_ranges(len(self.prefix), self.observed_size_bytes, self.frame_ranges)
        object.__setattr__(self, "prefix_sha256", sha256(self.prefix).hexdigest())

    @property
    def frame_ranges(self) -> tuple[int, int, int, int]:
        return self.link_offset, self.link_length, self.service_offset, self.service_length

    @property
    def sha256(self) -> str:
        return _readiness_sha256(
            run_id=self.run_id, before_start_sha256=self.before_start_sha256,
            analysis_identity_sha256=_facts_sha256(self.analysis), simulator_identity_sha256=_facts_sha256(self.simulator),
            prefix_sha256=self.prefix_sha256, observed_size_bytes=self.observed_size_bytes, frame_ranges=self.frame_ranges,
        )

    def journal_values(self) -> tuple[object, ...]:
        """All persisted readiness fields, including the original console prefix."""
        return (
            self.run_id, self.before_start_sha256, _facts_sha256(self.analysis), _facts_sha256(self.simulator),
            self.prefix, self.prefix_sha256, self.observed_size_bytes, *self.frame_ranges, self.sha256,
        )


def _reviewed_readiness(
    before: PairedBeforeStart, prefix: bytes, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment,
) -> PairedSimulatorConsoleReadiness:
    if (
        type(boot) is not SimulatorBootEnrollment or type(peer) is not SimulatorPeerEnrollment
        or (boot.sha256, boot.world.sha256, peer.sha256, peer.link_policy_sha256, peer.boot_enrollment_sha256)
        != (before.simulator_boot_sha256, before.world_sha256, before.simulator_peer_sha256,
            before.link_policy_sha256, before.simulator_boot_sha256)
    ):
        raise RecoveryRequired("Readiness requires the exact recorded paired boot, peer and world")
    try:
        readiness = find_paired_simulator_readiness(prefix, boot=boot, peer=peer)
    except SimulatorPairedConsoleError as exc:
        raise RecoveryRequired("The retained console cannot establish both paired startup records") from exc
    if readiness is None:
        raise RecoveryRequired("The retained console does not contain complete paired startup records")
    return readiness


class PairedRunJournal:
    """Hold paired startup gates alongside the two existing role RPC journals."""

    def __init__(
        self, path: Path, *, deployment_sha256: str, analysis: SmokeJournal, simulator: SmokeJournal,
        provider_generation: tuple[int, int], blank_definitions: tuple[str, str] | None = None,
    ) -> None:
        if (
            type(provider_generation) is not tuple or len(provider_generation) != 2
            or type(provider_generation[0]) is not int or not 1 < provider_generation[0] < 2**31
            or type(provider_generation[1]) is not int or not 0 < provider_generation[1] < 2**64
        ):
            raise ValueError("Paired startup requires the enrolled provider daemon PID and start ticks")
        self._provider_generation = provider_generation
        if blank_definitions is not None and (type(blank_definitions) is not tuple or len(blank_definitions) != 2):
            raise ValueError("Expected both enrolled blank definitions")
        self._blank_definitions = tuple(_digest(pin) for pin in (blank_definitions or ()))
        self.deployment_sha256 = _digest(deployment_sha256)
        if type(analysis) is not SmokeJournal or type(simulator) is not SmokeJournal or analysis.deployment_sha256 == simulator.deployment_sha256:
            raise ValueError("Paired startup requires distinct typed and deployment-bound role journals")
        self._path = Path(path)
        paths = (self._path, analysis._path, simulator._path)
        if len({path.resolve() for path in paths}) != len(paths) or any(
            left.exists() and right.exists() and left.samefile(right)
            for index, left in enumerate(paths) for right in paths[index + 1:]
        ):
            raise ValueError("Paired startup requires three distinct private journal files")
        self._analysis, self._simulator = analysis, simulator
        expected = (self.deployment_sha256, analysis.deployment_sha256, simulator.deployment_sha256)
        with self._database() as db:
            db.executescript(_SCHEMA)
            db.execute("INSERT OR IGNORE INTO paired_deployment VALUES (1, ?, ?, ?)", expected)
            recorded = db.execute("SELECT deployment_sha256, analysis_sha256, simulator_sha256 FROM paired_deployment").fetchone()
            if recorded is None or tuple(recorded) != expected:
                raise RecoveryRequired("The paired run journal belongs to different deployment or role journals")

    @contextmanager
    def _database(self) -> Iterator[sqlite3.Connection]:
        try:
            with closing(sqlite3.connect(self._path)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA synchronous = FULL")
                db.execute("PRAGMA foreign_keys = ON")
                yield db
        except sqlite3.Error as exc:
            raise RecoveryRequired("Could not verify or persist the paired run journal") from exc

    def require_settled(self) -> None:
        """Block both roles if either has a named, unacknowledged RPC."""
        pending = []
        for role, journal in ((LinkRole.ANALYSIS, self._analysis), (LinkRole.SIMULATOR, self._simulator)):
            try:
                item = journal.pending()
            except (sqlite3.Error, ValueError) as exc:
                raise RecoveryRequired(f"Could not identify the {role.value} provider mutation state") from exc
            if item is not None:
                pending.append(f"{role.value} {item.operation.value} for {item.run_id}")
        if pending:
            raise RecoveryRequired(f"Paired provider RPC remains unacknowledged ({', '.join(pending)})")

    def _phases(self, run_id: str) -> tuple[tuple[Mutation, ...], tuple[Mutation, ...]]:
        try:
            return self._analysis.acknowledged_operations(run_id), self._simulator.acknowledged_operations(run_id)
        except (sqlite3.Error, TypeError, ValueError) as exc:
            raise RecoveryRequired("Could not verify the paired role mutation histories") from exc

    def _boots(self, before: PairedBeforeStart) -> None:
        for role, journal in ((LinkRole.ANALYSIS, self._analysis), (LinkRole.SIMULATOR, self._simulator)):
            try:
                journal.require_host_boot(before.run_id, before.host_boot_id)
            except (sqlite3.Error, RecoveryRequired) as exc:
                raise RecoveryRequired(f"The {role.value} run is missing its exact paired host boot binding") from exc

    def _identities(self, run_id: str) -> tuple[SmokeRunIdentity, SmokeRunIdentity]:
        try:
            analysis, simulator = self._analysis.identity(run_id), self._simulator.identity(run_id)
        except (sqlite3.Error, TypeError, ValueError) as exc:
            raise RecoveryRequired("Could not verify the paired role generation records") from exc
        if analysis is None or simulator is None or analysis.process is None or simulator.process is None:
            raise RecoveryRequired("The paired run lacks two locally pinned role generations")
        try:
            _require_role_identities(
                analysis, simulator, provider_generation=self._provider_generation, blank_definitions=self._blank_definitions,
            )
        except ValueError as exc:
            raise RecoveryRequired(str(exc)) from exc
        return analysis, simulator

    def _before_start(self, db: sqlite3.Connection, run_id: str) -> PairedBeforeStart | None:
        return _read_before_start(db, run_id, self.deployment_sha256)

    def before_start(self, run_id: str) -> PairedBeforeStart | None:
        with self._database() as db:
            return self._before_start(db, _run(run_id))

    def record_before_start(self, record: PairedBeforeStart) -> None:
        if type(record) is not PairedBeforeStart or record.deployment_sha256 != self.deployment_sha256:
            raise RecoveryRequired("The before-start record belongs to a different paired deployment")
        self.require_settled()
        self._boots(record)
        with self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            original = self._before_start(db, record.run_id)
            if original is not None:
                if original != record:
                    raise RecoveryRequired("The paired run already has a different before-start observation")
                return
            analysis, simulator = self._phases(record.run_id)
            if analysis not in (_ANALYSIS_PAUSED[:1], _ANALYSIS_PAUSED[:2]) or simulator not in (_SIMULATOR_PAUSED[:1], _SIMULATOR_PAUSED[:2]):
                raise RecoveryRequired("Before-start observation requires both acknowledged restores and no prior start")
            row = record.to_dict()
            db.execute(
                "INSERT INTO paired_before_start VALUES (:run_id, :deployment_sha256, :host_boot_id, :world_sha256, "
                ":provider_sha256, :link_sha256, :host_policy_sha256, :link_policy_sha256, "
                ":simulator_boot_sha256, :simulator_peer_sha256, :digest)",
                row | {"digest": record.sha256},
            )
            if record.qualification is not None:
                db.execute(_LAUNCH_SCHEMA)
                db.execute(
                    "INSERT INTO paired_launch_qualification (run_id, record) VALUES (?, ?)",
                    (record.run_id, canonical_json(asdict(record.qualification))),
                )

    def verify_cleanup_observations(
        self, run_id: str, *, provider: NetworkSmokeDirectProvider, link: ConnectedLinkPreCaptureFacts,
    ) -> None:
        """Check current provider and stable host policy against a prior startup authorization."""
        self.require_settled()
        before = self.before_start(run_id)
        if before is None:
            if any(Mutation.START_PAUSED in phase or Mutation.RESUME in phase for phase in self._phases(run_id)):
                raise RecoveryRequired("The paired mutation history shows startup without a before-start observation")
            return
        self._boots(before)
        if not before.matches_host(provider, link) or link.run_id != run_id:
            raise RecoveryRequired("The cleanup provider or stable host link policy differs from the before-start observation")

    def require_mutation(
        self, role: LinkRole, run_id: str, operation: Mutation, *,
        boot: SimulatorBootEnrollment | None = None, peer: SimulatorPeerEnrollment | None = None,
    ) -> None:
        """Check immediately before the role journal's own mutation intent."""
        _run(run_id)
        if type(role) is not LinkRole or type(operation) is not Mutation:
            raise ValueError("The paired mutation gate requires an exact role and operation")
        self.require_settled()
        define = _ANALYSIS_PAUSED[1] if role is LinkRole.ANALYSIS else _SIMULATOR_PAUSED[1]
        if operation not in (Mutation.RESTORE, define, Mutation.START_PAUSED, Mutation.RESUME, Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET):
            raise RecoveryRequired("The paired role cannot issue this domain definition mutation")
        if operation not in (Mutation.START_PAUSED, Mutation.RESUME):
            return
        before = self.before_start(run_id)
        if before is None:
            raise RecoveryRequired("Paired startup requires a durable before-start observation")
        self._boots(before)
        analysis, simulator = self._phases(run_id)
        if operation is Mutation.START_PAUSED:
            if role is LinkRole.ANALYSIS:
                eligible = analysis == _ANALYSIS_PAUSED[:2] and simulator in (_SIMULATOR_PAUSED[:1], _SIMULATOR_PAUSED[:2])
            else:
                eligible = simulator == _SIMULATOR_PAUSED[:2] and analysis == _ANALYSIS_PAUSED
            if not eligible:
                raise RecoveryRequired("Paired startup requires the proper restored, defined and never resumed roles")
            if role is LinkRole.SIMULATOR:
                try:
                    identity = self._analysis.identity(run_id)
                except (sqlite3.Error, TypeError, ValueError) as exc:
                    raise RecoveryRequired("Could not verify the paused analysis generation") from exc
                provider_pid, provider_ticks = self._provider_generation
                if (
                    identity is None or identity.process is None or identity.process.pid == provider_pid
                    or identity.process.start_ticks < provider_ticks
                ):
                    raise RecoveryRequired("Simulator startup requires a pinned analysis generation from this provider")
            return
        expected_simulator = _SIMULATOR_RUNNING if role is LinkRole.ANALYSIS else _SIMULATOR_PAUSED
        if analysis != _ANALYSIS_PAUSED or simulator != expected_simulator:
            raise RecoveryRequired("Paired resume requires the exact acknowledged startup order")
        self._identities(run_id)
        if role is LinkRole.ANALYSIS:
            if type(boot) is not SimulatorBootEnrollment or type(peer) is not SimulatorPeerEnrollment:
                raise RecoveryRequired("Analysis resume requires the reviewed simulator boot and peer enrollment")
            if self.simulator_readiness(run_id, boot=boot, peer=peer) is None:
                raise RecoveryRequired("Analysis resume requires the first durable simulator readiness observation")

    @staticmethod
    def _observed_identity(paused: PausedPairedNetworkSmokeFacts | PausedPairedSimulatorFacts) -> SmokeRunIdentity:
        try:
            return SmokeRunIdentity(
                paused.enrollment.output_identity, paused.directory_identity, paused.enrollment.inactive_sha256,
                ProcessGeneration(paused.active.active_id, paused.qemu.pid, paused.qemu.start_ticks),
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise RecoveryRequired("A paused paired receipt lacks a verifiable role identity") from exc

    def record_simulator_readiness(
        self, run_id: str, *, analysis_paused: PausedPairedNetworkSmokeFacts, simulator_startup: PairedSimulatorStartupPoll,
    ) -> PairedSimulatorReady:
        _run(run_id)
        self.require_settled()
        before = self.before_start(run_id)
        if before is None or self._phases(run_id) != (_ANALYSIS_PAUSED, _SIMULATOR_RUNNING):
            raise RecoveryRequired("Simulator readiness requires its acknowledged resume while analysis is still paused")
        self._boots(before)
        if type(analysis_paused) is not PausedPairedNetworkSmokeFacts or type(simulator_startup) is not PairedSimulatorStartupPoll:
            raise RecoveryRequired("Paired readiness requires scoped analysis pause and simulator startup receipts")
        simulator_paused, prefix = simulator_startup.paused, simulator_startup.prefix
        if (
            type(analysis_paused.enrollment) is not PairedNetworkSmokeEnrollment
            or type(simulator_paused) is not PausedPairedSimulatorFacts or type(simulator_paused.enrollment) is not PairedSimulatorEnrollment
            or type(prefix) is not ActiveConsolePrefix or type(prefix.data) is not bytes
            or not 0 < len(prefix.data) <= MAX_SIMULATOR_STARTUP_BYTES
        ):
            raise RecoveryRequired("Paired readiness requires typed role enrollments and a bounded original console prefix")
        analysis, simulator = analysis_paused.enrollment, simulator_paused.enrollment
        if (
            analysis.run_id != run_id or simulator.run_id != run_id or analysis.topology != simulator.topology
            or (analysis.topology.namespace.boot_id, analysis.topology.link.sha256) != (before.host_boot_id, before.link_policy_sha256)
            or (analysis_paused.active.domain_uuid, simulator_paused.active.domain_uuid)
            != (analysis.topology.link.analysis.domain_uuid, analysis.topology.link.simulator.domain_uuid)
            or type(analysis_paused.log) is not NetworkSmokeDirectProvider or analysis_paused.log != analysis.log
            or analysis_paused.log != simulator.log or _facts_sha256(analysis_paused.log) != before.provider_sha256
            or prefix.identity != simulator.output_identity
        ):
            raise RecoveryRequired("The paused and startup receipts differ from the recorded paired run scope")
        identities = self._identities(run_id)
        if (self._observed_identity(analysis_paused), self._observed_identity(simulator_paused)) != identities:
            raise RecoveryRequired("The paused and startup receipts differ from the pinned role generations or consoles")
        boot, peer = simulator.simulator_boot, simulator.peer_enrollment
        ready = _reviewed_readiness(before, prefix.data, boot, peer)
        if ready != simulator_startup.ready:
            raise RecoveryRequired("The claimed simulator readiness differs from its original console bytes")
        try:
            record = PairedSimulatorReady(
                run_id=run_id, before_start_sha256=before.sha256, analysis=identities[0], simulator=identities[1],
                prefix=prefix.data, observed_size_bytes=prefix.observed_size_bytes,
                link_offset=ready.link.offset, link_length=ready.link.length,
                service_offset=ready.service.offset, service_length=ready.service.length,
            )
        except (TypeError, ValueError) as exc:
            raise RecoveryRequired("The paired readiness extent or pinned role identities are invalid") from exc
        with self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            original = self._read_ready(db, run_id, boot=boot, peer=peer)
            if original is not None:
                if original != record:
                    raise RecoveryRequired("The first simulator readiness observation is already retained")
                return original
            db.execute(
                "INSERT INTO paired_simulator_ready VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                record.journal_values(),
            )
        return record

    def _read_ready(
        self, db: sqlite3.Connection, run_id: str, *, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment,
    ) -> PairedSimulatorReady | None:
        row = db.execute(
            "SELECT before_start_sha256, analysis_identity_sha256, simulator_identity_sha256, prefix_sha256, "
            "observed_size_bytes, link_offset, link_length, service_offset, service_length, observation_sha256, "
            "CASE WHEN typeof(prefix) = 'blob' AND length(prefix) BETWEEN 1 AND ? THEN prefix END AS prefix "
            "FROM paired_simulator_ready WHERE run_id = ?",
            (MAX_SIMULATOR_STARTUP_BYTES, run_id),
        ).fetchone()
        if row is None:
            if Mutation.RESUME in self._phases(run_id)[0]:
                raise RecoveryRequired("The analysis mutation history shows resume without durable simulator readiness")
            return None
        before = self._before_start(db, run_id)
        if before is None or before.sha256 != row["before_start_sha256"]:
            raise RecoveryRequired("The durable readiness record lacks its exact before-start observation")
        self._boots(before)
        analysis_phase, simulator_phase = self._phases(run_id)
        if analysis_phase[:len(_ANALYSIS_PAUSED)] != _ANALYSIS_PAUSED or simulator_phase[:len(_SIMULATOR_RUNNING)] != _SIMULATOR_RUNNING:
            raise RecoveryRequired("The durable readiness record lacks the paired startup mutation history")
        analysis, simulator = self._identities(run_id)
        try:
            record = PairedSimulatorReady(
                run_id=run_id, before_start_sha256=before.sha256, analysis=analysis, simulator=simulator,
                prefix=row["prefix"], observed_size_bytes=row["observed_size_bytes"],
                link_offset=row["link_offset"], link_length=row["link_length"],
                service_offset=row["service_offset"], service_length=row["service_length"],
            )
        except (TypeError, ValueError) as exc:
            raise RecoveryRequired("The durable paired simulator readiness record is invalid") from exc
        if (
            (_facts_sha256(analysis), _facts_sha256(simulator), record.prefix_sha256, record.sha256)
            != (row["analysis_identity_sha256"], row["simulator_identity_sha256"], row["prefix_sha256"], row["observation_sha256"])
        ):
            raise RecoveryRequired("The durable readiness prefix or pinned role identities differ from their recorded digests")
        ready = _reviewed_readiness(before, record.prefix, boot, peer)
        if (ready.link.offset, ready.link.length, ready.service.offset, ready.service.length) != (
            record.link_offset, record.link_length, record.service_offset, record.service_length,
        ):
            raise RecoveryRequired("The durable readiness ranges differ from the retained console records")
        return record

    def simulator_readiness(
        self, run_id: str, *, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment,
    ) -> PairedSimulatorReady | None:
        """Revalidate retained readiness and both persisted role generations."""
        with self._database() as db:
            return self._read_ready(db, _run(run_id), boot=boot, peer=peer)
