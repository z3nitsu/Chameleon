# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the enrolled Blackout journals at stable qualification barriers.

The caller owns the qualification session and excludes other lab users. These
observations establish durable intent only. Provider state, process ownership,
the current host boot, and evidence bytes are checked independently by the caller.
"""

from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
import os
from pathlib import Path
import re
import sqlite3
import stat
from time import monotonic

from chameleon import boot_artifacts
from chameleon.blackout_profile import BLACKOUT_SMOKE_FIXTURE_ID, BLACKOUT_SMOKE_FIXTURE_SHA256
from chameleon.console_capture import LogIdentity
from chameleon.controller import (
    STORAGE_CAPACITY_EXHAUSTED, CleanupStatus, EvidenceStatus, Outcome, Phase, RecoveryRequired, RunSpec,
    TerminalLifecycleRow, _is_journal_utc,
)
from chameleon.controller_lifecycle_evidence import encode_controller_lifecycle
from chameleon.evidence_manifest import canonical_json
from chameleon.smoke_cli import _CONTROLLER_DB, _MUTATION_DB, _domain_registry_name, _entry_if_present, _private_database
from chameleon.smoke_control import SmokeLab
from chameleon.smoke_journal import (
    Mutation, ProcessGeneration, SmokeRunIdentity, _acknowledged_operations, _digest, _host_boot_id, _run,
)


_STARTUP = (Mutation.RESTORE, Mutation.DEFINE_SMOKE, Mutation.START_PAUSED, Mutation.RESUME)
_RESET = (Mutation.DEFINE_BLANK, Mutation.RESET)
_EXECUTION_PHASES = (
    Phase.VALIDATE, Phase.VERIFY_IDLE, Phase.RESTORE, Phase.APPLY_WORLD,
    Phase.PREPARE_COLLECTION, Phase.VERIFY_LIVE, Phase.EXECUTE,
)
_RECOVERY_PHASES = (
    Phase.RECOVER, Phase.STOP, Phase.FINALIZE, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH, Phase.PUBLISH,
)
_MAX_DB_BYTES = 32 * 1024 * 1024
_MAX_PHASES = len(_EXECUTION_PHASES) + len(_RECOVERY_PHASES)
_UINT = re.compile(r"0|[1-9][0-9]{0,19}")
_FAULT_TAILS = {
    "console-overflow": (
        (Phase.EXECUTE, "RuntimeError"), (Phase.STOP, None), (Phase.FINALIZE, None),
        (Phase.RESET, None), (Phase.VERIFY_IDLE, None), (Phase.FINISH, None), (Phase.PUBLISH, None),
    ),
    "reset-contention": (
        (Phase.STOP, None), (Phase.FINALIZE, None), (Phase.RESET, None), (Phase.RESET, "OperationalError"),
        (Phase.FINISH, None), (Phase.RECOVER, None), (Phase.STOP, None), (Phase.RESET, None),
        (Phase.VERIFY_IDLE, None), (Phase.FINISH, None), (Phase.PUBLISH, None),
    ),
}
_QUOTA_LIFECYCLE = (*_EXECUTION_PHASES, Phase.STOP, Phase.FINALIZE, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH)
_CAPACITY_FAILURE = (Phase.PUBLISH, STORAGE_CAPACITY_EXHAUSTED)
_QUOTA_PUBLICATION = {
    "baseline": ((Phase.PUBLISH, None),),
    "publishing": ((Phase.PUBLISH, None),),
    "pending": ((Phase.PUBLISH, None), _CAPACITY_FAILURE),
    "recovered": ((Phase.PUBLISH, None), _CAPACITY_FAILURE, (Phase.RECOVER, None), (Phase.PUBLISH, None)),
}


class BlackoutJournalError(ValueError):
    """The existing journals cannot substantiate the required qualification step."""


@dataclass(frozen=True, slots=True)
class BlackoutResumeFacts:
    run_id: str
    state_identity: LogIdentity
    lab_binding_sha256: str
    host_boot_id: str
    started_utc: str
    identity: SmokeRunIdentity
    execution_rows: tuple[TerminalLifecycleRow, ...]


@dataclass(frozen=True, slots=True)
class BlackoutRecoveryFacts:
    stop_acknowledged: bool
    lifecycle_sha256: str


@dataclass(frozen=True, slots=True)
class BlackoutFaultFacts:
    run_id: str
    started_utc: str
    ended_utc: str
    identity: SmokeRunIdentity
    stop_acknowledged: bool
    lifecycle_sha256: str
    lifecycle_rows: tuple[TerminalLifecycleRow, ...]


@dataclass(frozen=True, slots=True)
class BlackoutQuotaFacts(BlackoutFaultFacts):
    """Pinned execution and first publication attempt, unchanged by publication-only recovery."""

    state_identity: LogIdentity
    lab_binding_sha256: str
    host_boot_id: str
    mutation_rows: tuple[tuple[int, str, str, str], ...]
    publication_intent: TerminalLifecycleRow
    publication_failure: TerminalLifecycleRow | None
    spec: RunSpec | None = None

    def follows_generation(self, baseline: "BlackoutQuotaFacts") -> bool:
        """Compare host process starts on one boot, allowing ties only for different PIDs."""
        first, current = baseline.identity.process, self.identity.process
        return (
            type(first) is ProcessGeneration and type(current) is ProcessGeneration
            and self.host_boot_id == baseline.host_boot_id
            and first.start_ticks <= current.start_ticks
            and (first.pid, first.start_ticks) != (current.pid, current.start_ticks)
        )


@contextmanager
def _protected_files(directory: Path, names: tuple[str, ...], *, state_root: bool = False):
    if not boot_artifacts._canonical_path(str(directory)):
        raise BlackoutJournalError("Qualification requires canonical private journal paths")
    directory_flags, file_flags = boot_artifacts._linux_flags()
    owner = os.geteuid()
    with ExitStack() as stack:
        chain = boot_artifacts._directory_chain(str(directory), owner, directory_flags, stack)
        anchor = chain[-1]
        if state_root and stat.S_IMODE(anchor.initial.st_mode) != 0o700:
            raise BlackoutJournalError("Qualification state must be operator-owned mode 0700")
        identity = LogIdentity(anchor.initial.st_dev, anchor.initial.st_ino)
        proc_path = Path("/proc/self/fd") / str(anchor.fd)
        if boot_artifacts._identity(proc_path.stat()) != boot_artifacts._identity(anchor.initial):
            raise BlackoutJournalError("The anchored journal directory is unavailable")

        def inspect(name):
            info = _entry_if_present(name, anchor.fd)
            if info is None or not _private_database(info, identity.device, owner) or not 0 < info.st_size <= _MAX_DB_BYTES:
                raise BlackoutJournalError("A qualification database is missing or outside its private file bounds")
            if any(_entry_if_present(name + suffix, anchor.fd) is not None for suffix in ("-journal", "-wal", "-shm")):
                raise BlackoutJournalError("Qualification requires settled SQLite files without sidecars")
            return boot_artifacts._state(info, exact=True)

        saved = {name: inspect(name) for name in names}
        for name in names:
            descriptor = os.open(name, file_flags, dir_fd=anchor.fd)
            stack.callback(os.close, descriptor)
            if boot_artifacts._state(os.fstat(descriptor), exact=True) != saved[name]:
                raise BlackoutJournalError("A qualification database changed while opening")
            # Even a read-only SQLite connection can create sidecars for a WAL
            # database. Check the pinned file before opening it through SQLite.
            header = os.pread(descriptor, 100, 0)
            if len(header) != 100 or not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
                raise BlackoutJournalError("Qualification requires a rollback-journal SQLite header")
        yield proc_path, identity
        if any(inspect(name) != saved[name] for name in names):
            raise BlackoutJournalError("A qualification database changed during the observation")
        # File attributes are checked above. The state directory may contain other
        # operator-managed entries, so bracket path and metadata without dir mtime.
        boot_artifacts._check_chain([*chain[:-1], replace(anchor, private=False)])


@contextmanager
def _read_database(path: Path):
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=0.05)) as db:
        db.row_factory = sqlite3.Row
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 128 * 1024)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        deadline = monotonic() + 1
        db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        db.execute("BEGIN")
        if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
            raise BlackoutJournalError("Qualification requires ordinary SQLite rollback journaling")
        yield db


@contextmanager
def _journals(state: Path, lab: SmokeLab):
    if type(lab) is not SmokeLab:
        raise BlackoutJournalError("Qualification requires an enrolled Blackout lab")
    try:
        registry_name = _domain_registry_name(lab.binding)
        with ExitStack() as stack:
            files, identity = stack.enter_context(_protected_files(state, (_CONTROLLER_DB, _MUTATION_DB), state_root=True))
            registry_files, _ = stack.enter_context(_protected_files(Path(lab.binding.disk_path).parent, (registry_name,)))
            registry = stack.enter_context(_read_database(registry_files / registry_name))
            controller = stack.enter_context(_read_database(files / _CONTROLLER_DB))
            mutations = stack.enter_context(_read_database(files / _MUTATION_DB))
            expected = (1, lab.sha256, str(state), str(identity.device), str(identity.inode))
            registration = _rows(registry, """SELECT singleton,deployment_sha256,state_path,state_device,state_inode
                                              FROM state_registration LIMIT 2""")
            if registration != (expected,):
                raise BlackoutJournalError("Qualification requires the already-registered state root")
            if (
                _rows(controller, "SELECT singleton,lab_id,lab_binding_sha256 FROM lab LIMIT 2") != ((1, lab.lab_id, lab.sha256),)
                or _rows(mutations, "SELECT singleton,sha256 FROM deployment LIMIT 2") != ((1, lab.sha256),)
            ):
                raise BlackoutJournalError("The durable journals belong to another Blackout deployment")
            yield controller, mutations, identity
    except BlackoutJournalError:
        raise
    except (OSError, sqlite3.Error, ValueError, TypeError, RecoveryRequired, boot_artifacts.BootArtifactError) as exc:
        raise BlackoutJournalError("Could not inspect the existing private Blackout journals") from exc


def _rows(db: sqlite3.Connection, query: str, *values) -> tuple[tuple, ...]:
    return tuple(tuple(row) for row in db.execute(query, values))


def _pending_runs(db: sqlite3.Connection) -> tuple[sqlite3.Row, ...]:
    return tuple(db.execute("SELECT * FROM runs WHERE pending IS NOT 0 OR publication_pending IS NOT 0 LIMIT 2"))


def _pending_mutations(db: sqlite3.Connection) -> tuple[tuple, ...]:
    return _rows(db, "SELECT run_id,operation FROM mutations WHERE acknowledged_utc IS NULL LIMIT 2")


def _read_lifecycle(db: sqlite3.Connection, run_id: str, limit: int) -> tuple[TerminalLifecycleRow, ...]:
    events = _rows(
        db, "SELECT sequence,phase,timestamp_utc,error FROM events WHERE run_id = ? ORDER BY sequence LIMIT ?",
        run_id, limit + 1,
    )
    if len(events) > limit:
        raise BlackoutJournalError("Qualification exceeds the expected lifecycle bound")
    rows = []
    previous = 0
    for sequence, phase, timestamp, error in events:
        if type(sequence) is not int or sequence <= previous or not _is_journal_utc(timestamp):
            raise BlackoutJournalError("Qualification requires exact lifecycle sequences and UTC timestamps")
        rows.append(TerminalLifecycleRow(sequence, Phase(phase), timestamp, error))
        previous = sequence
    return tuple(rows)


def _lifecycle_rows(db: sqlite3.Connection, run_id: str) -> tuple[TerminalLifecycleRow, ...]:
    rows = _read_lifecycle(db, run_id, _MAX_PHASES)
    if any(row.error is not None for row in rows):
        raise BlackoutJournalError("Qualification requires a bounded lifecycle without failed phases")
    return rows


def _require_spec(row: sqlite3.Row, spec: RunSpec) -> None:
    if type(spec) is not RunSpec or (
        row["fixture_id"], row["fixture_sha256"], row["world_sha256"], row["timeout_seconds"],
    ) != (spec.fixture_id, spec.fixture_sha256, spec.world_sha256, spec.timeout_seconds):
        raise BlackoutJournalError("Qualification requires the original exact run specification")


def _utc(value: str) -> datetime:
    if type(value) is not str or not 1 <= len(value) <= 40:
        raise BlackoutJournalError("Qualification requires bounded UTC journal timestamps")
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() != timedelta(0):
        raise BlackoutJournalError("Qualification requires UTC journal timestamps")
    return parsed


def _uint(value: str) -> int:
    if type(value) is not str or _UINT.fullmatch(value) is None or int(value) >= 2**64:
        raise BlackoutJournalError("Qualification requires bounded journaled file and generation identities")
    return int(value)


def _run_identity(db: sqlite3.Connection, run_id: str, host_boot_id: str, lab: SmokeLab) -> SmokeRunIdentity:
    boot = _rows(db, "SELECT boot_id FROM simulator_host_boots WHERE run_id = ? LIMIT 2", run_id)
    if boot != ((_host_boot_id(host_boot_id),),):
        raise BlackoutJournalError("The journal does not bind the run to the observed host boot")
    rows = _rows(db, """SELECT output_device,output_inode,directory_device,directory_inode,
                         definition_sha256,active_id,pid,start_ticks FROM enrollments WHERE run_id = ? LIMIT 2""", run_id)
    if len(rows) != 1:
        raise BlackoutJournalError("The acknowledged resume has no exact process and console enrollment")
    output_dev, output_ino, dir_dev, dir_ino, definition, active, pid, ticks = rows[0]
    output = LogIdentity(_uint(output_dev), _uint(output_ino))
    directory = LogIdentity(_uint(dir_dev), _uint(dir_ino))
    if output.device != directory.device or output == directory:
        raise BlackoutJournalError("The enrolled console and directory identities conflict")
    definition = _digest(definition)
    # The admitted XML contains the console path for this run. Neither the
    # blank baseline nor another run's fixture can contain that path.
    if definition == lab.binding.domain_xml_sha256:
        raise BlackoutJournalError("A Blackout fixture definition matches the enrolled blank domain")
    if db.execute(
        "SELECT 1 FROM enrollments WHERE run_id != ? AND definition_sha256 = ? LIMIT 1",
        (run_id, definition),
    ).fetchone() is not None:
        raise BlackoutJournalError("Blackout runs require distinct fixture definitions")
    return SmokeRunIdentity(output, directory, definition, ProcessGeneration(active, pid, _uint(ticks)))


def verify_idle_journals(state: Path, *, lab: SmokeLab) -> LogIdentity:
    """Return the registered state root identity with no pending run or RPC."""
    with _journals(state, lab) as (controller, mutations, identity):
        if _pending_runs(controller) or _pending_mutations(mutations):
            raise BlackoutJournalError("Qualification requires a lab with no pending run or provider operation")
        return identity


def observe_acknowledged_resume(
    state: Path, *, lab: SmokeLab, spec: RunSpec, host_boot_id: str,
) -> BlackoutResumeFacts | None:
    """Read the one resumed pending run, with no terminal result or cleanup yet."""
    with _journals(state, lab) as (controller, mutations, state_identity):
        pending = _pending_runs(controller)
        intent = _pending_mutations(mutations)
        if not pending and not intent:
            return None
        if len(pending) != 1:
            raise BlackoutJournalError("Qualification requires one pending controller allocation")
        run, = pending
        run_id = _run(run["run_id"])
        _require_spec(run, spec)
        _utc(run["start_utc"])
        if (
            (run["end_utc"], run["outcome"], run["exit_code"]) != (None, None, None)
            or (run["pending"], run["cleanup"], run["evidence"]) != (1, CleanupStatus.NOT_REQUIRED, EvidenceStatus.UNAVAILABLE)
        ):
            raise BlackoutJournalError("The pending run no longer has an in-progress allocation")
        rows = _lifecycle_rows(controller, run_id)
        phases = tuple(row.phase for row in rows)
        operations = _acknowledged_operations(mutations, run_id)
        if phases != _EXECUTION_PHASES[:len(phases)] or operations != _STARTUP[:len(operations)]:
            raise BlackoutJournalError("The pending run has an unexpected lifecycle or startup order")
        if intent and (len(operations) == len(_STARTUP) or intent != ((run_id, _STARTUP[len(operations)]),)):
            raise BlackoutJournalError("Another or unexpected provider operation remains unacknowledged")
        if operations != _STARTUP:
            return None
        if phases != _EXECUTION_PHASES or (
            run["reset_required"], run["collection_attempted"], run["publication_pending"],
        ) != (1, 1, 1):
            raise BlackoutJournalError("Acknowledged resume is missing its pending execution state")
        identity = _run_identity(mutations, run_id, host_boot_id, lab)
        return BlackoutResumeFacts(run_id, state_identity, lab.sha256, host_boot_id, run["start_utc"], identity, rows)


def verify_recovered_journals(
    state: Path, *, lab: SmokeLab, spec: RunSpec, resume: BlackoutResumeFacts,
) -> BlackoutRecoveryFacts:
    """Verify recovery and pin the journal rows that belong in the sealed lifecycle artifact."""
    if type(resume) is not BlackoutResumeFacts:
        raise BlackoutJournalError("Recovery qualification requires the original resume receipt")
    with _journals(state, lab) as (controller, mutations, state_identity):
        if (state_identity, lab.sha256) != (resume.state_identity, resume.lab_binding_sha256):
            raise BlackoutJournalError("Recovery differs from the registered resume deployment")
        if _pending_runs(controller) or _pending_mutations(mutations):
            raise BlackoutJournalError("Recovery left pending controller or provider operations")
        run_id = _run(resume.run_id)
        runs = tuple(controller.execute("SELECT * FROM runs WHERE run_id = ? LIMIT 2", (run_id,)))
        if len(runs) != 1:
            raise BlackoutJournalError("Recovery cannot find the original run allocation")
        run, = runs
        _require_spec(run, spec)
        if (
            run["start_utc"] != resume.started_utc or _utc(run["end_utc"]) < _utc(resume.started_utc)
            or (run["outcome"], run["cleanup"], run["exit_code"]) != (Outcome.INTERRUPTED, CleanupStatus.VERIFIED, None)
            or run["evidence"] != EvidenceStatus.PARTIAL
            or (run["reset_required"], run["collection_attempted"], run["pending"], run["publication_pending"]) != (1, 1, 0, 0)
        ):
            raise BlackoutJournalError("Recovery did not finish the original run as a verified interruption")
        if _run_identity(mutations, run_id, resume.host_boot_id, lab) != resume.identity:
            raise BlackoutJournalError("Recovery changed the original process or console enrollment")
        rows = _lifecycle_rows(controller, run_id)
        if tuple(row.phase for row in rows) != _EXECUTION_PHASES + _RECOVERY_PHASES:
            raise BlackoutJournalError("Recovery did not follow the required lifecycle")
        if rows[:len(_EXECUTION_PHASES)] != resume.execution_rows:
            raise BlackoutJournalError("Recovery changed the original execution lifecycle prefix")
        if rows[-2].timestamp_utc != run["end_utc"]:
            raise BlackoutJournalError("Recovery lifecycle finish differs from the terminal run timestamp")
        operations = _acknowledged_operations(mutations, run_id)
        if operations not in (_STARTUP + _RESET, _STARTUP + (Mutation.STOP,) + _RESET):
            raise BlackoutJournalError("Recovery did not acknowledge the expected provider cleanup operations")
        # The publisher exports through FINISH. Its own PUBLISH entry remains journal-only.
        lifecycle = encode_controller_lifecycle(rows[:-1], run_id=run_id)
        return BlackoutRecoveryFacts(Mutation.STOP in operations, sha256(lifecycle).hexdigest())


def verify_reset_ready(state: Path, *, lab: SmokeLab, spec: RunSpec, resume: BlackoutResumeFacts) -> None:
    """Allow a single contention test only after complete collection and before the first reset intent."""
    with _journals(state, lab) as (controller, mutations, state_identity):
        pending = _pending_runs(controller)
        if len(pending) != 1 or _pending_mutations(mutations):
            raise BlackoutJournalError("Reset contention requires one run with settled provider calls")
        run, = pending
        _require_spec(run, spec)
        run_id = _run(run["run_id"])
        if (
            (state_identity, lab.sha256, run_id, run["start_utc"]) != (
                resume.state_identity, resume.lab_binding_sha256, resume.run_id, resume.started_utc,
            )
            or lab.fixture_id != BLACKOUT_SMOKE_FIXTURE_ID or spec.fixture_id != lab.fixture_id
            or spec.fixture_sha256 != BLACKOUT_SMOKE_FIXTURE_SHA256
            or (run["end_utc"], run["outcome"], run["cleanup"]) != (None, None, CleanupStatus.NOT_REQUIRED)
            or (run["reset_required"], run["collection_attempted"], run["publication_pending"]) != (1, 1, 1)
            or (run["exit_code"], run["evidence"]) != (0, EvidenceStatus.COMPLETE)
            or _run_identity(mutations, run_id, resume.host_boot_id, lab) != resume.identity
            or _acknowledged_operations(mutations, run_id) != _STARTUP
        ):
            raise BlackoutJournalError("Reset contention requires the complete original smoke observation")
        rows = _lifecycle_rows(controller, run_id)
        expected = (*_EXECUTION_PHASES, Phase.STOP, Phase.FINALIZE, Phase.RESET)
        if tuple(row.phase for row in rows) != expected or rows[:len(_EXECUTION_PHASES)] != resume.execution_rows:
            raise BlackoutJournalError("Reset contention requires the first reset after normal shutdown and collection")


def _natural_reset_mutations(db: sqlite3.Connection, run_id: str) -> tuple[tuple[int, str, str, str], ...]:
    expected = _STARTUP + _RESET
    calls = _rows(
        db, """SELECT sequence,operation,started_utc,acknowledged_utc FROM mutations
               WHERE run_id = ? ORDER BY sequence LIMIT ?""",
        run_id, len(expected) + 1,
    )
    if tuple(call[1] for call in calls) != expected:
        raise BlackoutJournalError("The fault run requires natural shutdown and one acknowledged baseline reset")
    previous = 0
    for sequence, _, start, ack in calls:
        if type(sequence) is not int or sequence <= previous or not _is_journal_utc(start) or not _is_journal_utc(ack):
            raise BlackoutJournalError("The fault run requires valid mutation sequences and acknowledgment timestamps")
        previous = sequence
    return calls


def verify_fault_journals(
    state_root: Path, lab: SmokeLab, run_id: str, *, fault: str, spec: RunSpec, resume: BlackoutResumeFacts,
) -> BlackoutFaultFacts:
    """Check a naturally stopped smoke run against its pre-fault execution receipt and exact failure path."""
    if type(fault) is not str or fault not in _FAULT_TAILS:
        raise BlackoutJournalError("Unknown Blackout qualification fault")
    if type(resume) is not BlackoutResumeFacts or type(run_id) is not str or resume.run_id != run_id:
        raise BlackoutJournalError("Fault qualification requires the original resume receipt for this run")
    with _journals(state_root, lab) as (controller, mutations, state_identity):
        if (state_identity, lab.sha256) != (resume.state_identity, resume.lab_binding_sha256):
            raise BlackoutJournalError("Fault qualification differs from the registered resume deployment")
        if _pending_runs(controller) or _pending_mutations(mutations):
            raise BlackoutJournalError("Fault qualification left pending controller or provider operations")
        runs = tuple(controller.execute("SELECT * FROM runs WHERE run_id = ? LIMIT 2", (_run(run_id),)))
        if len(runs) != 1:
            raise BlackoutJournalError("Fault qualification requires the original run allocation")
        run, = runs
        _require_spec(run, spec)
        if (
            lab.fixture_id != BLACKOUT_SMOKE_FIXTURE_ID or spec.fixture_id != lab.fixture_id
            or spec.fixture_sha256 != BLACKOUT_SMOKE_FIXTURE_SHA256
        ):
            raise BlackoutJournalError("Fault qualification requires the reviewed Blackout smoke fixture")
        expected_result = (None, EvidenceStatus.PARTIAL) if fault == "console-overflow" else (0, EvidenceStatus.COMPLETE)
        if (
            run["start_utc"] != resume.started_utc or not _is_journal_utc(run["start_utc"])
            or _utc(run["end_utc"]) < _utc(resume.started_utc)
            or (run["outcome"], run["cleanup"]) != (Outcome.FAILED, CleanupStatus.VERIFIED)
            or (run["exit_code"], run["evidence"]) != expected_result
            or (run["reset_required"], run["collection_attempted"], run["pending"], run["publication_pending"]) != (1, 1, 0, 0)
        ):
            raise BlackoutJournalError("The terminal run does not match the selected Blackout fault")
        identity = _run_identity(mutations, run_id, resume.host_boot_id, lab)
        if identity != resume.identity:
            raise BlackoutJournalError("Fault qualification changed the original process or console enrollment")
        _natural_reset_mutations(mutations, run_id)

        expected = tuple((phase, None) for phase in _EXECUTION_PHASES) + _FAULT_TAILS[fault]
        rows = _read_lifecycle(controller, run_id, len(expected))
        if tuple((row.phase, row.error) for row in rows) != expected:
            raise BlackoutJournalError("The recorded lifecycle differs from the selected Blackout fault")
        if rows[:len(_EXECUTION_PHASES)] != resume.execution_rows:
            raise BlackoutJournalError("Fault qualification changed the original execution lifecycle prefix")
        # A reset retry adds another FINISH but must preserve the first terminal timestamp.
        first_finish = next(row for row in rows if row.phase is Phase.FINISH)
        if first_finish.timestamp_utc != run["end_utc"]:
            raise BlackoutJournalError("The first lifecycle finish differs from the terminal run timestamp")
        lifecycle = encode_controller_lifecycle(rows[:-1], run_id=run_id)
        return BlackoutFaultFacts(
            run_id, run["start_utc"], run["end_utc"], identity, False,
            sha256(lifecycle).hexdigest(), rows[:-1],
        )


def _quota_terminal(run: sqlite3.Row, spec: RunSpec, *, pending: bool) -> None:
    _require_spec(run, spec)
    if (
        (run["outcome"], run["cleanup"]) != (Outcome.COMPLETED, CleanupStatus.VERIFIED)
        or run["evidence"] != EvidenceStatus.COMPLETE
        or (run["exit_code"], run["reset_required"], run["collection_attempted"]) != (0, 1, 1)
        or (run["pending"], run["publication_pending"]) != (int(pending), int(pending))
        or not _is_journal_utc(run["start_utc"]) or not _is_journal_utc(run["end_utc"])
        or _utc(run["end_utc"]) < _utc(run["start_utc"])
    ):
        raise BlackoutJournalError("Quota qualification requires a successful terminal smoke run with verified cleanup")


def verify_quota_journals(
    state: Path, lab: SmokeLab, run_id: str, *, spec: RunSpec, host_boot_id: str, stage: str,
) -> BlackoutQuotaFacts:
    """Check a clean baseline or one publication fault before, during and after recovery.

    The controller records a capacity diagnostic. The caller must establish the
    exact kernel error independently and compare the pending and recovered facts.
    """
    if type(stage) is not str or stage not in _QUOTA_PUBLICATION:
        raise BlackoutJournalError("Unknown Blackout quota qualification stage")
    with _journals(state, lab) as (controller, mutations, state_identity):
        facts, _ = _quota_observation(
            controller, mutations, state_identity, lab, run_id, spec=spec, host_boot_id=host_boot_id, stage=stage,
        )
        return facts


def _quota_observation(
    controller: sqlite3.Connection, mutations: sqlite3.Connection, state_identity: LogIdentity,
    lab: SmokeLab, run_id: str, *, spec: RunSpec, host_boot_id: str, stage: str,
) -> tuple[BlackoutQuotaFacts, tuple[TerminalLifecycleRow, ...]]:
    if (
        type(spec) is not RunSpec or lab.fixture_id != BLACKOUT_SMOKE_FIXTURE_ID
        or spec.fixture_id != lab.fixture_id or spec.fixture_sha256 != BLACKOUT_SMOKE_FIXTURE_SHA256
    ):
        raise BlackoutJournalError("Quota qualification requires the reviewed Blackout smoke fixture")
    runs = tuple(controller.execute("SELECT * FROM runs WHERE run_id = ? LIMIT 2", (_run(run_id),)))
    if len(runs) != 1 or _pending_mutations(mutations):
        raise BlackoutJournalError("Quota qualification requires the original run with settled provider calls")
    run, = runs
    pending = stage in ("publishing", "pending")
    _quota_terminal(run, spec, pending=pending)
    active = _pending_runs(controller)
    if stage == "baseline" and len(active) == 1 and active[0]["run_id"] != run_id:
        # The previous bundle must remain readable while the second run
        # awaits publication. Its own journal must already be settled.
        _quota_terminal(active[0], spec, pending=True)
    elif tuple(row["run_id"] for row in active) != ((run_id,) if pending else ()):
        raise BlackoutJournalError("The pending Blackout allocation differs from the quota stage")

    identity = _run_identity(mutations, run_id, host_boot_id, lab)
    calls = _natural_reset_mutations(mutations, run_id)
    if stage != "baseline" and mutations.execute(
        "SELECT 1 FROM mutations WHERE sequence >= ? AND run_id != ? LIMIT 1", (calls[0][0], run_id),
    ).fetchone() is not None:
        raise BlackoutJournalError("Another provider call overlapped or followed the quota run")
    if (
        controller.execute("SELECT 1 FROM paused_reports WHERE run_id = ?", (run_id,)).fetchone() is not None
        or mutations.execute("SELECT 1 FROM simulator_ready_records WHERE run_id = ?", (run_id,)).fetchone() is not None
    ):
        raise BlackoutJournalError("A quota run cannot include a paused qualification or simulator record")
    expected = tuple((phase, None) for phase in _QUOTA_LIFECYCLE) + _QUOTA_PUBLICATION[stage]
    rows = _read_lifecycle(controller, run_id, len(expected))
    if tuple((row.phase, row.error) for row in rows) != expected:
        raise BlackoutJournalError("The recorded lifecycle differs from the quota publication stage")
    # Only the original prefix through FINISH belongs to the sealed export.
    # Retain publication rows independently to detect changes across retry.
    boundary = len(_QUOTA_LIFECYCLE)
    exported = rows[:boundary]
    if exported[-1].timestamp_utc != run["end_utc"]:
        raise BlackoutJournalError("The quota run's lifecycle finish differs from its terminal timestamp")
    lifecycle = encode_controller_lifecycle(exported, run_id=run_id)
    facts = BlackoutQuotaFacts(
        run_id, run["start_utc"], run["end_utc"], identity, False, sha256(lifecycle).hexdigest(), exported,
        state_identity, lab.sha256, host_boot_id, calls, rows[boundary],
        rows[boundary + 1] if stage in ("pending", "recovered") else None, spec,
    )
    return facts, rows


def _quota_history(
    state: Path, lab: SmokeLab, records: tuple[BlackoutQuotaFacts, ...],
) -> dict[str, object]:
    """Reread the entire dedicated qualification under one set of journal pins."""
    if len(records) not in (1, 2) or any(type(record) is not BlackoutQuotaFacts for record in records):
        raise BlackoutJournalError("Quota history requires verified journal observations")
    baseline = records[0]
    spec = baseline.spec
    if type(spec) is not RunSpec:
        raise BlackoutJournalError("Quota history requires the original run specification")
    with _journals(state, lab) as (controller, mutations, state_identity):
        roster = tuple(sorted((_run(record.run_id),) for record in records))
        if (
            len(set(roster)) != len(records)
            or _rows(controller, "SELECT run_id FROM runs ORDER BY run_id LIMIT 3") != roster
            or _rows(mutations, "SELECT run_id FROM enrollments ORDER BY run_id LIMIT 3") != roster
            or _rows(mutations, "SELECT run_id FROM simulator_host_boots ORDER BY run_id LIMIT 3") != roster
            or _pending_runs(controller) or _pending_mutations(mutations)
            or controller.execute("SELECT 1 FROM paused_reports LIMIT 1").fetchone() is not None
            or mutations.execute("SELECT 1 FROM simulator_ready_records LIMIT 1").fetchone() is not None
        ):
            raise BlackoutJournalError("Quota history requires only the settled enrolled qualification runs")

        history: dict[str, object] = {"schema_version": 1, "scope": "blackout-quota-journals"}
        events: list[str] = []
        calls: list[str] = []
        stages = ("baseline", "recovered")[:len(records)]
        for stage, record in zip(stages, records, strict=True):
            observed, rows = _quota_observation(
                controller, mutations, state_identity, lab, record.run_id, spec=spec, host_boot_id=baseline.host_boot_id,
                stage=stage,
            )
            if observed != record:
                raise BlackoutJournalError("A quota journal observation changed during verification")
            history[stage] = asdict(observed)
            if stage == "recovered":
                if not observed.follows_generation(baseline):
                    raise BlackoutJournalError("Blackout quota controls require distinct QEMU generations in launch order on one host boot")
                # The per-run facts must match the pending inputs. The settled
                # report additionally binds the recovery and retry timestamps.
                retry = len(_QUOTA_LIFECYCLE) + len(_QUOTA_PUBLICATION["pending"])
                history["retry"] = [asdict(row) for row in rows[retry:]]
            events.extend([record.run_id] * len(rows))
            calls.extend([record.run_id] * len(observed.mutation_rows))

        # A fresh controller starts both sequences at one. Check every slot,
        # including orphan rows that per-run queries would never see.
        if (
            _rows(controller, "SELECT sequence,run_id FROM events ORDER BY sequence LIMIT ?", len(events) + 1)
            != tuple(enumerate(events, 1))
            or _rows(mutations, "SELECT sequence,run_id FROM mutations ORDER BY sequence LIMIT ?", len(calls) + 1)
            != tuple(enumerate(calls, 1))
        ):
            raise BlackoutJournalError("Quota history requires consecutive baseline and recovery sequences")
        return history


def require_quota_baseline(state: Path, lab: SmokeLab, baseline: BlackoutQuotaFacts) -> None:
    """Check the original control is the only completed run before dispatch."""
    _quota_history(state, lab, (baseline,))


def quota_journal_digest(
    state: Path, lab: SmokeLab, baseline: BlackoutQuotaFacts, recovered: BlackoutQuotaFacts,
) -> str:
    """Commit the registered pair, its provider calls and the publication-only retry."""
    document = _quota_history(state, lab, (baseline, recovered))
    return sha256(canonical_json(document)).hexdigest()
