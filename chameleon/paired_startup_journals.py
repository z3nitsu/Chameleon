# SPDX-License-Identifier: GPL-3.0-or-later
"""Match sealed simulator startup to the protected history of a settled pair."""

import sqlite3
import stat
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path

from .config import ConfigurationError
from .controller import CleanupStatus, EvidenceStatus, LifecycleEvent, Outcome, Phase, RunRecord
from .controller_status import (
    ControllerStatus, JournalEntry, _ROW_LIMIT, _controller_database, _identity, _operator_path, _read_database,
    inspect_controller_status,
)
from .evidence import EvidenceBundle
from .evidence_manifest import EvidenceManifest, experiment_id
from .network_smoke_store import verify_paired_raw_collectors
from .paired_host_admission import PairedHostAdmission
from .paired_idle_preflight import PairedIdlePreflight
from .paired_launch import PairedQualification
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .paired_network_smoke_evidence import PAIRED_ENROLLMENT_ARTIFACT, PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX
from .paired_qualification import verify_launch_qualification
from .paired_run_journal import (
    PairedSimulatorReady, _facts_sha256, _require_role_identities, read_retained_before_start, read_retained_role_journal,
)
from .paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB, paired_journal_revisions
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_link import LinkRole
from .smoke_journal import Mutation, _digest


def _attempts(history: tuple[JournalEntry, ...]) -> list[LifecycleEvent]:
    """Associate each diagnostic with its phase entry, preserving the raw journal separately."""
    steps: list[LifecycleEvent] = []
    for entry in history:
        event = entry.event
        if event.error is None:
            steps.append(event)
        elif event.phase is Phase.PUBLISH and event.error == "PublisherUnavailable":
            # A controller reopened without a publisher records this before entering the stage.
            steps.append(event)
        elif (
            steps and steps[-1].phase is event.phase and steps[-1].error is None
            and event.phase not in (Phase.FINISH, Phase.RECOVER)
        ):
            steps[-1] = event
        else:
            raise ConfigurationError("The controller diagnostic lacks its matching phase entry")
    return steps


def _require_lifecycle(history: tuple[JournalEntry, ...], record: RunRecord) -> None:
    events = _attempts(history)
    phases = tuple(event.phase for event in events)
    initial = (Phase.VALIDATE, Phase.VERIFY_IDLE, Phase.RESTORE, Phase.APPLY_WORLD, Phase.PREPARE_COLLECTION, Phase.VERIFY_LIVE)
    if phases[:len(initial)] != initial or any(event.error for event in events[:len(initial) - 1]):
        raise ConfigurationError("The controller lacks the paired startup phases")
    # A readiness prefix can survive a failure within verify-live, before execute.
    index = len(initial)
    if phases[index:index + 1] == (Phase.EXECUTE,):
        if events[index - 1].error:
            raise ConfigurationError("Analysis execution follows a failed live admission")
        index += 1
    elif record.outcome is Outcome.COMPLETED:
        raise ConfigurationError("A completed paired fixture requires an execution phase")

    # Recovery may restart interrupted cleanup. Once cleanup is verified,
    # recovery can only retry publication, without another stop or reset.
    allowed = {Phase.STOP, Phase.RECOVER}
    finalized = settled = False
    first_finish = None
    for position in range(index, len(events)):
        event = events[position]
        phase = event.phase
        if phase not in allowed:
            raise ConfigurationError("The paired controller has inconsistent cleanup or publication phases")
        allowed = {Phase.RECOVER}
        if phase is Phase.RECOVER:
            allowed.add(Phase.PUBLISH if settled else Phase.STOP)
        elif phase is Phase.STOP:
            allowed.add(Phase.FINISH)
            if not event.error:
                allowed.add(Phase.FINALIZE)
                if finalized and record.evidence is EvidenceStatus.COMPLETE:
                    allowed.add(Phase.RESET)
        elif phase is Phase.FINALIZE:
            finalized = not event.error
            allowed.add(Phase.RESET)
        elif phase is Phase.RESET:
            allowed.add(Phase.FINISH)
            if not event.error:
                allowed.add(Phase.VERIFY_IDLE)
        elif phase is Phase.VERIFY_IDLE:
            allowed.add(Phase.FINISH)
        elif phase is Phase.FINISH:
            first_finish = first_finish or event.timestamp_utc
            settled = phases[position - 1] is Phase.VERIFY_IDLE and not events[position - 1].error
            if settled:
                allowed.add(Phase.PUBLISH)
    if first_finish != record.end_utc or phases[-1] is not Phase.PUBLISH or events[-1].error:
        raise ConfigurationError("The paired controller lacks a settled publication after cleanup")
    if record.outcome is Outcome.COMPLETED and any(
        event.error or event.phase is Phase.RECOVER for event in events[:phases.index(Phase.FINISH)]
    ):
        raise ConfigurationError("The completed controller record conflicts with its original execution")


def _require_controller(
    status: ControllerStatus, lab: PairedNetworkSmokeLab, manifest: EvidenceManifest,
) -> tuple[RunRecord, tuple[JournalEntry, ...]]:
    record, history = status.record, status.history
    if (
        record is None or record.pending or record.publication_pending or not history
        or record.cleanup is not CleanupStatus.VERIFIED
        or (record.lab_id, record.lab_binding_sha256, record.spec) != (lab.lab_id, lab.sha256, lab.run_spec)
        or (record.run_id, record.start_utc, record.end_utc, record.outcome, record.exit_code, record.cleanup, record.evidence)
        != (manifest.run.experiment_id, manifest.run.started_at, manifest.ended_at, manifest.outcome,
            manifest.exit_code, manifest.cleanup, manifest.evidence_status)
    ):
        raise ConfigurationError("Startup verification requires the matching settled controller and sealed run")
    _require_lifecycle(history, record)
    return record, history


def _require_readiness_row(db: sqlite3.Connection, ready: PairedSimulatorReady) -> None:
    # This one journal can contain a startup prefix larger than a controller row.
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _ROW_LIMIT + MAX_SIMULATOR_STARTUP_BYTES)
    rows = db.execute(
        "SELECT run_id, before_start_sha256, analysis_identity_sha256, simulator_identity_sha256, "
        "prefix, prefix_sha256, observed_size_bytes, link_offset, link_length, service_offset, service_length, "
        "observation_sha256 FROM paired_simulator_ready WHERE run_id = ? LIMIT 2",
        (ready.run_id,),
    ).fetchall()
    if len(rows) != 1 or any(
        type(actual) is not type(expected) or actual != expected
        for actual, expected in zip(rows[0], ready.journal_values(), strict=True)
    ):
        raise ConfigurationError("The simulator readiness journal differs from the sealed prefix or role identities")


def _corroborate(
    state: Path, lab: PairedNetworkSmokeLab, bundle: EvidenceBundle, status: ControllerStatus,
    expected_idle: PairedIdlePreflight | None, qualification: PairedQualification | None,
) -> dict[str, object]:
    manifest = bundle.manifest
    record, history = _require_controller(status, lab, manifest)
    run_id = record.run_id
    retained = verify_paired_raw_collectors(bundle, bundle.events())
    if retained is None or retained[0] != lab.provenance:
        raise ConfigurationError("The sealed simulator startup differs from the expected paired provenance")
    _, startup = retained
    if startup is None or startup.host_admission is None:
        raise ConfigurationError("Startup verification requires the sealed host admission record")
    admission = startup.host_admission
    topology, logs = lab.analysis.topology, lab.analysis.log
    if admission.capture_scope is not None and admission.capture_scope != (topology.namespace, topology.analysis_ifindex):
        raise ConfigurationError("The recorded capture scope differs from the enrolled analysis TAP")
    role_inputs = (
        (LinkRole.ANALYSIS, lab.analysis.sha256, logs.provider.logs.serial.directory_identity, _ANALYSIS_DB),
        (LinkRole.SIMULATOR, lab.simulator.sha256, logs.simulator_serial.directory_identity, _SIMULATOR_DB),
    )
    with ExitStack() as stack:
        def read(name: str) -> sqlite3.Connection:
            path = stack.enter_context(_controller_database(state, name=name, max_file_bytes=None))
            return stack.enter_context(_read_database(path))

        paired = read(_PAIRED_RUN_DB)
        before = read_retained_before_start(
            paired, run_id, deployment_sha256=lab.sha256, analysis_sha256=lab.analysis.sha256,
            simulator_sha256=lab.simulator.sha256,
        )
        if before != admission.before_start or before.host_boot_id != topology.namespace.boot_id:
            raise ConfigurationError("The before-start journal differs from the sealed host admission or enrolled boot")
        if expected_idle is not None and (
            type(expected_idle) is not PairedIdlePreflight or expected_idle.deployment_sha256 != lab.sha256
            or not before.matches_host(expected_idle.provider, expected_idle.link)
        ):
            raise ConfigurationError("The idle deployment, provider or link policy differs from the recorded admission")

        identities = []
        roles = {}
        for role, deployment, directory, name in role_inputs:
            identity, operations = read_retained_role_journal(
                read(name), run_id, role=role, deployment_sha256=deployment,
                host_boot_id=before.host_boot_id, directory=directory,
            )
            resumed = Mutation.RESUME in operations
            if role is LinkRole.SIMULATOR and not resumed:
                raise ConfigurationError("Simulator readiness requires acknowledged simulator resume")
            if role is LinkRole.ANALYSIS:
                if resumed and not any(entry.event.phase is Phase.EXECUTE and not entry.event.error for entry in history):
                    raise ConfigurationError("Analysis resume lacks the controller execution phase")
                pre_resume = {PAIRED_ENROLLMENT_ARTIFACT, PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX}
                if not resumed and (
                    record.exit_code is not None or manifest.event_count or record.evidence is not EvidenceStatus.UNAVAILABLE
                    or any(item.artifact_id not in pre_resume for item in manifest.artifacts)
                ):
                    raise ConfigurationError("Recorded analysis activity lacks acknowledged analysis resume")
            identities.append(identity)
            roles[role.value] = {
                "identity_sha256": _facts_sha256(identity), "resume_acknowledged": resumed,
                "acknowledged_operations": [item.value for item in operations],
            }

        _require_role_identities(
            *identities, provider_generation=(logs.provider.daemon.pid, logs.provider.daemon.start_ticks),
            blank_definitions=lab.blank_definitions,
        )
        link, service = startup.readiness.link, startup.readiness.service
        ready = PairedSimulatorReady(
            run_id=run_id, before_start_sha256=before.sha256, analysis=identities[0], simulator=identities[1],
            prefix=startup.prefix, observed_size_bytes=admission.observed_size_bytes,
            link_offset=link.offset, link_length=link.length, service_offset=service.offset, service_length=service.length,
        )
        _require_readiness_row(paired, ready)
        if admission != PairedHostAdmission.from_journal(
            before, ready, capture_scope=admission.capture_scope, retain_role_identities=admission.role_identities is not None,
        ):
            raise ConfigurationError("The paired startup journals differ from the sealed host admission")

    launch = before.qualification
    if launch is not None:
        launch.finished.clock.require_link_scope(topology.namespace)
    if qualification is not None:
        if launch is None:
            raise ConfigurationError("The original startup has no sealed paired qualification")
        verified = verify_launch_qualification(lab, state, qualification)
        if (
            launch != verified.record(launch.link_started_ns)
            or before.provider_sha256 != verified.before.provider_sha256
            or before.host_policy_sha256 != verified.before.host_policy_sha256
        ):
            raise ConfigurationError("The paired qualification differs from the sealed launch or its host policy")
    return {
        "ok": True, "schema_version": 2 if launch is not None else 1, "scope": "paired-startup-journals",
        **({"qualification": {
            "record": asdict(launch), "reports_verified": qualification is not None,
            **({"report_requirements": {
                "quiet_link": qualification.require_quiet_link, "stable_framing": qualification.require_stable_framing,
            }} if qualification is not None else {}),
            "live_containment_verified": False,
        }} if launch is not None else {}),
        "run_id": run_id, "manifest_sha256": manifest.sha256, "deployment_sha256": lab.sha256,
        "before_start_sha256": before.sha256, "readiness_sha256": ready.sha256,
        "startup": {
            "artifact_id": PAIRED_STARTUP_ARTIFACT, "sha256": ready.prefix_sha256, "size_bytes": len(ready.prefix),
            "link": {"offset": link.offset, "length": link.length},
            "service": {"offset": service.offset, "length": service.length},
        },
        "roles": roles, "outcome": record.outcome, "cleanup": record.cleanup, "evidence": record.evidence,
        "diagnostics": [
            {"sequence": entry.sequence, **asdict(entry.event)} for entry in history if entry.event.error is not None
        ],
    }


def verify_paired_startup_journals(
    state: Path, lab: PairedNetworkSmokeLab, *, run_id: str, manifest_sha256: str, evidence_root: Path | None = None,
    expected_idle: PairedIdlePreflight | None = None, qualification: PairedQualification | None = None,
) -> dict[str, object]:
    """Inspect retained records without opening a controller session or contacting the provider."""
    try:
        run_id, pin = experiment_id(run_id), _digest(manifest_sha256)
        state = state.absolute()
        revisions = paired_journal_revisions(state)
        status = inspect_controller_status(state, run_id=run_id, include_history=True)
        if evidence_root is None:
            if lab.evidence_storage is not None:
                raise ConfigurationError("Select the separately retained evidence with --evidence-root")
            evidence_root = state / "evidence"
        root = evidence_root.absolute()
        initial = root.lstat()
        if not stat.S_ISDIR(initial.st_mode) or not _operator_path(initial) or root.resolve(strict=True) != root:
            raise ConfigurationError("Paired startup requires a protected evidence directory")
        directory = root / run_id
        selected = directory.lstat()
        if not stat.S_ISDIR(selected.st_mode) or not _operator_path(selected):
            raise ConfigurationError("Paired startup requires a protected run directory")
        bundle = EvidenceBundle.open(root, run_id)
        if bundle.manifest.sha256 != pin:
            raise ConfigurationError("The sealed startup manifest differs from the supplied digest")
        result = _corroborate(state, lab, bundle, status, expected_idle, qualification)
        if inspect_controller_status(state, run_id=run_id, include_history=True) != status:
            raise ConfigurationError("The controller record changed during startup verification")
        if _identity(root.lstat()) != _identity(initial) or root.resolve(strict=True) != root:
            raise ConfigurationError("The paired evidence root changed during verification")
        # Recheck the selected revision after the independent SQLite reads. Hash every
        # artifact here so a late change to a non-startup file also invalidates readback.
        final = EvidenceBundle.open(root, run_id)
        if final.manifest.sha256 != pin:
            raise ConfigurationError("The selected manifest changed during startup verification")
        final.verify()
        if _identity(directory.lstat()) != _identity(selected):
            raise ConfigurationError("The selected evidence changed during startup verification")
        if paired_journal_revisions(state) != revisions:
            raise ConfigurationError("The paired journals changed during startup verification")
        return result
    except ConfigurationError:
        raise
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as exc:
        raise ConfigurationError("Could not verify the retained paired startup evidence and journals") from exc
