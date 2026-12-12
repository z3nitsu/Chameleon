# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify process-death recovery on one enrolled, disposable Blackout VM."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import json
import multiprocessing
from multiprocessing.connection import Connection
from multiprocessing.process import BaseProcess
import os
from pathlib import Path
import platform
import signal
import sqlite3
import sys
from time import monotonic, monotonic_ns

from chameleon.blackout_observation_evidence import verify_blackout_observation_events
from chameleon.blackout_profile import BLACKOUT_SMOKE_FIXTURE_ID
from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RecoveryRequired, RunCancelled, RunSpec
from chameleon.controller_lifecycle_evidence import CONTROLLER_LIFECYCLE_COLLECTOR
from chameleon.events import Event, Lifecycle
from chameleon.evidence import EvidenceBundle, EvidenceError
from chameleon.evidence_manifest import _SHA256, experiment_id
from chameleon.host_link_identity import HostLinkIdentityError, read_host_boot_id
from chameleon.libvirt_control import BoundLibvirtControl
from chameleon.qemu_resource_capture import (
    MAX_QEMU_RESOURCE_CAPTURE_BYTES, QEMU_RESOURCE_COLLECTOR, _decode_resource_records,
)
from chameleon.run_cancellation import cancellation_signals
from chameleon.smoke_backend import smoke_run_spec
from chameleon.smoke_cli import (
    _bind_blackout_evidence, _blackout_state_identity, _prepare_state, _private_path, _read_operator_file,
    load_smoke_lab, run_blackout_command,
)
from chameleon.smoke_control import SmokeLab, SmokeLibvirtControl, _generation
from chameleon.smoke_evidence import SMOKE_COLLECTOR_PROFILES, SMOKE_REQUIRED_COVERAGE
from chameleon.smoke_journal import Mutation, ProcessGeneration, SmokeJournal
from chameleon.storage import StorageReceipt
from chameleon.virtualization import PreflightError
from chameleon.worlds import validate_world
from tools.blackout_recovery_journal import (
    BlackoutJournalError, BlackoutResumeFacts, _EXECUTION_PHASES, _RECOVERY_PHASES,
    observe_acknowledged_resume, verify_idle_journals, verify_recovered_journals,
)


_SCOPE = "native-blackout-controller-process-death"
_STARTUP_SECONDS = 180
_CUT_SECONDS = 10
_STOP_SECONDS = 150
_REAP_SECONDS = 5


class QualificationError(ValueError):
    """The enrolled lab did not meet a required qualification check."""


@dataclass(frozen=True, slots=True)
class _Job:
    lab_path: Path
    state: Path
    world_path: Path
    deployment: str
    spec: RunSpec
    state_identity: LogIdentity
    host_boot: str


@dataclass(frozen=True, slots=True)
class _Baseline:
    evidence_root: Path
    evidence_identity: LogIdentity
    storage: StorageReceipt


def _check_launch(job: _Job, lab: SmokeLab, spec: RunSpec) -> None:
    if (
        lab.sha256 != job.deployment or spec != job.spec or read_host_boot_id() != job.host_boot
        or _blackout_state_identity(job.state, os.geteuid()) != job.state_identity
    ):
        raise QualificationError("The Blackout enrollment, world, or host changed before launch")


class _InterruptedControl(SmokeLibvirtControl):
    def __init__(self, lab: SmokeLab, journal: SmokeJournal, pipe: Connection) -> None:
        super().__init__(lab, journal)
        self._pipe = pipe

    def wait_for_shutdown(
        self, budget: Budget, *, on_running: Callable[[ProcessGeneration], None] | None = None,
    ) -> bool:
        self._require_current_boot(budget)
        identity = self._journal.identity(budget.run_id)
        if identity is None or identity.process is None or not self._journal.acknowledged(budget.run_id, Mutation.RESUME):
            raise QualificationError("The recovery cut requires an acknowledged resume and pinned QEMU generation")
        reason, name, active = self._status(budget)
        if active is None:
            return super().wait_for_shutdown(budget, on_running=on_running)
        if reason != b"running (unpaused)" or active != identity.process.active_id:
            raise QualificationError("The admitted Blackout VM was not running at the recovery cut")
        self._check_owned_profile(budget, identity, self._inactive(budget), active=active)
        if _generation(self._active_runtime(name, active, budget)) != identity.process:
            raise QualificationError("The running VM did not match its admitted QEMU generation")
        if on_running is not None:
            on_running(identity.process)
        self._require_current_boot(budget)
        final = self._status(budget)
        if final[2] is None:
            return super().wait_for_shutdown(budget, on_running=on_running)
        if final != (reason, name, active):
            raise QualificationError("The admitted Blackout VM changed during running-cut inspection")
        # A delayed supervisor must not act on an expired notification. Leave a
        # short grace period for a timely interruption to reach the parked worker.
        deadline_ns = monotonic_ns() + _CUT_SECONDS * 1_000_000_000
        self._pipe.send_bytes(budget.run_id.encode("ascii") + deadline_ns.to_bytes(8, "big"))
        self._pipe.poll(_CUT_SECONDS + _REAP_SECONDS)
        raise RunCancelled("The supervisor released the recovery cut without interrupting the controller")


def _run_worker(pipe: Connection, job: _Job) -> None:
    def factory(lab: SmokeLab, journal: SmokeJournal, spec: RunSpec) -> SmokeLibvirtControl:
        _check_launch(job, lab, spec)
        return _InterruptedControl(lab, journal, pipe)

    with pipe:
        try:
            run_blackout_command("run", lab_path=job.lab_path, state_path=job.state, world_path=job.world_path,
                                 control_factory=factory)
        except Exception:
            raise SystemExit(1) from None


@contextmanager
def _worker(target: Callable[..., None], *args: object) -> Iterator[tuple[Connection, BaseProcess]]:
    context = multiprocessing.get_context("spawn")
    supervisor, worker = context.Pipe()
    child = context.Process(target=target, args=(worker, *args), daemon=True)
    with supervisor, worker:
        try:
            child.start()
            worker.close()
            yield supervisor, child
        finally:
            supervisor.close()
            if child.pid is not None and child.is_alive():
                # Only the explicit resume cut uses SIGKILL. Otherwise request normal cancellation.
                child.terminate()
                child.join(_STOP_SECONDS)
                if child.is_alive():
                    raise QualificationError("The owned worker did not finish after cooperative cancellation")
            child.close()


def _receive(pipe: Connection, maximum: int, timeout: float, message: str) -> bytes:
    if not pipe.poll(timeout):
        raise QualificationError(message)
    try:
        return pipe.recv_bytes(maxlength=maximum)
    except (EOFError, OSError) as exc:
        raise QualificationError(message) from exc


def _interrupt(job: _Job, lab: SmokeLab, *, cancelled: Callable[[], bool] = lambda: False) -> BlackoutResumeFacts:
    if cancelled():
        raise QualificationError("The qualification was cancelled before launch")
    with _worker(_run_worker, job) as (pipe, child):
        limit = monotonic() + _STARTUP_SECONDS
        while not pipe.poll(0.2):
            if cancelled() or monotonic() >= limit:
                raise QualificationError("The owned controller did not reach the running cut before cancellation or timeout")
        cut = _receive(pipe, 40, 0, "The owned controller did not reach the acknowledged running cut")
        deadline = int.from_bytes(cut[32:], "big")
        if len(cut) != 40 or not 0 < deadline - monotonic_ns() <= _CUT_SECONDS * 1_000_000_000:
            raise QualificationError("The owned controller did not present a current running cut")
        run_id = experiment_id(cut[:32].decode("ascii"))
        resume = observe_acknowledged_resume(job.state, lab=lab, spec=job.spec, host_boot_id=job.host_boot)
        if resume is None or resume.run_id != run_id or resume.state_identity != job.state_identity:
            raise QualificationError("The running-cut notification did not match the original durable run")
        if cancelled() or monotonic_ns() >= deadline or not child.is_alive():
            raise QualificationError("The owned controller left the running cut before interruption")
        child.kill()
        child.join(_REAP_SECONDS)
        if child.exitcode != -signal.SIGKILL:
            raise QualificationError("The owned controller did not terminate with SIGKILL")

    return resume


def _recover(job: _Job, run_id: str) -> dict[str, object]:
    # Use a fresh controller after the original lease is released.
    if read_host_boot_id() != job.host_boot or _blackout_state_identity(job.state, os.geteuid()) != job.state_identity:
        raise QualificationError("The Blackout host or controller state changed before recovery")
    if load_smoke_lab(job.lab_path).sha256 != job.deployment:
        raise QualificationError("The original Blackout enrollment changed before recovery")
    code, result = run_blackout_command(
        "recover", lab_path=job.lab_path, state_path=job.state, world_path=job.world_path, expected_run_id=run_id,
    )
    if code != 0 or result.get("ok") is not True or result.get("status") != "recovered":
        raise QualificationError("The fresh Blackout recovery did not return a verified result")
    return result


def _inspect_baseline(lab: SmokeLab, host_boot: str, run_id: str) -> StorageReceipt:
    if read_host_boot_id() != host_boot:
        raise QualificationError("The Linux host boot changed during qualification")
    receipt = BoundLibvirtControl(lab.binding, lab.storage).inspect_idle(Budget(run_id, monotonic() + 30))
    if read_host_boot_id() != host_boot:
        raise QualificationError("The Linux host boot changed during baseline inspection")
    return receipt


def _verify_resources(bundle: EvidenceBundle, resume: BlackoutResumeFacts) -> None:
    resource_id = QEMU_RESOURCE_COLLECTOR.id
    if not any(item.artifact_id == resource_id for item in bundle.manifest.artifacts):
        return
    process = resume.identity.process
    if process is None:
        raise QualificationError("Retained QEMU samples lack an admitted generation")
    with bundle.open_artifact(resource_id) as stream:
        raw = stream.read(MAX_QEMU_RESOURCE_CAPTURE_BYTES + 1)
    samples = _decode_resource_records(raw, bytes.fromhex(resume.run_id))
    if any((item.observation.pid, item.observation.start_ticks) != (process.pid, process.start_ticks) for item in samples):
        raise QualificationError("Retained QEMU samples do not belong to the admitted generation")


def _verify_lifecycle(bundle: EvidenceBundle, events: tuple[Event, ...], *, lifecycle_sha256: str) -> dict[str, object]:
    artifact = next(
        (item for item in bundle.manifest.artifacts if item.artifact_id == CONTROLLER_LIFECYCLE_COLLECTOR.id), None,
    )
    lifecycle = tuple(event for event in events if event.collector == CONTROLLER_LIFECYCLE_COLLECTOR)
    phases = (*_EXECUTION_PHASES, *_RECOVERY_PHASES[:-1])
    if (
        artifact is None or artifact.sha256 != lifecycle_sha256
        or tuple(event.payload for event in lifecycle) != tuple(Lifecycle(phase.value, None) for phase in phases)
        or lifecycle[-1].observed_at.timestamp != bundle.manifest.ended_at
    ):
        raise QualificationError("Retained lifecycle evidence does not match the original recovered cut")
    return {"status": "retained", "phases": [phase.value for phase in phases], "journal_export_sha256": lifecycle_sha256}


def _read_terminal(
    root: Path, lab: SmokeLab, spec: RunSpec, resume: BlackoutResumeFacts, response: dict[str, object],
    *, outcome: Outcome, status: EvidenceStatus, exit_code: int | None,
) -> tuple[EvidenceBundle, tuple[Event, ...]]:
    bundle = EvidenceBundle.open(root, resume.run_id)
    events = bundle.verify()
    manifest = bundle.manifest
    metadata = manifest.run.to_dict()
    profile = SMOKE_COLLECTOR_PROFILES.get(manifest.run.collectors)
    record = response.get("record")
    if (
        type(record) is not dict or record.get("run_id") != resume.run_id or record.get("lab_id") != lab.lab_id
        or record.get("lab_binding_sha256") != lab.sha256 or record.get("outcome") != outcome
        or record.get("spec") != asdict(spec) or record.get("start_utc") != resume.started_utc
        or record.get("cleanup") != CleanupStatus.VERIFIED or record.get("exit_code") != exit_code
        or type(record.get("exit_code")) is not type(exit_code)
        or record.get("pending") is not False or record.get("publication_pending") is not False
        or record.get("evidence") != manifest.evidence_status
        or manifest.outcome is not outcome or manifest.cleanup is not CleanupStatus.VERIFIED
        or manifest.exit_code != exit_code or manifest.evidence_status is not status
        or manifest.run.started_at != resume.started_utc or manifest.ended_at != record.get("end_utc")
        or metadata["world_sha256"] != spec.world_sha256
        or metadata["fixture"] != {"id": spec.fixture_id, "sha256": spec.fixture_sha256}
        or metadata["lab"] != {"binding_sha256": lab.sha256, "vm_uuid": lab.binding.domain_uuid,
                              "snapshot_name": lab.binding.snapshot_name, "baseline_sha256": lab.binding.snapshot_xml_sha256}
        or metadata["replay_of"] is not None
        or profile != (True, True)
        or manifest.run.required_coverage != tuple(sorted(SMOKE_REQUIRED_COVERAGE))
    ):
        raise QualificationError("Sealed evidence did not match the terminal Blackout run")
    return bundle, events


def _verify_bundle(
    root: Path, lab: SmokeLab, spec: RunSpec, resume: BlackoutResumeFacts, response: dict[str, object],
    *, lifecycle_sha256: str,
) -> dict[str, object]:
    if type(lifecycle_sha256) is not str or not _SHA256.fullmatch(lifecycle_sha256):
        raise QualificationError("Recovery qualification requires an exact lifecycle journal SHA-256")
    bundle, events = _read_terminal(
        root, lab, spec, resume, response, outcome=Outcome.INTERRUPTED, status=EvidenceStatus.PARTIAL, exit_code=None,
    )
    manifest = bundle.manifest
    allowed = {QEMU_RESOURCE_COLLECTOR.id, CONTROLLER_LIFECYCLE_COLLECTOR.id}
    if any(artifact.artifact_id not in allowed or artifact.collector_id != artifact.artifact_id for artifact in manifest.artifacts):
        raise QualificationError("The interrupted run has unexpected raw evidence")
    if any(event.collector.id not in allowed for event in events):
        raise QualificationError("The interrupted run has unexpected observations")
    verify_blackout_observation_events(bundle, events)
    _verify_resources(bundle, resume)
    lifecycle = _verify_lifecycle(bundle, events, lifecycle_sha256=lifecycle_sha256)
    return {
        "status": manifest.evidence_status.value, "event_count": len(events),
        "canonical_manifest_sha256": manifest.sha256, "lifecycle": lifecycle,
        "retained_artifacts": [{"id": item.artifact_id, "bytes": item.size_bytes, "sha256": item.sha256}
                               for item in manifest.artifacts],
    }


def _existing_evidence(lab: SmokeLab, job: _Job) -> Path:
    if lab.evidence_storage is not None:
        with _bind_blackout_evidence(lab, job.state, allow_new=False) as storage:
            return storage.root
    state_identity = _prepare_state(job.state, recover=True)
    if state_identity != job.state_identity:
        raise QualificationError("Qualification requires the already enrolled Blackout state")
    return job.state / "evidence"


def _prepare_job(
    lab_path: Path, state: Path, world_path: Path, *, operator_authorized: bool,
) -> tuple[SmokeLab, _Job, _Baseline]:
    if operator_authorized is not True or sys.platform != "linux" or os.geteuid() == 0:
        raise QualificationError("The qualification requires explicit authorization and an enrolled non-root Linux operator")
    lab_path = _private_path(lab_path, "qualification lab")
    state = _private_path(state, "qualification state")
    world_path = _private_path(world_path, "qualification world")
    lab = load_smoke_lab(lab_path)
    if lab.fixture_id != BLACKOUT_SMOKE_FIXTURE_ID:
        raise QualificationError("This qualification requires the reviewed Blackout smoke fixture")
    world = validate_world(decode_json_object(_read_operator_file(world_path, limit=MAX_CONFIG_BYTES, label="qualification world")))
    spec = smoke_run_spec(world)
    state_identity = verify_idle_journals(state, lab=lab)
    job = _Job(lab_path, state, world_path, lab.sha256, spec, state_identity, read_host_boot_id())
    evidence_root = _existing_evidence(lab, job)
    original_evidence = evidence_root.lstat()
    identity = LogIdentity(original_evidence.st_dev, original_evidence.st_ino)
    baseline = _Baseline(evidence_root, identity, _inspect_baseline(lab, job.host_boot, "0" * 32))
    return lab, job, baseline


def _verify_restored(lab: SmokeLab, job: _Job, baseline: _Baseline, run_id: str) -> None:
    before = baseline.storage
    after = _inspect_baseline(lab, job.host_boot, run_id)
    if (after.filesystem_device, after.inode, after.owner_uid, after.qcow2) != (
        before.filesystem_device, before.inode, before.owner_uid, before.qcow2,
    ):
        raise QualificationError("The recovered disk and blank snapshot differ from their independent initial inspection")
    observed_evidence = _existing_evidence(lab, job)
    current_evidence = observed_evidence.lstat()
    current = LogIdentity(current_evidence.st_dev, current_evidence.st_ino)
    if observed_evidence != baseline.evidence_root or current != baseline.evidence_identity:
        raise QualificationError("The enrolled evidence root changed during recovery")


def qualify(lab_path: Path, state: Path, world_path: Path, *, operator_authorized: bool) -> dict[str, object]:
    """Exercise the exact same-run restart boundary under existing Blackout authority."""
    lab, job, baseline = _prepare_job(lab_path, state, world_path, operator_authorized=operator_authorized)
    spec = job.spec
    with cancellation_signals() as cancellation:
        resume = _interrupt(job, lab, cancelled=cancellation.is_set)
        try:
            interruption = observe_acknowledged_resume(job.state, lab=lab, spec=spec, host_boot_id=job.host_boot)
            if interruption != resume:
                raise QualificationError("The interrupted run changed before recovery")
        finally:
            # Once the worker is dead a failed read must not skip the ordinary
            # recovery checks for the already pinned run, state and host boot.
            response = _recover(job, resume.run_id)
    if cancellation.is_set():
        raise QualificationError("The qualification was cancelled during recovery")
    recovery = verify_recovered_journals(job.state, lab=lab, spec=spec, resume=resume)
    _verify_restored(lab, job, baseline, resume.run_id)
    evidence = _verify_bundle(baseline.evidence_root, lab, spec, resume, response, lifecycle_sha256=recovery.lifecycle_sha256)
    return {
        "ok": True, "scope": _SCOPE, "kernel_release": platform.release(), "python_version": platform.python_version(),
        "experiment_id": resume.run_id, "world_sha256": spec.world_sha256, "fixture_sha256": spec.fixture_sha256,
        "fault": "owned-controller-sigkill-after-acknowledged-resume", "stop_acknowledged": recovery.stop_acknowledged,
        "baseline": {"inactive_xml_sha256": lab.binding.domain_xml_sha256, "snapshot_xml_sha256": lab.binding.snapshot_xml_sha256,
                     "powered_off": True, "original_snapshot_current": True},
        "outcome": Outcome.INTERRUPTED.value, "cleanup": CleanupStatus.VERIFIED.value, "evidence": evidence,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lab", required=True, type=Path, help="Existing disposable Blackout deployment enrollment")
    parser.add_argument("--state", required=True, type=Path, help="Existing registered private controller state")
    parser.add_argument("--world", required=True, type=Path, help="Protected Blackout world configuration")
    parser.add_argument("--authorize-process-death", action="store_true", help="Authorize this fixture run, child kill and recovery")
    args = parser.parse_args(argv)
    try:
        result = qualify(args.lab, args.state, args.world, operator_authorized=args.authorize_process_death)
    except (QualificationError, BlackoutJournalError, ConfigurationError, EvidenceError, HostLinkIdentityError,
            PreflightError, RecoveryRequired) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": str(exc)[:256]}
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": f"Qualification failed with {type(exc).__name__}"}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
