# SPDX-License-Identifier: GPL-3.0-or-later
"""Durably stage and publish evidence for the zero-NIC network smoke run."""

import os
from collections.abc import Callable
from dataclasses import dataclass, replace
from hashlib import sha256
from math import isfinite
from pathlib import Path
from tempfile import mkdtemp
from typing import Literal
from uuid import UUID

from .config import decode_json_object
from .console_capture import ConsoleCaptureResult
from .controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from .evidence import EvidenceBundle, EvidenceWriter, _sync_directory
from .evidence_manifest import RunMetadata, canonical_json, experiment_id
from .fixture_receipts import FixtureId
from .network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from .network_smoke_evidence import (
    NETWORK_SMOKE_COLLECTORS,
    NETWORK_SMOKE_REQUIRED_COVERAGE,
    _NetworkCaptureAssessment,
    _assess_network_smoke_capture,
    _require_capture,
)
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from .smoke_evidence import (
    SmokeEvidenceError,
    SmokeEvidenceObservation,
    _DIGEST,
    _MAX_CAPTURE_HEADER,
    _MAX_RESERVATION_BYTES,
    _SNAPSHOT,
    _StagedCapture,
    _bounded_file,
    _commit_once,
    _directory,
    _present,
)
from .worlds import WorldPlan, validate_world


_CAPTURE_BYTES = MAX_SMOKE_CONSOLE_BYTES + _MAX_CAPTURE_HEADER


class NetworkSmokeStoreError(SmokeEvidenceError):
    """Network smoke evidence disagrees with its enrollment or terminal record."""


@dataclass(frozen=True, slots=True)
class _Reservation:
    run_id: str
    spec: RunSpec
    world: WorldPlan
    lab_binding_sha256: str
    vm_uuid: str
    snapshot_name: str
    baseline_sha256: str
    replay_of: str | None

    def initial(self) -> dict[str, object]:
        return {
            "experiment_id": self.run_id,
            "fixture": {"id": self.spec.fixture_id, "sha256": self.spec.fixture_sha256},
            "world": self.world.settings(),
            "world_sha256": self.world.sha256,
            "lab": {
                "binding_sha256": self.lab_binding_sha256, "vm_uuid": self.vm_uuid,
                "snapshot_name": self.snapshot_name, "baseline_sha256": self.baseline_sha256,
            },
            "collectors": [collector.to_dict() for collector in NETWORK_SMOKE_COLLECTORS],
            "required_coverage": [
                {"collector_id": collector, "event_type": kind.value} for collector, kind in NETWORK_SMOKE_REQUIRED_COVERAGE
            ],
            "replay_of": self.replay_of,
        }

    def encoded(self) -> bytes:
        return canonical_json({"schema_version": 1, **self.initial()}) + b"\n"


def _make_reservation(
    run_id: str, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str,
    vm_uuid: str, snapshot_name: str, baseline_sha256: str, replay_of: str | None,
) -> _Reservation:
    run_id = experiment_id(run_id)
    if (
        type(spec) is not RunSpec or type(world) is not WorldPlan or type(world.canonical_json) is not bytes
        or not 0 < len(world.canonical_json) <= _MAX_RESERVATION_BYTES
    ):
        raise NetworkSmokeStoreError("Network smoke evidence requires bounded controller and world plans")
    try:
        settings = world.settings()
        resolved = validate_world(settings)
    except (ValueError, RecursionError) as exc:
        raise NetworkSmokeStoreError("The reserved world plan is invalid") from exc
    if (
        spec.fixture_id != FixtureId.NETWORK or spec.fixture_sha256 != NETWORK_SMOKE_FIXTURE_SHA256
        or settings["name"] != "blackout" or resolved != world or spec.world_sha256 != resolved.sha256
        or spec.timeout_seconds != resolved.timeout_seconds
    ):
        raise NetworkSmokeStoreError("Network smoke evidence requires the pinned fixture and effective Blackout world")
    if not all(type(value) is str and _DIGEST.fullmatch(value) for value in (lab_binding_sha256, baseline_sha256)):
        raise NetworkSmokeStoreError("Network smoke evidence requires enrolled lab and baseline digests")
    if type(snapshot_name) is not str or not _SNAPSHOT.fullmatch(snapshot_name):
        raise NetworkSmokeStoreError("Network smoke evidence requires an enrolled snapshot name")
    try:
        if type(vm_uuid) is not str or str(UUID(vm_uuid)) != vm_uuid or UUID(vm_uuid).int == 0:
            raise ValueError
    except ValueError as exc:
        raise NetworkSmokeStoreError("Network smoke evidence requires a canonical lab VM UUID") from exc
    if replay_of is not None and experiment_id(replay_of) == run_id:
        raise NetworkSmokeStoreError("A network smoke run cannot replay itself")
    return _Reservation(run_id, spec, resolved, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of)


def _decode_reservation(payload: bytes) -> _Reservation:
    try:
        saved = decode_json_object(payload)
        world = validate_world(saved["world"])
        fixture, lab = saved["fixture"], saved["lab"]
        spec = RunSpec(fixture["id"], fixture["sha256"], saved["world_sha256"], world.timeout_seconds)
        reservation = _make_reservation(
            saved["experiment_id"], spec, world, lab["binding_sha256"], lab["vm_uuid"],
            lab["snapshot_name"], lab["baseline_sha256"], saved["replay_of"],
        )
        if reservation.encoded() != payload:
            raise NetworkSmokeStoreError("Network smoke reservation differs from its canonical enrollment")
        return reservation
    except NetworkSmokeStoreError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise NetworkSmokeStoreError("Network smoke reservation is invalid") from exc


def _confirm_directory(path: Path) -> None:
    try:
        _sync_directory(path)
    except OSError as exc:
        raise NetworkSmokeStoreError("Could not confirm durable network smoke evidence") from exc


def _capture(directory: Path) -> _StagedCapture | None:
    path = directory / "console.stage"
    return _StagedCapture.decode(_bounded_file(path, _CAPTURE_BYTES)) if _present(path) else None


def _assessment(run_id: str, staged: _StagedCapture | None, *, interrupted: bool) -> _NetworkCaptureAssessment:
    if type(interrupted) is not bool:
        raise NetworkSmokeStoreError("Network smoke interruption must be an explicit Boolean")
    return _assess_network_smoke_capture(
        run_id, staged.capture if staged is not None else None,
        interrupted=interrupted or (staged is not None and staged.interrupted),
    )


def _observation(assessment: _NetworkCaptureAssessment) -> SmokeEvidenceObservation:
    item = assessment.observation
    return SmokeEvidenceObservation(item.exit_code, item.evidence, item.coverage, item.limitations)


class NetworkSmokeEvidenceStore:
    """Keep immutable source bytes under the caller's private root and exclusive lab lease."""

    def __init__(self, root: Path) -> None:
        self._root = _directory(Path(root).absolute(), create=False)
        self._spool = self._root / ".network-smoke"

    def _run_directory(self, run_id: str, *, create: bool = False) -> Path:
        run_id = experiment_id(run_id)
        _directory(self._spool, create=create)
        return _directory(self._spool / run_id, create=create)

    def _reservation(self, run_id: str) -> tuple[Path, _Reservation]:
        directory = self._run_directory(run_id)
        reservation = _decode_reservation(_bounded_file(directory / "reservation.json", _MAX_RESERVATION_BYTES))
        if reservation.run_id != run_id:
            raise NetworkSmokeStoreError("Network smoke reservation belongs to a different experiment")
        return directory, reservation

    def reserve(
        self, run_id: str, *, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str, vm_uuid: str,
        snapshot_name: str, baseline_sha256: str, replay_of: str | None = None,
    ) -> None:
        reservation = _make_reservation(
            run_id, spec, world, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of,
        )
        if _present(self._root / reservation.run_id):
            directory, existing = self._reservation(reservation.run_id)
            if reservation != existing:
                raise NetworkSmokeStoreError("A published network smoke run has a different reservation")
        else:
            directory = self._run_directory(reservation.run_id, create=True)
            _commit_once(directory / "reservation.json", reservation.encoded(), _MAX_RESERVATION_BYTES)
        # An earlier attempt may have created the directories or file before
        # its directory sync was acknowledged. Confirm their bindings on retry.
        for ancestor in (directory, self._spool, self._root):
            _confirm_directory(ancestor)

    def stage_capture(
        self, run_id: str, capture: ConsoleCaptureResult, *, interrupted: bool = False,
    ) -> SmokeEvidenceObservation:
        directory, reservation = self._reservation(run_id)
        _require_capture(capture, interrupted)
        path = directory / "console.stage"
        if not _present(path) and _present(self._root / run_id):
            raise NetworkSmokeStoreError("A capture cannot be added after network smoke publication")
        staged = _StagedCapture(capture, interrupted)
        _commit_once(path, staged.encoded(), _CAPTURE_BYTES)
        _confirm_directory(directory)
        return _observation(_assessment(reservation.run_id, staged, interrupted=interrupted))

    def observation(self, run_id: str, *, interrupted: bool = False) -> SmokeEvidenceObservation:
        directory, reservation = self._reservation(run_id)
        return _observation(_assessment(reservation.run_id, _capture(directory), interrupted=interrupted))

    def has_capture(self, run_id: str) -> bool:
        directory, _ = self._reservation(run_id)
        return _capture(directory) is not None

    def publish_terminal(self, record: RunRecord, budget: Budget) -> Literal[EvidenceStatus.PARTIAL] | None:
        if type(budget) is not Budget or not isfinite(budget.deadline) or record.run_id != budget.run_id:
            raise NetworkSmokeStoreError("Network smoke publication requires its same-run finite budget")
        budget.check()
        run_id = experiment_id(record.run_id)
        if not self._reserved(run_id):
            if record.exit_code is not None or record.evidence is not EvidenceStatus.UNAVAILABLE:
                raise NetworkSmokeStoreError("The terminal network smoke observation has no durable reservation")
            return None
        bundle = self._publish(record, budget.check)
        if record.evidence is EvidenceStatus.UNAVAILABLE and bundle.manifest.evidence_status is EvidenceStatus.PARTIAL:
            return EvidenceStatus.PARTIAL
        return None

    def _reserved(self, run_id: str) -> bool:
        if _present(self._spool) and _present(_directory(self._spool, create=False) / run_id):
            directory = self._run_directory(run_id)
            if _present(directory / "reservation.json"):
                return True
            if _present(directory / "console.stage"):
                raise NetworkSmokeStoreError("A staged network smoke capture has no reservation")
        if _present(self._root / run_id):
            raise NetworkSmokeStoreError("A published network smoke bundle has no reservation")
        return False

    def publish(self, record: RunRecord) -> EvidenceBundle:
        return self._publish(record, lambda: None)

    def _publish(self, record: RunRecord, check: Callable[[], None]) -> EvidenceBundle:
        check()
        directory, reservation = self._reservation(record.run_id)
        if record.outcome is None or record.end_utc is None or record.cleanup is not CleanupStatus.VERIFIED:
            raise NetworkSmokeStoreError("Network smoke publication requires a terminal record with verified cleanup")
        if record.spec != reservation.spec or record.lab_binding_sha256 != reservation.lab_binding_sha256:
            raise NetworkSmokeStoreError("Terminal controller record differs from the network smoke reservation")
        metadata = RunMetadata.from_mapping({**reservation.initial(), "started_at": record.start_utc})
        staged = _capture(directory)
        assessment = _assessment(
            reservation.run_id, staged,
            interrupted=record.evidence is not EvidenceStatus.COMPLETE or record.outcome not in (Outcome.COMPLETED, Outcome.FAILED),
        )
        observed = assessment.observation
        if record.evidence is EvidenceStatus.UNAVAILABLE and observed.evidence is EvidenceStatus.PARTIAL:
            record = replace(record, evidence=EvidenceStatus.PARTIAL)
        if observed.evidence is not record.evidence or (
            record.exit_code is not None and record.exit_code != observed.exit_code
        ):
            raise NetworkSmokeStoreError("Staged network smoke observations and terminal controller record disagree")
        check()
        # Confirm a durable claim and any capture left before collection was interrupted.
        _confirm_directory(directory)
        _confirm_directory(self._spool)
        if not _present(self._root / record.run_id):
            self._publish_new(metadata, assessment, record, check)
        bundle = EvidenceBundle.open(self._root, record.run_id)
        self._verify(bundle, metadata, assessment, record)
        check()
        _confirm_directory(self._root)
        check()
        return bundle

    def _publish_new(
        self, metadata: RunMetadata, assessment: _NetworkCaptureAssessment, record: RunRecord, check: Callable[[], None],
    ) -> None:
        try:
            staging = Path(mkdtemp(prefix="publication-", dir=self._spool))
            writer = EvidenceWriter(staging, metadata.to_dict())
            assessment.retain(writer, check)
            writer.seal(
                ended_at=record.end_utc, outcome=record.outcome.value, exit_code=record.exit_code,
                cleanup=record.cleanup.value, coverage=[scope.to_dict() for scope in assessment.observation.coverage],
                limitations=list(assessment.observation.limitations),
            )
            self._verify(EvidenceBundle.open(staging, record.run_id), metadata, assessment, record)
            check()
            destination = self._root / record.run_id
            if not _present(destination):
                os.rename(staging / record.run_id, destination)
                _confirm_directory(self._root)
                _confirm_directory(staging)
                staging.rmdir()
                _confirm_directory(self._spool)
        except OSError as exc:
            raise NetworkSmokeStoreError("Could not publish the sealed network smoke bundle") from exc

    @staticmethod
    def _verify(
        bundle: EvidenceBundle, metadata: RunMetadata, assessment: _NetworkCaptureAssessment, record: RunRecord,
    ) -> None:
        manifest = bundle.manifest
        observed = assessment.observation
        expected_artifacts = {
            artifact: (collector, len(raw), sha256(raw).hexdigest()) for artifact, collector, raw in assessment.artifacts
        }
        artifacts = {item.artifact_id: (item.collector_id, item.size_bytes, item.sha256) for item in manifest.artifacts}
        coverage = tuple(sorted(observed.coverage, key=lambda scope: (scope.collector_id, scope.event_type)))
        if (
            manifest.run != metadata or manifest.outcome is not record.outcome or manifest.ended_at != record.end_utc
            or manifest.exit_code != record.exit_code or manifest.cleanup is not record.cleanup
            or manifest.evidence_status is not record.evidence or artifacts != expected_artifacts
            or manifest.coverage != coverage or manifest.limitations != observed.limitations or bundle.verify() != assessment.events
        ):
            raise NetworkSmokeStoreError("Existing sealed bundle differs from the terminal network smoke experiment")
