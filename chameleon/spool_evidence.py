# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind a retained controller input spool to the sealed evidence it produced."""

from collections.abc import Mapping
from hashlib import sha256

from . import network_smoke_store as network, smoke_evidence as blackout
from .blackout_profile import BLACKOUT_FIXTURE_DIGESTS
from .controller import CleanupStatus, EvidenceStatus, Outcome
from .events import Event
from .evidence_manifest import EvidenceError, EvidenceManifest, RunMetadata
from .fixture_receipts import FixtureId
from .qemu_resource_capture import MAX_QEMU_RESOURCE_CAPTURE_BYTES


_BLACKOUT = "blackout-smoke"
_NETWORK = "network-smoke"
_BLACKOUT_FILES = {
    "reservation.json": blackout._MAX_RESERVATION_BYTES,
    "console.stage": blackout.MAX_SMOKE_CONSOLE_BYTES + blackout._MAX_CAPTURE_HEADER,
    "resources.stage": MAX_QEMU_RESOURCE_CAPTURE_BYTES,
}
_NETWORK_FILES = {
    **_BLACKOUT_FILES,
    "reservation.json": network._QDISC_RESERVATION_BYTES,
    network._STARTUP_STAGE: network.MAX_STAGED_STARTUP_BYTES,
    network._DNS_STAGE: network._DNS_STAGE_BYTES,
    network._HTTP_STAGE: network._HTTP_STAGE_BYTES,
    network._HTTP_REJECTION: len(network._INVALID_HTTP_EXPORT),
    network._QDISC_STAGE: network._QDISC_STAGE_BYTES,
    network._RESOURCE_STAGE: network.MAX_PAIRED_RESOURCE_BYTES,
    network._ZERO_NIC_ADMISSION_STAGE: network.MAX_ZERO_NIC_ADMISSION_BYTES,
}


def spool_profile(run: RunMetadata) -> tuple[str, Mapping[str, int]]:
    """Select by fixture family. A network fixture can itself use the Blackout world."""
    if run.fixture_id == FixtureId.NETWORK:
        return _NETWORK, _NETWORK_FILES
    if run.fixture_id in BLACKOUT_FIXTURE_DIGESTS:
        return _BLACKOUT, _BLACKOUT_FILES
    raise EvidenceError("The selected fixture has no supported controller spool")


def _check_reservation(manifest: EvidenceManifest, initial: dict[str, object]) -> None:
    metadata = RunMetadata.from_mapping({**initial, "started_at": manifest.run.started_at})
    if metadata != manifest.run:
        raise EvidenceError("The retained reservation differs from the sealed run")


def verify_spool(
    manifest: EvidenceManifest, events: tuple[Event, ...], files: Mapping[str, bytes], *, lifecycle: bytes | None,
) -> None:
    """Reconstruct the published observations with no provider, journal or filesystem access."""
    kind, limits = spool_profile(manifest.run)
    if "reservation.json" not in files or any(name not in limits or len(raw) > limits[name] for name, raw in files.items()):
        raise EvidenceError("Unexpected, oversized or missing controller spool input")
    interrupted = manifest.evidence_status is not EvidenceStatus.COMPLETE
    if kind == _NETWORK:
        reservation = network._decode_reservation(files["reservation.json"])
        _check_reservation(manifest, reservation.initial())
        if manifest.cleanup is not CleanupStatus.VERIFIED:
            raise EvidenceError("Network publication requires verified cleanup")
        assessment = network._staged_assessment(
            files, reservation, interrupted=interrupted or manifest.outcome not in (Outcome.COMPLETED, Outcome.FAILED),
        )
        observed = network._observation(assessment)
        expected_events = assessment.events
        artifacts = {name: (source, raw) for name, source, raw in assessment.artifacts}
    else:
        smoke = blackout._decode_reservation(files["reservation.json"])
        _check_reservation(manifest, smoke.initial())
        staged = blackout._StagedCapture.decode(files["console.stage"]) if "console.stage" in files else None
        samples = None
        if "resources.stage" in files:
            if not smoke.resource_capture:
                raise EvidenceError("The Blackout spool contains unselected resource measurements")
            samples = blackout._StagedResources.decode(files["resources.stage"], smoke.run_id)
        capture = blackout._assess(smoke, staged, samples, interrupted=interrupted)
        if smoke.lifecycle_capture:
            if manifest.cleanup is not CleanupStatus.VERIFIED:
                raise EvidenceError("Lifecycle publication requires verified cleanup")
            # The journal export is sealed separately and has no spool copy.
            capture = blackout._include_lifecycle(capture, lifecycle, run_id=smoke.run_id, ended_at=manifest.ended_at)
        observed = capture.observation
        artifacts, expected_events = blackout._published_sources(manifest.run, capture, staged)

    expected = {name: (owner, len(raw), sha256(raw).hexdigest()) for name, (owner, raw) in artifacts.items()}
    sealed = {row.artifact_id: (row.collector_id, row.size_bytes, row.sha256) for row in manifest.artifacts}
    coverage = tuple(sorted(observed.coverage, key=lambda scope: (scope.collector_id, scope.event_type)))
    if (
        expected != sealed or expected_events != events or manifest.coverage != coverage
        or observed.limitations != manifest.limitations or observed.evidence_status is not manifest.evidence_status
        or (manifest.exit_code is not None and manifest.exit_code != observed.exit_code)
    ):
        raise EvidenceError("The recovery spool does not reproduce the sealed observations")
