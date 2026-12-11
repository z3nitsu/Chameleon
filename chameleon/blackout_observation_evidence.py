# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconstruct managed Blackout observations from retained supervisor bytes."""

from collections import Counter
import re

from .blackout_resource_evidence import BlackoutResourceEvidenceError, _PROFILES, _REQUIRED, read_blackout_resource_events
from .controller import EvidenceStatus, Outcome
from .evidence import EvidenceBundle
from .evidence_manifest import ArtifactRecord, EvidenceError, RunMetadata
from .events import Event
from .fixture_receipts import FixtureId, MAX_FIXTURE_STDOUT_BYTES
from .qemu_resource_capture import MAX_QEMU_RESOURCE_CAPTURE_BYTES, QEMU_RESOURCE_COLLECTOR
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES, MAX_TRACE_BYTES, MAX_WAIT_BYTES, Stream
from .smoke_evidence import (
    FIXTURE_SHA256, _CAPTURE_PREFIX_LIMITATION, _CONSOLE_ID, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION,
    _STREAM_IDS, _coverage, _read_smoke_console,
)
from .smoke_trace import TraceStatus


_SHA256 = re.compile(r"[0-9a-f]{64}")
_SOURCE_LIMITS = {
    _CONSOLE_ID: MAX_SMOKE_CONSOLE_BYTES,
    _STREAM_IDS[Stream.STDOUT]: MAX_FIXTURE_STDOUT_BYTES,
    _STREAM_IDS[Stream.TRACE]: MAX_TRACE_BYTES,
    _STREAM_IDS[Stream.WAIT]: MAX_WAIT_BYTES,
    QEMU_RESOURCE_COLLECTOR.id: MAX_QEMU_RESOURCE_CAPTURE_BYTES,
}


class BlackoutObservationEvidenceError(EvidenceError):
    """The retained Blackout observations failed a provenance or consistency check."""


def claims_managed_blackout_observations(run: RunMetadata) -> bool:
    """Select bundles that claim the reviewed fixture and managed collector roster."""
    return (
        run.to_dict()["fixture"] == {"id": FixtureId.BLACKOUT.value, "sha256": FIXTURE_SHA256}
        and run.collectors in _PROFILES
    )


def _sources(bundle: EvidenceBundle) -> dict[str, ArtifactRecord]:
    artifacts = {record.artifact_id: record for record in bundle.manifest.artifacts}
    if any(record.size_bytes > _SOURCE_LIMITS.get(name, -1) for name, record in artifacts.items()):
        raise BlackoutObservationEvidenceError("A retained Blackout artifact is unknown or exceeds its source bound")
    return artifacts


def _read_source(bundle: EvidenceBundle, record: ArtifactRecord) -> bytes:
    with bundle.open_artifact(record.artifact_id) as source:
        payload = source.read(record.size_bytes + 1)
    if len(payload) != record.size_bytes:
        raise BlackoutObservationEvidenceError("The retained Blackout artifact differs from its declared extent")
    return payload


def verify_blackout_observation_events(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Check a managed bundle whose sealed files and events the caller has verified."""
    artifacts = _sources(bundle)
    manifest = bundle.manifest
    try:
        resources = read_blackout_resource_events(bundle, verified_events=events)
        console = artifacts.get(_CONSOLE_ID)
        observed = _read_smoke_console(
            b"" if console is None else _read_source(bundle, console), manifest.run.experiment_id,
        )
        frames = {_STREAM_IDS[stream]: data for stream, data in observed.streams.items()}
        if set(_STREAM_IDS.values()).intersection(artifacts) != frames.keys() or any(
            _read_source(bundle, artifacts[name]) != data for name, data in frames.items()
        ):
            raise BlackoutObservationEvidenceError("Retained Blackout streams differ from their original console frames")
    except BlackoutObservationEvidenceError:
        raise
    except (BlackoutResourceEvidenceError, EvidenceError) as exc:
        raise BlackoutObservationEvidenceError(str(exc)) from exc

    trace = observed.trace
    expected_events = trace.events if trace is not None else ()
    if events != (*expected_events, *(resources or ())):
        raise BlackoutObservationEvidenceError("Blackout events or raw locators differ from the original trace and samples")
    complete = manifest.evidence_status is EvidenceStatus.COMPLETE
    # The sealed v1 manifest retains capture-end and interruption facts as limitations.
    exit_limited = any(limit in manifest.limitations for limit in (_CAPTURE_PREFIX_LIMITATION, _EXIT_UNVERIFIED_LIMITATION))
    if (complete and manifest.exit_code is None) or (
        manifest.exit_code is not None and (exit_limited or manifest.exit_code != observed.exit_code)
    ):
        raise BlackoutObservationEvidenceError("The recorded Blackout exit disagrees with the trace, fixture, or supervisor")
    if complete and (
        _INTERRUPTED_LIMITATION in manifest.limitations or manifest.outcome in (Outcome.CANCELLED, Outcome.TIMED_OUT, Outcome.REJECTED)
    ):
        raise BlackoutObservationEvidenceError("Blackout trace coverage contradicts the recorded collection or outcome")

    credible = complete and trace is not None and trace.status is TraceStatus.OBSERVED
    expected_coverage, _ = _coverage(trace, credible, [])
    recorded_coverage = tuple(scope for scope in manifest.coverage if (scope.collector_id, scope.event_type) in _REQUIRED)
    ordered_coverage = tuple(sorted(expected_coverage, key=lambda scope: (scope.collector_id, scope.event_type)))
    if recorded_coverage != ordered_coverage:
        raise BlackoutObservationEvidenceError("Blackout trace coverage differs from the retained observations")


def verify_blackout_observations(bundle: EvidenceBundle, *, manifest_sha256: str) -> dict[str, object]:
    """Report observations rederived from the original bytes of one pinned bundle."""
    if type(bundle) is not EvidenceBundle or type(manifest_sha256) is not str or not _SHA256.fullmatch(manifest_sha256):
        raise BlackoutObservationEvidenceError("Supply a sealed bundle and a lowercase SHA-256 pin for its manifest")
    manifest = bundle.manifest
    if manifest.sha256 != manifest_sha256:
        raise BlackoutObservationEvidenceError("The sealed manifest does not match its recorded digest")
    artifacts = _sources(bundle)
    try:
        events = bundle.verify()
    except EvidenceError as exc:
        raise BlackoutObservationEvidenceError(str(exc)) from exc
    verify_blackout_observation_events(bundle, events)
    return {
        "schema_version": 1, "scope": "retained-blackout-observations",
        "experiment_id": manifest.run.experiment_id, "manifest_sha256": manifest_sha256,
        "evidence_status": manifest.evidence_status.value, "exit_code": manifest.exit_code,
        "event_counts": dict(Counter(event.event_type.value for event in events)),
        "coverage": [scope.to_dict() for scope in manifest.coverage],
        "sources": {name: {"sha256": record.sha256, "size_bytes": record.size_bytes} for name, record in artifacts.items()},
    }
