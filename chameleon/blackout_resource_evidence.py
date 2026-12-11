# SPDX-License-Identifier: GPL-3.0-or-later
"""Reverify retained host QEMU resource observations from managed Blackout."""

from dataclasses import replace
from typing import cast

from .blackout_profile import BLACKOUT_FIXTURE_DIGESTS, BLACKOUT_QUIET_FIXTURE_ID
from .controller_lifecycle_evidence import CONTROLLER_LIFECYCLE_COLLECTOR, MAX_CONTROLLER_LIFECYCLE_BYTES
from .evidence import EvidenceBundle
from .evidence_manifest import CoverageRecord, CoverageStatus
from .events import Event, EventType
from .qemu_resource_capture import (
    MAX_QEMU_RESOURCE_CAPTURE_BYTES, QEMU_RESOURCE_COLLECTOR, QemuResourceCaptureError, normalize_qemu_resource_capture,
)
from .smoke_capture import Stream
from .smoke_evidence import (
    FIXTURE_STDOUT_COLLECTOR, QUIET_TRACE_COLLECTOR, SMOKE_CONSOLE_COLLECTOR, SMOKE_TRACE_COLLECTOR, SMOKE_WAIT_COLLECTOR,
    _CONSOLE_ID, _STREAM_IDS, smoke_collector_profiles, smoke_required_coverage,
)


_RESOURCE_ID = QEMU_RESOURCE_COLLECTOR.id
_LIFECYCLE_ID = CONTROLLER_LIFECYCLE_COLLECTOR.id
_ARTIFACT_COLLECTORS = {
    _CONSOLE_ID: SMOKE_CONSOLE_COLLECTOR.id,
    _STREAM_IDS[Stream.STDOUT]: FIXTURE_STDOUT_COLLECTOR.id,
    _STREAM_IDS[Stream.WAIT]: SMOKE_WAIT_COLLECTOR.id,
    _RESOURCE_ID: _RESOURCE_ID,
    _LIFECYCLE_ID: _LIFECYCLE_ID,
}


class BlackoutResourceEvidenceError(ValueError):
    """The sealed evidence does not match the reviewed Blackout resource profile."""


def read_blackout_resource_events(
    bundle: EvidenceBundle, *, verified_events: tuple[Event, ...] | None = None,
) -> tuple[Event, ...] | None:
    """Reconstruct selected resource samples, including coverage and original locators.

    None marks a valid run without the optional collector. An empty tuple
    marks an enrolled collector with unavailable data. The samples identify
    one captured process generation and do not cover time between samples.
    """
    if type(bundle) is not EvidenceBundle:
        raise BlackoutResourceEvidenceError("Blackout resource readback requires a sealed evidence bundle")
    manifest = bundle.manifest
    run = manifest.run
    metadata = run.to_dict()
    digest = BLACKOUT_FIXTURE_DIGESTS.get(run.fixture_id)
    if digest is None or metadata["fixture"] != {"id": run.fixture_id, "sha256": digest}:
        raise BlackoutResourceEvidenceError("The bundle lacks a reviewed fixture for Blackout")
    profiles = smoke_collector_profiles(run.fixture_id)
    required = tuple(sorted(smoke_required_coverage(run.fixture_id)))
    if (
        cast(dict[str, object], metadata["world"])["name"] != "blackout"
        or run.collectors not in profiles or run.required_coverage != required
    ):
        raise BlackoutResourceEvidenceError("The bundle lacks the reviewed fixture, Blackout world or collector policy")
    selected, lifecycle_selected = profiles[run.collectors]
    trace = QUIET_TRACE_COLLECTOR if run.fixture_id == BLACKOUT_QUIET_FIXTURE_ID else SMOKE_TRACE_COLLECTOR
    owners = {**_ARTIFACT_COLLECTORS, _STREAM_IDS[Stream.TRACE]: trace.id}
    resource = None
    for artifact in manifest.artifacts:
        if owners.get(artifact.artifact_id) != artifact.collector_id:
            raise BlackoutResourceEvidenceError("The bundle contains an unexpected Blackout artifact or collector")
        if artifact.artifact_id == _RESOURCE_ID:
            if not selected or not 0 < artifact.size_bytes <= MAX_QEMU_RESOURCE_CAPTURE_BYTES:
                raise BlackoutResourceEvidenceError("The retained Blackout resource artifact is unselected or exceeds its bound")
            resource = artifact
        if artifact.artifact_id == _LIFECYCLE_ID and (
            not lifecycle_selected or not 0 < artifact.size_bytes <= MAX_CONTROLLER_LIFECYCLE_BYTES
        ):
            raise BlackoutResourceEvidenceError("The retained controller lifecycle artifact is unselected or exceeds its bound")

    expected: tuple[Event, ...] = ()
    if resource is not None:
        with bundle.open_artifact(_RESOURCE_ID) as stream:
            raw = stream.read(MAX_QEMU_RESOURCE_CAPTURE_BYTES + 1)
        if len(raw) != resource.size_bytes:
            raise BlackoutResourceEvidenceError("Blackout resource capture differs from its recorded extent")
        try:
            expected = normalize_qemu_resource_capture(raw, experiment_id=run.experiment_id, artifact_id=_RESOURCE_ID)
        except QemuResourceCaptureError as exc:
            raise BlackoutResourceEvidenceError("The retained Blackout resource samples have invalid framing") from exc

    coverage: tuple[CoverageRecord, ...] = ()
    if expected:
        first, last = expected[0].observed_at, expected[-1].observed_at
        coverage = (CoverageRecord(
            _RESOURCE_ID, EventType.RESOURCE_SAMPLE, CoverageStatus.PARTIAL,
            first, replace(last, timestamp=int(last.timestamp) + 1), _RESOURCE_ID,
        ),)
    elif selected:
        coverage = (CoverageRecord(_RESOURCE_ID, EventType.RESOURCE_SAMPLE, CoverageStatus.UNAVAILABLE, None, None, None),)
    recorded_coverage = tuple(
        scope for scope in manifest.coverage if (scope.collector_id, scope.event_type) not in required
    )
    events = bundle.verify() if verified_events is None else verified_events
    recorded_events = tuple(event for event in events if event.collector.id == _RESOURCE_ID or event.event_type is EventType.RESOURCE_SAMPLE)
    if recorded_coverage != coverage or recorded_events != expected:
        raise BlackoutResourceEvidenceError("Blackout resource events or optional coverage differ from the retained samples")
    return expected if selected else None
