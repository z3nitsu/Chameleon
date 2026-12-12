# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconstruct managed Blackout observations from retained supervisor bytes."""

from collections import Counter
import re

from .blackout_profile import BLACKOUT_FIXTURE_DIGESTS, BLACKOUT_QUIET_FIXTURE_ID
from .blackout_resource_evidence import BlackoutResourceEvidenceError, read_blackout_resource_events
from .collection import QUIET_TRACE_COLLECTOR
from .controller import CleanupStatus, EvidenceStatus, Outcome
from .controller_lifecycle_evidence import (
    CONTROLLER_LIFECYCLE_COLLECTOR, MAX_CONTROLLER_LIFECYCLE_BYTES, check_controller_lifecycle_finish,
    normalize_controller_lifecycle,
)
from .evidence import EvidenceBundle
from .evidence_manifest import ArtifactRecord, CoverageRecord, CoverageStatus, EvidenceError, RunMetadata
from .events import Event, EventType, ProcessStart
from .fixture_receipts import MAX_FIXTURE_STDOUT_BYTES
from .qemu_resource_capture import MAX_QEMU_RESOURCE_CAPTURE_BYTES, QEMU_RESOURCE_COLLECTOR
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES, MAX_TRACE_BYTES, MAX_WAIT_BYTES, Stream
from .smoke_evidence import (
    _CAPTURE_PREFIX_LIMITATION, _CONSOLE_ID, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION,
    _LIFECYCLE_CAPTURE_LIMITATION, _LIFECYCLE_UNAVAILABLE_LIMITATION, _QUIET_TRACE_LIMITATION, _STREAM_IDS,
    _SmokeConsoleObservation, _coverage, _read_smoke_console, smoke_collector_profiles, smoke_required_coverage,
)
from .smoke_trace import TraceStatus


_SHA256 = re.compile(r"[0-9a-f]{64}")
_SOURCE_LIMITS = {
    _CONSOLE_ID: MAX_SMOKE_CONSOLE_BYTES,
    _STREAM_IDS[Stream.STDOUT]: MAX_FIXTURE_STDOUT_BYTES,
    _STREAM_IDS[Stream.TRACE]: MAX_TRACE_BYTES,
    _STREAM_IDS[Stream.WAIT]: MAX_WAIT_BYTES,
    QEMU_RESOURCE_COLLECTOR.id: MAX_QEMU_RESOURCE_CAPTURE_BYTES,
    CONTROLLER_LIFECYCLE_COLLECTOR.id: MAX_CONTROLLER_LIFECYCLE_BYTES,
}


class BlackoutObservationEvidenceError(EvidenceError):
    """The retained Blackout observations failed a provenance or consistency check."""


def claims_quiet_blackout_observations(run: RunMetadata) -> bool:
    """Reserve the quiet fixture and trace identities for profile verification."""
    return run.fixture_id == BLACKOUT_QUIET_FIXTURE_ID or any(
        identifier == QUIET_TRACE_COLLECTOR.id for identifier, _ in run.collectors
    )


def claims_managed_blackout_observations(run: RunMetadata) -> bool:
    """Select bundles that claim the reviewed fixture and managed collector roster."""
    if claims_quiet_blackout_observations(run):
        return True
    digest = BLACKOUT_FIXTURE_DIGESTS.get(run.fixture_id)
    return (
        digest is not None and run.to_dict()["fixture"] == {"id": run.fixture_id, "sha256": digest}
        and run.collectors in smoke_collector_profiles(run.fixture_id)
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


def _quiet_absences(bundle: EvidenceBundle) -> tuple[CoverageRecord, ...]:
    """Select the file scopes established by the verified quiet trace."""
    manifest = bundle.manifest
    if manifest.run.fixture_id != BLACKOUT_QUIET_FIXTURE_ID or manifest.evidence_status is not EvidenceStatus.COMPLETE:
        return ()
    file_kinds = {EventType.FILE_CREATE, EventType.FILE_MODIFY, EventType.FILE_DELETE}
    return tuple(
        scope for scope in manifest.coverage
        if scope.collector_id == QUIET_TRACE_COLLECTOR.id and scope.event_type in file_kinds
        and scope.status is CoverageStatus.COMPLETE
    )


def verify_blackout_observation_events(
    bundle: EvidenceBundle, events: tuple[Event, ...],
) -> tuple[CoverageRecord, ...]:
    """Check previously verified files and events against the console and return scoped absences."""
    _verified_console(bundle, events, _sources(bundle))
    return _quiet_absences(bundle)


def verify_blackout_comparison_root(bundle: EvidenceBundle, events: tuple[Event, ...]) -> Event | None:
    """Reconstruct the managed trace and return its unique reviewed fixture launch when complete."""
    observed = _verified_console(bundle, events, _sources(bundle))
    trace = observed.trace
    if (
        bundle.manifest.evidence_status is not EvidenceStatus.COMPLETE
        or trace is None or trace.status is not TraceStatus.OBSERVED or not trace.events
    ):
        return None
    # Both reviewed parsers distinguish the root exec from any child execs.
    # _verified_console already matched the complete trace prefix to these events.
    root = events[0]
    if (
        root.source_sequence != 1 or not isinstance(root.payload, ProcessStart)
        or root.payload.pid != trace.root_pid or root.payload.parent_pid is not None
        or root.payload.executable is None
    ):
        return None
    return root


def _verified_console(
    bundle: EvidenceBundle, events: tuple[Event, ...], artifacts: dict[str, ArtifactRecord],
) -> _SmokeConsoleObservation:
    manifest = bundle.manifest
    fixture_id = manifest.run.fixture_id
    try:
        resources = read_blackout_resource_events(bundle, verified_events=events)
        lifecycle = artifacts.get(CONTROLLER_LIFECYCLE_COLLECTOR.id)
        lifecycle_events: tuple[Event, ...] = ()
        if smoke_collector_profiles(fixture_id)[manifest.run.collectors][1]:
            if manifest.cleanup is not CleanupStatus.VERIFIED:
                raise BlackoutObservationEvidenceError("Controller lifecycle publication requires recorded verified cleanup")
            limitation = _LIFECYCLE_CAPTURE_LIMITATION if lifecycle is not None else _LIFECYCLE_UNAVAILABLE_LIMITATION
            opposite = _LIFECYCLE_UNAVAILABLE_LIMITATION if lifecycle is not None else _LIFECYCLE_CAPTURE_LIMITATION
            if limitation not in manifest.limitations or opposite in manifest.limitations:
                raise BlackoutObservationEvidenceError("The controller lifecycle artifact differs from its recorded availability")
            if lifecycle is not None:
                lifecycle_events = normalize_controller_lifecycle(
                    _read_source(bundle, lifecycle), run_id=manifest.run.experiment_id,
                )
                check_controller_lifecycle_finish(lifecycle_events, ended_at=manifest.ended_at)
        console = artifacts.get(_CONSOLE_ID)
        observed = _read_smoke_console(
            b"" if console is None else _read_source(bundle, console), manifest.run.experiment_id, fixture_id=fixture_id,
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
    if events != (*expected_events, *(resources or ()), *lifecycle_events):
        raise BlackoutObservationEvidenceError("Blackout events or raw locators differ from the retained original sources")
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
    if fixture_id == BLACKOUT_QUIET_FIXTURE_ID and _QUIET_TRACE_LIMITATION not in manifest.limitations:
        raise BlackoutObservationEvidenceError("Quiet Blackout evidence requires its reviewed trace scope")
    expected_coverage, _ = _coverage(trace, credible, [], fixture_id=fixture_id)
    required = smoke_required_coverage(fixture_id)
    recorded_coverage = tuple(scope for scope in manifest.coverage if (scope.collector_id, scope.event_type) in required)
    ordered_coverage = tuple(sorted(expected_coverage, key=lambda scope: (scope.collector_id, scope.event_type)))
    if recorded_coverage != ordered_coverage:
        raise BlackoutObservationEvidenceError("Blackout trace coverage differs from the retained observations")
    return observed


def _collection_report(observed: _SmokeConsoleObservation, *, console_present: bool) -> dict[str, object] | None:
    """Describe the verified streams without copying guest messages or stderr."""
    if not console_present:
        return None
    capture, fixture, trace, wait = observed.capture, observed.fixture, observed.trace, observed.wait
    return {
        "framing_problem": capture.problem.value if capture.problem else None,
        "frames": [
            {
                "stream": frame.stream.value, "console_ref": frame.raw_ref.to_dict(),
                "artifact_id": _STREAM_IDS[frame.stream] if frame.data is not None else None,
                "omission": frame.omission,
            }
            for frame in capture.frames
        ],
        "fixture": None if fixture is None else {
            "status": fixture.status.value, "reported_exit_code": fixture.reported_exit_code,
            "issue_count": len(fixture.issues), "first_issue": fixture.issues[0].to_dict() if fixture.issues else None,
        },
        "trace": None if trace is None else {
            "status": trace.status.value, "root_exit_code": trace.root_exit_code, "root_signal": trace.root_signal,
            "issue_count": len(trace.issues), "first_issue": trace.issues[0].to_dict() if trace.issues else None,
        },
        "invalid_wait": observed.invalid_wait,
        "wait": None if wait is None else {
            "outcome": wait.outcome.value, "returncode": wait.returncode,
            "stderr_bytes": None if wait.stderr is None else len(wait.stderr),
            "stderr_omission": wait.stderr_omission,
            "failure": None if wait.failure is None else {
                "stage": wait.failure.stage, "kind": wait.failure.kind, "errno": wait.failure.errno,
            },
        },
    }


def verify_blackout_observations(
    bundle: EvidenceBundle, *, manifest_sha256: str, include_collection: bool = False,
) -> dict[str, object]:
    """Report observations rederived from the original bytes of one pinned bundle."""
    if type(bundle) is not EvidenceBundle or type(manifest_sha256) is not str or not _SHA256.fullmatch(manifest_sha256):
        raise BlackoutObservationEvidenceError("Supply a sealed bundle and a lowercase SHA-256 pin for its manifest")
    if type(include_collection) is not bool:
        raise BlackoutObservationEvidenceError("Collection reporting requires a boolean selection")
    manifest = bundle.manifest
    if manifest.sha256 != manifest_sha256:
        raise BlackoutObservationEvidenceError("The sealed manifest does not match its recorded digest")
    artifacts = _sources(bundle)
    try:
        events = bundle.verify()
    except EvidenceError as exc:
        raise BlackoutObservationEvidenceError(str(exc)) from exc
    observed = _verified_console(bundle, events, artifacts)
    report: dict[str, object] = {
        "schema_version": 2 if include_collection else 1, "scope": "retained-blackout-observations",
        "experiment_id": manifest.run.experiment_id, "manifest_sha256": manifest_sha256,
        "evidence_status": manifest.evidence_status.value, "exit_code": manifest.exit_code,
        "event_counts": dict(Counter(event.event_type.value for event in events)),
        "coverage": [scope.to_dict() for scope in manifest.coverage],
        "sources": {name: {"sha256": record.sha256, "size_bytes": record.size_bytes} for name, record in artifacts.items()},
    }
    if include_collection:
        report.update({
            "fixture": manifest.run.to_dict()["fixture"],
            "outcome": manifest.outcome.value, "cleanup": manifest.cleanup.value,
            "prefix_limitation_recorded": _CAPTURE_PREFIX_LIMITATION in manifest.limitations,
            "interruption_limitation_recorded": _INTERRUPTED_LIMITATION in manifest.limitations,
            "collection": _collection_report(observed, console_present=_CONSOLE_ID in artifacts),
        })
    if manifest.run.fixture_id == BLACKOUT_QUIET_FIXTURE_ID:
        report["observed_absence"] = [scope.to_dict() for scope in _quiet_absences(bundle)]
    return report
