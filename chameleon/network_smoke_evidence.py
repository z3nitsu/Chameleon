# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain and cross-check one reviewed network fixture console capture."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import BytesIO

from .collection import FIXTURE_STDOUT_COLLECTOR
from .console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from .controller import EvidenceStatus
from .evidence import EvidenceBundle, EvidenceWriter
from .evidence_manifest import MAX_EVENT_BYTES, CoverageRecord, CoverageStatus, EvidenceError
from .events import Collector, Event, EventType, ObservationTime, RawReference
from .fixture_receipts import FixtureId, FixtureReceiptReport, decode_fixture_receipts
from .network_smoke_enrollment import (
    NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FILES_FIXTURE_SHA256, NETWORK_SMOKE_FIXTURE_SHA256,
    NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256, PREVIOUS_MEASUREMENT_FIXTURE_SHA256,
)
from .network_smoke_trace import (
    COLLECTOR_ID, COLLECTOR_VERSION, DNS_QDISC_COLLECTOR_VERSION, FILES_COLLECTOR_VERSION, MEASUREMENT_COLLECTOR_VERSION,
    normalize_network_smoke_trace, normalize_paired_dns_measurement_trace, normalize_paired_dns_qdisc_measurement_trace,
)
from .paired_dns_measurement_receipts import (
    PairedDnsMeasurementReceiptError, PairedDnsMeasurementReceipts, decode_paired_dns_measurement_receipts,
)
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES, MAX_TRACE_BYTES, SmokeCapture, SmokeCaptureProblem, Stream, decode_network_smoke_capture
from .smoke_trace import SmokeTraceReport, TraceStatus
from .smoke_wait import SmokeWait, SmokeWaitError, WaitOutcome, decode_smoke_wait


NETWORK_SMOKE_CONSOLE_COLLECTOR = Collector("network-smoke-console", "1")
NETWORK_SMOKE_TRACE_COLLECTOR = Collector(COLLECTOR_ID, COLLECTOR_VERSION)
NETWORK_SMOKE_WAIT_COLLECTOR = Collector("network-smoke-wait", "1")
_PROCESS_KINDS = (EventType.PROCESS_START, EventType.PROCESS_EXIT)
_FILE_KINDS = (EventType.FILE_CREATE, EventType.FILE_MODIFY, EventType.FILE_DELETE)
_CONSOLE_ID = "network-smoke-console"
_TRACE_ID = "network-smoke-trace"
_STDOUT_ID = "fixture-stdout"
_WAIT_ID = "network-smoke-wait"
_NO_CONSOLE_LIMITATION = "No console capture was committed for this experiment."
_CAPTURE_INCOMPLETE_LIMITATION = "The retained console has incomplete framing or exceeds the capture window."
_EXIT_UNVERIFIED_LIMITATION = "The root trace, fixture stdout and supervisor wait did not establish an agreed fixture exit."
_INTERRUPTED_LIMITATION = "Collection was interrupted."


@dataclass(frozen=True, slots=True)
class NetworkSmokeCollectionProfile:
    """Trace schema and required coverage for one reviewed fixture digest."""

    trace: Collector
    kinds: tuple[EventType, ...]
    filesystem: bool
    measurement: bool = False

    @property
    def collectors(self) -> tuple[Collector, ...]:
        return NETWORK_SMOKE_CONSOLE_COLLECTOR, FIXTURE_STDOUT_COLLECTOR, self.trace, NETWORK_SMOKE_WAIT_COLLECTOR

    @property
    def required_coverage(self) -> tuple[tuple[str, EventType], ...]:
        return tuple(sorted((self.trace.id, kind) for kind in self.kinds))

    def normalize_trace(self, raw: bytes, *, experiment_id: str, artifact_id: str) -> SmokeTraceReport:
        if self.trace.version == DNS_QDISC_COLLECTOR_VERSION:
            return normalize_paired_dns_qdisc_measurement_trace(raw, experiment_id=experiment_id, artifact_id=artifact_id)
        if self.measurement:
            return normalize_paired_dns_measurement_trace(raw, experiment_id=experiment_id, artifact_id=artifact_id)
        return normalize_network_smoke_trace(raw, experiment_id=experiment_id, artifact_id=artifact_id, filesystem=self.filesystem)


_NETWORK_PROFILE = NetworkSmokeCollectionProfile(NETWORK_SMOKE_TRACE_COLLECTOR, _PROCESS_KINDS, False)
_FILES_PROFILE = NetworkSmokeCollectionProfile(Collector(COLLECTOR_ID, FILES_COLLECTOR_VERSION), _PROCESS_KINDS + _FILE_KINDS, True)
_MEASUREMENT_PROFILE = NetworkSmokeCollectionProfile(
    Collector(COLLECTOR_ID, MEASUREMENT_COLLECTOR_VERSION), _PROCESS_KINDS, False, measurement=True,
)
_DNS_QDISC_PROFILE = NetworkSmokeCollectionProfile(
    Collector(COLLECTOR_ID, DNS_QDISC_COLLECTOR_VERSION), _PROCESS_KINDS, False, measurement=True,
)
NETWORK_SMOKE_COLLECTORS = _NETWORK_PROFILE.collectors
NETWORK_SMOKE_REQUIRED_COVERAGE = _NETWORK_PROFILE.required_coverage


def network_smoke_collection_profile(fixture_sha256: str) -> NetworkSmokeCollectionProfile:
    """Select the sealed collection contract from the exact fixture digest."""
    if fixture_sha256 == NETWORK_SMOKE_FIXTURE_SHA256:
        return _NETWORK_PROFILE
    if fixture_sha256 == NETWORK_SMOKE_FILES_FIXTURE_SHA256:
        return _FILES_PROFILE
    if fixture_sha256 in (NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256, PREVIOUS_MEASUREMENT_FIXTURE_SHA256):
        return _MEASUREMENT_PROFILE
    if fixture_sha256 == NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256:
        return _DNS_QDISC_PROFILE
    raise EvidenceError("The fixture digest is outside the reviewed network smoke capture profile")


class NetworkSmokeTraceLimitError(EvidenceError):
    """The retained trace exceeds the reviewed fixture's capture bound."""


def verify_network_smoke_trace(
    bundle: EvidenceBundle, observations: list[Event], *, profile: NetworkSmokeCollectionProfile,
) -> SmokeTraceReport:
    """Match attributable trace events to the retained artifact before reporting them."""
    artifact = next((item for item in bundle.manifest.artifacts if item.artifact_id == _TRACE_ID), None)
    if artifact is None or artifact.collector_id != profile.trace.id:
        raise EvidenceError("Reviewed trace records require their original network smoke trace artifact")
    if artifact.size_bytes > MAX_TRACE_BYTES:
        raise NetworkSmokeTraceLimitError("Retained trace exceeds the reviewed trace bound")
    raw = b"".join(
        bundle.inspect(RawReference(_TRACE_ID, offset, min(MAX_EVENT_BYTES, artifact.size_bytes - offset)))
        for offset in range(0, artifact.size_bytes, MAX_EVENT_BYTES)
    )
    parsed = profile.normalize_trace(raw, experiment_id=bundle.manifest.run.experiment_id, artifact_id=_TRACE_ID)
    if any(event not in parsed.events for event in observations):
        description = "trace" if profile.filesystem else "process"
        raise EvidenceError(f"A sealed {description} record differs from the positive observations in its original trace")
    return parsed


@dataclass(frozen=True, slots=True)
class NetworkSmokeEvidenceObservation:
    """Attributable process observations and the independently checked exit."""

    exit_code: int | None
    evidence: EvidenceStatus
    coverage: tuple[CoverageRecord, ...]
    limitations: tuple[str, ...]
    console: SmokeCapture
    trace: SmokeTraceReport | None
    fixture: FixtureReceiptReport | None
    wait: SmokeWait | None
    exit_event: Event | None
    measurement: PairedDnsMeasurementReceipts | None = None


@dataclass(frozen=True, slots=True)
class _NetworkCaptureAssessment:
    observation: NetworkSmokeEvidenceObservation
    artifacts: tuple[tuple[str, str, bytes], ...]
    additional_events: tuple[Event, ...] = ()

    @property
    def events(self) -> tuple[Event, ...]:
        trace = self.observation.trace
        events = trace.events if trace is not None else ()
        return events + ((self.observation.exit_event,) if self.observation.exit_event is not None else ()) + self.additional_events

    def retain(self, writer: EvidenceWriter, check: Callable[[], None]) -> None:
        for artifact, collector, raw in self.artifacts:
            check()
            writer.add_artifact(artifact, collector, BytesIO(raw))
        for event in self.events:
            check()
            writer.add_event(event.to_dict())


def _require_enrollment(writer: EvidenceWriter) -> str:
    run = writer.run_metadata
    digest = run.to_dict()["fixture"]["sha256"]
    profile = network_smoke_collection_profile(digest)
    expected = {(source.id, source.version) for source in profile.collectors}
    if (
        run.fixture_id != FixtureId.NETWORK or run.required_coverage != profile.required_coverage
        or not expected.issubset(run.collectors)
    ):
        raise EvidenceError("The bundle does not enroll the reviewed network smoke capture profile")
    return digest


def _require_capture(capture: ConsoleCaptureResult, interrupted: bool) -> None:
    if (
        type(capture) is not ConsoleCaptureResult or type(capture.end) is not CaptureEnd
        or type(capture.data) is not bytes or len(capture.data) > MAX_SMOKE_CONSOLE_BYTES
        or type(capture.identity) is not LogIdentity or type(capture.size_bytes) is not int
        or capture.size_bytes < len(capture.data)
        or (capture.end is CaptureEnd.EOF) != (capture.size_bytes == len(capture.data))
        or type(interrupted) is not bool
    ):
        raise EvidenceError("The network fixture requires a bounded console capture with a consistent extent")


def _trace_coverage(
    trace: SmokeTraceReport | None, credible: bool, limitations: list[str], profile: NetworkSmokeCollectionProfile,
) -> tuple[tuple[CoverageRecord, ...], bool]:
    events = trace.events if trace else ()
    kinds = {event.event_type for event in events}
    times = [datetime.fromisoformat(str(event.observed_at.timestamp)) for event in events]
    ordered = bool(times) and times == sorted(times) and times[-1] < datetime.max.replace(tzinfo=UTC)
    coverage = [
        CoverageRecord(COLLECTOR_ID, kind, CoverageStatus.UNAVAILABLE, None, None, None)
        for kind in profile.kinds if kind not in kinds
    ]
    if not ordered:
        if events:
            limitations.append("Trace timestamps cannot establish an ordered trace coverage window." if profile.filesystem
                               else "Trace timestamps cannot establish an ordered process coverage window.")
        return tuple(coverage), False
    complete = credible and kinds == set(profile.kinds)
    status = CoverageStatus.COMPLETE if complete else CoverageStatus.PARTIAL
    start = events[0].observed_at
    end = ObservationTime(start.clock_domain, start.basis, (times[-1] + timedelta(microseconds=1)).isoformat())
    coverage.extend(CoverageRecord(COLLECTOR_ID, kind, status, start, end, _TRACE_ID) for kind in profile.kinds if kind in kinds)
    return tuple(coverage), complete


def ingest_network_smoke_capture(
    writer: EvidenceWriter, capture: ConsoleCaptureResult, *, interrupted: bool = False,
) -> NetworkSmokeEvidenceObservation:
    """Store one enrolled capture and assess the process window and fixture exit.

    The caller owns console attribution, the run lifecycle, and evidence
    publication. Protocol receipts are fixture statements. Independent packet
    and HTTP collectors establish their own observations and coverage.
    """
    digest = _require_enrollment(writer)
    _require_capture(capture, interrupted)
    assessment = _assess_network_smoke_capture(
        writer.run_metadata.experiment_id, capture, interrupted=interrupted, fixture_sha256=digest,
    )
    assessment.retain(writer, lambda: None)
    return assessment.observation


def _assess_network_smoke_capture(
    run_id: str, capture: ConsoleCaptureResult | None, *, interrupted: bool, fixture_sha256: str = NETWORK_SMOKE_FIXTURE_SHA256,
) -> _NetworkCaptureAssessment:
    """Assess staged bytes without creating a bundle or changing their coverage."""
    return _assess_network_smoke_console(
        run_id, capture.data if capture is not None else None,
        console_eof=capture is not None and capture.end is CaptureEnd.EOF,
        interrupted=interrupted, fixture_sha256=fixture_sha256,
    )


def _assess_network_smoke_console(
    run_id: str, raw_console: bytes | None, *, console_eof: bool, interrupted: bool, fixture_sha256: str,
) -> _NetworkCaptureAssessment:
    """Reconstruct the network smoke observation under the supplied capture disposition."""
    limitations = ["Process coverage is limited to the reviewed root fixture under the guest strace clock."]
    profile = network_smoke_collection_profile(fixture_sha256)
    if profile.filesystem:
        limitations.append("Filesystem coverage is limited to the reviewed fixture scratch file under the guest strace clock.")
    artifacts: list[tuple[str, str, bytes]] = []
    if raw_console is None:
        decoded = SmokeCapture((), SmokeCaptureProblem.MISSING_END)
        framed = False
        limitations.append(_NO_CONSOLE_LIMITATION)
    else:
        artifacts.append((_CONSOLE_ID, NETWORK_SMOKE_CONSOLE_COLLECTOR.id, raw_console))
        decoded = decode_network_smoke_capture(raw_console, artifact_id=_CONSOLE_ID)
        framed = decoded.problem is None and console_eof
        if not framed:
            limitations.append(_CAPTURE_INCOMPLETE_LIMITATION)
    streams = {frame.stream: frame.data for frame in decoded.frames if frame.data is not None}
    fixture, measurement, trace, wait, reported_exit = None, None, None, None, None
    if Stream.STDOUT in streams:
        stdout = streams[Stream.STDOUT]
        artifacts.append((_STDOUT_ID, FIXTURE_STDOUT_COLLECTOR.id, stdout))
        if profile.measurement:
            try:
                measurement = decode_paired_dns_measurement_receipts(stdout, artifact_id=_STDOUT_ID)
            except PairedDnsMeasurementReceiptError:
                limitations.append("The retained DNS measurement stdout failed receipt validation.")
            else:
                reported_exit = measurement.reported_exit_code
        else:
            fixture = decode_fixture_receipts(stdout, fixture_id=FixtureId.NETWORK, artifact_id=_STDOUT_ID)
            reported_exit = fixture.reported_exit_code
    if Stream.TRACE in streams:
        raw_trace = streams[Stream.TRACE]
        artifacts.append((_TRACE_ID, COLLECTOR_ID, raw_trace))
        trace = profile.normalize_trace(raw_trace, experiment_id=run_id, artifact_id=_TRACE_ID)
    if Stream.WAIT in streams:
        raw_wait = streams[Stream.WAIT]
        artifacts.append((_WAIT_ID, NETWORK_SMOKE_WAIT_COLLECTOR.id, raw_wait))
        try:
            wait = decode_smoke_wait(raw_wait)
        except SmokeWaitError:
            limitations.append("The retained supervisor wait receipt failed validation.")

    exit_code = None
    exit_event = None
    terminal = trace.events[-1] if trace is not None and trace.events else None
    if (
        framed and trace is not None and trace.status is TraceStatus.OBSERVED and trace.root_exit_code in (0, 1)
        and terminal is not None and terminal.event_type is EventType.PROCESS_EXIT
        and wait is not None and wait.outcome is WaitOutcome.EXITED and wait.failure is None
        and wait.stderr == b"" and wait.stderr_omission is None
        and trace.root_exit_code == reported_exit == wait.returncode
    ):
        exit_code = trace.root_exit_code
        exit_event = Event.from_mapping({
            "schema_version": 1, "experiment_id": terminal.experiment_id, "event_id": "network-fixture-exit",
            "event_type": EventType.FIXTURE_EXIT.value, "collector": terminal.collector.to_dict(),
            "source_sequence": terminal.source_sequence + 1, "observed_at": terminal.observed_at.to_dict(),
            "raw_ref": terminal.raw_ref.to_dict(), "payload": {"fixture_id": FixtureId.NETWORK, "exit_code": exit_code},
        })
    if exit_code is None:
        limitations.append(_EXIT_UNVERIFIED_LIMITATION)
    if interrupted:
        limitations.append(_INTERRUPTED_LIMITATION)
    coverage, complete = _trace_coverage(trace, exit_code is not None and not interrupted, limitations, profile)
    evidence = EvidenceStatus.UNAVAILABLE
    if complete:
        evidence = EvidenceStatus.COMPLETE
    elif trace is not None and trace.events:
        evidence = EvidenceStatus.PARTIAL
    return _NetworkCaptureAssessment(
        NetworkSmokeEvidenceObservation(
            exit_code, evidence, coverage, tuple(limitations), decoded, trace, fixture, wait, exit_event, measurement,
        ),
        tuple(artifacts),
    )
