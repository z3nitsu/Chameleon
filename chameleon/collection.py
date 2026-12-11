# SPDX-License-Identifier: GPL-3.0-or-later
"""Attach reviewed capture formats to a run without deciding coverage or outcome."""

from io import BytesIO

from .console_capture import CaptureEnd, ConsoleCaptureResult
from .evidence import EvidenceWriter
from .evidence_manifest import EvidenceError
from .events import Collector, Event
from .fixture_receipts import FixtureId, FixtureReceiptReport, decode_fixture_receipts
from .http_log import HTTP_LOG_COLLECTOR, MAX_HTTP_LOG_BYTES, HttpLogResult, normalize_http_log
from .pcap import PCAP_COLLECTOR, PcapResult, normalize_pcap
from .qemu_resource_capture import QEMU_RESOURCE_COLLECTOR, normalize_qemu_resource_capture
from .quiet_blackout_trace import normalize_quiet_trace
from .smoke_capture import (
    MAX_SMOKE_CONSOLE_BYTES, MAX_TRACE_BYTES, MAX_WAIT_BYTES, SmokeCapture, SmokeCaptureProblem, decode_smoke_capture,
)
from .smoke_trace import COLLECTOR_ID, COLLECTOR_VERSION, SmokeTraceReport, normalize_smoke_trace
from .smoke_wait import SmokeWait, decode_smoke_wait

FIXTURE_STDOUT_COLLECTOR = Collector("fixture-stdout", "1")
SMOKE_CONSOLE_COLLECTOR = Collector("blackout-smoke-console", "1")
SMOKE_TRACE_COLLECTOR = Collector(COLLECTOR_ID, COLLECTOR_VERSION)
QUIET_TRACE_COLLECTOR = Collector("blackout-quiet-strace", "1")
SMOKE_WAIT_COLLECTOR = Collector("blackout-smoke-wait", "1")


def _check_collector(writer: EvidenceWriter, collector: Collector) -> None:
    if (collector.id, collector.version) not in writer.run_metadata.collectors:
        raise EvidenceError("Capture collector or version was not declared for the experiment")


def _check_blackout_smoke(writer: EvidenceWriter, collector: Collector) -> None:
    _check_collector(writer, collector)
    if writer.run_metadata.fixture_id not in (FixtureId.BLACKOUT, FixtureId.BLACKOUT_QUIET):
        raise EvidenceError("Capture requires the reviewed Blackout smoke fixture")


def ingest_fixture_stdout(writer: EvidenceWriter, raw: bytes, *, artifact_id: str) -> FixtureReceiptReport:
    """Retain original fixture bytes and expose typed, fixture-origin statements."""
    _check_collector(writer, FIXTURE_STDOUT_COLLECTOR)
    report = decode_fixture_receipts(raw, fixture_id=writer.run_metadata.fixture_id, artifact_id=artifact_id)
    writer.add_artifact(artifact_id, FIXTURE_STDOUT_COLLECTOR.id, BytesIO(raw))
    return report


def ingest_blackout_smoke_console(
    writer: EvidenceWriter, capture: ConsoleCaptureResult, *, artifact_id: str
) -> SmokeCapture:
    """Retain the raw serial log and decode the guest supervisor's attached streams."""
    _check_blackout_smoke(writer, SMOKE_CONSOLE_COLLECTOR)
    if len(capture.data) > MAX_SMOKE_CONSOLE_BYTES:
        raise EvidenceError("Read the smoke console with its supported byte limit")
    report = decode_smoke_capture(capture.data, artifact_id=artifact_id)
    writer.add_artifact(artifact_id, SMOKE_CONSOLE_COLLECTOR.id, BytesIO(capture.data))
    if capture.end == CaptureEnd.OVERFLOW:
        return SmokeCapture(report.frames, SmokeCaptureProblem.SIZE_LIMIT)
    return report


def ingest_blackout_smoke_trace(
    writer: EvidenceWriter, raw: bytes, *, artifact_id: str, source_sequence_start: int = 1
) -> SmokeTraceReport:
    """Retain the guest strace stream and append its attributable positive records."""
    quiet = writer.run_metadata.fixture_id == FixtureId.BLACKOUT_QUIET
    collector = QUIET_TRACE_COLLECTOR if quiet else SMOKE_TRACE_COLLECTOR
    _check_blackout_smoke(writer, collector)
    if len(raw) > MAX_TRACE_BYTES:
        raise EvidenceError("Blackout smoke trace exceeds its supported byte limit")
    normalize = normalize_quiet_trace if quiet else normalize_smoke_trace
    report = normalize(
        raw, experiment_id=writer.run_metadata.experiment_id,
        artifact_id=artifact_id, source_sequence_start=source_sequence_start,
    )
    writer.add_artifact(artifact_id, collector.id, BytesIO(raw))
    for event in report.events:
        writer.add_event(event.to_dict())
    return report


def ingest_blackout_smoke_wait(writer: EvidenceWriter, raw: bytes, *, artifact_id: str) -> SmokeWait:
    """Retain the supervisor wait receipt even when its schema cannot be validated."""
    _check_blackout_smoke(writer, SMOKE_WAIT_COLLECTOR)
    if len(raw) > MAX_WAIT_BYTES:
        raise EvidenceError("Blackout smoke wait receipt exceeds its supported byte limit")
    writer.add_artifact(artifact_id, SMOKE_WAIT_COLLECTOR.id, BytesIO(raw))
    return decode_smoke_wait(raw)


def ingest_qemu_resource_capture(writer: EvidenceWriter, raw: bytes, *, artifact_id: str) -> tuple[Event, ...]:
    """Retain one enrolled host QEMU capture and its attributable resource samples."""
    _check_collector(writer, QEMU_RESOURCE_COLLECTOR)
    events = normalize_qemu_resource_capture(
        raw, experiment_id=writer.run_metadata.experiment_id, artifact_id=artifact_id,
    )
    writer.add_artifact(artifact_id, QEMU_RESOURCE_COLLECTOR.id, BytesIO(raw))
    for event in events:
        writer.add_event(event.to_dict())
    return events


def ingest_dns_pcap(
    writer: EvidenceWriter, raw: bytes, *, artifact_id: str, source_sequence_start: int = 1
) -> PcapResult:
    """Retain a capture and append its attributable DNS observations to the same run."""
    _check_collector(writer, PCAP_COLLECTOR)
    report = normalize_pcap(
        raw, experiment_id=writer.run_metadata.experiment_id,
        artifact_id=artifact_id, source_sequence_start=source_sequence_start,
    )
    writer.add_artifact(artifact_id, PCAP_COLLECTOR.id, BytesIO(raw))
    for event in report.events:
        writer.add_event(event.to_dict())
    return report


def ingest_http_log(
    writer: EvidenceWriter, raw: bytes, *, artifact_id: str, source_sequence_start: int = 1,
) -> HttpLogResult:
    """Retain the simulator log and append supported server-side HTTP observations."""
    _check_collector(writer, HTTP_LOG_COLLECTOR)
    run = writer.run_metadata
    if run.fixture_id != FixtureId.NETWORK or run.to_dict()["world"]["network"]["http"]["enabled"] is not True:
        raise EvidenceError("HTTP log capture requires the reviewed network fixture with simulated HTTP enabled")
    if len(raw) > MAX_HTTP_LOG_BYTES:
        raise EvidenceError("The simulator HTTP log exceeds its supported byte limit")
    report = normalize_http_log(
        raw, experiment_id=run.experiment_id, artifact_id=artifact_id, source_sequence_start=source_sequence_start,
    )
    writer.add_artifact(artifact_id, HTTP_LOG_COLLECTOR.id, BytesIO(raw))
    for event in report.events:
        writer.add_event(event.to_dict())
    return report
