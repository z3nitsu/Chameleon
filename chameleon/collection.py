# SPDX-License-Identifier: GPL-3.0-or-later
"""Attach reviewed capture formats to a run without deciding coverage or outcome."""

from io import BytesIO

from .console_capture import CaptureEnd, ConsoleCaptureResult
from .evidence import EvidenceWriter
from .evidence_manifest import EvidenceError
from .events import Collector
from .fixture_receipts import FixtureId, FixtureReceiptReport, decode_fixture_receipts
from .pcap import PCAP_COLLECTOR, PcapResult, normalize_pcap
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES, SmokeCapture, SmokeCaptureProblem, decode_smoke_capture

FIXTURE_STDOUT_COLLECTOR = Collector("fixture-stdout", "1")
SMOKE_CONSOLE_COLLECTOR = Collector("blackout-smoke-console", "1")


def _check_collector(writer: EvidenceWriter, collector: Collector) -> None:
    if (collector.id, collector.version) not in writer.run_metadata.collectors:
        raise EvidenceError("Capture collector or version was not declared for the experiment")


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
    _check_collector(writer, SMOKE_CONSOLE_COLLECTOR)
    if writer.run_metadata.fixture_id != FixtureId.BLACKOUT:
        raise EvidenceError("Blackout smoke console requires the reviewed Blackout smoke fixture")
    if len(capture.data) > MAX_SMOKE_CONSOLE_BYTES:
        raise EvidenceError("Read the smoke console with its supported byte limit")
    report = decode_smoke_capture(capture.data, artifact_id=artifact_id)
    writer.add_artifact(artifact_id, SMOKE_CONSOLE_COLLECTOR.id, BytesIO(capture.data))
    if capture.end == CaptureEnd.OVERFLOW:
        return SmokeCapture(report.frames, SmokeCaptureProblem.SIZE_LIMIT)
    return report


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
