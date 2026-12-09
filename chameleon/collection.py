# SPDX-License-Identifier: GPL-3.0-or-later
"""Attach reviewed capture formats to a run without deciding coverage or outcome."""

from io import BytesIO

from .evidence import EvidenceWriter
from .evidence_manifest import EvidenceError
from .events import Collector
from .fixture_receipts import FixtureReceiptReport, decode_fixture_receipts
from .pcap import PCAP_COLLECTOR, PcapResult, normalize_pcap

FIXTURE_STDOUT_COLLECTOR = Collector("fixture-stdout", "1")


def _check_collector(writer: EvidenceWriter, collector: Collector) -> None:
    if (collector.id, collector.version) not in writer.run_metadata.collectors:
        raise EvidenceError("Capture collector or version was not declared for the experiment")


def ingest_fixture_stdout(writer: EvidenceWriter, raw: bytes, *, artifact_id: str) -> FixtureReceiptReport:
    """Retain original fixture bytes and expose typed, fixture-origin statements."""
    _check_collector(writer, FIXTURE_STDOUT_COLLECTOR)
    report = decode_fixture_receipts(raw, fixture_id=writer.run_metadata.fixture_id, artifact_id=artifact_id)
    writer.add_artifact(artifact_id, FIXTURE_STDOUT_COLLECTOR.id, BytesIO(raw))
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
