# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the paired DNS evidence codec using only offline synthetic bytes."""

from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon.config import decode_json_object
from chameleon.evidence_manifest import canonical_json
from chameleon.events import EventType, RawReference
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_smoke_enrollment import AnalysisPeerEnrollment
from chameleon.packet_capture_pcap import (
    MAX_MANAGED_PCAP_BYTES, MAX_MANAGED_PCAP_RECORDS, PCAP_SNAPLEN, PacketCapturePcap, PacketCapturePcapLimit,
)
from chameleon.packet_socket_observation import PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity
from chameleon.paired_dns_capture_evidence import (
    MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES, PairedDnsCaptureEvidence, PairedDnsCaptureEvidenceError,
    decode_paired_dns_capture_evidence,
)
from chameleon.pcap import PcapIssue, PcapStatus
from chameleon.simulator_peer_enrollment import SimulatorPeerEnrollment
from test_pcap import A_RECORD, dns, frame


RUN = "a" * 32
ARTIFACT = "paired-dns-pcap"
NAMESPACE = NetworkNamespaceIdentity(boot_id="aeed9892-8f86-409c-9809-6355d274f177", device=4, inode=4026531992)
SOCKET = PacketSocketIdentity(ifindex=18, inode=1234567, uid=1000)
BEFORE = PacketSocketExclusivity(NAMESPACE, 100, 110, SOCKET)
AFTER = PacketSocketExclusivity(NAMESPACE, 200, 210, SOCKET)
CLOSED = PacketSocketAbsence(NAMESPACE, 210, 220)


def capture(*packets: bytes) -> PacketCapturePcap:
    encoder = PacketCapturePcap()
    for index, packet in enumerate(packets):
        encoder.append(packet, seconds=100, nanoseconds=123 * (index + 1))
    return encoder


def envelope(encoder: PacketCapturePcap, **overrides) -> PairedDnsCaptureEvidence:
    received = encoder.record_count + (encoder.limit is not None)
    return PairedDnsCaptureEvidence(**({
        "run_id": RUN, "before": BEFORE, "after": AFTER, "closed": CLOSED, "pcap": encoder.to_bytes(),
        "packet_records": encoder.record_count, "kernel_packets": received, "kernel_drops": 0, "limit": encoder.limit,
    } | overrides))


class PairedDnsCaptureEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.query = frame(dns())
        self.reply = frame(dns(flags=0x8400, answers=(A_RECORD,)), response=True)
        self.evidence = envelope(capture(self.query, self.reply), kernel_packets=4, kernel_drops=1)
        self.metadata = self.evidence.metadata_bytes

    def decode(self, metadata=None, pcap=None, *, run=RUN):
        return decode_paired_dns_capture_evidence(
            self.metadata if metadata is None else metadata, self.evidence.pcap if pcap is None else pcap, expected_run_id=run,
        )

    def test_roundtrip_binds_kernel_counters_brackets_hash_and_raw_event_locators(self):
        reopened = self.decode()
        self.assertEqual(reopened, self.evidence)
        index = decode_json_object(self.metadata)
        self.assertEqual(self.metadata, canonical_json(index) + b"\n")
        self.assertEqual(index["pcap_sha256"], sha256(self.evidence.pcap).hexdigest())
        self.assertEqual(index["limits"], {"pcap_bytes": MAX_MANAGED_PCAP_BYTES, "packet_records": MAX_MANAGED_PCAP_RECORDS, "frame_bytes": PCAP_SNAPLEN})
        self.assertEqual(index["capture_completeness"], "unknown")
        self.assertEqual((index["packet_records"], index["kernel_packets"], index["kernel_drops"]), (2, 4, 1))
        self.assertEqual((reopened.before, reopened.after, reopened.closed), (BEFORE, AFTER, CLOSED))
        parsed = reopened.normalize(artifact_id=ARTIFACT, source_sequence_start=5)
        self.assertEqual(parsed.health.status, PcapStatus.PARSED)
        self.assertEqual(parsed.health.capture_completeness, "unknown")
        self.assertEqual(parsed.health.packet_records, 2)
        first, second = parsed.events
        self.assertEqual((first.event_type, second.event_type), (EventType.DNS_QUERY, EventType.DNS_RESPONSE))
        self.assertEqual((first.experiment_id, second.experiment_id), (RUN, RUN))
        self.assertEqual((first.event_id, second.event_id), ("pcap-5", "pcap-6"))
        self.assertEqual(first.raw_ref, RawReference(ARTIFACT, 24, 16 + len(self.query)))
        self.assertEqual(second.raw_ref, RawReference(ARTIFACT, 40 + len(self.query), 16 + len(self.reply)))
        self.assertEqual(reopened.pcap[second.raw_ref.offset + 16:second.raw_ref.offset + second.raw_ref.length], self.reply)

    def test_transport_snapshot_requires_no_native_transport_import(self):
        result = SimpleNamespace(
            run_id=RUN, before=BEFORE, after=AFTER, closed=CLOSED, pcap=self.evidence.pcap,
            packet_records=2, kernel_packets=4, kernel_drops=1, limit=None,
        )
        self.assertEqual(PairedDnsCaptureEvidence.from_capture(result), self.evidence)

    def test_peer_frame_check_rejects_foreign_ethernet_that_decodes_as_dns(self):
        analysis = AnalysisPeerEnrollment("02:00:00:00:00:11", "e" * 64)
        simulator = SimulatorPeerEnrollment("02:00:00:00:00:22", "e" * 64, "f" * 64)
        a = bytes.fromhex("020000000011")
        s = bytes.fromhex("020000000022")
        query = s + a + self.query[12:]
        reply = a + s + self.reply[12:]
        evidence = envelope(capture(query, reply))
        evidence.require_peer_frames(analysis, simulator)
        foreign = envelope(capture(self.query, reply))
        self.assertEqual(len(foreign.normalize(artifact_id=ARTIFACT).events), 2)
        with self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "outside the enrolled guest pair"):
            foreign.require_peer_frames(analysis, simulator)

    def test_empty_dropped_and_unmatched_observations_keep_unknown_completeness(self):
        empty = envelope(capture(), kernel_packets=2, kernel_drops=2)
        parsed = empty.normalize(artifact_id=ARTIFACT)
        self.assertEqual(parsed.events, ())
        self.assertEqual(parsed.health.capture_completeness, "unknown")
        self.assertEqual((empty.packet_records, empty.kernel_drops), (0, 2))
        partial = envelope(capture(self.reply, frame(b"incomplete DNS")))
        result = partial.normalize(artifact_id=ARTIFACT)
        self.assertEqual(result.events, ())
        self.assertEqual(result.health.status, PcapStatus.PARTIAL)
        self.assertEqual(result.health.packet_records, 2)
        self.assertIn((PcapIssue.UNMATCHED_RESPONSE, 1), result.health.issues)
        self.assertEqual(result.health.capture_completeness, "unknown")

    def test_refuses_wrong_run_oversize_metadata_duplicate_or_noncanonical_fields(self):
        value = decode_json_object(self.metadata)
        for wrong in (
            b" " + self.metadata, self.metadata[:-1], b" " * (MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES + 1),
            self.metadata.replace(b'"schema_version":1', b'"schema_version":1,"schema_version":1'),
            canonical_json(value | {"unknown": 1}) + b"\n",
            canonical_json(value | {"capture_completeness": "complete"}) + b"\n",
            canonical_json(value | {"socket": value["socket"] | {"unknown": 1}}) + b"\n",
            canonical_json(value | {"before": value["before"] | {"after_ns": True}}) + b"\n",
            canonical_json(value | {"limits": value["limits"] | {"frame_bytes": 2048}}) + b"\n",
            canonical_json(value | {"schema_version": True}) + b"\n",
        ):
            with self.subTest(wrong=wrong[:100]), self.assertRaises(PairedDnsCaptureEvidenceError):
                self.decode(wrong)
        for wrong_run in ("b" * 32, "../state", "A" * 32):
            with self.subTest(run=wrong_run), self.assertRaises(PairedDnsCaptureEvidenceError):
                self.decode(run=wrong_run)

    def test_refuses_bytes_hash_count_and_record_framing_mismatch(self):
        pcap = self.evidence.pcap
        for raw in (pcap[:-1], pcap + b"\n", pcap[:-1] + b"x", b""):
            with self.subTest(raw=raw[:10]), self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "digest or extent"):
                self.decode(pcap=raw)
        tampered_record_length = pcap[:32] + b"\0\0\0\0" + pcap[36:]
        tampered_clock = pcap[:28] + (1_000_000_000).to_bytes(4, "little") + pcap[32:]
        for changed in (
            {"pcap": pcap[:-1]}, {"pcap": pcap + b"\0"}, {"pcap": pcap[:16] + b"\0" * 4 + pcap[20:]},
            {"pcap": tampered_record_length}, {"pcap": tampered_clock}, {"packet_records": 1}, {"packet_records": 3},
        ):
            with self.subTest(changed=tuple(changed)), self.assertRaises(PairedDnsCaptureEvidenceError):
                replace(self.evidence, **changed)

    def test_refuses_bad_counters_and_non_capacity_limit(self):
        for changed in (
            {"packet_records": True}, {"kernel_packets": 2**32}, {"kernel_packets": 1, "kernel_drops": 2},
            {"kernel_packets": 2, "kernel_drops": 1}, {"kernel_drops": -1},
            {"limit": PcapIssue.RECORD_LIMIT}, {"limit": PcapIssue.CAPTURE_LIMIT}, {"limit": PcapIssue.INVALID_DNS},
            {"limit": "record-limit"},
        ):
            with self.subTest(changed=changed), self.assertRaises(PairedDnsCaptureEvidenceError):
                replace(self.evidence, **changed)

    def test_refuses_scope_drift_and_bad_brackets(self):
        other = replace(NAMESPACE, inode=NAMESPACE.inode + 1)
        for changed in (
            {"closed": replace(CLOSED, namespace=other)}, {"after": replace(AFTER, namespace=other)},
            {"after": replace(AFTER, identity=replace(SOCKET, inode=SOCKET.inode + 1))},
            {"before": replace(BEFORE, before_ns=-1)}, {"before": replace(BEFORE, after_ns=100)},
            {"after": replace(AFTER, before_ns=109)}, {"closed": replace(CLOSED, before_ns=209)},
            {"closed": replace(CLOSED, after_ns=2**63)}, {"closed": replace(CLOSED, after_ns=1_000_000_300)},
        ):
            with self.subTest(changed=changed), self.assertRaises(PairedDnsCaptureEvidenceError):
                replace(self.evidence, **changed)

    def test_offline_capacity_limits_are_reproducible_without_certifying_delivery(self):
        for frame_size, reason in ((14, PcapIssue.RECORD_LIMIT), (PCAP_SNAPLEN, PcapIssue.CAPTURE_LIMIT)):
            with self.subTest(reason=reason):
                encoder = PacketCapturePcap()
                with self.assertRaises(PacketCapturePcapLimit):
                    for _ in range(MAX_MANAGED_PCAP_RECORDS + 1):
                        encoder.append(b"\0" * frame_size, seconds=100, nanoseconds=0)
                saved = envelope(encoder)
                self.assertEqual(saved.limit, reason)
                self.assertEqual(self.decode(saved.metadata_bytes, saved.pcap), saved)
                self.assertEqual(saved.normalize(artifact_id=ARTIFACT).health.capture_completeness, "unknown")
                with self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "capacity reason"):
                    replace(saved, kernel_packets=saved.packet_records)

    def test_decoder_record_disagreement_refuses_normalization(self):
        parser_result = self.evidence.normalize(artifact_id=ARTIFACT)
        for updates in ({"packet_records": 1}, {"issues": ((PcapIssue.TRUNCATED_FILE, 1),)}, {"capture_completeness": "complete"}):
            altered = replace(parser_result, health=replace(parser_result.health, **updates))
            with (
                self.subTest(updates=updates), patch("chameleon.paired_dns_capture_evidence.normalize_pcap", return_value=altered),
                self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "decoder disagrees"),
            ):
                self.evidence.normalize(artifact_id=ARTIFACT)


if __name__ == "__main__":
    unittest.main()
