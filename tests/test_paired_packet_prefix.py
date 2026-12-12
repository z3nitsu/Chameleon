# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify incomplete TAP samples with synthetic packet and kernel bytes."""

from dataclasses import FrozenInstanceError, asdict, replace
from hashlib import sha256
from types import SimpleNamespace
import unittest

from chameleon.config import decode_json_object
from chameleon.evidence_manifest import canonical_json
from chameleon.packet_capture_pcap import (
    MAX_MANAGED_PCAP_BYTES, MAX_MANAGED_PCAP_RECORDS, PCAP_SNAPLEN, PacketCapturePcapLimit,
)
from chameleon.paired_dns_capture_evidence import (
    MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES, PairedDnsCaptureEvidence, PairedDnsCaptureEvidenceError, PairedPacketPrefix,
    decode_paired_dns_capture_evidence, decode_paired_packet_sample,
)
from chameleon.pcap import PcapIssue
from test_paired_dns_capture_evidence import (
    AFTER, ANALYSIS, ANALYSIS_MAC, BEFORE, CLOSED, NAMESPACE, RUN, SIMULATOR, SIMULATOR_MAC, SOCKET,
    auxdata, capture, envelope, tcp_control,
)
from test_pcap import dns, frame


QUERY = SIMULATOR_MAC + ANALYSIS_MAC + frame(dns())[12:]
SYN_ACK = tcp_control(0x12, 30, 11, reply=True)


def checkpoint(*frames):
    return SimpleNamespace(
        run_id=RUN, before=BEFORE, after=AFTER, pcap=capture(*frames).to_bytes(), packet_records=len(frames),
        limit=None, packet_auxdata=tuple(auxdata(packet, 9) for packet in frames),
    )


class PairedPacketPrefixTests(unittest.TestCase):
    def setUp(self):
        self.prefix = PairedPacketPrefix.from_checkpoint(checkpoint(QUERY, SYN_ACK), include_tcp=True)
        self.metadata = self.prefix.metadata_bytes
        self.index = decode_json_object(self.metadata)

    def test_checkpoint_is_an_immutable_diagnostic_without_closure_counters_or_events(self):
        for tcp, frames in ((False, (QUERY,)), (True, (QUERY, SYN_ACK))):
            with self.subTest(tcp=tcp):
                snapshot = checkpoint(*frames)
                prefix = PairedPacketPrefix.from_checkpoint(snapshot, include_tcp=tcp)
                expected = {
                    "schema_version": 4, "run_id": RUN, "capture_completeness": "incomplete",
                    "socket": asdict(SOCKET), "namespace": asdict(NAMESPACE),
                    "before": {"before_ns": 100, "after_ns": 110}, "after": {"before_ns": 200, "after_ns": 210},
                    "pcap_sha256": sha256(snapshot.pcap).hexdigest(), "pcap_bytes": len(snapshot.pcap),
                    "packet_records": len(frames), "packet_auxdata_hex": b"".join(snapshot.packet_auxdata).hex(),
                    "protocol_scope": ["udp-dns", "tcp-http-control"] if tcp else ["udp-dns"], "limit": None,
                    "limits": {"packet_records": MAX_MANAGED_PCAP_RECORDS, "pcap_bytes": MAX_MANAGED_PCAP_BYTES,
                               "frame_bytes": PCAP_SNAPLEN},
                }
                self.assertEqual(prefix.metadata_bytes, canonical_json(expected) + b"\n")
                reopened = decode_paired_packet_sample(prefix.metadata_bytes, snapshot.pcap, expected_run_id=RUN)
                self.assertIs(type(reopened), PairedPacketPrefix)
                self.assertEqual(reopened, prefix)
                reopened.require_peer_frames(ANALYSIS, SIMULATOR)
                for field in ("closed", "kernel_packets", "kernel_drops", "normalize", "transport_events"):
                    self.assertFalse(hasattr(reopened, field))
                with self.assertRaises(FrozenInstanceError):
                    reopened.limit = PcapIssue.RECORD_LIMIT
                with self.assertRaises(PairedDnsCaptureEvidenceError):
                    decode_paired_dns_capture_evidence(prefix.metadata_bytes, snapshot.pcap, expected_run_id=RUN)

    def test_closed_profiles_still_require_closure_and_keep_their_own_schema(self):
        for version, tcp, auxiliary in ((1, False, None), (2, True, None), (3, False, (auxdata(QUERY),))):
            with self.subTest(version=version):
                closed = envelope(capture(QUERY), include_tcp=tcp, packet_auxdata=auxiliary)
                self.assertEqual(decode_json_object(closed.metadata_bytes)["schema_version"], version)
                reopened = decode_paired_packet_sample(closed.metadata_bytes, closed.pcap, expected_run_id=RUN)
                self.assertIs(type(reopened), PairedDnsCaptureEvidence)
                self.assertEqual(reopened, closed)
                with self.assertRaises(PairedDnsCaptureEvidenceError):
                    replace(closed, closed=None)

    def test_refuses_empty_unbracketed_or_unattributed_checkpoints(self):
        missing = checkpoint(QUERY)
        del missing.packet_auxdata
        for snapshot in (checkpoint(), missing):
            with self.assertRaises(PairedDnsCaptureEvidenceError):
                PairedPacketPrefix.from_checkpoint(snapshot, include_tcp=False)
        for changes in (
            {"run_id": "A" * 32}, {"include_tcp": 1}, {"packet_records": True}, {"packet_records": -1},
            {"packet_records": MAX_MANAGED_PCAP_RECORDS + 1}, {"before": CLOSED},
            {"before": replace(BEFORE, before_ns=True)}, {"after": replace(AFTER, before_ns=BEFORE.after_ns - 1)},
            {"after": replace(AFTER, after_ns=AFTER.before_ns)}, {"after": replace(AFTER, after_ns=2**63)},
            {"after": replace(AFTER, identity=replace(SOCKET, ifindex=19))},
            {"after": replace(AFTER, namespace=replace(NAMESPACE, inode=NAMESPACE.inode + 1))},
            {"limit": PcapIssue.INVALID_RECORD}, {"limit": PcapIssue.RECORD_LIMIT}, {"limit": PcapIssue.CAPTURE_LIMIT},
        ):
            with self.subTest(changes=changes), self.assertRaises(PairedDnsCaptureEvidenceError):
                replace(self.prefix, **changes)

    def test_requires_exact_kernel_records_and_original_frame_extents(self):
        first, second = self.prefix.packet_auxdata
        for rows in (None, (), (first,), (second, first), (first, second, second), [first, second],
                     (first, bytearray(second)), (first, second[:-1]), (first, auxdata(SYN_ACK, 137))):
            with self.subTest(rows=rows), self.assertRaises(PairedDnsCaptureEvidenceError):
                replace(self.prefix, packet_auxdata=rows)
        for pcap in (self.prefix.pcap[:-1], self.prefix.pcap + b"\0", capture(QUERY).to_bytes(),
                     capture(QUERY, SYN_ACK, QUERY).to_bytes(), b"\0" * (MAX_MANAGED_PCAP_BYTES + 1)):
            index = self.index | {"pcap_sha256": sha256(pcap).hexdigest(), "pcap_bytes": len(pcap)}
            with self.subTest(length=len(pcap)), self.assertRaises(PairedDnsCaptureEvidenceError):
                decode_paired_packet_sample(canonical_json(index) + b"\n", pcap, expected_run_id=RUN)

    def test_refuses_forged_closure_noncanonical_metadata_and_mismatched_run_or_pcap(self):
        raw = self.index["packet_auxdata_hex"]
        for changes in (
            {"closed": {"before_ns": 212, "after_ns": 222}}, {"kernel_packets": 2}, {"kernel_drops": 0},
            {"capture_completeness": "unknown"}, {"schema_version": 3}, {"schema_version": 5},
            {"packet_auxdata_hex": raw[:-40]}, {"packet_auxdata_hex": "00" + raw[2:]},
            {"packet_auxdata_hex": raw.upper()}, {"protocol_scope": ["tcp-http-control"]},
            {"packet_records": 0, "packet_auxdata_hex": ""}, {"limits": self.index["limits"] | {"packet_records": 10}},
            {"socket": self.index["socket"] | {"uid": False}}, {"limit": "record-limit"},
        ):
            with self.subTest(changes=changes), self.assertRaises(PairedDnsCaptureEvidenceError):
                decode_paired_packet_sample(canonical_json(self.index | changes) + b"\n", self.prefix.pcap, expected_run_id=RUN)
        for raw in (
            self.metadata[:-1], b" " + self.metadata, b" " * (MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES + 1),
            self.metadata.replace(b'"schema_version":4', b'"schema_version":4,"schema_version":4'),
            canonical_json({key: val for key, val in self.index.items() if key != "packet_auxdata_hex"}) + b"\n",
        ):
            with self.assertRaises(PairedDnsCaptureEvidenceError):
                decode_paired_packet_sample(raw, self.prefix.pcap, expected_run_id=RUN)
        with self.assertRaises(PairedDnsCaptureEvidenceError):
            decode_paired_packet_sample(self.metadata, self.prefix.pcap, expected_run_id="b" * 32)
        with self.assertRaises(PairedDnsCaptureEvidenceError):
            decode_paired_packet_sample(self.metadata, self.prefix.pcap[:-1] + b"x", expected_run_id=RUN)

    def test_every_frame_must_match_the_recorded_peer_pair_and_protocol_scope(self):
        foreign = PairedPacketPrefix.from_checkpoint(checkpoint(QUERY, frame(dns())), include_tcp=False)
        for prefix in (foreign, replace(self.prefix, include_tcp=False)):
            with self.assertRaises(PairedDnsCaptureEvidenceError):
                prefix.require_peer_frames(ANALYSIS, SIMULATOR)
        with self.assertRaises(PairedDnsCaptureEvidenceError):
            self.prefix.require_peer_frames(ANALYSIS, replace(SIMULATOR, link_policy_sha256="f" * 64))

    def test_capacity_reason_matches_the_retained_extent_without_final_statistics(self):
        large = SIMULATOR_MAC + ANALYSIS_MAC + frame(dns().ljust(512, b"\0"))[12:]
        for packet, reason in ((QUERY, PcapIssue.RECORD_LIMIT), (large, PcapIssue.CAPTURE_LIMIT)):
            encoder = capture()
            with self.assertRaises(PacketCapturePcapLimit):
                for _ in range(MAX_MANAGED_PCAP_RECORDS + 1):
                    encoder.append(packet, seconds=100, nanoseconds=0)
            prefix = replace(
                self.prefix, include_tcp=False, pcap=encoder.to_bytes(), packet_records=encoder.record_count,
                limit=encoder.limit, packet_auxdata=(auxdata(packet),) * encoder.record_count,
            )
            self.assertEqual(prefix.limit, reason)
            self.assertLessEqual(len(prefix.metadata_bytes), MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES)
            prefix.require_peer_frames(ANALYSIS, SIMULATOR)
            self.assertEqual(decode_paired_packet_sample(prefix.metadata_bytes, prefix.pcap, expected_run_id=RUN), prefix)


if __name__ == "__main__":
    unittest.main()
