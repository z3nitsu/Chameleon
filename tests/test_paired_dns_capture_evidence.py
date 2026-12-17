# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the paired DNS evidence codec using only offline synthetic bytes."""

from dataclasses import replace
from hashlib import sha256
from struct import pack
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon.config import decode_json_object
from chameleon.evidence_manifest import canonical_json
from chameleon.events import MAX_COUNTER, Event, EventType, RawReference
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_smoke_enrollment import AnalysisPeerEnrollment
from chameleon.packet_capture_pcap import (
    MAX_MANAGED_PCAP_BYTES, MAX_MANAGED_PCAP_RECORDS, PCAP_SNAPLEN, PacketCapturePcap, PacketCapturePcapLimit,
)
from chameleon.packet_socket_observation import PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity
from chameleon.paired_dns_capture_evidence import (
    MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES, PAIRED_TRANSPORT_PCAP_COLLECTOR, PairedDnsCaptureEvidence, PairedDnsCaptureEvidenceError,
    decode_paired_dns_capture_evidence,
)
from chameleon.pcap import PCAP_COLLECTOR, PcapIssue, PcapStatus
from chameleon.simulation import HTTP_PORT
from chameleon.simulator_peer_enrollment import SimulatorPeerEnrollment
from chameleon.tcp_control_observation import normalize_tcp_control_pcap
from test_pcap import A_RECORD, CLIENT, CLIENT_PORT, SERVER, dns, frame


RUN = "a" * 32
ARTIFACT = "paired-dns-pcap"
NAMESPACE = NetworkNamespaceIdentity(boot_id="aeed9892-8f86-409c-9809-6355d274f177", device=4, inode=4026531992)
SOCKET = PacketSocketIdentity(ifindex=18, inode=1234567, uid=1000)
BEFORE = PacketSocketExclusivity(NAMESPACE, 100, 110, SOCKET)
AFTER = PacketSocketExclusivity(NAMESPACE, 200, 210, SOCKET)
CLOSED = PacketSocketAbsence(NAMESPACE, 210, 220)
ANALYSIS = AnalysisPeerEnrollment("02:00:00:00:00:11", "e" * 64)
SIMULATOR = SimulatorPeerEnrollment("02:00:00:00:00:22", "e" * 64, "f" * 64)
ANALYSIS_MAC = bytes.fromhex("020000000011")
SIMULATOR_MAC = bytes.fromhex("020000000022")


def capture(*packets: bytes) -> PacketCapturePcap:
    encoder = PacketCapturePcap()
    for index, packet in enumerate(packets):
        encoder.append(packet, seconds=100, nanoseconds=123 * (index + 1))
    return encoder


def auxdata(packet: bytes, status: int = 1) -> bytes:
    return pack("<III4H", status, len(packet), len(packet), 0, 14, 0, 0)


def envelope(encoder: PacketCapturePcap, **overrides) -> PairedDnsCaptureEvidence:
    received = encoder.record_count + (encoder.limit is not None)
    return PairedDnsCaptureEvidence(**({
        "run_id": RUN, "before": BEFORE, "after": AFTER, "closed": CLOSED, "pcap": encoder.to_bytes(),
        "packet_records": encoder.record_count, "kernel_packets": received, "kernel_drops": 0, "limit": encoder.limit,
    } | overrides))


def tcp_control(
    flags: int, sequence: int, acknowledgment: int = 0, *, reply: bool = False,
    service_port: int = HTTP_PORT, payload: bytes = b"",
) -> bytes:
    source, destination = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    macs = ANALYSIS_MAC + SIMULATOR_MAC if reply else SIMULATOR_MAC + ANALYSIS_MAC
    sport, dport = (service_port, CLIENT_PORT) if reply else (CLIENT_PORT, service_port)
    tcp = pack("!HHIIBBHHH", sport, dport, sequence, acknowledgment, 0x50, flags, 4096, 0, 0) + payload
    ip = pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, source, destination)
    return macs + b"\x08\x00" + ip + tcp


class PairedDnsCaptureEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.query = frame(dns())
        self.reply = frame(dns(flags=0x8400, answers=(A_RECORD,)), response=True)
        self.evidence = envelope(capture(self.query, self.reply), kernel_packets=4, kernel_drops=1)
        self.metadata = self.evidence.metadata_bytes

    def test_execution_bound_uses_first_read_and_saturates_at_the_counter_limit(self):
        self.assertEqual(self.evidence.latest_execution_end_ns(1), BEFORE.before_ns + 1_000_000_000)
        self.assertEqual(self.evidence.latest_execution_end_ns(MAX_COUNTER), MAX_COUNTER)
        for value in (False, True, 0, -1, 1.0, "1", None):
            with self.subTest(value=value), self.assertRaises(PairedDnsCaptureEvidenceError):
                self.evidence.latest_execution_end_ns(value)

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
        with self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "requires kernel auxiliary records"):
            PairedDnsCaptureEvidence.from_capture(result)
        result.packet_auxdata = (auxdata(self.query), auxdata(self.reply))
        expected = replace(self.evidence, packet_auxdata=result.packet_auxdata)
        self.assertEqual(PairedDnsCaptureEvidence.from_capture(result), expected)
        self.assertEqual(PairedDnsCaptureEvidence.from_capture(result, include_tcp=True), replace(expected, include_tcp=True))

    def test_legacy_receipts_retain_their_exact_bytes_without_inferred_auxdata(self):
        for tcp, digest in (
            (False, "fbcf6e7ac46e4f49ca246a2c622fa2167278b6103077d2cfc7613de50946d5c3"),
            (True, "11178081ca8c5b57216a11c340d01a56de6018e586d974204f073e0db414a8bb"),
        ):
            with self.subTest(include_tcp=tcp):
                legacy = replace(self.evidence, include_tcp=tcp)
                self.assertEqual(sha256(legacy.metadata_bytes).hexdigest(), digest)
                reopened = self.decode(legacy.metadata_bytes)
                self.assertIsNone(reopened.packet_auxdata)
                self.assertEqual(reopened.metadata_bytes, legacy.metadata_bytes)
                self.assertNotIn("packet_auxdata_hex", decode_json_object(legacy.metadata_bytes))

    def test_auxdata_snapshot_retains_every_packet_including_tcp_records_without_events(self):
        query = SIMULATOR_MAC + ANALYSIS_MAC + self.query[12:]
        reply = ANALYSIS_MAC + SIMULATOR_MAC + self.reply[12:]
        not_ready, valid = 1 | (1 << 3), 1 | (1 << 7)
        for tcp, packets, statuses in (
            (False, (query, reply), (not_ready, valid)),
            (True, (query, tcp_control(0x02, 10), tcp_control(0x12, 30, 11, reply=True), reply,
                    tcp_control(0x10, 11, 31)), (not_ready, 1, valid, 1, not_ready)),
        ):
            with self.subTest(include_tcp=tcp):
                records = tuple(auxdata(packet, status) for packet, status in zip(packets, statuses, strict=True))
                prior = envelope(capture(*packets), include_tcp=tcp)
                result = SimpleNamespace(
                    run_id=RUN, before=BEFORE, after=AFTER, closed=CLOSED, pcap=prior.pcap,
                    packet_records=len(packets), kernel_packets=len(packets), kernel_drops=0, limit=None,
                    packet_auxdata=records,
                )
                observed = PairedDnsCaptureEvidence.from_capture(result, include_tcp=tcp)
                expected = decode_json_object(prior.metadata_bytes) | {
                    "schema_version": 3, "packet_auxdata_hex": b"".join(records).hex(),
                    "protocol_scope": ["udp-dns", "tcp-http-control"] if tcp else ["udp-dns"],
                }
                self.assertEqual(observed.metadata_bytes, canonical_json(expected) + b"\n")
                reopened = self.decode(observed.metadata_bytes, prior.pcap)
                self.assertEqual(reopened, observed)
                self.assertEqual(reopened.packet_auxdata, records)
                self.assertEqual(reopened.pcap, prior.pcap)
                reopened.require_peer_frames(ANALYSIS, SIMULATOR)
                events = reopened.transport_events(artifact_id=ARTIFACT)
                self.assertEqual(events, prior.transport_events(artifact_id=ARTIFACT))
                self.assertEqual(len(events), 4 if tcp else 2)
                if tcp:
                    narrowed = self.decode(canonical_json(expected | {"protocol_scope": ["udp-dns"]}) + b"\n", prior.pcap)
                    with self.assertRaises(PairedDnsCaptureEvidenceError):
                        narrowed.require_peer_frames(ANALYSIS, SIMULATOR)

    def test_auxdata_requires_one_immutable_complete_record_per_frame(self):
        first, last = auxdata(self.query), auxdata(self.reply)
        for case, value in (
            ("mutable collection", [first, last]), ("mutable row", (first, bytearray(last))),
            ("view", (memoryview(first), last)), ("flat bytes", first + last), ("null row", (None, last)),
            ("short row", (first, last[:-1])), ("long row", (first + b"\0", last)),
            ("misaligned rows", (first[:-1], first[-1:] + last)),
            ("empty", ()), ("missing", (first,)), ("extra", (first, last, last)), ("wrong order", (last, first)),
        ):
            with self.subTest(case=case), self.assertRaises(PairedDnsCaptureEvidenceError):
                replace(self.evidence, packet_auxdata=value)

    def test_auxdata_validates_status_ethernet_offsets_vlan_and_each_original_extent(self):
        size = len(self.reply)
        first = auxdata(self.query)
        for case, fields in (
            ("missing user", (0, size, size, 0, 14, 0, 0)),
            ("checksum flag without user", (1 << 7, size, size, 0, 14, 0, 0)),
            ("contradictory checksum", (1 | (1 << 7) | (1 << 3), size, size, 0, 14, 0, 0)),
            ("VLAN flag", (1 | (1 << 4), size, size, 0, 14, 0, 0)),
            ("VLAN TPID flag", (1 | (1 << 6), size, size, 0, 14, 0, 0)),
            ("VLAN tag", (1, size, size, 0, 14, 1, 0)),
            ("VLAN TPID", (1, size, size, 0, 14, 0, 0x8100)),
            ("MAC offset", (1, size, size, 1, 14, 0, 0)),
            ("network offset at end", (1, size, size, 0, size, 0, 0)),
            ("network offset outside frame", (1, size, size, 0, size + 1, 0, 0)),
            ("wrong original", (1, size + 1, size, 0, 14, 0, 0)),
            ("truncated snapshot", (1, size, size - 1, 0, 14, 0, 0)),
            ("wrong frame", (1, size - 1, size - 1, 0, 14, 0, 0)),
        ):
            last = pack("<III4H", *fields)
            with self.subTest(case=case):
                with self.assertRaises(PairedDnsCaptureEvidenceError):
                    replace(self.evidence, packet_auxdata=(first, last))
                index = decode_json_object(self.metadata) | {
                    "schema_version": 3, "protocol_scope": ["udp-dns"], "packet_auxdata_hex": (first + last).hex(),
                }
                with self.assertRaises(PairedDnsCaptureEvidenceError):
                    self.decode(canonical_json(index) + b"\n")

    def test_auxdata_refuses_noncanonical_hex_counts_and_cross_profile_fields(self):
        raw = (auxdata(self.query) + auxdata(self.reply)).hex()
        legacy = decode_json_object(self.metadata)
        dns = legacy | {"schema_version": 3, "protocol_scope": ["udp-dns"], "packet_auxdata_hex": raw}
        combined = ["udp-dns", "tcp-http-control"]
        for value in (None, False, [], 1, "", raw[:-1], raw[:-2], raw[:-40], raw + "00", raw + raw[:40],
                      raw.upper(), raw[:2] + " " + raw[2:], "gg" + raw[2:]):
            with self.subTest(value=value), self.assertRaises(PairedDnsCaptureEvidenceError):
                self.decode(canonical_json(dns | {"packet_auxdata_hex": value}) + b"\n")
        for wrong in (
            legacy | {"packet_auxdata_hex": raw}, dns | {"schema_version": 2, "protocol_scope": combined},
            legacy | {"schema_version": 3, "protocol_scope": combined},
            legacy | {"schema_version": 3, "packet_auxdata_hex": raw},
            dns | {"protocol_scope": []}, dns | {"protocol_scope": "udp-dns"}, dns | {"protocol_scope": combined[::-1]},
            dns | {"protocol_scope": ["tcp-http-control"]}, dns | {"protocol_scope": ["udp-dns", "udp-dns"]},
            dns | {"protocol_scope": ["udp-dns", "tcp-dns"]}, dns | {"packet_records": 1},
            dns | {"packet_records": 1, "packet_auxdata_hex": raw[:40]},
            dns | {"packet_records": 3, "packet_auxdata_hex": raw + raw[:40]},
        ):
            with (
                self.subTest(fields=wrong.keys(), scope=wrong.get("protocol_scope")),
                self.assertRaises(PairedDnsCaptureEvidenceError),
            ):
                self.decode(canonical_json(wrong) + b"\n")

    def test_empty_auxdata_and_full_capacity_capture_remain_bounded_with_unknown_completeness(self):
        for tcp in (False, True):
            packet = tcp_control(0x02, 10) if tcp else SIMULATOR_MAC + ANALYSIS_MAC + self.query[12:]
            for count in (0, MAX_MANAGED_PCAP_RECORDS):
                with self.subTest(include_tcp=tcp, count=count):
                    encoder = capture(*((packet,) * count))
                    if count:
                        with self.assertRaises(PacketCapturePcapLimit):
                            encoder.append(packet, seconds=101, nanoseconds=0)
                    records = (auxdata(packet),) * count
                    saved = envelope(encoder, include_tcp=tcp, packet_auxdata=records)
                    self.assertLessEqual(len(saved.metadata_bytes), MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES)
                    index = decode_json_object(saved.metadata_bytes)
                    self.assertEqual(index["schema_version"], 3)
                    self.assertEqual(index["packet_auxdata_hex"], auxdata(packet).hex() * count)
                    self.assertEqual(index["capture_completeness"], "unknown")
                    self.assertEqual(self.decode(saved.metadata_bytes, saved.pcap), saved)
                    saved.require_peer_frames(ANALYSIS, SIMULATOR)
                    with self.assertRaises(PairedDnsCaptureEvidenceError):
                        replace(saved, packet_auxdata=records + (auxdata(packet),))
                    index["packet_auxdata_hex"] += auxdata(packet).hex()
                    with self.assertRaises(PairedDnsCaptureEvidenceError):
                        self.decode(canonical_json(index) + b"\n", saved.pcap)

    def test_capture_byte_limit_omits_auxdata_for_the_first_unretained_packet(self):
        packet = b"\0" * PCAP_SNAPLEN
        encoder = PacketCapturePcap()
        with self.assertRaises(PacketCapturePcapLimit):
            for _ in range(MAX_MANAGED_PCAP_RECORDS + 1):
                encoder.append(packet, seconds=100, nanoseconds=0)
        self.assertEqual(encoder.limit, PcapIssue.CAPTURE_LIMIT)
        records = (auxdata(packet),) * encoder.record_count
        saved = envelope(encoder, packet_auxdata=records)
        self.assertEqual(self.decode(saved.metadata_bytes, saved.pcap), saved)
        self.assertEqual(saved.kernel_packets, len(records) + 1)
        with self.assertRaises(PairedDnsCaptureEvidenceError):
            replace(saved, packet_auxdata=records + (auxdata(packet),))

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

    def test_combined_metadata_adds_only_version_and_scope_to_the_exact_v1_profile(self):
        old = decode_json_object(self.metadata)
        self.assertEqual(old["schema_version"], 1)
        self.assertNotIn("protocol_scope", old)
        combined = replace(self.evidence, include_tcp=True)
        current = old | {"schema_version": 2, "protocol_scope": ["udp-dns", "tcp-http-control"]}
        self.assertEqual(combined.metadata_bytes, canonical_json(current) + b"\n")
        self.assertEqual(self.decode(combined.metadata_bytes), combined)
        self.assertEqual(combined.pcap_sha256, self.evidence.pcap_sha256)
        self.assertEqual(self.evidence.transport_events(artifact_id=ARTIFACT), self.evidence.normalize(artifact_id=ARTIFACT).events)
        self.assertTrue(all(event.collector == PCAP_COLLECTOR for event in self.evidence.transport_events(artifact_id=ARTIFACT)))
        empty = envelope(capture(), include_tcp=True)
        self.assertEqual(empty.transport_events(artifact_id=ARTIFACT), ())
        self.assertEqual(decode_json_object(empty.metadata_bytes)["capture_completeness"], "unknown")
        for invalid in (
            old | {"protocol_scope": current["protocol_scope"]}, old | {"schema_version": 2},
            current | {"protocol_scope": ["tcp-http-control", "udp-dns"]},
            current | {"protocol_scope": ["udp-dns", "tcp-dns"]}, current | {"include_tcp": True},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(PairedDnsCaptureEvidenceError):
                self.decode(canonical_json(invalid) + b"\n")
        with self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "Boolean selection"):
            replace(self.evidence, include_tcp=1)

    def test_combined_frames_still_require_exact_peer_macs_and_payload_free_tcp_http_port(self):
        syn = tcp_control(0x02, 10)
        query = SIMULATOR_MAC + ANALYSIS_MAC + self.query[12:]
        combined = envelope(capture(query, syn), include_tcp=True)
        combined.require_peer_frames(ANALYSIS, SIMULATOR)
        with self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "outside the enrolled guest pair"):
            replace(combined, include_tcp=False).require_peer_frames(ANALYSIS, SIMULATOR)
        for frame_bytes in (
            syn[:6] + bytes.fromhex("020000000035") + syn[12:],
            tcp_control(0x02, 10, service_port=53), tcp_control(0x02, 10, service_port=80),
            tcp_control(0x02, 10, payload=b"fixture payload"),
        ):
            with self.subTest(frame=frame_bytes), self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "protocol scope"):
                envelope(capture(query, frame_bytes), include_tcp=True).require_peer_frames(ANALYSIS, SIMULATOR)
        with self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "original guest enrollments"):
            envelope(capture(), include_tcp=True).require_peer_frames(ANALYSIS, replace(SIMULATOR, link_policy_sha256="d" * 64))

    def test_combined_order_uses_raw_record_offsets_and_preserves_protocol_ids_and_references(self):
        combined = envelope(capture(
            SIMULATOR_MAC + ANALYSIS_MAC + self.query[12:], tcp_control(0x02, 10), tcp_control(0x12, 30, 11, reply=True),
            ANALYSIS_MAC + SIMULATOR_MAC + self.reply[12:], tcp_control(0x10, 11, 31),
        ), include_tcp=True)
        combined.require_peer_frames(ANALYSIS, SIMULATOR)
        reopened = self.decode(combined.metadata_bytes, combined.pcap)
        dns = reopened.normalize(artifact_id=ARTIFACT)
        tcp = normalize_tcp_control_pcap(reopened.pcap, experiment_id=RUN, artifact_id=ARTIFACT)
        events = reopened.transport_events(artifact_id=ARTIFACT)
        self.assertEqual([event.event_id for event in events], ["pcap-1", "pcap-tcp-2", "pcap-4", "pcap-tcp-5"])
        self.assertEqual([event.event_type for event in events], [
            EventType.DNS_QUERY, EventType.CONNECTION_ATTEMPT, EventType.DNS_RESPONSE, EventType.CONNECTION_OUTCOME,
        ])
        self.assertEqual([event.source_sequence for event in events], [1, 2, 3, 4])
        self.assertEqual([event.raw_ref for event in events], [
            dns.events[0].raw_ref, tcp.events[0].raw_ref, dns.events[1].raw_ref, tcp.events[1].raw_ref,
        ])
        self.assertTrue(all(event.collector == PAIRED_TRANSPORT_PCAP_COLLECTOR for event in events))
        self.assertEqual(events[-1].payload.attempt_event_id, events[1].event_id)
        self.assertEqual((dns.health.capture_completeness, tcp.health.capture_completeness), ("unknown", "unknown"))

    def test_combined_refuses_decoder_record_and_locator_disagreement(self):
        combined = envelope(capture(tcp_control(0x02, 10)), include_tcp=True)
        tcp = normalize_tcp_control_pcap(combined.pcap, experiment_id=RUN, artifact_id=ARTIFACT)
        first = tcp.events[0]
        for broken in (
            replace(tcp, health=replace(tcp.health, packet_records=0)),
            replace(tcp, events=(Event.from_mapping(first.to_dict() | {"source_sequence": 2}),)),
            replace(tcp, events=(Event.from_mapping(first.to_dict() | {"raw_ref": dict(first.raw_ref.to_dict(), offset=25)}),)),
        ):
            with (
                self.subTest(broken=broken),
                patch("chameleon.paired_dns_capture_evidence.normalize_tcp_control_pcap", return_value=broken),
                self.assertRaises(PairedDnsCaptureEvidenceError),
            ):
                combined.transport_events(artifact_id=ARTIFACT)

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
