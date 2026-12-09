# SPDX-License-Identifier: GPL-3.0-or-later

import shutil
import subprocess
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chameleon.collection import ingest_dns_pcap
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.pcap import PCAP_COLLECTOR, PcapError, PcapIssue, PcapStatus, normalize_pcap
from chameleon.worlds import load_world

RUN_ID = "a" * 32
ARTIFACT_ID = "simulator-capture"
CLIENT = bytes((192, 0, 2, 1))
SERVER = bytes((192, 0, 2, 2))
CLIENT_PORT = 15353
QUESTION = b"\x07fixture\x04test\x00\x00\x01\x00\x01"
A_RECORD = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04" + SERVER


def dns(
    *,
    transaction: int = 123,
    flags: int = 0,
    question: bytes = QUESTION,
    answers: tuple[bytes, ...] = (),
    authorities: tuple[bytes, ...] = (),
    extra: tuple[bytes, ...] = (),
) -> bytes:
    header = struct.pack("!6H", transaction, flags, 1, len(answers), len(authorities), len(extra))
    return header + question + b"".join((*answers, *authorities, *extra))


def frame(
    message: bytes,
    *,
    response: bool = False,
    client_ip: bytes = CLIENT,
    server_ip: bytes = SERVER,
    client_port: int = CLIENT_PORT,
    service_port: int = 53,
    fragment: int = 0,
    ethertype: int = 0x0800,
) -> bytes:
    source, destination = (server_ip, client_ip) if response else (client_ip, server_ip)
    ports = (service_port, client_port) if response else (client_port, service_port)
    udp = struct.pack("!4H", *ports, len(message) + 8, 0) + message
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(udp) + 20, 1, fragment, 64, 17, 0, source, destination)
    checksum = sum(struct.unpack("!10H", ip))
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    ip = ip[:10] + struct.pack("!H", ~checksum & 0xFFFF) + ip[12:]
    macs = bytes.fromhex("020000000002020000000001")
    return macs + struct.pack("!H", ethertype) + ip + udp


def header(
    endian: str = "<", *, nanos: bool = False, linktype: int = 1, snaplen: int = 262144, minor: int = 4,
) -> bytes:
    magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
    return struct.pack(f"{endian}IHH4I", magic, 2, minor, 3600, 1, snaplen, linktype)


def record(
    packet: bytes, endian: str = "<", *, stamp: int = 123_456, second: int = 100, original: int | None = None,
) -> bytes:
    return struct.pack(f"{endian}4I", second, stamp, len(packet), len(packet) if original is None else original) + packet


def observe(payload: bytes, **options):
    return normalize_pcap(payload, experiment_id=RUN_ID, artifact_id=ARTIFACT_ID, **options)


class PcapTests(unittest.TestCase):
    def test_classic_micro_and_nanosecond_records_in_both_byte_orders(self) -> None:
        query = frame(dns(question=QUESTION.replace(b"fixture", b"Fixture")))
        answer = frame(dns(flags=0x8400, answers=(A_RECORD,)), response=True)
        for endian in (">", "<"):
            for nanos in (False, True):
                with self.subTest(endian=endian, nanos=nanos):
                    stamp = 123_456_789 if nanos else 123_456
                    first = record(query, endian, stamp=stamp)
                    second = record(answer, endian, stamp=stamp + 1)
                    raw = header(endian, nanos=nanos) + first + second
                    result = observe(raw, source_sequence_start=5)
                    self.assertEqual(result.health.status, PcapStatus.PARSED)
                    self.assertEqual(result.health.packet_records, 2)
                    self.assertEqual(result.health.skipped_records, 0)
                    self.assertEqual(result.health.unpaired_queries, 0)
                    self.assertEqual(result.health.capture_completeness, "unknown")
                    self.assertEqual(result.health.timestamp_resolution, "nanoseconds" if nanos else "microseconds")
                    self.assertEqual(result.health.submicrosecond_timestamps, 2 if nanos else 0)
                    query_event, answer_event = result.events
                    self.assertEqual(query_event.payload.name, "Fixture.test")
                    self.assertEqual(answer_event.payload.answers, ("192.0.2.2",))
                    self.assertEqual(answer_event.payload.response_code, 0)
                    self.assertEqual(query_event.collector, PCAP_COLLECTOR)
                    self.assertEqual(query_event.observed_at.clock_domain, "host-pcap")
                    self.assertEqual(query_event.observed_at.timestamp, "1970-01-01T00:01:40.123456+00:00")
                    self.assertEqual(query_event.raw_ref.artifact_id, ARTIFACT_ID)
                    self.assertEqual(query_event.source_sequence, 5)
                    self.assertEqual(answer_event.source_sequence, 6)
                    self.assertEqual(result.matches[0].query_event_id, query_event.event_id)
                    self.assertEqual(result.matches[0].response_event_id, answer_event.event_id)
                    for event, expected in zip(result.events, (first, second), strict=True):
                        ref = event.raw_ref
                        self.assertEqual(raw[ref.offset:ref.offset + ref.length], expected)

    def test_nxdomain_is_an_observed_empty_answer_not_an_inferred_failure(self) -> None:
        soa_data = b"\x02ns\xc0\x0c\x0ahostmaster\xc0\x0c" + struct.pack("!5I", 1, 60, 60, 60, 30)
        soa = b"\xc0\x0c" + struct.pack("!HHIH", 6, 1, 30, len(soa_data)) + soa_data
        raw = header() + record(frame(dns())) + record(
            frame(dns(flags=0x8403, authorities=(soa,)), response=True), stamp=123_500
        )
        result = observe(raw)
        self.assertEqual(len(result.matches), 1)
        self.assertEqual(result.events[1].payload.response_code, 3)
        self.assertEqual(result.events[1].payload.answers, ())
        self.assertEqual(result.health.status, PcapStatus.PARSED)

    def test_empty_capture_and_unpaired_query_do_not_supply_absence_or_failure(self) -> None:
        empty = observe(header())
        self.assertEqual(empty.events, ())
        self.assertEqual(empty.health.capture_completeness, "unknown")
        result = observe(header() + record(frame(dns())))
        self.assertEqual([event.event_type.value for event in result.events], ["dns-query"])
        self.assertEqual(result.matches, ())
        self.assertEqual(result.health.unpaired_queries, 1)
        self.assertEqual(result.health.capture_completeness, "unknown")

    def test_matches_response_against_question_transaction_and_reversed_endpoints(self) -> None:
        query = record(frame(dns()))
        cases = (
            frame(dns(flags=0x8400, transaction=456), response=True),
            frame(dns(flags=0x8400), response=True, client_port=CLIENT_PORT + 1),
            frame(dns(flags=0x8400), response=True, client_ip=bytes((192, 0, 2, 3))),
            frame(dns(flags=0x8400, question=QUESTION.replace(b"fixture", b"outside")), response=True),
            frame(dns(flags=0x8400), response=True, server_ip=bytes((192, 0, 2, 3))),
        )
        for packet in cases:
            with self.subTest(packet=packet):
                result = observe(header() + query + record(packet))
                self.assertEqual(result.matches, ())
                self.assertEqual([event.event_type.value for event in result.events], ["dns-query"])
                self.assertEqual(result.health.skipped_records, 1)
        response_only = observe(header() + record(frame(dns(flags=0x8400), response=True)))
        self.assertEqual(dict(response_only.health.issues), {PcapIssue.UNMATCHED_RESPONSE: 1})
        self.assertEqual(response_only.events, ())

    def test_reused_transaction_ids_remain_ambiguous(self) -> None:
        query = record(frame(dns()))
        answer = record(frame(dns(flags=0x8400), response=True))
        result = observe(header() + query + query + answer)
        self.assertEqual([event.event_type.value for event in result.events], ["dns-query", "dns-query"])
        self.assertEqual(result.matches, ())
        self.assertEqual(result.health.unpaired_queries, 2)
        self.assertEqual(dict(result.health.issues), {PcapIssue.AMBIGUOUS_RESPONSE: 1})
        result = observe(header() + query + answer + query + answer)
        self.assertEqual(len(result.matches), 1)
        self.assertEqual(dict(result.health.issues), {PcapIssue.AMBIGUOUS_RESPONSE: 1})

    def test_partial_record_preserves_earlier_valid_observation(self) -> None:
        first = record(frame(dns()))
        second = record(frame(dns(flags=0x8400), response=True))
        for partial in (second[:8], second[:-1]):
            with self.subTest(partial=partial):
                result = observe(header() + first + partial)
                self.assertEqual(len(result.events), 1)
                self.assertEqual(result.health.packet_records, 1)
                self.assertEqual(result.health.status, PcapStatus.PARTIAL)
                self.assertEqual(dict(result.health.issues), {PcapIssue.TRUNCATED_FILE: 1})
        packet = frame(dns())
        result = observe(header() + record(packet, original=len(packet) + 1))
        self.assertEqual(dict(result.health.issues), {PcapIssue.RECORD_TRUNCATED: 1})
        self.assertEqual(result.events, ())

    def test_nonclassic_formats_versions_and_link_types_are_explicitly_unsupported(self) -> None:
        cases = (bytes.fromhex("0a0d0d0a") + bytes(20), header(linktype=113), header(linktype=0x24000001), header(minor=3))
        for raw in cases:
            with self.subTest(raw=raw):
                result = observe(raw)
                self.assertEqual(result.health.status, PcapStatus.UNSUPPORTED)
                self.assertEqual(dict(result.health.issues), {PcapIssue.UNSUPPORTED_FORMAT: 1})
        self.assertEqual(dict(observe(header(snaplen=0)).health.issues), {PcapIssue.INVALID_FILE_HEADER: 1})

    def test_invalid_timestamps_and_limits_do_not_parse_packets(self) -> None:
        query = frame(dns())
        self.assertEqual(
            dict(observe(header() + record(query, stamp=1_000_000)).health.issues), {PcapIssue.INVALID_TIMESTAMP: 1}
        )
        self.assertEqual(
            dict(observe(header() + record(query, original=len(query) - 1)).health.issues), {PcapIssue.INVALID_RECORD: 1}
        )
        self.assertEqual(
            dict(observe(header(snaplen=8) + record(query)).health.issues), {PcapIssue.INVALID_RECORD: 1}
        )
        answer = frame(dns(flags=0x8400), response=True)
        backward = observe(header() + record(query, second=101) + record(answer, second=100))
        self.assertEqual(dict(backward.health.issues), {PcapIssue.RESPONSE_CLOCK_ORDER: 1})
        self.assertEqual(len(backward.events), 1)
        raw = header() + record(query) + record(answer)
        with patch("chameleon.pcap.MAX_CAPTURE_BYTES", 24):
            self.assertEqual(dict(observe(raw).health.issues), {PcapIssue.CAPTURE_LIMIT: 1})
        with patch("chameleon.pcap.MAX_PACKET_RECORDS", 1):
            result = observe(raw)
            self.assertEqual(dict(result.health.issues), {PcapIssue.RECORD_LIMIT: 1})
            self.assertEqual(len(result.events), 1)

    def test_packet_bounds_and_unsupported_layers_are_typed(self) -> None:
        packet = frame(dns())
        oversized_ip = packet[:16] + b"\xff\xff" + packet[18:]
        short_udp = packet[:38] + b"\x00\x07" + packet[40:]
        cases = (
            (packet[:13], PcapIssue.INVALID_ETHERNET),
            (oversized_ip, PcapIssue.INVALID_IPV4),
            (short_udp, PcapIssue.INVALID_UDP),
            (frame(dns(), fragment=0x2000), PcapIssue.UNSUPPORTED_IPV4),
            (frame(dns(), ethertype=0x8100), PcapIssue.UNSUPPORTED_LINK_PAYLOAD),
            (frame(dns(), service_port=54), PcapIssue.OUTSIDE_SCOPE),
        )
        for data, issue in cases:
            with self.subTest(issue=issue):
                result = observe(header() + record(data))
                self.assertEqual(result.events, ())
                self.assertEqual(dict(result.health.issues), {issue: 1})

    def test_dns_bounds_and_compression_reject_invalid_or_unsupported_responses(self) -> None:
        edns_opt = b"\x00" + struct.pack("!HHIH", 41, 512, 0, 0)
        cases = (
            (dns(flags=0x8600), PcapIssue.TRUNCATED_DNS),
            (dns(flags=0x8400, answers=(b"\xc0\x1e" + A_RECORD[2:],)), PcapIssue.INVALID_DNS),
            (dns(flags=0x8400, answers=(A_RECORD[:-1],)), PcapIssue.INVALID_DNS),
            (dns(flags=0x8400, answers=(A_RECORD,)) + b"x", PcapIssue.INVALID_DNS),
            (dns(flags=0x8400, extra=(edns_opt,)), PcapIssue.UNSUPPORTED_DNS),
            (dns(flags=0x8400, answers=(b"\xc0\x0c\x00\x05" + A_RECORD[4:],)), PcapIssue.UNSUPPORTED_DNS),
        )
        for message, issue in cases:
            with self.subTest(issue=issue):
                raw = header() + record(frame(dns())) + record(frame(message, response=True))
                result = observe(raw)
                self.assertEqual(len(result.events), 1)
                self.assertEqual(result.matches, ())
                self.assertEqual(dict(result.health.issues), {issue: 1})

    def test_validated_artifact_references_round_trip_through_real_evidence_store(self) -> None:
        raw = header() + record(frame(dns())) + record(frame(dns(flags=0x8403), response=True))
        world = load_world(Path(__file__).resolve().parents[1] / "examples" / "broken-internet.v1.json")
        metadata = {
            "experiment_id": RUN_ID,
            "fixture": {"id": "network-smoke", "sha256": "1" * 64},
            "world": world.settings(),
            "world_sha256": world.sha256,
            "lab": {
                "binding_sha256": "2" * 64,
                "vm_uuid": "12345678-1234-4234-8234-123456789abc",
                "snapshot_name": "approved-snapshot",
                "baseline_sha256": "3" * 64,
            },
            "started_at": "1970-01-01T00:01:39Z",
            "collectors": [PCAP_COLLECTOR.to_dict()],
            "required_coverage": [],
            "replay_of": None,
        }
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            writer = EvidenceWriter(root, metadata)
            result = ingest_dns_pcap(writer, raw, artifact_id=ARTIFACT_ID)
            writer.seal(
                ended_at="1970-01-01T00:01:41Z", outcome="failed", exit_code=None, cleanup="verified",
                coverage=[], limitations=["Synthetic offline capture. Collection coverage is unknown."],
            )
            bundle = EvidenceBundle.open(root, RUN_ID)
            self.assertEqual(bundle.verify(), result.events)
            self.assertEqual(bundle.manifest.evidence_status.value, "partial")
            for event in result.events:
                ref = event.raw_ref
                self.assertEqual(bundle.inspect(ref), raw[ref.offset:ref.offset + ref.length])

    @unittest.skipUnless(shutil.which("tcpdump"), "requires the tcpdump classic PCAP reader")
    def test_native_tcpdump_reads_the_same_offline_dns_capture(self) -> None:
        raw = header() + record(frame(dns())) + record(frame(dns(flags=0x8403), response=True))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "simulator.pcap"
            path.write_bytes(raw)
            output = subprocess.run(
                [shutil.which("tcpdump"), "-nn", "-r", str(path)], check=True, capture_output=True, timeout=10
            ).stdout.lower()
        self.assertIn(b"fixture.test", output)
        self.assertIn(b"nxdomain", output)
        self.assertEqual(len(observe(raw).matches), 1)

    def test_caller_identity_and_start_sequence_validation(self) -> None:
        with self.assertRaises(PcapError):
            normalize_pcap(header(), experiment_id=RUN_ID, artifact_id="../other")
        with self.assertRaises(PcapError):
            normalize_pcap(header(), experiment_id="invalid", artifact_id=ARTIFACT_ID)
        with self.assertRaises(PcapError):
            observe(header(), source_sequence_start=True)
