# SPDX-License-Identifier: GPL-3.0-or-later

import struct
import unittest

from chameleon.packet_capture_pcap import (
    MAX_MANAGED_PCAP_BYTES,
    MAX_MANAGED_PCAP_RECORDS,
    PCAP_SNAPLEN,
    PacketCapturePcap,
    PacketCapturePcapError,
    PacketCapturePcapLimit,
    iter_managed_pcap,
)
from chameleon.pcap import MAX_CAPTURE_BYTES, MAX_PACKET_RECORDS, PcapIssue, PcapStatus
from test_pcap import A_RECORD, dns, frame, observe


class PacketCapturePcapTests(unittest.TestCase):
    def test_empty_header_is_classic_little_endian_nanosecond_ethernet(self):
        capture = PacketCapturePcap()
        raw = capture.to_bytes()
        self.assertEqual(raw[:4], b"\x4d\x3c\xb2\xa1")
        self.assertEqual(struct.unpack("<IHH4I", raw), (0xA1B23C4D, 2, 4, 0, 0, 576, 1))
        self.assertEqual(capture.record_count, 0)
        self.assertEqual(capture.size_bytes, len(raw))
        self.assertIsNone(capture.limit)
        decoded = observe(raw)
        self.assertEqual(decoded.events, ())
        self.assertIs(decoded.health.status, PcapStatus.PARSED)
        self.assertEqual(decoded.health.timestamp_resolution, "nanoseconds")
        self.assertEqual(decoded.health.capture_completeness, "unknown")
        self.assertEqual(tuple(iter_managed_pcap(raw)), ())

    def test_dns_round_trip_preserves_raw_nanoseconds_bytes_and_record_locations(self):
        capture = PacketCapturePcap()
        query = frame(dns())
        answer = frame(dns(flags=0x8400, answers=(A_RECORD,)), response=True)
        frames = (query, answer)
        for packet, nanos in zip(frames, (456_123_001, 456_123_007), strict=True):
            capture.append(packet, seconds=1_780_537_621, nanoseconds=nanos)
        raw = capture.to_bytes()
        decoded = observe(raw, source_sequence_start=9)
        self.assertIs(decoded.health.status, PcapStatus.PARSED)
        self.assertEqual(decoded.health.submicrosecond_timestamps, 2)
        self.assertEqual([event.source_sequence for event in decoded.events], [9, 10])
        self.assertEqual(len(decoded.matches), 1)
        self.assertEqual(decoded.events[1].payload.answers, ("192.0.2.2",))
        offset = 24
        for packet, nanos, event, managed in zip(
            frames, (456_123_001, 456_123_007), decoded.events, iter_managed_pcap(raw), strict=True,
        ):
            record = struct.pack("<4I", 1_780_537_621, nanos, len(packet), len(packet)) + packet
            self.assertEqual((event.raw_ref.offset, event.raw_ref.length), (offset, len(record)))
            self.assertEqual((managed.offset, managed.length, managed.frame), (offset, len(record), packet))
            self.assertEqual((managed.seconds, managed.nanoseconds), (1_780_537_621, nanos))
            self.assertEqual(raw[offset:offset + len(record)], record)
            offset += len(record)
        self.assertEqual((capture.record_count, capture.size_bytes), (2, offset))

    def test_managed_reader_rejects_partial_headers_and_records_or_excess_count(self):
        capture = PacketCapturePcap()
        capture.append(frame(dns()), seconds=1, nanoseconds=2)
        raw = capture.to_bytes()
        for invalid in (b"", raw[:23], raw[:32], raw[:-1], raw + b"\0", raw + raw[24:] * MAX_MANAGED_PCAP_RECORDS):
            with self.subTest(size=len(invalid)), self.assertRaises(PacketCapturePcapError):
                tuple(iter_managed_pcap(invalid))

    def test_preserves_append_order_and_representable_timestamp_endpoints(self):
        capture = PacketCapturePcap()
        initial = capture.to_bytes()
        capture.append(frame(dns(transaction=1)), seconds=2**32 - 1, nanoseconds=999_999_999)
        first = capture.to_bytes()
        capture.append(frame(dns(transaction=2)), seconds=0, nanoseconds=0)
        raw = capture.to_bytes()
        self.assertTrue(raw.startswith(first))
        self.assertEqual(len(initial), 24)
        self.assertEqual(struct.unpack_from("<II", raw, 24), (2**32 - 1, 999_999_999))
        self.assertEqual(struct.unpack_from("<II", raw, len(first)), (0, 0))
        self.assertEqual([event.observed_at.timestamp for event in observe(raw).events], [
            "2106-02-07T06:28:15.999999+00:00", "1970-01-01T00:00:00+00:00",
        ])

    def test_rejects_invalid_fields_without_changing_prior_bytes(self):
        capture = PacketCapturePcap()
        packet = frame(dns())
        capture.append(packet, seconds=1, nanoseconds=123)
        retained = capture.to_bytes()
        for supplied, seconds, nanos in (
            (b"", 1, 2), (b"\0" * 13, 1, 2), (b"\0" * (PCAP_SNAPLEN + 1), 1, 2),
            (bytearray(packet), 1, 2), (memoryview(packet), 1, 2), (packet, True, 2), (packet, 1.0, 2),
            (packet, -1, 2), (packet, 2**32, 2), (packet, 1, False), (packet, 1, float("inf")),
            (packet, 1, -1), (packet, 1, 1_000_000_000),
        ):
            with self.subTest(seconds=seconds, nanos=nanos, size=len(supplied)), self.assertRaises(PacketCapturePcapError):
                capture.append(supplied, seconds=seconds, nanoseconds=nanos)
            self.assertEqual(capture.to_bytes(), retained)
            self.assertIsNone(capture.limit)
        capture.append(b"\0" * PCAP_SNAPLEN, seconds=2, nanoseconds=0)
        self.assertEqual(capture.record_count, 2)
        self.assertEqual(struct.unpack_from("<4I", capture.to_bytes(), len(retained)), (2, 0, PCAP_SNAPLEN, PCAP_SNAPLEN))

    def test_record_limit_latches_and_keeps_prior_capture_readable(self):
        capture = PacketCapturePcap()
        query = frame(dns())
        capture.append(query, seconds=2, nanoseconds=3)
        for _ in range(MAX_MANAGED_PCAP_RECORDS - 1):
            capture.append(b"\0" * 14, seconds=2, nanoseconds=4)
        retained = capture.to_bytes()
        self.assertLessEqual(len(retained), MAX_MANAGED_PCAP_BYTES)
        self.assertIsNone(capture.limit)
        for _ in range(2):
            with self.assertRaises(PacketCapturePcapLimit) as caught:
                capture.append(query, seconds=2, nanoseconds=5)
            self.assertIs(caught.exception.reason, PcapIssue.RECORD_LIMIT)
        self.assertIs(capture.limit, PcapIssue.RECORD_LIMIT)
        self.assertEqual(capture.to_bytes(), retained)
        self.assertEqual(capture.record_count, MAX_MANAGED_PCAP_RECORDS)
        self.assertLessEqual(capture.record_count, MAX_PACKET_RECORDS)
        decoded = observe(retained)
        self.assertEqual(decoded.health.packet_records, capture.record_count)
        self.assertEqual(len(decoded.events), 1)
        self.assertEqual(decoded.health.capture_completeness, "unknown")

    def test_byte_limit_rejects_whole_record_and_closes_even_if_smaller_would_fit(self):
        capture = PacketCapturePcap()
        maximum_frame = b"\0" * PCAP_SNAPLEN
        full_records = (MAX_MANAGED_PCAP_BYTES - capture.size_bytes) // (16 + PCAP_SNAPLEN)
        self.assertLess(full_records, MAX_MANAGED_PCAP_RECORDS)
        for _ in range(full_records):
            capture.append(maximum_frame, seconds=42, nanoseconds=4)
        retained = capture.to_bytes()
        self.assertLessEqual(len(retained), MAX_CAPTURE_BYTES)
        self.assertLessEqual(len(retained) + 16 + 14, MAX_MANAGED_PCAP_BYTES)
        for packet in (maximum_frame, b"\0" * 14):
            with self.assertRaises(PacketCapturePcapLimit) as caught:
                capture.append(packet, seconds=42, nanoseconds=5)
            self.assertIs(caught.exception.reason, PcapIssue.CAPTURE_LIMIT)
        self.assertIs(capture.limit, PcapIssue.CAPTURE_LIMIT)
        self.assertEqual(capture.to_bytes(), retained)
        self.assertEqual(observe(retained).health.packet_records, full_records)


if __name__ == "__main__":
    unittest.main()
