# SPDX-License-Identifier: GPL-3.0-or-later
"""Corroborate guest receipts against synthetic, byte-exact TAP observations."""

from base64 import b64encode
from hashlib import sha256
import unittest

from chameleon.paired_dns_capture_evidence import PairedDnsCaptureEvidenceError
from chameleon.paired_dns_measurement import (
    PairedDnsMeasurementError, match_paired_dns_measurement, match_paired_dns_measurement_window,
)
from chameleon.paired_dns_measurement_protocol import (
    ATTEMPT_COUNT, ATTEMPT_WINDOW_NS, PROFILE, TERMINAL_CLIENT_PORT, TERMINAL_TRANSACTION_ID, attempt_identity,
    build_query, encode_line,
)
from test_paired_dns_capture_evidence import ANALYSIS, ANALYSIS_MAC, SIMULATOR, SIMULATOR_MAC, capture, envelope
from test_pcap import A_RECORD, dns, frame


def peer_frame(payload: bytes, *, port: int, response: bool = False) -> bytes:
    peer_macs = ANALYSIS_MAC + SIMULATOR_MAC if response else SIMULATOR_MAC + ANALYSIS_MAC
    return peer_macs + frame(payload, response=response, client_port=port)[12:]


def _folded_sum(raw: bytes) -> int:
    data = raw + b"\0" * (len(raw) % 2)
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total > 0xFFFF:
        total = (total >> 16) + (total & 0xFFFF)
    return total


def udp_checksum_frame(packet: bytes, form: str) -> bytes:
    """Set the checksum of an untagged IPv4 UDP fixture with a 20-byte IP header."""
    pseudo = packet[26:34] + b"\x00\x11" + packet[38:40]
    udp = packet[34:40] + b"\0\0" + packet[42:]
    check = {
        "omitted": 0,
        "partial": _folded_sum(pseudo),
        "full": 0xFFFF - _folded_sum(pseudo + udp) or 0xFFFF,
    }[form]
    return packet[:40] + check.to_bytes(2, "big") + packet[42:]


class PairedDnsMeasurementTests(unittest.TestCase):
    def setUp(self):
        self.queries = []
        self.replies = []
        self.response_frames = []
        self.rows = []
        for index in range(ATTEMPT_COUNT):
            port, transaction = attempt_identity(index)
            reply = dns(transaction=transaction, flags=0x8400, answers=(A_RECORD,))
            self.queries.append(peer_frame(build_query(transaction), port=port))
            self.replies.append(reply)
            self.response_frames.append(peer_frame(reply, port=port, response=True))
            start = index * 700_000_000
            cutoff = start + ATTEMPT_WINDOW_NS
            self.rows.append([
                index, port, transaction, start, start + 100, cutoff, start + 200, start + 300,
                "datagram", b64encode(reply).decode("ascii"),
            ])
        self.terminal_query = peer_frame(build_query(TERMINAL_TRANSACTION_ID), port=TERMINAL_CLIENT_PORT)
        terminal_reply = dns(transaction=TERMINAL_TRANSACTION_ID, flags=0x8400, answers=(A_RECORD,))
        self.terminal_response = peer_frame(terminal_reply, port=TERMINAL_CLIENT_PORT, response=True)

    def stdout(self, *, failure=False):
        rows = self.rows[:3] if failure else self.rows
        terminal = {
            "end_ns": rows[-1][7] + 1, "attempts": len(rows), "exit_code": int(failure),
            "error": "receive" if failure else None,
        }
        return b"".join(encode_line(row) for row in ({"profile": PROFILE, "origin_ns": 1_000}, *rows, terminal))

    def frames(self):
        return [packet for pair in zip(self.queries, self.response_frames, strict=True) for packet in pair]

    def match(self, evidence, *, expected="address", failure=False):
        return match_paired_dns_measurement(
            self.stdout(failure=failure), evidence, analysis=ANALYSIS, simulator=SIMULATOR, expected_response=expected,
            capture_artifact_id="paired-dns-pcap", stdout_artifact_id="fixture-stdout",
        )

    def match_window(self, evidence, *, failure=False):
        return match_paired_dns_measurement_window(
            self.stdout(failure=failure), evidence, analysis=ANALYSIS, simulator=SIMULATOR, expected_response="address",
            capture_artifact_id="paired-dns-pcap", stdout_artifact_id="fixture-stdout",
        )

    def test_preserves_original_bytes_for_replies_deadlines_and_late_returns(self):
        for index in (1, 3):
            self.rows[index][7:] = [self.rows[index][5], "deadline", None]
        self.rows[2][7:9] = [self.rows[2][5] + 50, "late"]
        packets = self.frames()
        # A delayed TAP response can appear after the next guest query.
        packets[3], packets[4] = packets[4], packets[3]
        packets.remove(self.response_frames[3])
        evidence = envelope(capture(*packets))
        matches = self.match(evidence)
        self.assertEqual(len(matches), ATTEMPT_COUNT)
        stdout = self.stdout()
        for index, match in enumerate(matches):
            reference = match.receipt.raw_ref
            self.assertEqual(stdout[reference.offset:reference.offset + reference.length], encode_line(self.rows[index]))
            self.assertEqual(match.query.artifact_id, "paired-dns-pcap")
            self.assertEqual(evidence.pcap[match.query.offset + 16:match.query.offset + match.query.length], self.queries[index])
            if index == 3:
                self.assertIsNone(match.response)
            else:
                response = match.response
                self.assertEqual(evidence.pcap[response.offset + 16:response.offset + response.length], self.response_frames[index])
        self.assertEqual(matches[0].send_to_observation_bounds_ns, (200, 300))
        self.assertEqual(matches[1].receipt.outcome, "deadline")
        self.assertIsNone(matches[1].send_to_observation_bounds_ns)
        self.assertEqual(matches[2].receipt.outcome, "late")
        self.assertEqual(matches[2].send_to_observation_bounds_ns, (ATTEMPT_WINDOW_NS - 50, ATTEMPT_WINDOW_NS + 50))
        self.assertIsNone(matches[3].send_to_observation_bounds_ns)

    def test_refuses_incomplete_capture_or_failed_guest_completion(self):
        packets = self.frames()
        for drops in (0, 1):
            incomplete = envelope(capture(*packets), kernel_packets=len(packets) + 1, kernel_drops=drops)
            with self.subTest(drops=drops), self.assertRaisesRegex(PairedDnsMeasurementError, "socket accounting"):
                self.match(incomplete)
        with self.assertRaisesRegex(PairedDnsMeasurementError, "complete guest"):
            self.match(envelope(capture(*packets)), failure=True)

    def test_accepted_udp_checksum_forms_keep_exact_tap_bytes(self):
        self.rows[1][7:] = [self.rows[1][5], "deadline", None]
        for form in ("full", "partial", "omitted"):
            with self.subTest(form=form):
                packets = [udp_checksum_frame(p, form) for p in (*self.frames(), self.terminal_query, self.terminal_response)]
                evidence = envelope(capture(*packets))
                window = self.match_window(evidence)
                references = [ref for attempt in window.attempts for ref in (attempt.query, attempt.response)]
                references.extend((window.terminal_query, window.terminal_response))
                for ref, expected in zip(references, packets, strict=True):
                    self.assertEqual(evidence.pcap[ref.offset + 16:ref.offset + ref.length], expected)

    def test_rejects_damaged_headers_and_trailers_even_on_cutoff_and_terminal_records(self):
        self.rows[1][7:] = [self.rows[1][5], "deadline", None]
        packets = [*self.frames(), self.terminal_query, self.terminal_response]
        for label, index in (("query", 0), ("reply", 1), ("cutoff reply", 3), ("terminal", -2), ("terminal reply", -1)):
            original = packets[index]
            expired = original[14:22] + b"\0\x11\0\0" + original[26:34]
            ttl_zero = expired[:10] + (0xFFFF - _folded_sum(expired)).to_bytes(2, "big") + expired[12:]
            for reason, damaged in (
                ("IPv4 checksum", original[:24] + bytes([original[24] ^ 1]) + original[25:]),
                ("zero TTL with valid IP checksum", original[:14] + ttl_zero + original[34:]),
                ("UDP checksum", original[:40] + b"\xde\xad" + original[42:]),
                ("excess padding", original + b"\0" * 6),
                ("nonzero trailer", original + b"trailer"),
            ):
                altered = packets.copy()
                altered[index] = damaged
                with self.subTest(record=label, reason=reason), self.assertRaises(PairedDnsMeasurementError):
                    self.match_window(envelope(capture(*altered)))

    def test_requires_all_queries_and_exact_nonduplicated_responses(self):
        packets = self.frames()
        port, transaction = attempt_identity(0)
        for name, sample, error in (
            ("missing-query", packets[:-2], "every scheduled DNS query"),
            ("missing-reply", packets[:-1], "guest DNS datagram differs"),
            ("reordered", packets[1::-1] + packets[2:], "unpaired"),
            ("repeated", packets[:2] + [packets[1]] + packets[2:], "repeated"),
            ("wrong-transaction", [peer_frame(build_query(transaction - 1), port=port), *packets[1:]], "unique ordered schedule"),
            ("unassigned-port", [peer_frame(build_query(transaction), port=port - 1), *packets[1:]], "scheduled DNS attempt"),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(PairedDnsMeasurementError, error):
                self.match(envelope(capture(*sample)))

    def test_requires_enrolled_reply_and_exact_same_guest_payload(self):
        with self.assertRaisesRegex(PairedDnsMeasurementError, "enrolled reply"):
            self.match(envelope(capture(*self.frames())), expected="nxdomain")
        port, _ = attempt_identity(0)
        reply = bytearray(self.replies[0])
        reply[-7] ^= 1  # Change one TTL byte while retaining the reviewed response shape.
        self.response_frames[0] = peer_frame(bytes(reply), port=port, response=True)
        with self.assertRaisesRegex(PairedDnsMeasurementError, "guest DNS datagram differs"):
            self.match(envelope(capture(*self.frames())))

    def test_window_preserves_terminal_frame_identity_and_allows_later_attempt_replies(self):
        self.rows[-1][7:] = [self.rows[-1][5], "deadline", None]
        packets = self.frames()
        terminal = self.terminal_query
        later_attempt_reply = packets.pop()
        evidence = envelope(capture(*packets, terminal, later_attempt_reply, self.terminal_response))
        window = self.match_window(evidence)
        self.assertEqual(len(window.attempts), ATTEMPT_COUNT)
        self.assertEqual(window.attempt_query_frames, tuple(self.queries))
        for attempt, frame_bytes in zip(window.attempts, window.attempt_query_frames, strict=True):
            ref = attempt.query
            self.assertEqual(ref.artifact_id, "paired-dns-pcap")
            self.assertEqual(evidence.pcap[ref.offset + 16:ref.offset + ref.length], frame_bytes)
        self.assertEqual(window.terminal_frame, terminal)
        self.assertEqual(window.terminal_query_frame_sha256, sha256(terminal).hexdigest())
        self.assertEqual(window.attempts[-1].receipt.outcome, "deadline")
        self.assertGreater(window.attempts[-1].response.offset, window.terminal_query.offset)
        for ref, frame_bytes in ((window.terminal_query, terminal), (window.terminal_response, self.terminal_response)):
            self.assertEqual(ref.artifact_id, "paired-dns-pcap")
            self.assertEqual(evidence.pcap[ref.offset + 16:ref.offset + ref.length], frame_bytes)

    def test_reported_datagrams_must_precede_the_next_recorded_query(self):
        packets = self.frames()
        packets[1], packets[2] = packets[2], packets[1]
        for outcome in ("datagram", "late"):
            if outcome == "late":
                self.rows[0][7:9] = [self.rows[0][5] + 50, "late"]
            with self.subTest(outcome=outcome), self.assertRaisesRegex(PairedDnsMeasurementError, "next query"):
                self.match(envelope(capture(*packets)))

    def test_terminal_query_closes_the_last_reported_receive_window(self):
        packets = self.frames()
        last = packets.pop()
        for index, observations in enumerate((
            [*packets, self.terminal_query, last],
            [*self.queries, self.terminal_query, *self.response_frames],
        )):
            with self.subTest(index=index), self.assertRaisesRegex(PairedDnsMeasurementError, "next query"):
                self.match_window(envelope(capture(*observations)))

    def test_window_allows_no_terminal_response_but_legacy_refuses_the_extra_query(self):
        evidence = envelope(capture(*self.frames(), self.terminal_query))
        window = self.match_window(evidence)
        self.assertIsNone(window.terminal_response)
        with self.assertRaisesRegex(PairedDnsMeasurementError, "scheduled DNS attempt"):
            self.match(evidence)

    def test_window_refuses_failed_guest_transcript_with_complete_tap_queries(self):
        evidence = envelope(capture(*self.frames(), self.terminal_query))
        with self.assertRaisesRegex(PairedDnsMeasurementError, "complete guest"):
            self.match_window(evidence, failure=True)

    def test_window_refuses_early_missing_duplicate_or_malformed_terminal(self):
        packets = self.frames()
        wrong_query = peer_frame(build_query(TERMINAL_TRANSACTION_ID - 1), port=TERMINAL_CLIENT_PORT)
        wrong_response = peer_frame(dns(transaction=TERMINAL_TRANSACTION_ID - 1, flags=0x8400, answers=(A_RECORD,)),
                                    port=TERMINAL_CLIENT_PORT, response=True)
        for sample, reason in (
            (packets, "scheduled terminal"),
            ([*packets[:2], self.terminal_query, *packets[2:]], "terminal DNS query is early"),
            ([*packets, self.terminal_query, self.terminal_query], "repeated"),
            ([*packets, wrong_query], "scheduled payload"),
            ([*packets, self.terminal_response, self.terminal_query], "unpaired"),
            ([*packets, self.terminal_query, wrong_response], "enrolled reply"),
            ([*packets, self.terminal_query, self.terminal_response, self.terminal_response], "repeated"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PairedDnsMeasurementError, reason):
                self.match_window(envelope(capture(*sample)))

    def test_window_requires_terminal_on_the_enrolled_peer_and_complete_socket_accounting(self):
        wrong_peer = b"\x02\x00\x00\x00\x00\x01" + self.terminal_query[6:]
        with self.assertRaisesRegex(PairedDnsCaptureEvidenceError, "outside the enrolled guest pair"):
            self.match_window(envelope(capture(*self.frames(), wrong_peer)))
        packets = [*self.frames(), self.terminal_query]
        with self.assertRaisesRegex(PairedDnsMeasurementError, "socket accounting"):
            self.match_window(envelope(capture(*packets), kernel_packets=len(packets) + 1, kernel_drops=1))
