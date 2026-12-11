# SPDX-License-Identifier: GPL-3.0-or-later
"""Corroborate guest receipts against synthetic, byte-exact TAP observations."""

from base64 import b64encode
import unittest

from chameleon.paired_dns_measurement import PairedDnsMeasurementError, match_paired_dns_measurement
from chameleon.paired_dns_measurement_protocol import (
    ATTEMPT_COUNT, ATTEMPT_WINDOW_NS, PROFILE, attempt_identity, build_query, encode_line,
)
from test_paired_dns_capture_evidence import ANALYSIS, ANALYSIS_MAC, SIMULATOR, SIMULATOR_MAC, capture, envelope
from test_pcap import A_RECORD, dns, frame


def peer_frame(payload: bytes, *, port: int, response: bool = False) -> bytes:
    peer_macs = ANALYSIS_MAC + SIMULATOR_MAC if response else SIMULATOR_MAC + ANALYSIS_MAC
    return peer_macs + frame(payload, response=response, client_port=port)[12:]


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
