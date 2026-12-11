# SPDX-License-Identifier: GPL-3.0-or-later

from base64 import b64encode
from io import BytesIO
import unittest

from chameleon import paired_dns_measurement_protocol as protocol
from chameleon.events import MAX_COUNTER
from chameleon.fixture_receipts import MAX_FIXTURE_STDOUT_BYTES, MAX_RECEIPT_LINE_BYTES
from chameleon.paired_dns_measurement_receipts import decode_paired_dns_measurement_receipts
from chameleon.simulator_dns import build_dns_readiness_query, verify_dns_readiness_reply
from chameleon.smoke_capture import MAX_SMOKE_CONSOLE_BYTES, Stream, decode_network_smoke_capture
from fixtures import blackout_smoke_supervisor as supervisor
from test_simulator_dns import ADDRESS, NS_NAME, SOA_SUFFIX, ZONE, response, rr


class PairedDnsMeasurementProtocolTests(unittest.TestCase):
    def test_fixed_schedule_matches_the_simulator_wire_query(self):
        self.assertEqual((protocol.ANALYSIS_ADDRESS, protocol.SIMULATOR_ADDRESS, protocol.DNS_PORT),
                         ("192.0.2.1", "192.0.2.2", 53))
        self.assertEqual(protocol.ATTEMPT_COUNT, 8)
        for index in range(protocol.ATTEMPT_COUNT):
            port, transaction = protocol.attempt_identity(index)
            self.assertEqual((port, transaction), (21000 + index, 0xC110 + index))
            self.assertEqual(protocol.build_query(transaction), build_dns_readiness_query(transaction))
        for index in (False, -1, protocol.ATTEMPT_COUNT):
            with self.subTest(index=index), self.assertRaises(ValueError):
                protocol.attempt_identity(index)
        for transaction in (False, -1, 65536):
            with self.subTest(transaction=transaction), self.assertRaises(ValueError):
                protocol.build_query(transaction)

    def test_largest_transcript_fits_the_existing_stdout_and_console_bounds(self):
        self.assertEqual(protocol.MAX_REPLY_BYTES, 256)
        raw_reply = b"\xff" * protocol.MAX_REPLY_BYTES
        reply = b64encode(raw_reply).decode("ascii")
        origin_ns = MAX_COUNTER - protocol.MAX_TERMINAL_NS
        lines = [protocol.encode_line({"origin_ns": origin_ns, "profile": protocol.PROFILE})]
        # Use ten digits for every relative attempt timestamp and the longest
        # outcome with retained data. This checks framing independently of DNS.
        for index in range(protocol.ATTEMPT_COUNT):
            port, transaction = protocol.attempt_identity(index)
            start = 1_000_000_000 + index * protocol.ATTEMPT_WINDOW_NS
            cutoff = start + protocol.ATTEMPT_WINDOW_NS
            lines.append(protocol.encode_line([
                index, port, transaction, start, start + 1, cutoff, start + 2, cutoff - 1, "datagram", reply,
            ]))
        lines.append(protocol.encode_line({
            "end_ns": protocol.MAX_TERMINAL_NS, "attempts": protocol.ATTEMPT_COUNT,
            "exit_code": 1, "error": "workload-deadline",
        }))
        self.assertLessEqual(max(map(len, lines)), MAX_RECEIPT_LINE_BYTES)
        stdout = b"".join(lines)
        self.assertLessEqual(len(stdout), min(MAX_FIXTURE_STDOUT_BYTES, supervisor.STDOUT_LIMIT))

        captured = supervisor._Capture(outcome="exited", returncode=1)
        captured.stdout.append(stdout)
        captured.trace.append(b"x" * supervisor.TRACE_LIMIT)
        captured.stderr.append(b"x" * supervisor.STDERR_LIMIT)
        console = BytesIO()
        supervisor._emit(console, captured, prefix=supervisor._NETWORK_PREFIX)
        self.assertLessEqual(len(console.getvalue()), MAX_SMOKE_CONSOLE_BYTES)
        framed = decode_network_smoke_capture(console.getvalue(), artifact_id="console")
        self.assertIsNone(framed.problem)
        original_stdout = next(frame.data for frame in framed.frames if frame.stream is Stream.STDOUT)
        self.assertEqual(original_stdout, stdout)
        decoded = decode_paired_dns_measurement_receipts(original_stdout)
        self.assertEqual(tuple(row.reply for row in decoded.attempts), (raw_reply,) * protocol.ATTEMPT_COUNT)
        self.assertEqual(decoded.reported_exit_code, 1)
        self.assertEqual(decoded.terminal.completed_ns, protocol.MAX_TERMINAL_NS)

    def test_largest_reviewed_uncompressed_dns_replies_fit_the_wire_bound(self):
        _, transaction = protocol.attempt_identity(0)
        address = response(transaction=transaction, answers=(rr(ZONE, 1, ADDRESS),),
                           authorities=(rr(ZONE, 2, NS_NAME),), extra=(rr(NS_NAME, 1, ADDRESS),))
        soa = rr(ZONE, 6, NS_NAME + b"\x0ahostmaster" + ZONE + SOA_SUFFIX)
        nxdomain = response(transaction=transaction, flags=0x8403, authorities=(soa,))
        for expected, raw, size in (("address", address, 130), ("nxdomain", nxdomain, 116)):
            with self.subTest(expected=expected):
                self.assertEqual(len(raw), size)
                self.assertLessEqual(len(raw), protocol.MAX_REPLY_BYTES)
                self.assertIsNone(verify_dns_readiness_reply(raw, transaction=transaction, expected=expected))
