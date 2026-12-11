# SPDX-License-Identifier: GPL-3.0-or-later

from base64 import b64encode
import json
import unittest

from chameleon.events import MAX_COUNTER
from chameleon.fixture_receipts import MAX_FIXTURE_STDOUT_BYTES
from chameleon.paired_dns_measurement_protocol import (
    ATTEMPT_COUNT, ATTEMPT_WINDOW_NS, MAX_REPLY_BYTES, MAX_TERMINAL_NS, PROFILE, WORKLOAD_LIMIT_NS, attempt_identity,
)
from chameleon.paired_dns_measurement_receipts import (
    PairedDnsMeasurementReceiptError, decode_paired_dns_measurement_receipts,
)


def _line(record):
    return json.dumps(record, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"


def _records():
    records = [{"profile": PROFILE, "origin_ns": 9_001_003_007_011}]
    for index in range(ATTEMPT_COUNT):
        port, txid = attempt_identity(index)
        start = index * (ATTEMPT_WINDOW_NS + 10)
        cutoff = start + ATTEMPT_WINDOW_NS
        outcome, reply, observed = {
            1: ("deadline", None, cutoff),
            2: ("late", "", cutoff),
        }.get(index, ("datagram", "ABc=", cutoff - 1))
        records.append([index, port, txid, start, start + 2, cutoff, start + 4, observed, outcome, reply])
    records.append({"end_ns": records[-1][7] + 1, "exit_code": 0, "attempts": ATTEMPT_COUNT, "error": None})
    return records


def _encode(records):
    return b"".join(_line(record) for record in records)


class PairedDnsMeasurementReceiptsTests(unittest.TestCase):
    def test_complete_transcript_preserves_each_original_line_and_datagram(self):
        records = _records()
        raw = _encode(records)
        decoded = decode_paired_dns_measurement_receipts(raw, artifact_id="approved-stdout")
        self.assertEqual(decoded.header.origin_ns, records[0]["origin_ns"])
        self.assertEqual(decoded.terminal.completed_ns, records[-1]["end_ns"])
        self.assertEqual(decoded.reported_exit_code, 0)
        self.assertEqual(decoded.terminal.attempts, ATTEMPT_COUNT)
        self.assertEqual([(row.outcome, row.reply) for row in decoded.attempts[:3]], [
            ("datagram", b"\x00\x17"), ("deadline", None), ("late", b""),
        ])
        offset = 0
        for record, decoded_row in zip(records, (decoded.header, *decoded.attempts, decoded.terminal), strict=True):
            ref = decoded_row.raw_ref
            self.assertEqual((ref.artifact_id, ref.offset, ref.length), ("approved-stdout", offset, len(_line(record))))
            self.assertEqual(raw[ref.offset:ref.offset + ref.length], _line(record))
            offset += ref.length
        self.assertEqual(offset, len(raw))

    def test_maximum_size_payloads_and_equal_clock_boundary_fit_original_stdout(self):
        records = _records()
        payload = bytes(range(MAX_REPLY_BYTES))
        for index, row in enumerate(records[1:-1]):
            start = 8_100_000_000 + index * 4
            row[3:] = [start, start + 1, start + ATTEMPT_WINDOW_NS, start + 2, start + 4, "datagram", b64encode(payload).decode()]
        records[0]["origin_ns"] = MAX_COUNTER - MAX_TERMINAL_NS
        records[-1].update(end_ns=MAX_TERMINAL_NS, exit_code=1, error="workload-deadline")
        raw = _encode(records)
        self.assertLessEqual(len(raw), MAX_FIXTURE_STDOUT_BYTES)
        self.assertTrue(all(row.reply == payload for row in decode_paired_dns_measurement_receipts(raw).attempts))

    def test_explicit_failures_save_only_valid_prefix_and_terminal_clock(self):
        records = _records()
        variants = (
            (0, "arguments", 0), (2, "receive", records[2][7]),
            (2, "workload-deadline", WORKLOAD_LIMIT_NS - 7), (ATTEMPT_COUNT, "workload-deadline", MAX_TERMINAL_NS),
        )
        for count, stage, elapsed in variants:
            with self.subTest(count=count, stage=stage, elapsed=elapsed):
                failed = records[:count + 1] + [{"end_ns": elapsed, "exit_code": 1, "attempts": count, "error": stage}]
                decoded = decode_paired_dns_measurement_receipts(_encode(failed))
                self.assertEqual((decoded.reported_exit_code, decoded.terminal.error, len(decoded.attempts)), (1, stage, count))
                self.assertEqual(decoded.terminal.completed_ns, elapsed)

    def test_malformed_noncanonical_and_incomplete_stdout_are_rejected(self):
        records = _records()
        raw = _encode(records)
        header = _line(records[0])
        bad = (
            b"", raw[:-1], raw.replace(b"\n", b"\r\n"), b" " + raw, raw + b"\n",
            raw + _line(records[-1]), raw[:-len(_line(records[-1]))], b"x" * MAX_FIXTURE_STDOUT_BYTES + b"\n",
            b"x" * 512 + b"\n" + raw[len(header):], b'{"origin_ns":Infinity,"profile":"paired-dns-measurement-v1"}\n' + raw[len(header):],
            b'{"origin_ns":1,"origin_ns":9001003007011,"profile":"paired-dns-measurement-v1"}\n' + raw[len(header):],
            b'\xff' + raw, bytearray(raw),
        )
        for malformed in bad:
            with self.subTest(malformed=malformed[:96]), self.assertRaises(PairedDnsMeasurementReceiptError):
                decode_paired_dns_measurement_receipts(malformed)
        with self.assertRaises(PairedDnsMeasurementReceiptError):
            decode_paired_dns_measurement_receipts(raw, artifact_id="../stdout")

    def test_rejects_wrong_tuple_clock_outcome_and_payload_contradictions(self):
        for row, column, replacement in (
            (1, 0, False), (1, 1, 65535), (1, 2, 1), (1, 3, -1), (1, 4, True),
            (1, 5, ATTEMPT_WINDOW_NS + 1), (1, 6, ATTEMPT_WINDOW_NS), (1, 7, 3), (1, 7, ATTEMPT_WINDOW_NS),
            (1, 8, "unrecorded"), (1, 9, None), (1, 9, "AR=="), (1, 9, " A Q=="),
            (1, 9, b64encode(b"X" * (MAX_REPLY_BYTES + 1)).decode()), (2, 7, 10), (2, 9, ""),
            (3, 7, 3 * ATTEMPT_WINDOW_NS + 19), (3, 9, "é"),
        ):
            records = _records()
            records[row][column] = replacement
            with self.subTest(row=row, column=column, replacement=replacement), self.assertRaises(PairedDnsMeasurementReceiptError):
                decode_paired_dns_measurement_receipts(_encode(records))
        records = _records()
        records[1], records[2] = records[2], records[1]
        with self.assertRaises(PairedDnsMeasurementReceiptError):
            decode_paired_dns_measurement_receipts(_encode(records))
        records = _records()
        records[2][3:] = records[1][3:]
        with self.assertRaises(PairedDnsMeasurementReceiptError):
            decode_paired_dns_measurement_receipts(_encode(records))

    def test_workload_boundary_cannot_be_recorded_as_an_attempt(self):
        for cutoff, observed, outcome, reply in (
            (WORKLOAD_LIMIT_NS - 1, WORKLOAD_LIMIT_NS, "deadline", None),
            (WORKLOAD_LIMIT_NS, WORKLOAD_LIMIT_NS - 1, "datagram", "ABc="),
        ):
            records = _records()
            started = cutoff - ATTEMPT_WINDOW_NS
            records[-2][3:] = [started, started, cutoff, started, observed, outcome, reply]
            records[-1].update(end_ns=WORKLOAD_LIMIT_NS, exit_code=1, error="workload-deadline")
            with self.subTest(cutoff=cutoff), self.assertRaises(PairedDnsMeasurementReceiptError):
                decode_paired_dns_measurement_receipts(_encode(records))

    def test_rejects_false_terminal_counts_status_and_clock(self):
        variants = (
            ({"attempts": ATTEMPT_COUNT - 1}, ATTEMPT_COUNT),
            ({"exit_code": True}, ATTEMPT_COUNT),
            ({"error": "send"}, ATTEMPT_COUNT),
            ({"end_ns": 0}, ATTEMPT_COUNT),
            ({"end_ns": WORKLOAD_LIMIT_NS}, ATTEMPT_COUNT),
            ({"end_ns": MAX_TERMINAL_NS + 1, "exit_code": 1, "error": "workload-deadline"}, ATTEMPT_COUNT),
            ({"end_ns": WORKLOAD_LIMIT_NS - 1, "exit_code": 1, "error": "workload-deadline"}, ATTEMPT_COUNT),
            ({"end_ns": WORKLOAD_LIMIT_NS - ATTEMPT_WINDOW_NS - 1, "exit_code": 1, "error": "workload-deadline", "attempts": 1}, 1),
            ({"exit_code": 1, "error": "receive"}, ATTEMPT_COUNT),
            ({"attempts": 1, "exit_code": 1, "error": "arguments"}, 1),
            ({"attempts": 1, "exit_code": 1, "error": "private detail"}, 1),
            ({"attempts": 1}, 1),
        )
        for edits, count in variants:
            records = _records()
            terminal = {**records[-1], **edits}
            with self.subTest(edits=edits, count=count), self.assertRaises(PairedDnsMeasurementReceiptError):
                decode_paired_dns_measurement_receipts(_encode([*records[:count + 1], terminal]))
        records = _records()
        records[0]["origin_ns"] = MAX_COUNTER - 5
        with self.assertRaises(PairedDnsMeasurementReceiptError):
            decode_paired_dns_measurement_receipts(_encode(records))
