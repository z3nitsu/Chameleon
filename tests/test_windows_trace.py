# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline parsing of synthetic Windows observations with exact byte references."""

from hashlib import sha256
import json
import unittest

from chameleon.events import MAX_COUNTER, MAX_PID, Event
from chameleon.evidence import EvidenceError
from chameleon.windows_trace import parse_windows_trace


RUN = "ab" * 16
STAMP = "2026-12-08T15:00:00.125Z"
FILE = {"path": r"C:\Fixture\résultat.txt"}


def record(sequence=1, kind="file-create", payload=FILE):
    return {"schema_version": 1, "experiment_id": RUN, "source_sequence": sequence,
            "timestamp": STAMP, "event_type": kind, "payload": payload}


def line(row, ending=b"\n"):
    return json.dumps(row, ensure_ascii=False).encode("utf-8") + ending


def parse(raw):
    return parse_windows_trace(raw, sha256_pin=sha256(raw).hexdigest(), experiment_id=RUN)


class WindowsTraceTests(unittest.TestCase):
    def test_unicode_mixed_terminators_and_sequence_gaps_retain_exact_provenance(self):
        key = {"key_path": r"HKEY_LOCAL_MACHINE\Software\Démo", "view": "64-bit"}
        rows = [
            record(1, "process-start", {"pid": MAX_PID, "parent_pid": 0, "executable": r"C:\Fixture\试.exe"}),
            record(2, "file-create", dict(FILE, pid=MAX_PID)),
            record(5, "file-modify"),
            record(6, "registry-key-create", key),
            record(7, "registry-value-set", dict(key, value_name="", pid=MAX_PID)),
            record(8, "registry-value-delete", dict(key, value_name="Café")),
            record(9, "registry-key-delete", key),
            record(10, "file-delete"),
            record(11, "process-exit", {"pid": MAX_PID, "exit_code": 0}),
        ]
        lines = [line(row, b"\r\n" if i % 2 == 0 else b"\n") for i, row in enumerate(rows)]
        raw = b"".join(lines)
        events = parse(raw)
        self.assertIsInstance(events, tuple)
        offset = 0
        for event, row, original in zip(events, rows, lines, strict=True):
            self.assertIsInstance(event, Event)
            self.assertEqual(event.to_dict(), {
                **{k: v for k, v in row.items() if k != "timestamp"},
                "event_id": f"windows-{row['source_sequence']}",
                "collector": {"id": "windows-trace", "version": "1"},
                "observed_at": {"basis": "utc", "clock_domain": "windows-guest", "timestamp": STAMP},
                "raw_ref": {"artifact_id": "windows-trace", "offset": offset, "length": len(original)},
            })
            self.assertEqual(raw[event.raw_ref.offset:event.raw_ref.offset + event.raw_ref.length], original)
            offset += len(original)

    def test_connection_pair_references_the_original_attempt(self):
        attempt = {"pid": 1, "protocol": "tcp", "destination_ip": "192.0.2.1", "destination_port": 443}
        outcome = {"pid": 1, "attempt_event_id": "windows-1", "outcome": "failed"}
        events = parse(line(record(1, "connection-attempt", attempt)) + line(record(2, "connection-outcome", outcome)))
        self.assertEqual([event.to_dict()["payload"] for event in events], [attempt, outcome])

    def test_external_pin_and_run_must_match_all_bytes_and_rows(self):
        raw = line(record())
        pin = sha256(raw).hexdigest()
        for digest in (None, "", pin.upper(), pin[:-1], "0" * 64):
            with self.subTest(digest=digest), self.assertRaises(EvidenceError):
                parse_windows_trace(raw, sha256_pin=digest, experiment_id=RUN)
        with self.assertRaises(EvidenceError):
            parse_windows_trace(line(record(), b"\r\n"), sha256_pin=pin, experiment_id=RUN)
        for identifier in (None, "", RUN.upper(), RUN[:-1], "c" * 32, "x" * 32):
            with self.subTest(identifier=identifier), self.assertRaises(EvidenceError):
                parse_windows_trace(raw, sha256_pin=pin, experiment_id=identifier)
            with self.subTest(row_id=identifier), self.assertRaises(EvidenceError):
                parse(raw + line(dict(record(2), experiment_id=identifier)))

    def test_attempt_links_cannot_bridge_gaps_reuse_or_another_actor(self):
        target = {"protocol": "tcp", "destination_ip": "192.0.2.1", "destination_port": 443}
        first = record(1, "connection-attempt", dict(target, pid=7))
        anonymous = record(1, "connection-attempt", target)
        outcome = {"outcome": "failed", "attempt_event_id": "windows-1", "pid": 7}
        last = record(3, "connection-outcome", outcome)
        start = record(2, "process-start", {"pid": 7})
        stop = record(2, "process-exit", {"pid": 7})
        for rows in (
            [first, last], [anonymous, start, last], [first, stop, last],
            [first, record(2, "connection-outcome", outcome), last],
            [first, record(2, "connection-outcome", dict(outcome, pid=8))],
            [record(), record(2, "connection-outcome", outcome)],
        ):
            with self.subTest(rows=rows), self.assertRaises(EvidenceError):
                parse(b"".join(map(line, rows)))
        other = record(2, "process-exit", {"pid": 8})
        self.assertEqual(len(parse(line(first) + line(other) + line(last))), 3)

    def test_invalid_framing_or_duplicate_json_rejects_the_entire_trace(self):
        raw = line(record())
        for invalid in (b"", b"\n", raw + b"\n", raw[:-1], raw[:-1] + b"\r", b"[]\n", raw + b"{\n",
                        raw.replace("é".encode(), b"\xff"), b'{"schema_version":1,' + raw[1:],
                        raw.replace(b'"path":', b'"path":"duplicate","path":')):
            with self.subTest(raw=invalid), self.assertRaises(EvidenceError):
                parse(invalid)

    def test_closed_envelope_and_strict_sequence_and_clock_types(self):
        row = record()
        for field in row:
            with self.subTest(missing=field), self.assertRaises(EvidenceError):
                parse(line({k: v for k, v in row.items() if k != field}))
        for field, values in {
            "schema_version": (True, 1.0, 2), "source_sequence": (False, True, 0, -1, 1.0, "1", MAX_COUNTER + 1),
            "timestamp": (0, "2026-02-30T00:00:00Z", "2026-01-01T00:00:00", "2026-01-01T00:00:00+01:00"),
            "event_type": (None, [], "unknown"), "payload": (None, []), "event_id": ("override",),
        }.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(EvidenceError):
                    parse(line(row | {field: value}))
        for sequence in (2, 3):
            with self.subTest(sequence=sequence), self.assertRaises(EvidenceError):
                parse(line(row) + line(record(3)) + line(record(sequence)))

    def test_reject_unsupported_kinds_and_invalid_payloads(self):
        for kind, payload in (
            ("lifecycle", {"phase": "execute"}), ("dns-query", {"name": "fixture.test", "query_type": 1}),
            ("http-request", {"method": "GET", "target": "/"}), ("resource-sample", {"scope": "guest", "memory_bytes": 1}),
            ("process-exit", {"pid": 1, "signal": 9}), ("process-start", {"parent_pid": 0}),
            ("file-create-or-overwrite", FILE),
            ("file-create", dict(FILE, extra=True)), ("registry-value-set", {"key_path": r"HKEY_USERS\Test", "view": "shared"}),
        ):
            with self.subTest(kind=kind), self.assertRaises(EvidenceError):
                parse(line(record(1, kind, payload)))
        for pid in (None, True, 0, -1, MAX_PID + 1, "1"):
            with self.subTest(pid=pid), self.assertRaises(EvidenceError):
                parse(line(record(payload=dict(FILE, pid=pid))))

    def test_inclusive_limits_for_events_line_bytes_and_total_bytes(self):
        rows = b"".join(line(record(i)) for i in range(1, 4097))
        self.assertEqual(len(parse(rows)), 4096)
        with self.assertRaises(EvidenceError):
            parse(rows + line(record(4097)))

        def padded(i, size):
            return line(record(i), b"").ljust(size - 1) + b"\n"

        full = b"".join(padded(i, 32768) for i in range(1, 129))
        self.assertEqual(len(full), 4 * 1024 * 1024)
        self.assertEqual(len(parse(full)), 128)
        with self.assertRaises(EvidenceError):
            parse(padded(1, 32769))
        with self.assertRaises(EvidenceError):
            parse(full + line(record(129)))
