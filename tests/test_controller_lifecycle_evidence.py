# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify retained controller row framing and normalized provenance."""

from dataclasses import replace
import json
import unittest

from chameleon.controller import MAX_TERMINAL_LIFECYCLE_ROWS, STORAGE_CAPACITY_EXHAUSTED, Phase, TerminalLifecycleRow
from chameleon.controller_lifecycle_evidence import (
    CONTROLLER_LIFECYCLE_COLLECTOR, MAX_CONTROLLER_LIFECYCLE_BYTES, ControllerLifecycleEvidenceError,
    encode_controller_lifecycle, normalize_controller_lifecycle,
)
from chameleon.events import MAX_COUNTER, ClockBasis, EventType, Lifecycle, RawReference


RUN = "a" * 32
EARLY = "2026-12-08T15:00:00+00:00"
LATE = "2026-12-08T15:00:03.000042+00:00"
ROWS = (
    TerminalLifecycleRow(2, Phase.VALIDATE, EARLY, None),
    TerminalLifecycleRow(7, Phase.FINALIZE, LATE, STORAGE_CAPACITY_EXHAUSTED),
    TerminalLifecycleRow(8, Phase.FINISH, LATE, None),
    TerminalLifecycleRow(9, Phase.RECOVER, EARLY, None),
    TerminalLifecycleRow(11, Phase.RESET, EARLY, "Réinitialisation"),
    TerminalLifecycleRow(17, Phase.FINISH, EARLY, None),
)


def _line(fields, *, ensure_ascii=False):
    return json.dumps(fields, ensure_ascii=ensure_ascii, sort_keys=True, separators=(",", ":")).encode() + b"\n"


class ControllerLifecycleEvidenceTests(unittest.TestCase):
    def test_original_sequences_timestamps_and_exact_line_offsets(self):
        raw = encode_controller_lifecycle(ROWS, run_id=RUN)
        events = normalize_controller_lifecycle(raw, run_id=RUN)
        self.assertEqual(len(events), len(ROWS))
        self.assertIn("Réinitialisation".encode(), raw)
        offset = 0
        for event, row, line in zip(events, ROWS, raw.splitlines(keepends=True), strict=True):
            self.assertEqual(event.event_id, f"controller-lifecycle-{row.sequence}")
            self.assertEqual(event.experiment_id, RUN)
            self.assertIs(event.event_type, EventType.LIFECYCLE)
            self.assertEqual(event.collector, CONTROLLER_LIFECYCLE_COLLECTOR)
            self.assertEqual(event.source_sequence, row.sequence)
            self.assertEqual(event.observed_at.to_dict(), {
                "clock_domain": "controller", "basis": ClockBasis.UTC.value, "timestamp": row.timestamp_utc,
            })
            self.assertEqual(event.payload, Lifecycle(row.phase.value, row.error))
            self.assertEqual(event.raw_ref, RawReference(CONTROLLER_LIFECYCLE_COLLECTOR.id, offset, len(line)))
            self.assertEqual(raw[event.raw_ref.offset:event.raw_ref.offset + event.raw_ref.length], line)
            self.assertEqual(json.loads(line), {
                "error": row.error, "phase": row.phase.value, "run_id": RUN,
                "schema_version": 1, "sequence": row.sequence, "timestamp_utc": row.timestamp_utc,
            })
            offset += len(line)
        self.assertEqual(offset, len(raw))

    def test_encode_refuses_wrong_run_sequence_boundaries_and_phases(self):
        for rows in (
            (), ROWS[:1], ROWS[1:], ROWS[:-1], [*ROWS],
            (replace(ROWS[0], error="Error"), *ROWS[1:]), (*ROWS[:-1], replace(ROWS[-1], error="Error")),
            (ROWS[0], replace(ROWS[1], phase=Phase.PUBLISH), ROWS[-1]),
            (ROWS[0], replace(ROWS[1], sequence=ROWS[0].sequence), ROWS[-1]),
            (ROWS[0], replace(ROWS[1], sequence=1), ROWS[-1]),
            (replace(ROWS[0], sequence=True), *ROWS[1:]), (*ROWS[:-1], replace(ROWS[-1], sequence=MAX_COUNTER + 1)),
        ):
            with self.subTest(rows=rows), self.assertRaises(ControllerLifecycleEvidenceError):
                encode_controller_lifecycle(rows, run_id=RUN)
        for run in (True, "a" * 31, "A" * 32):
            with self.subTest(run=run), self.assertRaises(ControllerLifecycleEvidenceError):
                encode_controller_lifecycle(ROWS, run_id=run)

    def test_decode_refuses_noncanonical_wrong_scope_or_malformed_rows(self):
        raw = encode_controller_lifecycle(ROWS, run_id=RUN)
        lines = raw.splitlines(keepends=True)
        value = json.loads(lines[1])
        for line in (
            b"\n", b" " + lines[1], lines[1].replace(b"\n", b"\r\n"),
            lines[1].replace(b'"schema_version":1', b'"schema_version":1,"schema_version":1'),
            _line({**value, "run_id": "b" * 32}), _line({**value, "schema_version": True}), _line({**value, "extra": None}),
            _line({**value, "phase": "other"}), _line({**value, "phase": Phase.PUBLISH}), _line({**value, "sequence": 2}),
            _line({**value, "timestamp_utc": EARLY.replace("+00:00", "Z")}),
            _line({**value, "timestamp_utc": "2026-02-31T15:00:00+00:00"}),
            _line({**value, "timestamp_utc": "2026-12-08T15:00:00.000000+00:00"}),
            _line({**value, "error": "message with details"}), _line({**value, "error": "\0"}),
            _line({**value, "error": "é" * 129}), _line({**value, "error": "Échec"}, ensure_ascii=True),
        ):
            with self.subTest(line=line), self.assertRaises(ControllerLifecycleEvidenceError):
                normalize_controller_lifecycle(b"".join((lines[0], line, *lines[2:])), run_id=RUN)
        for data, run in (
            (raw[:-1], RUN), (raw, "b" * 32), (bytearray(raw), RUN), (b"x" * MAX_CONTROLLER_LIFECYCLE_BYTES + b"\n", RUN),
            (b"".join(lines[1:]), RUN), (b"".join(lines[:-1]), RUN),
        ):
            with self.subTest(size=len(data), run=run), self.assertRaises(ControllerLifecycleEvidenceError):
                normalize_controller_lifecycle(data, run_id=run)

    def test_maximum_number_and_size_of_original_class_names_round_trip(self):
        long_error = "é" * 128
        middle = tuple(TerminalLifecycleRow(seq, Phase.VERIFY_IDLE, LATE, long_error)
                       for seq in range(2, MAX_TERMINAL_LIFECYCLE_ROWS))
        rows = (replace(ROWS[0], sequence=1), *middle, replace(ROWS[-1], sequence=MAX_TERMINAL_LIFECYCLE_ROWS))
        raw = encode_controller_lifecycle(rows, run_id=RUN)
        self.assertLessEqual(len(raw), MAX_CONTROLLER_LIFECYCLE_BYTES)
        self.assertEqual(len(normalize_controller_lifecycle(raw, run_id=RUN)), MAX_TERMINAL_LIFECYCLE_ROWS)
        with self.assertRaises(ControllerLifecycleEvidenceError):
            encode_controller_lifecycle((*rows, rows[-1]), run_id=RUN)
        with self.assertRaises(ControllerLifecycleEvidenceError):
            normalize_controller_lifecycle(raw + raw.splitlines(keepends=True)[-1], run_id=RUN)


if __name__ == "__main__":
    unittest.main()
