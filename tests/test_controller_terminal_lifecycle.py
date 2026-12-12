# SPDX-License-Identifier: GPL-3.0-or-later

import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from chameleon.controller import (
    MAX_TERMINAL_LIFECYCLE_ROWS, CleanupStatus, Controller, Phase, RecoveryRequired, TerminalLifecycleRow,
)
from test_controller import LAB_BINDING_SHA256, LAB_ID, SPEC, RecordingBackend, RecordingPublisher, _fail


FIRST = "2026-12-01T10:00:00+00:00"
LATER = "2026-12-01T10:00:03.000001+00:00"


class TerminalLifecycleTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.journal = Path(directory.name, "controller.sqlite3")
        self.backend = RecordingBackend()
        self.publisher = RecordingPublisher()
        self.controller = self.open_controller()
        self.captures = []

    def open_controller(self):
        return Controller(
            self.journal, LAB_ID, self.backend, lab_binding_sha256=LAB_BINDING_SHA256, publisher=self.publisher,
        )

    def capture(self, record, budget):
        self.captures.append(self.controller.terminal_lifecycle(record, budget.check))

    def raw_rows(self, run_id):
        with closing(sqlite3.connect(self.journal)) as db:
            rows = db.execute(
                "SELECT sequence, phase, timestamp_utc, error FROM events WHERE run_id = ? ORDER BY sequence",
                (run_id,),
            ).fetchall()
        return tuple(TerminalLifecycleRow(sequence, Phase(phase), timestamp, error) for sequence, phase, timestamp, error in rows)

    def test_reads_original_numbering_through_finish_during_publication(self):
        earlier = self.controller.run(SPEC)
        self.publisher.hook = self.capture
        result = self.controller.run(SPEC)
        self.assertFalse(result.pending)
        raw = self.raw_rows(result.run_id)
        self.assertEqual(len(self.captures), 1)
        self.assertEqual(self.captures[0], raw[:-1])
        self.assertGreater(raw[0].sequence, self.raw_rows(earlier.run_id)[-1].sequence)
        self.assertEqual((raw[-2].phase, raw[-1].phase), (Phase.FINISH, Phase.PUBLISH))

    def test_retry_after_lost_publish_ack_keeps_identical_cutoff(self):
        def lose_ack(record, budget):
            self.capture(record, budget)
            raise TimeoutError("scripted loss after export")

        self.publisher.hook = lose_ack
        blocked = self.controller.run(SPEC)
        self.assertTrue(blocked.publication_pending)
        self.backend.calls.clear()
        self.controller = self.open_controller()
        self.publisher.hook = self.capture
        result = self.controller.recover(expected_run_id=blocked.run_id)
        self.assertFalse(result.pending)
        self.assertEqual(self.backend.calls, [])
        self.assertEqual(len(self.captures), 2)
        self.assertEqual(self.captures[0], self.captures[1])
        raw = self.raw_rows(result.run_id)
        self.assertEqual(self.captures[1], raw[:-4])
        self.assertEqual(tuple(row.phase for row in raw[-4:]), (Phase.PUBLISH, Phase.PUBLISH, Phase.RECOVER, Phase.PUBLISH))
        self.assertEqual(raw[-3].error, "TimeoutError")

    def test_publication_rejects_a_foreign_event_after_the_export_cutoff(self):
        older = self.controller.run(SPEC)

        def interleave(record, budget):
            with closing(sqlite3.connect(self.journal)) as db, db:
                db.execute(
                    "INSERT INTO events (run_id, phase, timestamp_utc) VALUES (?, ?, ?)",
                    (older.run_id, Phase.RECOVER, record.end_utc),
                )
            self.capture(record, budget)

        self.publisher.hook = interleave
        blocked = self.controller.run(SPEC)
        self.assertTrue(blocked.publication_pending)
        self.assertEqual(self.captures, [])
        self.assertEqual(self.raw_rows(blocked.run_id)[-1].error, "RecoveryRequired")
        self.publisher.hook = self.capture
        self.backend.calls.clear()
        self.assertTrue(self.controller.recover(expected_run_id=blocked.run_id).publication_pending)
        self.assertEqual(self.captures, [])
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute("DELETE FROM events WHERE run_id = ? AND phase = ?", (older.run_id, Phase.RECOVER))
        self.assertFalse(self.controller.recover(expected_run_id=blocked.run_id).pending)
        self.assertEqual(self.backend.calls, [])
        self.assertEqual(self.captures[0][-1].phase, Phase.FINISH)

    def test_verified_recovery_uses_its_finish_even_when_record_keeps_earlier_end(self):
        self.backend.hooks["stop"] = _fail
        self.publisher.hook = self.capture
        with patch("chameleon.controller._now", return_value=FIRST):
            blocked = self.controller.run(SPEC)
        self.assertIs(blocked.cleanup, CleanupStatus.FAILED)
        self.assertEqual(self.captures, [])
        del self.backend.hooks["stop"]
        with patch("chameleon.controller._now", return_value=LATER):
            result = self.controller.recover(expected_run_id=blocked.run_id)
        self.assertFalse(result.pending)
        self.assertIs(result.cleanup, CleanupStatus.VERIFIED)
        self.assertEqual(result.end_utc, FIRST)
        (rows,) = self.captures
        self.assertEqual(rows, self.raw_rows(result.run_id)[:-1])
        self.assertEqual([row.timestamp_utc for row in rows if row.phase is Phase.FINISH], [FIRST, LATER])
        self.assertTrue(any(row.phase is Phase.STOP and row.error == "RuntimeError" for row in rows))
        self.assertIs(rows[-2].phase, Phase.VERIFY_IDLE)

    def test_rejects_foreign_or_stale_record_but_ignores_transient_diagnostic(self):
        def inspect(record, budget):
            for changed in (
                replace(record, run_id="0" * 32), replace(record, lab_binding_sha256="a" * 64),
                replace(record, exit_code=1), replace(record, publication_pending=False),
            ):
                with self.assertRaises(RecoveryRequired):
                    self.controller.terminal_lifecycle(changed, budget.check)
            self.capture(record, budget)
            self.capture(replace(record, storage_capacity_failure=Phase.PUBLISH), budget)

        self.publisher.hook = inspect
        result = self.controller.run(SPEC)
        self.assertFalse(result.pending)
        self.assertIsNotNone(self.captures[0])
        self.assertEqual(self.captures[0], self.captures[1])
        for record in (result, self.publisher.records[0]):
            with self.assertRaises(RecoveryRequired):
                self.controller.terminal_lifecycle(record, lambda: None)

    def test_excess_rows_omit_optional_export_without_truncation(self):
        def append_rows(budget):
            with closing(sqlite3.connect(self.journal)) as db, db:
                db.executemany(
                    "INSERT INTO events (run_id, phase, timestamp_utc) VALUES (?, ?, ?)",
                    [(budget.run_id, Phase.STOP, FIRST)] * MAX_TERMINAL_LIFECYCLE_ROWS,
                )

        self.backend.hooks["stop"] = append_rows
        self.publisher.hook = self.capture
        result = self.controller.run(SPEC)
        self.assertFalse(result.pending)
        self.assertEqual(self.captures, [None])

    def test_overlong_utf8_field_is_optional_but_bounded_invalid_row_is_an_error(self):
        def inspect(record, budget):
            with closing(sqlite3.connect(self.journal)) as db, db:
                db.execute("UPDATE events SET error = ? WHERE run_id = ? AND phase = ?", ("é" * 129, record.run_id, Phase.STOP))
            self.capture(record, budget)
            with closing(sqlite3.connect(self.journal)) as db, db:
                db.execute("UPDATE events SET error = ? WHERE run_id = ? AND phase = ?", ("bad token", record.run_id, Phase.STOP))
            with self.assertRaises(RecoveryRequired):
                self.controller.terminal_lifecycle(record, budget.check)

        self.publisher.hook = inspect
        result = self.controller.run(SPEC)
        self.assertFalse(result.pending)
        self.assertEqual(self.captures, [None])


if __name__ == "__main__":
    unittest.main()
