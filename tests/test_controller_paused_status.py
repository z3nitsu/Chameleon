# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.controller import CleanupStatus, Controller, Outcome, Phase
from chameleon.controller_status import ControllerStatusError, inspect_controller_status, inspect_paused_report
from chameleon.paused_report import MAX_PAUSED_REPORT_BYTES
import test_controller as fixture


def _observation(spec, budget):
    return {
        "scope": "paired-paused-qualification", "run_id": budget.run_id,
        "deployment_sha256": fixture.LAB_BINDING_SHA256, "world_sha256": spec.world_sha256,
        "before_start_sha256": "1" * 64, "provider_sha256": "2" * 64, "link_sha256": "3" * 64,
        "paused_link_sha256": "4" * 64,
        "roles": {
            role: {"domain_uuid": f"00000000-0000-4000-8000-00000000000{index}", "state": "paused",
                   "tap_verified": True, "serial_writer_verified": True, "diagnostic_writer_verified": True}
            for index, role in enumerate(("analysis", "simulator"), 1)
        },
    }


class RetainedPausedReportStatusTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.journal = self.root / "controller.sqlite3"
        self.backend = fixture.RecordingBackend()
        self.controller = self._controller(paused=True)

    def _controller(self, *, paused=False):
        return Controller(self.journal, fixture.LAB_ID, self.backend, lab_binding_sha256=fixture.LAB_BINDING_SHA256,
                          paused_observer=_observation if paused else None)

    def _qualify(self):
        record, observation = self.controller.qualify_paused(fixture.SPEC)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.COMPLETED, CleanupStatus.VERIFIED, False))
        self.assertIsNotNone(observation)
        return record, observation

    def _write(self, statement, parameters=()):
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute(statement, parameters)

    def _saved(self, run_id):
        with closing(sqlite3.connect(self.journal)) as db:
            return db.execute("SELECT report_json, report_sha256 FROM paused_reports WHERE run_id = ?", (run_id,)).fetchone()

    def test_latest_retained_result_ignores_newer_ordinary_runs_and_reopens_exact_id(self):
        first, original = self._qualify()
        second, latest = self._qualify()
        unrelated = self._controller().run(fixture.SPEC)
        self.assertIs(unrelated.outcome, Outcome.COMPLETED)
        before = self.journal.read_bytes(), set(self.root.iterdir()), self.backend.calls.copy()
        for identifier, expected, facts in ((None, second, latest), (first.run_id, first, original)):
            with self.subTest(identifier=identifier):
                retained = inspect_paused_report(self.root, run_id=identifier)
                raw, digest = self._saved(expected.run_id)
                self.assertEqual((retained.record, retained.observation, retained.sha256), (expected, facts, digest))
                self.assertEqual(digest, sha256(raw).hexdigest())
        self.assertIsNone(inspect_paused_report(self.root, run_id=unrelated.run_id))
        self.assertIsNone(inspect_paused_report(self.root, run_id="f" * 32))
        self.assertEqual((self.journal.read_bytes(), set(self.root.iterdir()), self.backend.calls), before)
        self.assertEqual(inspect_controller_status(self.root, run_id=second.run_id).record, second)

    def test_legacy_absence_and_invalid_ids_are_read_only(self):
        self._write("DROP TABLE paused_reports")
        before = self.journal.read_bytes(), set(self.root.iterdir())
        self.assertIsNone(inspect_paused_report(self.root))
        self.assertIsNone(inspect_paused_report(self.root, run_id="a" * 32))
        for run_id in ("../other", "A" * 32):
            with self.subTest(run_id=run_id), self.assertRaises(ControllerStatusError):
                inspect_paused_report(self.root, run_id=run_id)
        self.assertEqual((self.journal.read_bytes(), set(self.root.iterdir())), before)

    def test_corrupt_most_recent_row_is_refused_without_falling_back(self):
        earlier, _ = self._qualify()
        recent, _ = self._qualify()
        raw, digest = self._saved(recent.run_id)
        foreign = raw.replace(recent.run_id.encode("ascii"), b"f" * 32, 1)
        self.assertNotEqual(foreign, raw)
        for invalid_payload, invalid_digest in (
            (b"\x00" + raw[1:], digest), (raw, "X" * 64), (raw.decode("ascii"), digest),
            (foreign, sha256(foreign).hexdigest()), (b"{}", sha256(b"{}").hexdigest()),
        ):
            with self.subTest(digest=invalid_digest):
                self._write("UPDATE paused_reports SET report_json = ?, report_sha256 = ? WHERE run_id = ?",
                            (invalid_payload, invalid_digest, recent.run_id))
                with self.assertRaises(ControllerStatusError):
                    inspect_paused_report(self.root)
        self.assertEqual(inspect_paused_report(self.root, run_id=earlier.run_id).record, earlier)

    def test_oversized_blob_is_refused_before_any_decoder_call(self):
        record, _ = self._qualify()
        self._write("UPDATE paused_reports SET report_json = zeroblob(?) WHERE run_id = ?",
                    (MAX_PAUSED_REPORT_BYTES + 1, record.run_id))
        with patch("chameleon.controller_status.decode_paused_report") as decoder:
            with self.assertRaises(ControllerStatusError):
                inspect_paused_report(self.root, run_id=record.run_id)
            decoder.assert_not_called()

    def test_invalid_latest_identity_refuses_instead_of_opening_a_different_run(self):
        record, _ = self._qualify()
        raw, digest = self._saved(record.run_id)
        self._write("INSERT INTO paused_reports (run_id, report_json, report_sha256) VALUES (?, ?, ?)",
                    ("a" * (MAX_PAUSED_REPORT_BYTES + 1), raw, digest))
        with self.assertRaises(ControllerStatusError):
            inspect_paused_report(self.root)
        self.assertEqual(inspect_paused_report(self.root, run_id=record.run_id).record, record)

    def test_digest_with_data_after_a_nul_is_refused_before_decoding(self):
        record, _ = self._qualify()
        _, digest = self._saved(record.run_id)
        self._write("UPDATE paused_reports SET report_sha256 = ? WHERE run_id = ?",
                    (digest + "\0" + "a" * MAX_PAUSED_REPORT_BYTES, record.run_id))
        with patch("chameleon.controller_status.decode_paused_report") as decoder:
            with self.assertRaises(ControllerStatusError):
                inspect_paused_report(self.root, run_id=record.run_id)
            decoder.assert_not_called()

    def test_selected_report_requires_verified_cleanup_and_no_experiment_execution(self):
        record, _ = self._qualify()
        for column, value, original in (("collection_attempted", 1, 0), ("reset_required", 0, 1),
                                        ("exit_code", 0, None), ("cleanup", "not-required", "verified"),
                                        ("outcome", "interrupted", "completed")):
            with self.subTest(column=column):
                self._write(f"UPDATE runs SET {column} = ? WHERE run_id = ?", (value, record.run_id))
                with self.assertRaises(ControllerStatusError):
                    inspect_paused_report(self.root)
                self._write(f"UPDATE runs SET {column} = ? WHERE run_id = ?", (original, record.run_id))
        self._write("UPDATE events SET phase = ? WHERE run_id = ? AND phase = ?", (Phase.EXECUTE, record.run_id, Phase.VERIFY_PAUSED))
        with self.assertRaisesRegex(ControllerStatusError, "lifecycle"):
            inspect_paused_report(self.root)

    def test_verify_paused_error_or_missing_finish_refuses_historical_report(self):
        record, _ = self._qualify()
        self._write("UPDATE events SET error = 'ReadFailed' WHERE run_id = ? AND phase = ?", (record.run_id, Phase.VERIFY_PAUSED))
        with self.assertRaisesRegex(ControllerStatusError, "lifecycle"):
            inspect_paused_report(self.root)
        self._write("UPDATE events SET error = NULL WHERE run_id = ? AND phase = ?", (record.run_id, Phase.VERIFY_PAUSED))
        self._write("DELETE FROM events WHERE run_id = ? AND phase = ?", (record.run_id, Phase.FINISH))
        with self.assertRaisesRegex(ControllerStatusError, "lifecycle"):
            inspect_paused_report(self.root)
