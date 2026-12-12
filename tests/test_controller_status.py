# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import closing, redirect_stderr, redirect_stdout
from dataclasses import asdict
from datetime import datetime, timedelta
import io
import json
import multiprocessing
import os
from pathlib import Path
from queue import Queue
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event, Thread
import unittest
from unittest.mock import patch
from uuid import UUID

from chameleon.__main__ import main
from chameleon.controller import MAX_TERMINAL_LIFECYCLE_ROWS, CleanupStatus, Controller, Outcome, Phase
import test_controller as fixture


def append_validation_refusal(journal: Path, *, enclosing: bool = False) -> str:
    """Add an independent, settled run to a temporary journal with room to reorder it."""
    with closing(sqlite3.connect(journal)) as db, db:
        lab_id, binding = db.execute("SELECT lab_id, lab_binding_sha256 FROM lab").fetchone()
        last = db.execute("SELECT MAX(sequence) FROM events").fetchone()[0]
        db.execute("UPDATE events SET sequence = 4 * sequence + ?", (last,))
    backend = fixture.RecordingBackend()
    backend.hooks["validate"] = fixture._fail
    controller = Controller(journal, lab_id, backend, lab_binding_sha256=binding)
    with patch("chameleon.controller.uuid4", return_value=UUID("f" * 32)):
        record = controller.run(fixture.SPEC)
    if record.outcome is not Outcome.REJECTED or record.pending or len(controller.events(record.run_id)) != 3:
        raise AssertionError("Expected a settled three-event validation refusal")
    if enclosing:
        with closing(sqlite3.connect(journal)) as db, db:
            moved = db.execute(
                "UPDATE events SET sequence = 1 WHERE run_id = ? AND phase = ? AND error IS NULL",
                (record.run_id, Phase.VALIDATE),
            )
            if moved.rowcount != 1 or db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise AssertionError("Expected a valid enclosing validation refusal")
    return record.run_id


def place_validation_refusal(journal: Path, refusal: str, after: str, phase: Phase) -> None:
    """Move the entire refusal after a specific phase without changing its own event order."""
    with closing(sqlite3.connect(journal)) as db, db:
        anchor = db.execute(
            "SELECT sequence FROM events WHERE run_id = ? AND phase = ? AND error IS NULL", (after, phase),
        ).fetchone()[0]
        first = db.execute("SELECT MIN(sequence) FROM events WHERE run_id = ?", (refusal,)).fetchone()[0]
        db.execute("UPDATE events SET sequence = sequence + ? WHERE run_id = ?", (anchor + 1 - first, refusal))
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise AssertionError("The reordered controller journal has broken foreign keys")


class ControllerStatusTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.journal = self.root / "controller.sqlite3"
        self.lease = self.root / "controller.sqlite3.lease"
        self.backend = fixture.RecordingBackend()
        self.publisher = fixture.RecordingPublisher()
        self.controller = Controller(self.journal, fixture.LAB_ID, self.backend,
                                     lab_binding_sha256=fixture.LAB_BINDING_SHA256, publisher=self.publisher)

    @staticmethod
    def _command(state, *, run_id=None, history=False):
        argv = ["status", str(state)]
        if run_id is not None:
            argv.extend(("--run", run_id))
        if history:
            argv.append("--history")
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = main(argv)
        return code, output.getvalue(), errors.getvalue()

    def _files(self):
        snapshot = {}
        for path in self.root.iterdir():
            info = path.lstat()
            # Closing a separate descriptor for a POSIX lease can release this process's lock.
            contents = None if path == self.lease else path.read_bytes()
            snapshot[path.name] = (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, contents)
        return snapshot

    def _status(self, *, run_id=None, history=False):
        before = self._files(), self.backend.calls.copy(), self.publisher.records.copy()
        code, output, errors = self._command(self.root, run_id=run_id, history=history)
        self.assertEqual((code, errors), (0, ""))
        self.assertEqual((self._files(), self.backend.calls, self.publisher.records), before)
        result = json.loads(output)
        keys = {"ok", "status", "lease", "record", "latest_event"}
        self.assertEqual(set(result), keys | {"history"} if history else keys)
        self.assertIs(result["ok"], True)
        return result

    def _history(self, record, *, pending=False):
        result = self._status(run_id=None if pending else record.run_id, history=True)
        self.assertEqual(result["record"], asdict(record))
        with closing(sqlite3.connect(f"{self.journal.as_uri()}?mode=ro", uri=True)) as reader:
            reader.row_factory = sqlite3.Row
            rows = reader.execute(
                "SELECT sequence, phase, timestamp_utc, error FROM events WHERE run_id = ? ORDER BY sequence",
                (record.run_id,),
            )
            self.assertEqual(result["history"], [dict(row) for row in rows])
        latest = result["history"][-1].copy()
        latest.pop("sequence")
        self.assertEqual(latest, result["latest_event"])
        return result["history"]

    def _assert_history_refused(self, run_id):
        before = self._files(), self.backend.calls.copy(), self.publisher.records.copy()
        code, output, errors = self._command(self.root, run_id=run_id, history=True)
        self.assertEqual((code, output), (1, ""))
        self.assertIs(json.loads(errors)["ok"], False)
        self.assertNotIn("private-marker", errors)
        self.assertNotIn(str(self.root), errors)
        self.assertEqual((self._files(), self.backend.calls, self.publisher.records), before)

    def _assert_record(self, result, record, status, phase):
        self.assertEqual(result["status"], status)
        self.assertEqual(result["record"], asdict(record))
        event = self.controller.events(record.run_id)[-1]
        self.assertEqual(event.phase, phase)
        self.assertEqual(result["latest_event"], asdict(event))
        self.assertEqual(datetime.fromisoformat(result["latest_event"]["timestamp_utc"]).utcoffset(), timedelta(0))

    def test_idle_existing_controller_does_not_create_a_lease_or_other_files(self):
        self.assertFalse(self.lease.exists())
        self.assertEqual(self._status(), {
            "ok": True, "status": "no-pending-run", "lease": "unavailable", "record": None, "latest_event": None,
        })
        self.assertFalse(self.lease.exists())
        self.assertEqual(self.backend.calls, [])

    def test_held_controller_and_repeated_lease_observation_gate_in_progress_status(self):
        entered, finished = Queue(), Queue()
        release = Event()

        def hold(budget):
            entered.put(budget.run_id)
            if not release.wait(20):
                raise RuntimeError("status test did not release the owned controller")

        self.backend.hooks["prepare_collection"] = hold
        worker = Thread(target=lambda: finished.put(self.controller.run(fixture.SPEC)), daemon=True)
        worker.start()
        try:
            run_id = entered.get(timeout=10)
            self.assertTrue(self.lease.exists())
            record = self.controller.get(run_id)
            self.assertTrue(record.pending and record.publication_pending)
            self.assertIsNone(record.outcome)
            self.assertIsNone(record.exit_code)
            token = object()
            with patch("chameleon.controller_status.observe_controller_lease", return_value=("observed", token)):
                result = self._status()
            self.assertEqual(result["lease"], "observed")
            self._assert_record(result, record, "in-progress", Phase.PREPARE_COLLECTION)

            with patch("chameleon.controller_status.observe_controller_lease",
                       side_effect=(("observed", token), ("observed", object()))):
                changed = self._status(run_id=run_id)
            self.assertEqual(changed["lease"], "unavailable")
            self._assert_record(changed, record, "pending", Phase.PREPARE_COLLECTION)
        finally:
            release.set()
            worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(finished.get(timeout=1).outcome, Outcome.COMPLETED)

    def test_abruptly_dead_controller_remains_pending_for_an_operator(self):
        context = multiprocessing.get_context("spawn")
        child = context.Process(target=fixture._crash_in_collection, args=(self.journal, True))
        child.start()
        try:
            child.join(15)
            self.assertFalse(child.is_alive())
            self.assertEqual(child.exitcode, 23)
        finally:
            if child.is_alive():
                child.kill()
                child.join(5)
            child.close()
        self.assertTrue(self.lease.exists())
        result = self._status()
        self.assertIn(result["lease"], ("not-observed", "unavailable"))
        if os.name == "nt":
            self.assertEqual(result["lease"], "unavailable")
        record = self.controller.get(result["record"]["run_id"])
        self.assertIsNone(record.outcome)
        self.assertTrue(record.pending and record.publication_pending)
        self._assert_record(result, record, "pending", Phase.PREPARE_COLLECTION)
        self.assertEqual(self.backend.calls, [])

    def test_failed_cleanup_requires_recovery_without_triggering_it(self):
        self.backend.hooks["reset"] = fixture._fail
        record = self.controller.run(fixture.SPEC)
        self.assertIs(record.cleanup, CleanupStatus.FAILED)
        self.assertIs(record.outcome, Outcome.FAILED)
        self.assertTrue(record.recovery_required)
        self._assert_record(self._status(), record, "recovery-required", Phase.FINISH)
        self._assert_record(self._status(run_id=record.run_id), record, "recovery-required", Phase.FINISH)

    def test_verified_cleanup_reports_publication_pending_and_last_error(self):
        def fail_publication(_record, _budget):
            raise RuntimeError("synthetic publisher failure")

        self.publisher.hook = fail_publication
        record = self.controller.run(fixture.SPEC)
        self.assertIs(record.cleanup, CleanupStatus.VERIFIED)
        self.assertIs(record.outcome, Outcome.COMPLETED)
        self.assertTrue(record.pending and record.publication_pending)
        result = self._status()
        self._assert_record(result, record, "publication-pending", Phase.PUBLISH)
        self.assertEqual(result["latest_event"]["error"], "RuntimeError")

    def test_historical_finished_record_is_only_selected_by_its_id(self):
        older = self.controller.run(fixture.SPEC)
        newer = self.controller.run(fixture.SPEC)
        self.assertNotEqual(older.run_id, newer.run_id)
        self.assertEqual(self._status()["status"], "no-pending-run")
        result = self._status(run_id=older.run_id)
        self._assert_record(result, older, "finished", Phase.PUBLISH)
        self.assertEqual(result["record"]["exit_code"], 7)

    def test_history_retains_admission_failure_cleanup_and_publication_retry_for_one_run(self):
        older = self.controller.run(fixture.SPEC)
        self.backend.hooks["prepare_start"] = fixture._fail

        def fail_publication(_record, _budget):
            raise ValueError("private-marker")

        self.publisher.hook = fail_publication
        pending = self.controller.run(fixture.SPEC)
        self.assertEqual((pending.outcome, pending.cleanup), (Outcome.FAILED, CleanupStatus.VERIFIED))
        self.assertTrue(pending.publication_pending)
        initial = self._history(pending, pending=True)
        self.assertEqual([(row["phase"], row["error"]) for row in initial if row["error"]], [
            (Phase.VERIFY_LIVE, "RuntimeError"), (Phase.PUBLISH, "ValueError"),
        ])
        self.assertNotIn(Phase.EXECUTE, [row["phase"] for row in initial])
        self.assertEqual([row["phase"] for row in initial[-7:]], [
            Phase.STOP, Phase.FINALIZE, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH, Phase.PUBLISH, Phase.PUBLISH,
        ])
        self._history(older)
        self.publisher.hook = None
        final = self.controller.recover(expected_run_id=pending.run_id)
        self.assertFalse(final.pending)
        complete = self._history(final)
        self.assertEqual(complete[:-2], initial)
        self.assertEqual([row["phase"] for row in complete[-2:]], [Phase.RECOVER, Phase.PUBLISH])
        idle = self._status(history=True)
        self.assertEqual((idle["status"], idle["history"], idle["latest_event"]), ("no-pending-run", [], None))

    def test_history_keeps_original_sequence_numbers_across_gaps(self):
        record = self.controller.run(fixture.SPEC)
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute("UPDATE events SET sequence = sequence + 1000 WHERE sequence > 1")
        later = self.controller.run(fixture.SPEC)
        history = self._history(record)
        self.assertEqual([row["sequence"] for row in history[:2]], [1, 1002])
        with closing(sqlite3.connect(self.journal)) as db, db:
            self.assertEqual(db.execute(
                "UPDATE events SET sequence = 2 WHERE run_id = ? AND phase = ?", (later.run_id, Phase.VALIDATE),
            ).rowcount, 1)
        self._assert_history_refused(record.run_id)
        self._assert_history_refused(later.run_id)

    def test_history_refuses_a_run_enclosed_by_a_different_reservation(self):
        self.controller.run(fixture.SPEC)
        middle = self.controller.run(fixture.SPEC)
        self.controller.run(fixture.SPEC)
        self._history(middle)
        enclosing = append_validation_refusal(self.journal, enclosing=True)
        self._assert_history_refused(middle.run_id)
        self._assert_history_refused(enclosing)

    def test_history_refuses_disk_backed_temporary_indexes(self):
        record = self.controller.run(fixture.SPEC)
        connect = sqlite3.connect

        def forced_file_storage(*args, **kwargs):
            db = connect(*args, **kwargs)
            db.create_function("sqlite_compileoption_used", 1, lambda option: int(option == "TEMP_STORE=0"))
            return db

        with patch("chameleon.controller_status.sqlite3.connect", side_effect=forced_file_storage):
            self._assert_history_refused(record.run_id)
            self._assert_record(self._status(run_id=record.run_id), record, "finished", Phase.PUBLISH)

    def test_settled_history_cannot_follow_an_unresolved_run(self):
        settled = self.controller.run(fixture.SPEC)
        self.backend.hooks["stop"] = fixture._fail
        blocked = self.controller.run(fixture.SPEC)
        self.assertTrue(blocked.pending)
        self._history(settled)
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute("UPDATE events SET sequence = sequence + 1000 WHERE run_id = ?", (settled.run_id,))
            self.assertIsNone(db.execute("PRAGMA foreign_key_check").fetchone())
        self._assert_history_refused(settled.run_id)
        self._assert_history_refused(blocked.run_id)

    def test_pending_history_owns_the_tail_through_quarantine_and_recovery(self):
        earlier = self.controller.run(fixture.SPEC)
        self.backend.hooks["stop"] = fixture._fail
        blocked = self.controller.run(fixture.SPEC)
        self.assertIs(blocked.cleanup, CleanupStatus.FAILED)
        initial = self._history(blocked, pending=True)
        with closing(sqlite3.connect(self.journal)) as db, db:
            marker = db.execute(
                "INSERT INTO events (run_id, phase, timestamp_utc) VALUES (?, ?, ?)",
                (earlier.run_id, Phase.RECOVER, blocked.end_utc),
            ).lastrowid
        self._assert_history_refused(None)
        self._assert_history_refused(blocked.run_id)
        # Readback must not disable cleanup. The same foreign row now
        # falls between the first finish and the legitimate recovery.
        del self.backend.hooks["stop"]
        final = self.controller.recover(expected_run_id=blocked.run_id)
        self.assertFalse(final.pending)
        self._assert_history_refused(final.run_id)
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute("DELETE FROM events WHERE sequence = ?", (marker,))
        self.assertEqual(self._history(final)[:len(initial)], initial)

    def test_history_refuses_invalid_earlier_rows_even_with_valid_latest_event_and_diagnostic(self):
        self.backend.hooks["prepare_start"] = fixture._fail
        record = self.controller.run(fixture.SPEC)
        with closing(sqlite3.connect(self.journal)) as db:
            cols = ("sequence", "phase", "timestamp_utc", "error")
            first = db.execute(
                "SELECT sequence, phase, timestamp_utc, error FROM events ORDER BY sequence LIMIT 1"
            ).fetchone()
            update = "UPDATE events SET sequence = ?, phase = ?, timestamp_utc = ?, error = ? WHERE sequence = ?"
            for field, bad in (
                ("phase", "private-marker"), ("timestamp_utc", "private-marker"),
                ("timestamp_utc", "2026-01-01T00:00:00+03:00"),
                ("error", "private-marker"), ("error", b"private-marker"), ("error", "A" * 129),
                ("sequence", 0), ("sequence", -1),
            ):
                with self.subTest(field=field, bad=bad):
                    changed = list(first)
                    changed[cols.index(field)] = bad
                    with db:
                        db.execute(update, (*changed, first[0]))
                    try:
                        self._assert_history_refused(record.run_id)
                    finally:
                        with db:
                            db.execute(update, (*first, changed[0]))

    def test_history_accepts_the_row_limit_and_refuses_truncation(self):
        record = self.controller.run(fixture.SPEC)
        entry = (record.run_id, Phase.PUBLISH, record.end_utc)
        insert = "INSERT INTO events (run_id, phase, timestamp_utc) VALUES (?, ?, ?)"
        remaining = MAX_TERMINAL_LIFECYCLE_ROWS - len(self.controller.events(record.run_id))
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.executemany(insert, [entry] * remaining)
        self.assertEqual(len(self._history(record)), MAX_TERMINAL_LIFECYCLE_ROWS)
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute(insert, entry)
        self._assert_history_refused(record.run_id)
        self._assert_record(self._status(run_id=record.run_id), record, "finished", Phase.PUBLISH)

    def test_legacy_run_without_publication_column_can_be_read_without_migration(self):
        record = self.controller.run(fixture.SPEC)
        with closing(sqlite3.connect(self.journal)) as writer:
            writer.execute("ALTER TABLE runs DROP COLUMN publication_pending")
        self.assertEqual(self._status()["status"], "no-pending-run")
        self._assert_record(self._status(run_id=record.run_id), record, "finished", Phase.PUBLISH)

    def test_invalid_or_unknown_run_and_missing_state_do_not_create_files(self):
        before = self._files()
        missing = self.root / "uninitialized"
        for state, run_id in ((self.root, "../other"), (self.root, "f" * 32), (missing, None)):
            with self.subTest(state=state.name, run_id=run_id):
                code, output, errors = self._command(state, run_id=run_id)
                self.assertEqual((code, output), (1, ""))
                error = json.loads(errors)
                self.assertIs(error["ok"], False)
                self.assertNotIn(str(self.root), error["error"])
        self.assertFalse(missing.exists())
        self.assertFalse(self.lease.exists())
        self.assertEqual(self._files(), before)
        self.assertEqual(self.backend.calls, [])

    def test_wal_header_without_sidecars_is_refused_without_creating_either(self):
        with closing(sqlite3.connect(self.journal)) as writer:
            mode, = writer.execute("PRAGMA journal_mode=WAL").fetchone()
            self.assertEqual(mode, "wal")
        before = self._files()
        self.assertEqual(set(before), {self.journal.name})

        code, output, errors = self._command(self.root)

        self.assertEqual((code, output), (1, ""))
        self.assertIs(json.loads(errors)["ok"], False)
        self.assertEqual(self._files(), before)
        self.assertEqual(self.backend.calls, [])
