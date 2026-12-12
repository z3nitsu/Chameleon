# SPDX-License-Identifier: GPL-3.0-or-later

import multiprocessing
import os
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import Mock, patch

from chameleon.controller import (
    Budget, CleanupStatus, ContainmentRejected, Controller, EvidenceStatus, LabBusy, Outcome, Phase, RecoveryRequired,
)
from chameleon.controller_status import inspect_controller_status
from chameleon.paused_report import MAX_PAUSED_REPORT_BYTES, PausedReportError, decode_paused_report, encode_paused_report
from test_controller import LAB_BINDING_SHA256, LAB_ID, SPEC, RecordingBackend, RecordingPublisher, _fail


def _die_in_paused_observer(path: Path) -> None:
    controller = Controller(
        path, LAB_ID, RecordingBackend(), lab_binding_sha256=LAB_BINDING_SHA256,
        paused_observer=lambda _spec, _budget: os._exit(25),
    )
    controller.qualify_paused(SPEC)


class PausedControllerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.root / "controller.sqlite3"
        self.backend = RecordingBackend()
        self.publisher = RecordingPublisher()
        self.observer = Mock(return_value={"scope": "qualification", "roles": ["analysis", "simulator"]})

    def controller(self, *, paused=True, cleanup_observer=None):
        return Controller(
            self.path, LAB_ID, self.backend, lab_binding_sha256=LAB_BINDING_SHA256, publisher=self.publisher,
            paused_observer=self.observer if paused else None, paused_cleanup_observer=cleanup_observer,
        )

    def stored_reports(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT run_id, report_json, report_sha256 FROM paused_reports").fetchall()

    def test_records_paused_phase_before_callback_and_retains_report_after_verified_cleanup(self):
        controller = self.controller()
        peer = self.controller()
        def reset(_budget):
            self.assertEqual(self.stored_reports(), [])
            self.observer.return_value["roles"].clear()

        self.backend.hooks["reset"] = reset

        def observe(spec, budget):
            self.assertEqual(spec, SPEC)
            self.assertIs(type(budget), Budget)
            pending = controller.get(budget.run_id)
            self.assertTrue(pending.pending)
            self.assertIsNone(pending.outcome)
            self.assertEqual(controller.events(budget.run_id)[-1].phase, Phase.VERIFY_PAUSED)
            with self.assertRaises(LabBusy):
                peer.qualify_paused(SPEC)
            return self.observer.return_value

        self.observer.side_effect = observe
        record, facts = controller.qualify_paused(SPEC)
        self.assertEqual(facts, {"scope": "qualification", "roles": ["analysis", "simulator"]})
        self.observer.assert_called_once()
        self.assertEqual(record.outcome, Outcome.COMPLETED)
        self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
        self.assertEqual(record.evidence, EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(record.exit_code)
        self.assertFalse(record.pending)
        self.assertFalse(record.publication_pending)
        self.assertEqual(self.backend.calls, ["validate", "verify_idle", "restore", "apply_world", "stop", "reset", "verify_idle"])
        self.assertEqual([event.phase for event in controller.events(record.run_id)], [
            Phase.VALIDATE, Phase.VERIFY_IDLE, Phase.RESTORE, Phase.APPLY_WORLD, Phase.VERIFY_PAUSED,
            Phase.STOP, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH,
        ])
        self.assertEqual(self.publisher.records, [])
        self.assertEqual(inspect_controller_status(self.root, run_id=record.run_id).record, record)
        persisted_run, payload, digest = self.stored_reports()[0]
        self.assertEqual(persisted_run, record.run_id)
        self.assertEqual(payload, b'{"roles":["analysis","simulator"],"scope":"qualification"}')
        self.assertEqual(digest, sha256(payload).hexdigest())
        self.assertEqual(decode_paused_report(payload, digest), facts)
        self.assertIsNone(peer.recover(expected_spec=SPEC))

    def test_cleanup_observer_requires_both_callbacks_before_creating_state(self):
        with self.assertRaisesRegex(ValueError, "cleanup observer"):
            self.controller(paused=False, cleanup_observer=Mock())
        with self.assertRaisesRegex(ValueError, "cleanup observer"):
            self.controller(cleanup_observer=True)
        self.assertFalse(self.path.exists())

    def test_adds_cleanup_to_the_frozen_observation_under_the_original_lease(self):
        peer = self.controller()
        cleanup = {"tap_channels": {"count": 0}}
        cancellation = Event()

        def observe(spec, budget):
            self.assertEqual(spec, SPEC)
            self.assertIs(type(budget), Budget)
            self.assertIs(budget.cancellation, cancellation)
            self.assertEqual(budget.run_id, self.observer.call_args.args[1].run_id)
            self.assertEqual(self.backend.calls[-3:], ["stop", "reset", "verify_idle"])
            self.assertTrue(peer.get(budget.run_id).pending)
            self.assertEqual(self.stored_reports(), [])
            with self.assertRaises(LabBusy):
                peer.qualify_paused(SPEC)
            return cleanup

        self.backend.hooks["reset"] = lambda _budget: self.observer.return_value["roles"].clear()
        observer = Mock(side_effect=observe)
        controller = self.controller(cleanup_observer=observer)
        record, facts = controller.qualify_paused(SPEC, cancellation=cancellation)
        observer.assert_called_once()
        cleanup["tap_channels"]["count"] = 1
        self.assertEqual(facts, {
            "scope": "qualification", "roles": ["analysis", "simulator"], "cleanup": {"tap_channels": {"count": 0}},
        })
        self.assertEqual((record.outcome, record.cleanup), (Outcome.COMPLETED, CleanupStatus.VERIFIED))
        self.assertEqual(self.stored_reports(), [(record.run_id, *encode_paused_report(facts))])
        self.assertEqual([event.phase for event in controller.events(record.run_id)][-4:], [
            Phase.STOP, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH,
        ])

    def test_cleanup_reporting_refuses_overwrite_invalid_and_oversize_combined_reports(self):
        observer = Mock()
        controller = self.controller(cleanup_observer=observer)
        self.observer.return_value["cleanup"] = None
        record, facts = controller.qualify_paused(SPEC)
        self.assertEqual((record.outcome, record.cleanup, facts), (Outcome.FAILED, CleanupStatus.VERIFIED, None))
        observer.assert_not_called()
        del self.observer.return_value["cleanup"]
        at_limit = {"a": "x" * (MAX_PAUSED_REPORT_BYTES - len(b'{"a":""}'))}
        self.assertEqual(len(encode_paused_report(at_limit)[0]), MAX_PAUSED_REPORT_BYTES)
        for value in (None, [], {"a": object()}, at_limit):
            with self.subTest(value_type=type(value)):
                observer.return_value = value
                record, facts = controller.qualify_paused(SPEC)
                self.assertEqual((record.outcome, record.cleanup, facts), (Outcome.FAILED, CleanupStatus.VERIFIED, None))
                self.assertFalse(record.pending)
                failure, = [event for event in controller.events(record.run_id) if event.error is not None]
                self.assertEqual((failure.phase, failure.error), (Phase.VERIFY_IDLE, "PausedReportError"))
                with closing(sqlite3.connect(self.path)) as db:
                    rows = controller._terminal_lifecycle_rows(db, record.run_id, lambda: None)
                self.assertEqual((rows[-1].phase, rows[-1].error), (Phase.FINISH, None))
        self.assertEqual(self.stored_reports(), [])
        self.assertEqual(self.publisher.records, [])

    def test_cleanup_reporting_honors_cancellation_deadline_and_callback_errors_after_verified_reset(self):
        observer = Mock()
        controller = self.controller(cleanup_observer=observer)
        cancellation = Event()

        def cancel(_spec, _budget):
            cancellation.set()
            return {}

        with patch("chameleon.controller.monotonic", return_value=100) as clock:
            def expire(_spec, budget):
                clock.return_value = budget.deadline
                return {}

            for effect, expected in (
                (cancel, Outcome.CANCELLED), (expire, Outcome.TIMED_OUT),
                (ContainmentRejected("wrong interface"), Outcome.REJECTED), (RuntimeError("failed"), Outcome.FAILED),
            ):
                with self.subTest(outcome=expected):
                    cancellation.clear()
                    observer.side_effect = effect
                    record, facts = controller.qualify_paused(SPEC, cancellation=cancellation)
                    self.assertEqual((record.outcome, record.cleanup, facts), (expected, CleanupStatus.VERIFIED, None))
                    self.assertFalse(record.pending)
                    self.assertEqual(inspect_controller_status(self.root, run_id=record.run_id).record, record)
        self.assertEqual(observer.call_count, 4)
        self.assertEqual(self.stored_reports(), [])

    def test_cancellation_during_mandatory_cleanup_skips_optional_reporting(self):
        observer = Mock()
        controller = self.controller(cleanup_observer=observer)
        cancellation = Event()
        self.backend.hooks["stop"] = lambda _budget: cancellation.set()
        record, facts = controller.qualify_paused(SPEC, cancellation=cancellation)
        self.assertEqual((record.outcome, record.cleanup, facts), (Outcome.CANCELLED, CleanupStatus.VERIFIED, None))
        self.assertEqual(self.backend.calls[-3:], ["stop", "reset", "verify_idle"])
        observer.assert_not_called()
        self.assertEqual(self.stored_reports(), [])

    def test_cleanup_observer_never_runs_after_failed_observation_failed_idle_check_or_recovery(self):
        observer = Mock()
        controller = self.controller(cleanup_observer=observer)
        self.observer.side_effect = RuntimeError("no admission")
        record, _ = controller.qualify_paused(SPEC)
        self.assertEqual((record.outcome, record.cleanup), (Outcome.FAILED, CleanupStatus.VERIFIED))
        self.observer.side_effect = None
        self.backend.hooks["reset"] = lambda _budget: setattr(self.backend, "idle", False)
        record, _ = controller.qualify_paused(SPEC)
        self.assertEqual((record.outcome, record.cleanup), (Outcome.FAILED, CleanupStatus.FAILED))
        self.backend.hooks.clear()
        self.backend.idle = True
        recovered = controller.recover(expected_spec=SPEC, expected_run_id=record.run_id)
        self.assertEqual(recovered.cleanup, CleanupStatus.VERIFIED)
        observer.assert_not_called()
        self.assertEqual(self.stored_reports(), [])

    def test_modes_reject_wrong_entry_before_reservation(self):
        with self.assertRaisesRegex(ValueError, "configured observer"):
            self.controller(paused=False).qualify_paused(SPEC)
        with self.assertRaisesRegex(ValueError, "cannot execute"):
            self.controller().run(SPEC)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM runs").fetchone(), (0,))
        self.assertEqual(self.backend.calls, [])
        self.observer.assert_not_called()

    def test_failed_observations_are_cleaned_without_returning_a_report(self):
        controller = self.controller()
        for error, outcome in (
            (ContainmentRejected("wrong TAP"), Outcome.REJECTED),
            (TimeoutError("expired paused proof"), Outcome.TIMED_OUT),
            (RuntimeError("observer failed"), Outcome.FAILED),
        ):
            with self.subTest(error=error):
                self.backend.calls.clear()
                self.observer.side_effect = error
                record, facts = controller.qualify_paused(SPEC)
                self.assertEqual((record.outcome, record.cleanup), (outcome, CleanupStatus.VERIFIED))
                self.assertIsNone(facts)
                self.assertEqual(self.backend.calls[-3:], ["stop", "reset", "verify_idle"])
                phase, = [event for event in controller.events(record.run_id) if event.error is not None]
                self.assertEqual((phase.phase, phase.error), (Phase.VERIFY_PAUSED, type(error).__name__))
        self.observer.side_effect = None
        self.observer.return_value = {1: "invalid report key"}
        record, facts = controller.qualify_paused(SPEC)
        self.assertEqual((record.outcome, record.cleanup, facts), (Outcome.FAILED, CleanupStatus.VERIFIED, None))
        phase, = [event for event in controller.events(record.run_id) if event.error is not None]
        self.assertEqual((phase.phase, phase.error), (Phase.VERIFY_PAUSED, "PausedReportError"))
        self.assertEqual(self.publisher.records, [])
        self.assertEqual(self.stored_reports(), [])

    def test_cancellation_discards_partial_observations_and_keeps_fresh_cleanup_budgets(self):
        cancellation = Event()
        cleanup_budgets = []

        def observe(_spec, budget):
            self.assertIs(budget.cancellation, cancellation)
            cancellation.set()
            return self.observer.return_value

        self.backend.hooks = {phase: cleanup_budgets.append for phase in ("stop", "reset", "verify_idle")}
        self.observer.side_effect = observe
        record, facts = self.controller().qualify_paused(SPEC, cancellation=cancellation)
        self.assertEqual((record.outcome, record.cleanup, facts), (Outcome.CANCELLED, CleanupStatus.VERIFIED, None))
        self.assertEqual(self.stored_reports(), [])
        self.assertIs(cleanup_budgets[0].cancellation, cancellation)
        self.assertEqual(len(cleanup_budgets[1:]), 3)
        for budget in cleanup_budgets[1:]:
            self.assertIsNone(budget.cancellation)
            self.assertEqual(budget.run_id, record.run_id)

    def test_cleanup_failure_quarantines_and_recovery_never_repeats_observation(self):
        controller = self.controller()
        self.backend.hooks["stop"] = _fail
        record, facts = controller.qualify_paused(SPEC)
        self.assertEqual((record.outcome, record.cleanup, facts), (Outcome.FAILED, CleanupStatus.FAILED, None))
        self.assertTrue(record.recovery_required)
        self.assertEqual(self.stored_reports(), [])
        self.assertNotIn("reset", self.backend.calls)
        with self.assertRaises(RecoveryRequired):
            controller.qualify_paused(SPEC)
        ordinary_controller = self.controller(paused=False)
        with self.assertRaisesRegex(RecoveryRequired, "original run specification"):
            ordinary_controller.recover(expected_spec=replace(SPEC, world_sha256="c" * 64))
        self.backend.calls.clear()
        self.backend.hooks.clear()
        recovered = ordinary_controller.recover(expected_spec=SPEC, expected_run_id=record.run_id)
        self.assertEqual((recovered.run_id, recovered.outcome, recovered.cleanup), (record.run_id, Outcome.FAILED, CleanupStatus.VERIFIED))
        self.assertFalse(recovered.pending)
        self.assertEqual(self.backend.calls, ["stop", "reset", "verify_idle"])
        self.observer.assert_called_once()
        self.assertEqual(self.publisher.records, [])
        self.assertEqual(self.stored_reports(), [])

    def test_report_write_failure_rolls_back_success_and_leaves_the_original_run_for_recovery(self):
        controller = self.controller()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "CREATE TRIGGER denied_paused_report BEFORE INSERT ON paused_reports "
                "BEGIN SELECT RAISE(ABORT, 'injected report write failure'); END"
            )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "injected report write failure"):
            controller.qualify_paused(SPEC)
        self.assertEqual(self.backend.calls[-3:], ["stop", "reset", "verify_idle"])
        self.assertEqual(self.stored_reports(), [])
        run_id = self.observer.call_args.args[1].run_id
        record = self.controller(paused=False).get(run_id)
        self.assertTrue(record.pending)
        self.assertIsNone(record.outcome)
        self.assertIsNone(record.end_utc)
        self.assertNotIn(Phase.FINISH, [event.phase for event in controller.events(run_id)])

        self.backend.calls.clear()
        recovered = self.controller(paused=False).recover(expected_spec=SPEC, expected_run_id=run_id)
        self.assertEqual((recovered.outcome, recovered.cleanup, recovered.pending), (Outcome.INTERRUPTED, CleanupStatus.VERIFIED, False))
        self.assertEqual(self.backend.calls, ["stop", "reset", "verify_idle"])
        self.assertEqual(self.stored_reports(), [])
        self.observer.assert_called_once()

    def test_restart_after_observer_process_exit_does_not_collect_or_resume(self):
        child = multiprocessing.get_context("spawn").Process(target=_die_in_paused_observer, args=(self.path,))
        child.start()
        try:
            child.join(15)
            self.assertEqual(child.exitcode, 25)
        finally:
            if child.is_alive():
                child.terminate()
                child.join(5)
            child.close()

        status = inspect_controller_status(self.root)
        self.assertTrue(status.record.pending)
        self.assertEqual(status.latest_event.phase, Phase.VERIFY_PAUSED)
        self.assertIsNone(status.record.outcome)
        ordinary_controller = self.controller(paused=False)
        record = ordinary_controller.recover(expected_spec=SPEC, expected_run_id=status.record.run_id)
        self.assertEqual((record.outcome, record.cleanup), (Outcome.INTERRUPTED, CleanupStatus.VERIFIED))
        self.assertIsNone(record.exit_code)
        self.assertEqual(record.evidence, EvidenceStatus.UNAVAILABLE)
        self.assertFalse(record.pending or record.publication_pending)
        self.assertEqual(self.backend.calls, ["stop", "reset", "verify_idle"])
        self.assertEqual(self.publisher.records, [])
        self.assertEqual(self.stored_reports(), [])


class PausedReportTests(unittest.TestCase):
    def test_exact_utf8_and_maximum_size(self):
        report = {"scope": "observación", "values": [True, None, -7, 0.125]}
        expected = '{"scope":"observación","values":[true,null,-7,0.125]}'.encode("utf-8")
        payload, digest = encode_paused_report(report)
        self.assertEqual((payload, digest), (expected, sha256(expected).hexdigest()))
        self.assertEqual(decode_paused_report(payload, digest), report)
        at_limit = {"a": "x" * (MAX_PAUSED_REPORT_BYTES - len(b'{"a":""}'))}
        payload, digest = encode_paused_report(at_limit)
        self.assertEqual(len(payload), MAX_PAUSED_REPORT_BYTES)
        self.assertEqual(decode_paused_report(payload, digest), at_limit)
        with self.assertRaises(PausedReportError):
            encode_paused_report({"a": at_limit["a"] + "x"})

    def test_refuses_noncanonical_corrupt_or_unbounded_reports(self):
        for raw in (b'{"a":{"x":1,"x":2}}', b'{"b":1,"a":2}', b'{}\n', b'{"a":1e999}', b'{"a":"\\ud800"}', b'\xff', b'[]'):
            with self.subTest(raw=raw), self.assertRaises(PausedReportError):
                decode_paused_report(raw, sha256(raw).hexdigest())
        with self.assertRaises(PausedReportError):
            decode_paused_report(b"{}", "0" * 64)
        for value in ({"nested": {1: "value"}}, {"n": float("nan")}, {"n": float("inf")}, {"payload": b"bytes"}):
            with self.subTest(value=value), self.assertRaises(PausedReportError):
                encode_paused_report(value)
        cycle = {}
        cycle["cycle"] = cycle
        with self.assertRaises(PausedReportError):
            encode_paused_report(cycle)

    def test_refuses_deeply_nested_bytes_within_size_bound(self):
        for depth in (64, 2048):
            raw = b'{"a":' + b"[" * depth + b"0" + b"]" * depth + b"}"
            self.assertLess(len(raw), MAX_PAUSED_REPORT_BYTES)
            with self.subTest(depth=depth), self.assertRaises(PausedReportError):
                decode_paused_report(raw, sha256(raw).hexdigest())


if __name__ == "__main__":
    unittest.main()
