# SPDX-License-Identifier: GPL-3.0-or-later

import multiprocessing
import os
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import Mock

from chameleon.controller import (
    Budget, CleanupStatus, ContainmentRejected, Controller, EvidenceStatus, LabBusy, Outcome, Phase, RecoveryRequired,
)
from chameleon.controller_status import inspect_controller_status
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

    def controller(self, *, paused=True):
        return Controller(
            self.path, LAB_ID, self.backend, lab_binding_sha256=LAB_BINDING_SHA256, publisher=self.publisher,
            paused_observer=self.observer if paused else None,
        )

    def test_records_paused_phase_before_callback_and_retains_report_after_verified_cleanup(self):
        controller = self.controller()
        peer = self.controller()
        self.backend.hooks["reset"] = lambda _: self.assertEqual(len(self.publisher.records), 0)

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
        self.assertEqual(facts, self.observer.return_value)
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
        self.assertIsNone(peer.recover(expected_spec=SPEC))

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
        self.assertEqual(self.publisher.records, [])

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


if __name__ == "__main__":
    unittest.main()
