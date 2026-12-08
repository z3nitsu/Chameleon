# SPDX-License-Identifier: GPL-3.0-or-later

import multiprocessing
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from threading import Event, Thread
from unittest.mock import patch

from chameleon.controller import (
    Budget,
    CleanupStatus,
    ContainmentReceipt,
    Controller,
    EvidenceStatus,
    LabBusy,
    Outcome,
    Phase,
    RecoveryRequired,
    RunSpec,
)


LAB_ID = "dedicated-lab"
LAB_BINDING_SHA256 = "e" * 64
SPEC = RunSpec("basic-fixture", "a" * 64, "b" * 64, timeout_seconds=1)


class RecordingBackend:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.hooks = {}
        self.receipt_changes = {}
        self.idle = True
        self.exit_code = 7
        self.evidence = EvidenceStatus.COMPLETE
        self.recovery_evidence = EvidenceStatus.PARTIAL

    def _call(self, name: str, budget: Budget) -> None:
        self.calls.append(name)
        hook = self.hooks.get(name)
        if hook is not None:
            hook(budget)

    def validate(self, spec: RunSpec, budget: Budget) -> None:
        self._call("validate", budget)

    def verify_idle(self, budget: Budget) -> bool:
        self._call("verify_idle", budget)
        return self.idle

    def restore(self, spec: RunSpec, budget: Budget) -> None:
        self._call("restore", budget)

    def apply_world(self, spec: RunSpec, budget: Budget) -> None:
        self._call("apply_world", budget)

    def prepare_collection(self, spec: RunSpec, budget: Budget) -> None:
        self._call("prepare_collection", budget)

    def prepare_start(self, spec: RunSpec, budget: Budget) -> ContainmentReceipt:
        self._call("prepare_start", budget)
        receipt = ContainmentReceipt(
            budget.run_id, LAB_ID, LAB_BINDING_SHA256, spec.fixture_sha256, spec.world_sha256, True
        )
        return replace(receipt, **self.receipt_changes)

    def observe(self, spec: RunSpec, receipt: ContainmentReceipt, budget: Budget) -> int:
        self._call("observe", budget)
        return self.exit_code

    def stop(self, spec: RunSpec, budget: Budget) -> None:
        self._call("stop", budget)

    def finalize(self, spec: RunSpec, budget: Budget, *, interrupted: bool) -> EvidenceStatus:
        if interrupted:
            self._call("finalize_interrupted", budget)
            return self.recovery_evidence
        self._call("finalize", budget)
        return self.evidence

    def reset(self, spec: RunSpec, budget: Budget) -> None:
        self._call("reset", budget)


def _fail(_: Budget) -> None:
    raise RuntimeError("test backend failure")


def _crash_in_collection(journal_path: Path) -> None:
    backend = RecordingBackend()
    backend.hooks["prepare_collection"] = lambda _: os._exit(23)
    Controller(journal_path, LAB_ID, backend, lab_binding_sha256=LAB_BINDING_SHA256).run(SPEC)


class ControllerTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.journal_path = Path(temp.name, "experiment.sqlite3")
        self.backend = RecordingBackend()
        self.controller = Controller(self.journal_path, LAB_ID, self.backend, lab_binding_sha256=LAB_BINDING_SHA256)

    def test_completed_run_retains_nonzero_exit_and_durable_ordered_events(self) -> None:
        record = self.controller.run(SPEC)
        self.assertEqual(record.outcome, Outcome.COMPLETED)
        self.assertEqual(record.lab_binding_sha256, LAB_BINDING_SHA256)
        self.assertEqual(record.exit_code, 7)
        self.assertEqual(record.evidence, EvidenceStatus.COMPLETE)
        self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
        self.assertEqual(
            self.backend.calls,
            [
                "validate", "verify_idle", "restore", "apply_world", "prepare_collection", "prepare_start",
                "observe", "stop", "finalize", "reset", "verify_idle",
            ],
        )
        reader = Controller(self.journal_path, LAB_ID, RecordingBackend(), lab_binding_sha256=LAB_BINDING_SHA256)
        self.assertEqual(reader.get(record.run_id), record)
        events = reader.events(record.run_id)
        self.assertEqual([event.phase for event in events][0], Phase.VALIDATE)
        self.assertEqual(events[-1].phase, Phase.FINISH)
        self.assertTrue(all(event.error is None for event in events))
        self.assertFalse(record.pending)
        self.assertIsNone(reader.recover())

    def test_validation_failure_leaves_a_rejected_run(self) -> None:
        self.backend.hooks["validate"] = _fail
        record = self.controller.run(SPEC)
        self.assertEqual(record.outcome, Outcome.REJECTED)
        self.assertEqual(record.cleanup, CleanupStatus.NOT_REQUIRED)
        self.assertEqual(record.evidence, EvidenceStatus.UNAVAILABLE)
        self.assertEqual(self.backend.calls, ["validate"])
        self.assertEqual(self.controller.events(record.run_id)[1].error, "RuntimeError")

    def test_no_execution_without_matching_positive_containment_receipt(self) -> None:
        cases = {
            "verified": False,
            "run_id": "past-run",
            "lab_id": "other-lab",
            "lab_binding_sha256": "f" * 64,
            "fixture_sha256": "c" * 64,
            "world_sha256": "d" * 64,
        }
        for field, value in cases.items():
            with self.subTest(field=field):
                self.backend.calls.clear()
                self.backend.receipt_changes = {field: value}
                record = self.controller.run(SPEC)
                self.assertEqual(record.outcome, Outcome.REJECTED)
                self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
                self.assertIsNone(record.exit_code)
                self.assertNotIn("observe", self.backend.calls)
                self.assertIn("reset", self.backend.calls)
        with patch.object(self.backend, "prepare_start", return_value=None):
            self.assertEqual(self.controller.run(SPEC).outcome, Outcome.REJECTED)

    def test_unverified_idle_quarantines_without_mutating_on_recovery(self) -> None:
        self.backend.idle = False
        record = self.controller.run(SPEC)
        self.assertEqual(record.outcome, Outcome.REJECTED)
        self.assertTrue(record.recovery_required)
        self.assertEqual(self.backend.calls, ["validate", "verify_idle"])
        with self.assertRaises(RecoveryRequired):
            self.controller.run(SPEC)
        self.backend.calls.clear()
        still_blocked = self.controller.recover()
        self.assertEqual(still_blocked.cleanup, CleanupStatus.FAILED)
        self.assertEqual(self.backend.calls, ["verify_idle"])
        self.backend.idle = True
        recovered = self.controller.recover()
        self.assertFalse(recovered.pending)
        self.assertEqual(recovered.outcome, Outcome.REJECTED)
        self.assertEqual(self.backend.calls, ["verify_idle", "verify_idle"])

    def test_mutation_failure_stops_and_resets_before_a_following_run(self) -> None:
        for phase in ("restore", "apply_world", "prepare_collection", "prepare_start"):
            with self.subTest(phase=phase):
                self.backend.hooks = {phase: _fail}
                self.backend.calls.clear()
                record = self.controller.run(SPEC)
                self.assertEqual(record.outcome, Outcome.FAILED)
                self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
                self.assertNotIn("observe", self.backend.calls)
                self.assertEqual(self.backend.calls[-2:], ["reset", "verify_idle"])

    def test_cancellation_does_not_cancel_cleanup(self) -> None:
        cancelled = Event()
        self.backend.hooks["observe"] = lambda _: cancelled.set()

        def check_cleanup(budget: Budget) -> None:
            self.assertIsNone(budget.cancellation)
            budget.check()

        self.backend.hooks["stop"] = check_cleanup
        record = self.controller.run(SPEC, cancellation=cancelled)
        self.assertEqual(record.outcome, Outcome.CANCELLED)
        self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
        self.assertEqual(record.evidence, EvidenceStatus.PARTIAL)
        self.assertIsNone(record.exit_code)

    def test_late_observation_times_out_and_still_resets(self) -> None:
        clock = [100.0]
        self.backend.hooks["observe"] = lambda budget: clock.__setitem__(0, budget.deadline)
        with patch("chameleon.controller.monotonic", side_effect=lambda: clock[0]):
            record = self.controller.run(SPEC)
        self.assertEqual(record.outcome, Outcome.TIMED_OUT)
        self.assertIsNone(record.exit_code)
        self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
        self.assertEqual(record.evidence, EvidenceStatus.PARTIAL)

    def test_incomplete_evidence_prevents_success_without_inventing_retained_data(self) -> None:
        self.backend.evidence = EvidenceStatus.PARTIAL
        partial = self.controller.run(SPEC)
        self.assertEqual(partial.outcome, Outcome.FAILED)
        self.assertEqual(partial.evidence, EvidenceStatus.PARTIAL)
        self.backend.hooks["finalize"] = _fail
        failed = self.controller.run(SPEC)
        self.assertEqual(failed.outcome, Outcome.FAILED)
        self.assertEqual(failed.evidence, EvidenceStatus.UNAVAILABLE)
        self.assertEqual(failed.cleanup, CleanupStatus.VERIFIED)

    def test_reset_failure_quarantines_and_recovery_preserves_complete_collection(self) -> None:
        self.backend.hooks["reset"] = _fail
        record = self.controller.run(SPEC)
        self.assertEqual(record.outcome, Outcome.FAILED)
        self.assertEqual(record.cleanup, CleanupStatus.FAILED)
        self.assertTrue(record.recovery_required)
        self.assertEqual(record.evidence, EvidenceStatus.COMPLETE)
        with self.assertRaises(RecoveryRequired):
            self.controller.run(SPEC)
        recovered_backend = RecordingBackend()
        recovery = Controller(self.journal_path, LAB_ID, recovered_backend, lab_binding_sha256=LAB_BINDING_SHA256)
        repaired = recovery.recover()
        self.assertEqual(repaired.run_id, record.run_id)
        self.assertEqual(repaired.end_utc, record.end_utc)
        self.assertEqual(repaired.outcome, Outcome.FAILED)
        self.assertEqual(repaired.evidence, EvidenceStatus.COMPLETE)
        self.assertEqual(repaired.cleanup, CleanupStatus.VERIFIED)
        self.assertFalse(repaired.recovery_required)
        self.assertEqual(recovered_backend.calls, ["stop", "reset", "verify_idle"])

    def test_stop_failure_skips_finalization_and_recovery_can_confirm_partial_evidence(self) -> None:
        self.backend.hooks["stop"] = _fail
        failed = self.controller.run(SPEC)
        self.assertEqual(failed.evidence, EvidenceStatus.UNAVAILABLE)
        self.assertTrue(failed.recovery_required)
        self.assertNotIn("finalize", self.backend.calls)
        self.assertNotIn("reset", self.backend.calls)
        self.assertEqual(self.backend.calls[-1], "stop")
        self.backend.hooks.clear()
        self.backend.calls.clear()
        repaired = self.controller.recover()
        self.assertEqual(repaired.evidence, EvidenceStatus.PARTIAL)
        self.assertEqual(repaired.cleanup, CleanupStatus.VERIFIED)
        self.assertEqual(self.backend.calls, ["stop", "finalize_interrupted", "reset", "verify_idle"])

    def test_late_stop_quarantines_without_resetting_the_lab(self) -> None:
        clock = [100.0]
        self.backend.hooks["stop"] = lambda budget: clock.__setitem__(0, budget.deadline)
        with patch("chameleon.controller.monotonic", side_effect=lambda: clock[0]):
            failed = self.controller.run(SPEC)
        self.assertEqual(failed.cleanup, CleanupStatus.FAILED)
        self.assertTrue(failed.recovery_required)
        self.assertEqual(self.backend.calls[-1], "stop")
        self.assertIn("TimeoutError", [event.error for event in self.controller.events(failed.run_id)])

    def test_recovery_does_not_publish_a_new_complete_collection(self) -> None:
        self.backend.hooks["stop"] = _fail
        self.controller.run(SPEC)
        self.backend.hooks.clear()
        self.backend.recovery_evidence = EvidenceStatus.COMPLETE
        repaired = self.controller.recover()
        self.assertEqual(repaired.evidence, EvidenceStatus.UNAVAILABLE)
        self.assertIn("ValueError", [event.error for event in self.controller.events(repaired.run_id)])

    def test_process_death_leaves_a_pending_run_and_releases_the_writer_lock(self) -> None:
        process = multiprocessing.get_context("spawn").Process(target=_crash_in_collection, args=(self.journal_path,))
        process.start()
        self.addCleanup(process.close)
        process.join(15)
        if process.is_alive():
            process.terminate()
            process.join(5)
            self.fail("test subprocess did not exit")
        self.assertEqual(process.exitcode, 23)
        with self.assertRaises(RecoveryRequired):
            self.controller.run(SPEC)
        repaired = self.controller.recover()
        self.assertEqual(repaired.outcome, Outcome.INTERRUPTED)
        self.assertEqual(repaired.evidence, EvidenceStatus.PARTIAL)
        self.assertFalse(repaired.pending)
        self.assertEqual(self.backend.calls, ["stop", "finalize_interrupted", "reset", "verify_idle"])
        events = self.controller.events(repaired.run_id)
        self.assertTrue(any(event.phase is Phase.PREPARE_COLLECTION for event in events))
        self.assertTrue(any(event.phase is Phase.RECOVER for event in events))
        self.assertFalse(any(event.phase is Phase.EXECUTE for event in events))

    def test_second_controller_cannot_start_or_reconcile_while_lease_is_live(self) -> None:
        entered = Event()
        release = Event()
        outcomes = []

        def hold_restore(_: Budget) -> None:
            entered.set()
            release.wait(5)

        self.backend.hooks["restore"] = hold_restore
        other = Controller(self.journal_path, LAB_ID, RecordingBackend(), lab_binding_sha256=LAB_BINDING_SHA256)
        runner = Thread(target=lambda: outcomes.append(self.controller.run(SPEC).outcome))
        runner.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaises(LabBusy):
                other.run(SPEC)
            with self.assertRaises(LabBusy):
                other.recover()
        finally:
            release.set()
            runner.join(5)
        self.assertEqual(outcomes, [Outcome.COMPLETED])

    def test_a_journal_cannot_be_rebound_to_another_lab(self) -> None:
        with self.assertRaisesRegex(ValueError, "different lab"):
            Controller(self.journal_path, "different-lab", self.backend, lab_binding_sha256=LAB_BINDING_SHA256)

    def test_a_pending_journal_cannot_be_recovered_with_a_different_binding(self) -> None:
        self.backend.hooks["reset"] = _fail
        failed = self.controller.run(SPEC)
        other_backend = RecordingBackend()
        with self.assertRaisesRegex(ValueError, "different deployment identity"):
            Controller(self.journal_path, LAB_ID, other_backend, lab_binding_sha256="f" * 64)
        self.assertEqual(other_backend.calls, [])
        self.assertTrue(self.controller.get(failed.run_id).recovery_required)

    def test_invalid_deployment_digest_is_rejected_without_creating_a_journal(self) -> None:
        path = self.journal_path.with_name("invalid.sqlite3")
        for digest in ("", "F" * 64, "g" * 64, "f" * 63):
            with self.subTest(digest=digest):
                with self.assertRaisesRegex(ValueError, "SHA-256 digest"):
                    Controller(path, LAB_ID, self.backend, lab_binding_sha256=digest)
        self.assertFalse(path.exists())
