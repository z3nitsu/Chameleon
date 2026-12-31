# SPDX-License-Identifier: GPL-3.0-or-later

import errno
import json
import multiprocessing
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import asdict, replace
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
    RunRecord,
    RunSpec,
)


LAB_ID = "dedicated-lab"
LAB_BINDING_SHA256 = "e" * 64
# Ordinary lifecycle tests include real journal writes in the execution budget.
SPEC = RunSpec("basic-fixture", "a" * 64, "b" * 64)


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


class RecordingPublisher:
    def __init__(self) -> None:
        self.records: list[RunRecord] = []
        self.hook = None

    def publish_terminal(self, record: RunRecord, budget: Budget) -> EvidenceStatus | None:
        self.records.append(record)
        budget.check()
        if self.hook is not None:
            return self.hook(record, budget)
        return None


class MarkerPublisher:
    """Persist one synthetic publication independently of the controller journal."""

    def __init__(self, path: Path, *, exit_after_write: bool = False) -> None:
        self.path = path
        self.exit_after_write = exit_after_write
        self.calls: list[RunRecord] = []

    def publish_terminal(self, record: RunRecord, budget: Budget) -> None:
        self.calls.append(record)
        payload = json.dumps(asdict(record), sort_keys=True).encode("utf-8")
        try:
            with self.path.open("xb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
        except FileExistsError:
            if self.path.read_bytes() != payload:
                raise ValueError("retried record differs from the durable marker")
        if self.exit_after_write:
            os._exit(29)


def _crash_in_collection(journal_path: Path, publication_enabled: bool = False) -> None:
    backend = RecordingBackend()
    backend.hooks["prepare_collection"] = lambda _: os._exit(23)
    publisher = RecordingPublisher() if publication_enabled else None
    Controller(journal_path, LAB_ID, backend, lab_binding_sha256=LAB_BINDING_SHA256, publisher=publisher).run(SPEC)


def _crash_after_publication(journal_path: Path, marker_path: Path) -> None:
    publisher = MarkerPublisher(marker_path, exit_after_write=True)
    Controller(
        journal_path, LAB_ID, RecordingBackend(), lab_binding_sha256=LAB_BINDING_SHA256, publisher=publisher
    ).run(SPEC)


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

    def test_synthetic_comparison_cannot_reserve_a_run_or_reach_the_provider(self):
        with self.assertRaisesRegex(ValueError, "reserved for offline examples"):
            self.controller.run(replace(SPEC, fixture_id="synthetic-comparison-demo"))
        self.assertEqual(self.backend.calls, [])
        self.assertIsNone(self.controller.recover())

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

    def test_capacity_failure_recording_cancellation_preserves_the_outcome(self) -> None:
        cancelled = Event()
        self.backend.hooks["observe"] = lambda _: cancelled.set()
        record_event = self.controller._record_event

        def fail_cancellation_event(run_id, phase, error=None):
            if phase is Phase.EXECUTE and error == "RunCancelled":
                raise OSError(errno.ENOSPC, "journal has no room for the cancellation event")
            record_event(run_id, phase, error)

        with patch.object(self.controller, "_record_event", side_effect=fail_cancellation_event):
            record = self.controller.run(SPEC, cancellation=cancelled)
        self.assertIs(record.outcome, Outcome.CANCELLED)
        self.assertIs(record.cleanup, CleanupStatus.VERIFIED)
        self.assertEqual(self.backend.calls[-2:], ["reset", "verify_idle"])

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

    def test_recovery_checks_exact_pending_run_id_before_any_effect(self) -> None:
        self.backend.hooks["reset"] = _fail
        pending = self.controller.run(SPEC)
        self.assertTrue(pending.pending)
        events = self.controller.events(pending.run_id)
        self.backend.hooks.clear()
        self.backend.calls.clear()
        wrong_run_id = ("b" if pending.run_id.startswith("a") else "a") + pending.run_id[1:]

        with self.assertRaisesRegex(RecoveryRequired, "expected pending run ID"):
            self.controller.recover(expected_spec=SPEC, expected_run_id=wrong_run_id)
        self.assertEqual(self.backend.calls, [])
        self.assertEqual(self.controller.events(pending.run_id), events)
        self.assertEqual(self.controller.get(pending.run_id), pending)

        recovered = self.controller.recover(expected_spec=SPEC, expected_run_id=pending.run_id)
        self.assertEqual(recovered.run_id, pending.run_id)
        self.assertFalse(recovered.pending)
        self.assertIsNone(self.controller.recover(expected_spec=SPEC, expected_run_id=pending.run_id))

    def test_invalid_deployment_digest_is_rejected_without_creating_a_journal(self) -> None:
        path = self.journal_path.with_name("invalid.sqlite3")
        for digest in ("", "F" * 64, "g" * 64, "f" * 63):
            with self.subTest(digest=digest):
                with self.assertRaisesRegex(ValueError, "SHA-256 digest"):
                    Controller(path, LAB_ID, self.backend, lab_binding_sha256=digest)
        self.assertFalse(path.exists())


class PublicationTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.journal = Path(temp.name, "publication.sqlite3")
        self.backend = RecordingBackend()
        self.publisher = RecordingPublisher()
        self.controller = self.make_controller(self.backend, self.publisher)

    def make_controller(self, backend: RecordingBackend, publisher=None) -> Controller:
        return Controller(self.journal, LAB_ID, backend, lab_binding_sha256=LAB_BINDING_SHA256, publisher=publisher)

    def run_crashing_child(self, target, args, status) -> None:
        process = multiprocessing.get_context("spawn").Process(target=target, args=args)
        process.start()
        self.addCleanup(process.close)
        process.join(15)
        if process.is_alive():
            process.terminate()
            process.join(5)
            self.fail("test subprocess did not exit")
        self.assertEqual(process.exitcode, status)

    def test_publication_observes_the_persisted_terminal_record_and_verified_cleanup(self) -> None:
        def inspect(record: RunRecord, budget: Budget) -> None:
            self.assertEqual(self.controller.get(record.run_id), record)
            self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
            self.assertEqual(record.evidence, EvidenceStatus.COMPLETE)
            self.assertEqual(record.outcome, Outcome.COMPLETED)
            self.assertEqual(record.exit_code, 7)
            self.assertIsNotNone(record.end_utc)
            self.assertTrue(record.publication_pending and record.pending)
            self.assertEqual(self.backend.calls[-2:], ["reset", "verify_idle"])
            self.assertEqual(budget.run_id, record.run_id)
            self.assertIsNone(budget.cancellation)

        self.publisher.hook = inspect
        finished = self.controller.run(SPEC)
        self.assertEqual(finished, replace(self.publisher.records[0], publication_pending=False, pending=False))
        self.assertEqual(finished, self.controller.get(finished.run_id))
        self.assertEqual([event.phase for event in self.controller.events(finished.run_id)][-2:], [
            Phase.FINISH, Phase.PUBLISH,
        ])

    def test_publication_error_retains_outcome_and_recovery_does_not_repeat_cleanup(self) -> None:
        self.publisher.hook = lambda record, budget: _fail(budget)
        blocked = self.controller.run(SPEC)
        self.assertEqual(blocked.outcome, Outcome.COMPLETED)
        self.assertEqual(blocked.cleanup, CleanupStatus.VERIFIED)
        self.assertTrue(blocked.publication_pending and blocked.recovery_required)
        with self.assertRaises(RecoveryRequired):
            self.controller.run(SPEC)
        events = self.controller.events(blocked.run_id)
        self.assertEqual((events[-1].phase, events[-1].error), (Phase.PUBLISH, "RuntimeError"))

        unrelated_backend = RecordingBackend()
        without_publisher = self.make_controller(unrelated_backend)
        self.assertEqual(without_publisher.recover(), blocked)
        self.assertEqual(unrelated_backend.calls, [])
        self.assertEqual(without_publisher.events(blocked.run_id)[-1].error, "PublisherUnavailable")

        publisher = RecordingPublisher()
        retried = self.make_controller(unrelated_backend, publisher).recover()
        self.assertEqual(publisher.records, [blocked])
        self.assertEqual(unrelated_backend.calls, [])
        self.assertEqual(retried, replace(blocked, publication_pending=False, pending=False))
        self.assertIsNone(self.controller.recover())

    def test_pinned_publication_rechecks_the_terminal_record_before_recovery(self) -> None:
        def full(record, budget):
            raise OSError(errno.ENOSPC, "test volume full")

        self.publisher.hook = full
        pending = self.controller.run(SPEC)
        self.assertEqual(pending.storage_capacity_failure, Phase.PUBLISH)
        events = self.controller.events(pending.run_id)
        self.backend.calls.clear()
        self.publisher.hook = None
        for stale in (
            replace(pending, run_id="0" * 32), replace(pending, end_utc=pending.start_utc + "1"),
            replace(pending, storage_capacity_failure=None), replace(pending, evidence=EvidenceStatus.PARTIAL),
        ):
            with self.subTest(stale=stale), self.assertRaises(RecoveryRequired):
                self.controller.recover(expected_publication=stale)
        self.assertEqual(self.controller.events(pending.run_id), events)
        self.assertEqual(len(self.publisher.records), 1)
        finished = self.controller.recover(expected_publication=pending)
        self.assertEqual(finished, replace(pending, pending=False, publication_pending=False, storage_capacity_failure=None))
        self.assertEqual(self.backend.calls, [])
        self.assertIsNone(self.controller.recover(expected_publication=pending))

    def test_pinned_publication_cannot_enter_cleanup_on_a_changed_run(self) -> None:
        self.backend.hooks["stop"] = _fail
        pending = self.controller.run(SPEC)
        before = self.controller.events(pending.run_id)
        self.backend.calls.clear()
        with self.assertRaises(ValueError):
            self.controller.recover(expected_publication=pending)
        with self.assertRaises(RecoveryRequired):
            self.controller.recover(expected_publication=replace(pending, cleanup=CleanupStatus.VERIFIED))
        self.assertEqual(self.controller.events(pending.run_id), before)
        self.assertEqual(self.backend.calls, [])
        self.assertEqual(self.publisher.records, [])

    def test_publication_inputs_are_rechecked_under_the_lease_before_any_retry_marker(self) -> None:
        self.publisher.hook = lambda record, budget: _fail(budget)
        original = self.controller.run(SPEC)
        prior_events = self.controller.events(original.run_id)
        peer = self.make_controller(RecordingBackend(), RecordingPublisher())
        self.publisher.hook = None

        def check_inputs():
            with self.assertRaises(LabBusy):
                peer.recover()
            raise ValueError("changed staged inputs")

        with self.assertRaisesRegex(ValueError, "requires a pinned"):
            self.controller.recover(verify_publication=check_inputs)
        with self.assertRaisesRegex(ValueError, "changed staged inputs"):
            self.controller.recover(expected_publication=original, verify_publication=check_inputs)
        self.assertEqual(self.controller.events(original.run_id), prior_events)
        self.assertEqual(self.controller.get(original.run_id), original)
        self.assertEqual(len(self.publisher.records), 1)
        self.assertFalse(peer.recover(expected_publication=original).pending)

    def test_cleanup_failure_defers_publication_and_preserves_unsuccessful_outcome(self) -> None:
        self.backend.hooks["stop"] = _fail
        blocked = self.controller.run(SPEC)
        self.assertEqual(blocked.exit_code, self.backend.exit_code)
        self.assertEqual(blocked.outcome, Outcome.FAILED)
        self.assertEqual(blocked.cleanup, CleanupStatus.FAILED)
        self.assertTrue(blocked.publication_pending)
        self.assertEqual(self.publisher.records, [])
        self.backend.hooks.clear()
        self.backend.calls.clear()
        finished = self.controller.recover()
        self.assertEqual(finished.outcome, Outcome.FAILED)
        self.assertEqual(finished.evidence, EvidenceStatus.PARTIAL)
        self.assertEqual(finished.cleanup, CleanupStatus.VERIFIED)
        self.assertEqual(self.publisher.records, [replace(finished, publication_pending=True, pending=True)])
        self.assertEqual(self.backend.calls, ["stop", "finalize_interrupted", "reset", "verify_idle"])

    def test_execution_deadline_during_journaling_survives_cleanup_failure_and_publication(self) -> None:
        spec = replace(SPEC, timeout_seconds=1)
        record = self.controller._record_event
        self.backend.hooks["stop"] = _fail
        with patch("chameleon.controller.monotonic", return_value=100.0) as clock:
            def record_with_delay(run_id, phase, error=None):
                record(run_id, phase, error)
                if phase is Phase.EXECUTE and error is None:
                    clock.return_value += spec.timeout_seconds

            with patch.object(self.controller, "_record_event", side_effect=record_with_delay):
                blocked = self.controller.run(spec)
        self.assertEqual(blocked.outcome, Outcome.TIMED_OUT)
        self.assertIsNone(blocked.exit_code)
        self.assertNotIn("observe", self.backend.calls)
        self.assertEqual(blocked.cleanup, CleanupStatus.FAILED)
        self.assertTrue(blocked.publication_pending)
        self.assertEqual(self.publisher.records, [])
        self.backend.hooks.clear()
        finished = self.controller.recover(expected_spec=spec, expected_run_id=blocked.run_id)
        self.assertEqual(finished.outcome, Outcome.TIMED_OUT)
        self.assertEqual(finished.cleanup, CleanupStatus.VERIFIED)
        self.assertFalse(finished.pending)
        self.assertEqual(self.publisher.records, [replace(finished, publication_pending=True, pending=True)])

    def test_cancelled_collection_attempt_with_no_data_can_be_published(self) -> None:
        cancelled = Event()
        self.backend.hooks["prepare_collection"] = lambda _: cancelled.set()
        self.backend.recovery_evidence = EvidenceStatus.UNAVAILABLE
        finished = self.controller.run(SPEC, cancellation=cancelled)
        self.assertEqual(finished.outcome, Outcome.CANCELLED)
        self.assertEqual(finished.evidence, EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(finished.exit_code)
        self.assertFalse(finished.publication_pending)
        self.assertEqual(self.publisher.records, [replace(finished, publication_pending=True, pending=True)])
        self.assertNotIn("observe", self.backend.calls)

    def test_timeout_after_publication_reconciles_staged_partial_evidence_on_retry(self) -> None:
        expired = None
        original_check = Budget.check

        def check(budget):
            if budget is expired:
                raise TimeoutError("test deadline passed after the publisher committed")
            original_check(budget)

        def report_partial(record, budget):
            nonlocal expired
            self.assertIs(record.evidence, EvidenceStatus.UNAVAILABLE)
            if len(self.publisher.records) == 1:
                expired = budget
            return EvidenceStatus.PARTIAL

        self.backend.hooks["finalize"] = _fail
        self.publisher.hook = report_partial
        with patch.object(Budget, "check", check):
            pending = self.controller.run(SPEC)
            self.assertTrue(pending.publication_pending)
            self.assertIs(pending.evidence, EvidenceStatus.UNAVAILABLE)
            self.assertEqual(self.controller.events(pending.run_id)[-1].error, "TimeoutError")

            self.backend.calls.clear()
            finished = self.controller.recover()

        self.assertEqual(self.publisher.records, [pending, pending])
        self.assertEqual(finished, replace(
            pending, evidence=EvidenceStatus.PARTIAL, pending=False, publication_pending=False,
        ))
        self.assertEqual(self.controller.get(pending.run_id), finished)
        self.assertEqual(self.backend.calls, [])

    def test_publisher_cannot_upgrade_complete_or_replace_existing_evidence_status(self) -> None:
        for initial, reported in (
            (EvidenceStatus.UNAVAILABLE, EvidenceStatus.COMPLETE),
            (EvidenceStatus.UNAVAILABLE, "partial"),
            (EvidenceStatus.COMPLETE, EvidenceStatus.PARTIAL),
        ):
            with self.subTest(initial=initial, reported=reported):
                self.backend.evidence = initial
                self.publisher.hook = lambda record, budget: reported
                run = self.controller.run(SPEC)
                self.assertIs(run.evidence, initial)
                self.assertTrue(run.publication_pending)
                self.assertEqual(self.controller.events(run.run_id)[-1].error, "ValueError")
                self.publisher.hook = None
                self.assertFalse(self.controller.recover().pending)

    def test_pre_collection_failure_requires_no_publication(self) -> None:
        self.backend.hooks["restore"] = _fail
        finished = self.controller.run(SPEC)
        self.assertEqual(finished.outcome, Outcome.FAILED)
        self.assertFalse(finished.publication_pending)
        self.assertEqual(self.publisher.records, [])

    def test_restart_without_publisher_preserves_collection_intent_after_process_death(self) -> None:
        self.run_crashing_child(_crash_in_collection, (self.journal, True), 23)
        without_publisher = self.make_controller(self.backend)
        interrupted = without_publisher.recover()
        self.assertEqual(interrupted.outcome, Outcome.INTERRUPTED)
        self.assertEqual(interrupted.evidence, EvidenceStatus.PARTIAL)
        self.assertEqual(interrupted.cleanup, CleanupStatus.VERIFIED)
        self.assertTrue(interrupted.publication_pending)
        self.assertEqual(self.backend.calls, ["stop", "finalize_interrupted", "reset", "verify_idle"])
        self.backend.calls.clear()
        finished = self.controller.recover()
        self.assertEqual(self.publisher.records, [interrupted])
        self.assertFalse(finished.publication_pending)
        self.assertEqual(self.backend.calls, [])

    def test_crash_after_external_publication_retries_the_same_persisted_record(self) -> None:
        marker = self.journal.with_suffix(".published")
        self.run_crashing_child(_crash_after_publication, (self.journal, marker), 29)
        committed = marker.read_bytes()
        run_id = json.loads(committed)["run_id"]
        blocked = self.controller.get(run_id)
        self.assertEqual(blocked.outcome, Outcome.COMPLETED)
        self.assertTrue(blocked.publication_pending and blocked.pending)
        publisher = MarkerPublisher(marker)
        finished = self.make_controller(self.backend, publisher).recover()
        self.assertEqual(publisher.calls, [blocked])
        self.assertEqual(finished, replace(blocked, publication_pending=False, pending=False))
        self.assertEqual(marker.read_bytes(), committed)
        self.assertEqual(self.backend.calls, [])
        self.assertFalse(self.controller.run(SPEC).pending)
        self.assertEqual(self.controller.get(run_id), finished)

    def test_existing_journal_migration_preserves_prior_run_and_does_not_publish_it(self) -> None:
        previous = self.make_controller(self.backend).run(SPEC)
        with closing(sqlite3.connect(self.journal)) as database, database:
            database.execute("ALTER TABLE runs DROP COLUMN publication_pending")
        next_controller = self.make_controller(self.backend, self.publisher)
        self.assertEqual(next_controller.get(previous.run_id), previous)
        self.assertIsNone(next_controller.recover())
        self.assertEqual(self.publisher.records, [])
        after = next_controller.run(SPEC)
        self.assertEqual(len(self.publisher.records), 1)
        self.assertEqual(self.publisher.records[0].run_id, after.run_id)
        self.assertEqual(next_controller.get(previous.run_id), previous)
