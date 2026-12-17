# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import libvirt_control, smoke_admission, smoke_control
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.controller import Budget, CleanupStatus, ContainmentRejected, Controller, Outcome, RecoveryRequired, RunCancelled
from chameleon.evidence import EvidenceBundle
from chameleon.smoke_backend import SmokeBackend, smoke_run_spec
from chameleon.smoke_definition import PreparedSmokeDefinition, build_smoke_definition, smoke_console_path
from chameleon.smoke_evidence import SmokeEvidenceStore
from chameleon.smoke_journal import Mutation, ProcessGeneration, SmokeJournal
from chameleon.virtualization import PreflightError
from chameleon.worlds import load_world
from test_libvirt_control import (
    ACTIVE, CURRENT, INACTIVE, INFO, POLICY, REASON, REVERT, SNAPSHOT, START, STOP, STORAGE, _VIRSH,
)
from test_probe_profile import OUTPUT, PAUSED
from test_smoke_admission import BINDING, BOOT, BOOT_POLICY, ENROLLED, LOGGER, QEMU, RUN
from test_smoke_evidence import WORLD
from test_virtualization import DOMAIN_INFO, DOMAIN_XML, PAUSED_INFO, SNAPSHOT_XML


OTHER_RUN = "b" * 32
HOST_BOOT = "abcde123-1234-4abc-8123-123456789abc"
OTHER_BOOT = "abcde123-1234-4abc-8123-123456789abd"
OUTPUT_ID = LogIdentity(1, 5)
DIRECTORY_ID = LogIdentity(1, 2)
GENERATION = ProcessGeneration(QEMU.active_id, QEMU.pid, QEMU.start_ticks)
RESUME = (*_VIRSH, "resume", BINDING.domain_uuid)
CAPTURE = ConsoleCaptureResult(b"mock guest console", CaptureEnd.EOF, 18, OUTPUT_ID)


class _ScriptedProvider:
    def __init__(self, case, journal):
        self.case = case
        self.journal = journal
        self.inactive = DOMAIN_XML
        self.reason = b"shut off (shutdown)"
        self.read_calls = []
        self.writes = []
        self.lost_reply = None
        self.qemu = QEMU
        self.generation = GENERATION

    def next_generation(self):
        # Model a new boot that reuses a PID after the previous QEMU process exited.
        self.case.assertTrue(self.reason.startswith(b"shut off ("))
        self.qemu = replace(self.qemu, start_ticks=self.qemu.start_ticks + 100)
        self.generation = replace(self.generation, start_ticks=self.qemu.start_ticks)

    def _mutate(self, operation, budget, change):
        intent = self.journal.pending()
        self.case.assertIsNotNone(intent, "provider operation lacked durable intent")
        self.case.assertEqual((intent.operation, intent.run_id), (operation, budget.run_id))
        self.writes.append((operation, budget.run_id))
        change()
        if self.lost_reply == operation:
            raise TimeoutError("provider effect completed before the reply was lost")
        return b""

    def run(self, argv, limit, budget):
        self.case.assertGreater(limit, 0)
        budget.check()
        if argv == REVERT:
            self.case.assertEqual(self.inactive, DOMAIN_XML)
            self.case.assertTrue(self.reason.startswith(b"shut off ("))
            intent = self.journal.pending()
            self.case.assertIn(intent.operation, {Mutation.RESTORE, Mutation.RESET})
            return self._mutate(intent.operation, budget, lambda: setattr(self, "reason", b"shut off (from snapshot)"))
        if argv == START:
            self.case.assertNotEqual(self.inactive, DOMAIN_XML)
            self.case.assertTrue(self.reason.startswith(b"shut off ("))
            enrollment = self.journal.identity(budget.run_id)
            self.case.assertEqual(enrollment.definition_sha256, sha256(self.inactive).hexdigest())
            return self._mutate(Mutation.START_PAUSED, budget, lambda: setattr(self, "reason", b"paused (user)"))
        if argv == RESUME:
            self.case.assertEqual(self.reason, b"paused (user)")
            self.case.assertEqual(self.journal.identity(budget.run_id).process, self.generation)
            return self._mutate(Mutation.RESUME, budget, lambda: setattr(self, "reason", b"running (unpaused)"))
        if argv == STOP:
            self.case.assertFalse(self.reason.startswith(b"shut off ("))
            self.case.assertEqual(self.journal.identity(budget.run_id).process, self.generation)
            return self._mutate(Mutation.STOP, budget, lambda: setattr(self, "reason", b"shut off (destroyed)"))
        self.read_calls.append(argv)
        if argv == INFO:
            if self.reason.startswith(b"shut off ("):
                return DOMAIN_INFO
            active = PAUSED_INFO.replace(b"Id:             7", f"Id:             {self.qemu.active_id}".encode())
            return active if self.reason.startswith(b"paused (") else active.replace(b"paused", b"running")
        if argv == REASON:
            return self.reason + b"\n"
        if argv == CURRENT:
            return BINDING.snapshot_name.encode("ascii")
        if argv == SNAPSHOT:
            return SNAPSHOT_XML
        if argv == INACTIVE:
            return self.inactive
        if argv == ACTIVE:
            self.case.assertFalse(self.reason.startswith(b"shut off ("))
            output = smoke_console_path(BOOT_POLICY, budget.run_id).encode("ascii")
            return PAUSED.replace(OUTPUT.encode("ascii"), output)
        self.case.fail(f"Unsupported call to mocked provider {argv!r}")

    def define(self, payload, budget):
        self.case.assertTrue(self.reason.startswith(b"shut off ("))
        operation = Mutation.DEFINE_BLANK if payload == DOMAIN_XML else Mutation.DEFINE_SMOKE
        if operation is Mutation.DEFINE_SMOKE:
            enrolled = self.journal.identity(budget.run_id)
            self.case.assertIsNotNone(enrolled)
            self.case.assertEqual((enrolled.output, enrolled.directory), (OUTPUT_ID, DIRECTORY_ID))
        return self._mutate(operation, budget, lambda: setattr(self, "inactive", payload))

    def runtime(self, binding, *, domain_name, active_id, kernel_path, initrd_path, policy):
        self.case.assertEqual((binding, domain_name, active_id), (BINDING, QEMU.domain_name, self.qemu.active_id))
        self.case.assertEqual(
            (kernel_path, initrd_path, policy), (BOOT_POLICY.kernel.path, BOOT_POLICY.initrd.path, ENROLLED.qemu_policy),
        )
        return self.qemu


class SmokeControlTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "journal.sqlite"
        self.lab = smoke_control.SmokeLab(
            "blackout-lab", BINDING, POLICY, DOMAIN_XML, BOOT_POLICY, ENROLLED.qemu_policy, ENROLLED.log_policy,
        )
        self.journal = SmokeJournal(self.path, deployment_sha256=self.lab.sha256)
        self.provider = _ScriptedProvider(self, self.journal)
        self.control = self.reopen()
        self.budget = Budget(RUN, monotonic() + 20)
        self.other = Budget(OTHER_RUN, self.budget.deadline)
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.host_boot = stack.enter_context(patch.object(smoke_control, "read_host_boot_id", return_value=HOST_BOOT))
        stack.enter_context(patch.object(libvirt_control, "inspect_storage", return_value=STORAGE))
        stack.enter_context(patch.object(smoke_control, "prepare_smoke_definition", side_effect=self.prepare_definition))
        stack.enter_context(patch.object(smoke_control, "inspect_virtlogd", return_value=LOGGER))
        stack.enter_context(patch.object(smoke_admission, "inspect_virtlogd", return_value=LOGGER))
        stack.enter_context(patch.object(smoke_admission, "inspect_paused_boot_artifacts", return_value=BOOT))
        stack.enter_context(patch.object(smoke_admission, "verify_empty_console"))
        stack.enter_context(patch.object(smoke_admission, "inspect_qemu_runtime", side_effect=self.provider.runtime))
        self.inspect_stop_runtime = stack.enter_context(
            patch.object(smoke_control, "inspect_qemu_runtime", side_effect=self.provider.runtime),
        )
        self.recover_console = stack.enter_context(
            patch.object(smoke_control, "recover_smoke_console", return_value=CAPTURE),
        )

    def reopen(self):
        journal = SmokeJournal(self.path, deployment_sha256=self.lab.sha256)
        return smoke_control.SmokeLibvirtControl(self.lab, journal, runner=self.provider.run, define=self.provider.define)

    def prepare_definition(self, binding, **fields):
        raw = build_smoke_definition(binding, **fields)
        run_id = fields["run_id"]
        return PreparedSmokeDefinition(
            run_id, smoke_console_path(BOOT_POLICY, run_id), OUTPUT_ID, BOOT, raw, sha256(raw).hexdigest(),
        )

    def prepare_paused(self):
        self.control.restore(self.budget)
        return self.control.prepare_start(self.budget)

    def test_controller_rejects_noncurrent_baseline_before_any_restore(self):
        world = load_world(WORLD)
        root = self.path.parent / "evidence"
        root.mkdir()
        evidence = SmokeEvidenceStore(root)
        run = self.provider.run

        def noncurrent(argv, limit, budget):
            return b"other" if argv == CURRENT else run(argv, limit, budget)

        with patch.object(self.provider, "run", side_effect=noncurrent):
            active = Controller(
                self.path.parent / "controller.sqlite3", self.lab.lab_id, SmokeBackend(self.reopen(), evidence, world),
                lab_binding_sha256=self.lab.sha256, publisher=evidence,
            )
            record = active.run(smoke_run_spec(world))
        self.assertEqual((record.outcome, record.cleanup), (Outcome.REJECTED, CleanupStatus.FAILED))
        self.assertTrue(record.recovery_required)
        with self.assertRaises(RecoveryRequired):
            active.run(smoke_run_spec(world))
        self.assertTrue(active.recover().pending)
        restarted = Controller(
            self.path.parent / "controller.sqlite3", self.lab.lab_id, SmokeBackend(self.reopen(), evidence, world),
            lab_binding_sha256=self.lab.sha256, publisher=evidence,
        )
        resolved = restarted.recover(expected_run_id=record.run_id)
        self.assertEqual((resolved.outcome, resolved.cleanup), (Outcome.REJECTED, CleanupStatus.VERIFIED))
        self.assertFalse(resolved.pending)
        self.assertEqual(self.provider.writes, [])
        self.assertEqual(self.journal.acknowledged_operations(record.run_id), ())
        self.assertIsNone(self.journal.pending())
        self.assertEqual(list(root.iterdir()), [])

    def test_prepare_requires_same_run_restore_persisted_across_controller_reopen(self):
        self.control.restore(self.other)
        self.assertTrue(self.journal.acknowledged(OTHER_RUN, Mutation.RESTORE))
        old_reads = list(self.provider.read_calls)
        with self.assertRaisesRegex(RecoveryRequired, "host boot"):
            self.reopen().prepare_start(self.budget)
        self.assertEqual(self.provider.read_calls, old_reads)
        self.assertEqual(self.provider.writes, [(Mutation.RESTORE, OTHER_RUN)])
        self.assertIsNone(self.journal.identity(RUN))

    def test_restore_rechecks_boot_before_recording_its_first_mutation(self):
        self.host_boot.side_effect = (HOST_BOOT, OTHER_BOOT)
        with self.assertRaisesRegex(RecoveryRequired, "host boot"):
            self.control.restore(self.budget)
        self.journal.require_host_boot(RUN, HOST_BOOT)
        self.assertIsNone(self.journal.pending())
        self.assertEqual(self.journal.acknowledged_operations(RUN), ())
        self.assertEqual(self.provider.writes, [])

    def test_restore_refuses_when_the_host_boot_cannot_be_observed(self):
        self.host_boot.side_effect = OSError("proc mount unavailable")
        with self.assertRaisesRegex(RecoveryRequired, "host boot identity is unavailable"):
            self.control.restore(self.budget)
        with self.assertRaisesRegex(RecoveryRequired, "host boot"):
            self.journal.require_host_boot(RUN, HOST_BOOT)
        self.assertEqual(self.provider.read_calls, [])
        self.assertEqual(self.provider.writes, [])

    def test_cleanup_of_untouched_run_checks_idle_and_current_snapshot_without_mutating(self):
        self.journal.bind_host_boot(OTHER_RUN, OTHER_BOOT)
        self.host_boot.side_effect = AssertionError("untouched recovery should not read a boot identity")
        for budget in (self.budget, self.other):
            with self.subTest(run_id=budget.run_id):
                self.reopen().stop(budget)
                self.reopen().reset(budget)
                self.assertEqual(self.journal.acknowledged_operations(budget.run_id), ())
        self.assertEqual(self.provider.writes, [])
        self.journal.require_host_boot(OTHER_RUN, OTHER_BOOT)
        with self.assertRaisesRegex(RecoveryRequired, "host boot"):
            self.journal.require_host_boot(RUN, HOST_BOOT)

        run = self.provider.run

        def noncurrent_snapshot(argv, limit, budget):
            return b"other-snapshot" if argv == CURRENT else run(argv, limit, budget)

        with patch.object(self.provider, "run", side_effect=noncurrent_snapshot):
            with self.assertRaisesRegex(RecoveryRequired, "verified idle baseline"):
                self.reopen().reset(self.budget)
        self.assertEqual(self.provider.writes, [])

    def test_legacy_provider_activity_cannot_acquire_the_current_boot_on_recovery(self):
        self.journal.acknowledge(self.journal.begin(RUN, Mutation.RESTORE))
        reopened = self.reopen()
        for cleanup in (reopened.stop, reopened.reset):
            with self.assertRaisesRegex(RecoveryRequired, "host boot"):
                cleanup(self.budget)
        with self.assertRaisesRegex(RecoveryRequired, "fresh run"):
            reopened.restore(self.budget)
        with self.assertRaisesRegex(RecoveryRequired, "host boot"):
            self.journal.require_host_boot(RUN, HOST_BOOT)
        self.assertEqual(self.journal.acknowledged_operations(RUN), (Mutation.RESTORE,))
        self.assertEqual(self.provider.read_calls, [])
        self.assertEqual(self.provider.writes, [])

    def test_publication_retry_after_verified_cleanup_does_not_require_original_host_boot(self):
        world = load_world(WORLD)
        spec = smoke_run_spec(world)
        root = self.path.parent / "evidence"
        root.mkdir()
        evidence = SmokeEvidenceStore(root)
        journal = self.path.parent / "controller.sqlite3"
        active = Controller(journal, self.lab.lab_id, SmokeBackend(self.control, evidence, world),
                            lab_binding_sha256=self.lab.sha256, publisher=evidence)
        with (patch.object(self.control, "wait_for_shutdown", side_effect=RunCancelled("test cancellation")),
              patch.object(evidence, "publish_terminal", side_effect=OSError("test publication failure"))):
            pending = active.run(spec)
        self.assertEqual((pending.outcome, pending.cleanup), (Outcome.CANCELLED, CleanupStatus.VERIFIED))
        self.assertTrue(pending.publication_pending)
        self.journal.require_host_boot(pending.run_id, HOST_BOOT)
        old_reads, old_writes = self.provider.read_calls.copy(), self.provider.writes.copy()

        self.host_boot.reset_mock()
        self.host_boot.return_value = OTHER_BOOT
        restarted = Controller(journal, self.lab.lab_id, SmokeBackend(self.reopen(), evidence, world),
                               lab_binding_sha256=self.lab.sha256, publisher=evidence)
        record = restarted.recover(expected_spec=spec)
        self.assertIsNotNone(record)
        self.assertEqual((record.run_id, record.outcome, record.cleanup), (pending.run_id, Outcome.CANCELLED, CleanupStatus.VERIFIED))
        self.assertFalse(record.recovery_required)
        bundle = EvidenceBundle.open(root, pending.run_id)
        bundle.verify()
        self.host_boot.assert_not_called()
        self.assertEqual(self.provider.read_calls, old_reads)
        self.assertEqual(self.provider.writes, old_writes)

    def test_lost_start_reply_leaves_effect_and_blocks_stop_and_reset_after_reopen(self):
        self.control.restore(self.budget)
        self.provider.lost_reply = Mutation.START_PAUSED
        with self.assertRaises(TimeoutError):
            self.control.prepare_start(self.budget)
        self.assertEqual(self.provider.reason, b"paused (user)")
        self.assertEqual(self.journal.pending().operation, Mutation.START_PAUSED)
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.START_PAUSED))
        old_reads, old_writes = list(self.provider.read_calls), list(self.provider.writes)
        reopened = self.reopen()
        for cleanup in (reopened.stop, reopened.reset):
            with self.assertRaisesRegex(RecoveryRequired, "unacknowledged"):
                cleanup(self.budget)
        self.assertEqual(self.provider.read_calls, old_reads)
        self.assertEqual(self.provider.writes, old_writes)

    def test_resume_demands_new_matching_observations_and_consumes_failed_admission(self):
        facts = self.prepare_paused()
        self.provider.qemu = replace(QEMU, start_ticks=QEMU.start_ticks + 1)
        with self.assertRaisesRegex(ContainmentRejected, "admission changed"):
            self.control.resume(self.budget, facts)
        self.provider.qemu = QEMU
        with self.assertRaisesRegex(ContainmentRejected, "fresh same-run"):
            self.control.resume(self.budget, facts)
        self.assertEqual(self.provider.reason, b"paused (user)")
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.RESUME))

    def test_resume_refuses_a_different_run_even_with_a_positive_paused_receipt(self):
        facts = self.prepare_paused()
        old_reads = list(self.provider.read_calls)
        with self.assertRaisesRegex(RecoveryRequired, "host boot"):
            self.control.resume(self.other, facts)
        self.assertEqual(self.provider.read_calls, old_reads)
        self.assertFalse(self.journal.acknowledged(OTHER_RUN, Mutation.RESUME))

    def test_stop_refuses_unowned_run_and_changed_pinned_qemu_generation(self):
        self.prepare_paused()
        old_writes = list(self.provider.writes)
        with self.assertRaisesRegex(RecoveryRequired, "verified idle baseline"):
            self.reopen().stop(self.other)
        self.provider.qemu = replace(QEMU, start_ticks=QEMU.start_ticks + 1)
        with self.assertRaisesRegex(RecoveryRequired, "generation"):
            self.reopen().stop(self.budget)
        self.assertEqual(self.provider.writes, old_writes)
        self.assertEqual(self.provider.reason, b"paused (user)")

    def test_stop_can_verify_the_owned_domain_when_the_initial_status_reads_straddle_shutdown(self):
        facts = self.prepare_paused()
        self.control.resume(self.budget, facts)
        old_writes = list(self.provider.writes)
        run = self.provider.run

        def shutdown_during_status(argv, limit, budget):
            reply = run(argv, limit, budget)
            if argv == REASON:
                self.provider.reason = b"shut off (shutdown)"
            return reply

        with patch.object(self.provider, "run", side_effect=shutdown_during_status):
            self.reopen().stop(self.budget)
        self.assertEqual(self.provider.writes, old_writes)
        self.assertIsNone(self.journal.pending())

    def test_stop_checks_owned_off_definition_after_active_xml_disappears(self):
        facts = self.prepare_paused()
        self.control.resume(self.budget, facts)
        old_writes = list(self.provider.writes)
        run = self.provider.run

        def shutdown_during_dump(argv, limit, budget):
            if argv == ACTIVE:
                self.provider.reason = b"shut off (shutdown)"
                return self.provider.inactive
            return run(argv, limit, budget)

        with patch.object(self.provider, "run", side_effect=shutdown_during_dump):
            reopened = self.reopen()
            reopened.stop(self.budget)
        self.assertEqual(self.provider.writes, old_writes)
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.STOP))
        self.assertIsNone(self.journal.pending())
        reopened = self.reopen()
        reopened.reset(self.budget)
        self.assertTrue(reopened.verify_idle(self.budget))
        self.assertEqual(self.provider.writes[len(old_writes):], [(Mutation.DEFINE_BLANK, RUN), (Mutation.RESET, RUN)])

    def test_stop_checks_owned_off_definition_after_qemu_disappears_during_bracket(self):
        facts = self.prepare_paused()
        self.control.resume(self.budget, facts)
        old_writes = list(self.provider.writes)

        def shutdown_during_runtime(*args, **kwargs):
            if self.inspect_stop_runtime.call_count == 1:
                return self.provider.runtime(*args, **kwargs)
            self.provider.reason = b"shut off (shutdown)"
            raise PreflightError("The test QEMU process exited")

        self.inspect_stop_runtime.side_effect = shutdown_during_runtime
        self.reopen().stop(self.budget)
        self.assertEqual(self.inspect_stop_runtime.call_count, 2)
        self.assertEqual(self.provider.writes, old_writes)
        self.assertEqual(self.journal.identity(RUN).process, GENERATION)

    def test_stop_propagates_missing_qemu_observation_if_domain_is_still_active(self):
        facts = self.prepare_paused()
        self.control.resume(self.budget, facts)
        old_writes = list(self.provider.writes)
        self.inspect_stop_runtime.side_effect = PreflightError("The test QEMU process could not be inspected")
        with self.assertRaisesRegex(PreflightError, "could not be inspected"):
            self.reopen().stop(self.budget)
        self.assertEqual(self.provider.writes, old_writes)
        self.assertEqual(self.provider.reason, b"running (unpaused)")

    def test_stop_refuses_off_domain_if_its_definition_changed_during_runtime_inspection(self):
        facts = self.prepare_paused()
        self.control.resume(self.budget, facts)
        old_writes = list(self.provider.writes)

        def shutdown_with_definition_change(*args, **kwargs):
            self.provider.reason = b"shut off (shutdown)"
            self.provider.inactive += b"\n"
            raise PreflightError("The test QEMU process exited")

        self.inspect_stop_runtime.side_effect = shutdown_with_definition_change
        with self.assertRaisesRegex(ContainmentRejected, "definition changed"):
            self.reopen().stop(self.budget)
        self.assertEqual(self.provider.writes, old_writes)
        self.assertIsNone(self.journal.pending())

    def test_stop_requires_stable_runtime_and_pins_recovered_start_before_destroy(self):
        self.control.restore(self.budget)
        with patch.object(smoke_admission.PausedSmokeAdmission, "check", side_effect=PreflightError("observer failed")):
            with self.assertRaises(ContainmentRejected):
                self.control.prepare_start(self.budget)
        self.assertTrue(self.journal.acknowledged(RUN, Mutation.START_PAUSED))
        self.assertIsNone(self.journal.identity(RUN).process)
        old_writes = list(self.provider.writes)
        self.inspect_stop_runtime.side_effect = (QEMU, replace(QEMU, start_ticks=QEMU.start_ticks + 1))
        with self.assertRaises(RecoveryRequired):
            self.reopen().stop(self.budget)
        self.assertEqual(self.provider.writes, old_writes)
        self.assertIsNone(self.journal.identity(RUN).process)
        self.inspect_stop_runtime.side_effect = self.provider.runtime
        self.reopen().stop(self.budget)
        self.assertEqual(self.journal.identity(RUN).process, GENERATION)
        self.assertEqual(self.provider.writes[-1], (Mutation.STOP, RUN))

    def test_acknowledged_run_can_capture_after_shutdown_and_reset_to_blank(self):
        self.control.restore(self.budget)
        reopened = self.reopen()
        facts = reopened.prepare_start(self.budget)
        self.assertEqual(self.journal.identity(RUN).process, GENERATION)
        reopened.resume(self.budget, facts)
        with self.assertRaisesRegex(ContainmentRejected, "fresh same-run"):
            reopened.resume(self.budget, facts)
        self.provider.reason = b"shut off (shutdown)"
        self.assertTrue(reopened.wait_for_shutdown(self.budget))
        self.assertIsNone(self.reopen().capture(self.budget, expected_log=LOGGER))
        self.recover_console.assert_not_called()
        self.assertEqual(reopened.capture(self.budget), CAPTURE)
        self.recover_console.assert_called_once_with(
            BOOT_POLICY, RUN, expected_identity=OUTPUT_ID, directory_identity=DIRECTORY_ID,
        )
        reopened.stop(self.budget)
        reopened.reset(self.budget)
        self.assertTrue(reopened.verify_idle(self.budget))
        self.assertIsNone(reopened.capture(self.budget))
        self.assertEqual(self.provider.inactive, DOMAIN_XML)
        self.assertEqual(self.provider.writes, [(mutation, RUN) for mutation in (
            Mutation.RESTORE, Mutation.DEFINE_SMOKE, Mutation.START_PAUSED, Mutation.RESUME, Mutation.DEFINE_BLANK, Mutation.RESET,
        )])
        self.assertIsNone(self.journal.pending())
        self.assertTrue(all(self.journal.acknowledged(RUN, mutation) for mutation, _ in self.provider.writes))

    def test_console_requires_the_original_logger_even_during_cancelled_cleanup(self):
        facts = self.prepare_paused()
        cancelled = Event()
        acknowledge = self.control._journal.acknowledge

        def acknowledge_and_cancel(intent):
            acknowledge(intent)
            cancelled.set()

        with patch.object(self.control._journal, "acknowledge", side_effect=acknowledge_and_cancel):
            with self.assertRaises(RunCancelled):
                self.control.resume(Budget(RUN, self.budget.deadline, cancelled), facts)
        self.assertTrue(self.journal.acknowledged(RUN, Mutation.RESUME))
        self.control.stop(self.budget)
        changed = replace(LOGGER, start_ticks=LOGGER.start_ticks + 1)
        with patch.object(smoke_control, "inspect_virtlogd", return_value=changed):
            with self.assertRaisesRegex(ContainmentRejected, "changed before console capture"):
                self.control.capture(self.budget)
        self.recover_console.assert_not_called()
        with patch.object(smoke_control, "inspect_virtlogd", side_effect=(LOGGER, changed)):
            with self.assertRaisesRegex(ContainmentRejected, "changed during console capture"):
                self.control.capture(self.budget)
        self.assertEqual(self.control.capture(self.budget), CAPTURE)

    def test_runtime_callback_requires_acknowledged_resume_and_enrolled_active_id(self):
        facts = self.prepare_paused()
        callback = Mock()
        with self.assertRaisesRegex(ContainmentRejected, "acknowledged same-run resume"):
            self.control.wait_for_shutdown(self.budget, on_running=callback)
        self.control.resume(self.budget, facts)
        self.provider.qemu = replace(QEMU, active_id=QEMU.active_id + 1)
        with self.assertRaisesRegex(ContainmentRejected, "changed identity"):
            self.control.wait_for_shutdown(self.budget, on_running=callback)
        callback.assert_not_called()

        self.provider.qemu = QEMU
        states = iter((b"paused (shutting down)", b"shut off (shutdown)"))

        def advance(_):
            self.provider.reason = next(states)

        with patch.object(smoke_control, "sleep", side_effect=advance):
            self.assertTrue(self.control.wait_for_shutdown(self.budget, on_running=callback))
        callback.assert_called_once_with(GENERATION)


if __name__ == "__main__":
    unittest.main()
