# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import libvirt_control, simulator_console, simulator_probe_admission, simulator_probe_control
from chameleon import simulator_probe_definition, smoke_admission, smoke_control
from chameleon.console_capture import ActiveConsolePrefix, CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.qemu_runtime import QemuProcessPolicy
from chameleon.simulator_boot import SimulatorImageReceipt, enroll_simulator_boot
from chameleon.simulator_readiness import encode_simulator_readiness
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.smoke_journal import Mutation, ProcessGeneration, SmokeJournal
from chameleon.virtlogd import VirtlogdPolicy
from chameleon.worlds import load_world
from test_libvirt_control import ACTIVE, CURRENT, INFO, INACTIVE, POLICY, REASON, REVERT, SNAPSHOT, START, STOP, STORAGE, _VIRSH
from test_simulator_probe_admission import (
    BASELINE, BINDING, BOOT, BOOT_POLICY, CONSOLE, CONSOLE_IDENTITY, INFO as PAUSED_INFO, LOGGER, NAME,
    PAUSED, RUN, RUNTIME, SNAPSHOT as SNAPSHOT_XML, UID,
)
from test_simulator_readiness import TCP_TRANSACTION, UDP_TRANSACTION, dns_reply, http_reply


OTHER_RUN = "f" * 32
HOST_BOOT_ID = "11111111-1111-4111-8111-111111111111"
RESUME = (*_VIRSH, "resume", BINDING.domain_uuid)
GENERATION = ProcessGeneration(RUNTIME.active_id, RUNTIME.pid, RUNTIME.start_ticks)
DIRECTORY = LogIdentity(BOOT.directory_filesystem_device, BOOT.directory_inode)
BASELINE_INFO = PAUSED_INFO.replace(b"Id:             7", b"Id:             -").replace(b"paused", b"shut off")
RUNNING_INFO = PAUSED_INFO.replace(b"paused", b"running")


class _Provider:
    def __init__(self, test, journal):
        self.test = test
        self.journal = journal
        self.inactive = BASELINE
        self.reason = b"shut off (shutdown)"
        self.runtime = RUNTIME
        self.reads = []
        self.writes = []
        self.lost_ack = None
        self.ignore_stop = False

    def _mutate(self, mutation, budget, change):
        intent = self.journal.pending()
        self.test.assertIsNotNone(intent)
        self.test.assertEqual((intent.operation, intent.run_id), (mutation, budget.run_id))
        self.writes.append((mutation, budget.run_id))
        change()
        if self.lost_ack is mutation:
            raise TimeoutError("simulated lost acknowledgement after effect")
        return b""

    def run(self, argv, limit, budget):
        budget.check()
        self.test.assertGreater(limit, 0)
        if argv == REVERT:
            self.test.assertEqual(self.inactive, BASELINE)
            self.test.assertTrue(self.reason.startswith(b"shut off ("))
            mutation = self.journal.pending().operation
            self.test.assertIn(mutation, (Mutation.RESTORE, Mutation.RESET))
            return self._mutate(mutation, budget, lambda: setattr(self, "reason", b"shut off (from snapshot)"))
        if argv == START:
            self.test.assertTrue(self.reason.startswith(b"shut off ("))
            identity = self.journal.identity(budget.run_id)
            self.test.assertEqual(identity.definition_sha256, sha256(self.inactive).hexdigest())
            return self._mutate(Mutation.START_PAUSED, budget, lambda: setattr(self, "reason", b"paused (user)"))
        if argv in (RESUME, STOP):
            self.test.assertEqual(self.journal.identity(budget.run_id).process, GENERATION)
            if argv == RESUME:
                self.test.assertEqual(self.reason, b"paused (user)")
                return self._mutate(Mutation.RESUME, budget, lambda: setattr(self, "reason", b"running (unpaused)"))
            self.test.assertFalse(self.reason.startswith(b"shut off ("))
            return self._mutate(Mutation.STOP, budget, self._stop)
        self.reads.append(argv)
        if argv == INFO:
            if self.reason.startswith(b"shut off ("):
                return BASELINE_INFO
            return PAUSED_INFO if self.reason.startswith(b"paused (") else RUNNING_INFO
        if argv == REASON:
            return self.reason + b"\n"
        if argv == ACTIVE:
            self.test.assertFalse(self.reason.startswith(b"shut off ("))
            return PAUSED
        if argv == INACTIVE:
            return self.inactive
        if argv == CURRENT:
            return BINDING.snapshot_name.encode()
        if argv == SNAPSHOT:
            return SNAPSHOT_XML
        self.test.fail(f"Unexpected command for the fake simulator provider: {argv!r}")

    def _stop(self):
        if not self.ignore_stop:
            self.reason = b"shut off (destroyed)"

    def define(self, payload, budget):
        self.test.assertTrue(self.reason.startswith(b"shut off ("))
        if payload == BASELINE:
            return self._mutate(Mutation.DEFINE_BLANK, budget, lambda: setattr(self, "inactive", payload))
        identity = self.journal.identity(budget.run_id)
        self.test.assertEqual((identity.output, identity.directory), (CONSOLE_IDENTITY, DIRECTORY))
        self.test.assertIn(b"chameleon.simulator=probe-v1", payload)
        self.test.assertIn(CONSOLE.encode(), payload)
        return self._mutate(Mutation.DEFINE_SIMULATOR_PROBE, budget, lambda: setattr(self, "inactive", payload))

    def inspect_runtime(self, binding, *, domain_name, active_id, kernel_path, initrd_path, policy):
        self.test.assertEqual((binding, domain_name, active_id), (BINDING, NAME, GENERATION.active_id))
        self.test.assertEqual((kernel_path, initrd_path, policy), (BOOT_POLICY.kernel.path, BOOT_POLICY.initrd.path,
                                                                  self.test.lab.qemu))
        return self.runtime


class SimulatorProbeControlTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.journal_path = Path(scratch.name) / "mutations.sqlite3"
        self.world = load_world(Path(__file__).resolve().parents[1] / "examples" / "ghost-internet.v1.json")
        boot = enroll_simulator_boot(self.world, SimulatorProviderPins("a" * 64, "b" * 64))
        image = SimulatorImageReceipt(
            busybox_sha256="3" * 64, runtime_manifest_sha256="4" * 64, enrollment_sha256=boot.sha256,
            init_sha256="5" * 64, runtime_files=5, runtime_bytes=100,
            archive_sha256=BOOT.initrd.sha256, archive_bytes=BOOT.initrd.file_bytes,
        )
        self.lab = simulator_probe_control.SimulatorProbeLab(
            lab_id="simulator-probe-lab", binding=BINDING, storage=replace(POLICY, lab_binding_sha256=BINDING.sha256),
            baseline_xml=BASELINE, boot=BOOT_POLICY, qemu=QemuProcessPolicy(UID),
            log=VirtlogdPolicy(LOGGER.binary_sha256), simulator_boot=boot, image=image,
        )
        self.journal = SmokeJournal(self.journal_path, deployment_sha256=self.lab.sha256)
        self.provider = _Provider(self, self.journal)
        self.budget = Budget(RUN, monotonic() + 20)
        self.other = Budget(OTHER_RUN, self.budget.deadline)
        self.raw_console = b"simulator startup\n"
        self.capture_result = ConsoleCaptureResult(self.raw_console, CaptureEnd.EOF, len(self.raw_console), CONSOLE_IDENTITY)

        stack = ExitStack()
        self.addCleanup(stack.close)
        self.host_boot = stack.enter_context(
            patch.object(simulator_probe_control, "_read_host_boot_id", return_value=HOST_BOOT_ID),
        )
        storage = replace(STORAGE, lab_binding_sha256=BINDING.sha256)
        stack.enter_context(patch.object(libvirt_control, "inspect_storage", return_value=storage))
        stack.enter_context(patch.object(simulator_probe_definition, "inspect_boot_artifacts", return_value=BOOT))
        self.reserve = stack.enter_context(
            patch.object(simulator_probe_definition, "_reserve_smoke_console", return_value=CONSOLE_IDENTITY),
        )
        stack.enter_context(patch.object(smoke_admission, "inspect_paused_boot_artifacts", return_value=BOOT))
        stack.enter_context(patch.object(smoke_admission, "verify_empty_console"))
        for module in (simulator_probe_admission, simulator_probe_control):
            stack.enter_context(patch.object(module, "inspect_simulator_probe_runtime", side_effect=self.provider.inspect_runtime))
        for module in (smoke_admission, simulator_probe_admission, smoke_control):
            stack.enter_context(patch.object(module, "inspect_virtlogd", return_value=LOGGER))
        self.read_prefix = stack.enter_context(patch.object(simulator_console, "read_active_console_prefix"))
        self.read_prefix.return_value = ActiveConsolePrefix(CONSOLE_IDENTITY, len(self.raw_console), self.raw_console)
        self.capture_console = stack.enter_context(
            patch.object(simulator_probe_control, "_recover_probe_console", return_value=self.capture_result),
        )
        self.control = self.reopen()

    def reopen(self, *, operator_authorized=True, lab=None):
        journal = SmokeJournal(self.journal_path, deployment_sha256=self.lab.sha256)
        return simulator_probe_control.SimulatorProbeLibvirtControl(
            self.lab if lab is None else lab, journal, runner=self.provider.run, define=self.provider.define,
            operator_authorized=operator_authorized,
        )

    def prepare(self):
        self.control.restore(self.budget)
        self.control = self.reopen()
        return self.control.prepare_start(self.budget)

    def arrange_ready_console(self):
        frame = encode_simulator_readiness(
            self.world, dns_udp=dns_reply(UDP_TRANSACTION), dns_tcp=dns_reply(TCP_TRANSACTION), http=http_reply(200),
        )
        raw = self.raw_console + frame
        self.read_prefix.return_value = ActiveConsolePrefix(CONSOLE_IDENTITY, len(raw), raw)
        return ConsoleCaptureResult(raw, CaptureEnd.EOF, len(raw), CONSOLE_IDENTITY)

    def test_managed_lifecycle_uses_acknowledged_same_run_generation_and_restores_blank(self):
        self.assertTrue(self.control.verify_idle(self.budget))
        self.assertEqual(self.provider.writes, [])
        paused = self.prepare()
        self.assertEqual(self.journal.identity(RUN).process, GENERATION)
        self.reserve.assert_called_once_with(BOOT_POLICY, PurePosixPath(CONSOLE), DIRECTORY)
        self.control.resume(self.budget, paused)
        pending = self.control.poll_startup(self.budget)
        self.assertIsNone(pending.console.ready)
        self.assertIsNone(self.journal.simulator_ready(RUN))
        captured = self.arrange_ready_console()
        ready = self.control.poll_startup(self.budget)
        self.assertEqual(self.read_prefix.call_args.kwargs["previous"], pending.console.prefix)
        self.assertEqual(ready.paused, paused)
        self.assertEqual(ready.console.ready.readiness.world_sha256, self.world.sha256)
        persisted = SmokeJournal(self.journal_path, deployment_sha256=self.lab.sha256).simulator_ready(RUN)
        self.assertEqual(persisted.prefix, captured.data)
        with self.assertRaises(ContainmentRejected):
            self.control.poll_startup(self.budget, previous=pending)
        self.assertEqual(self.read_prefix.call_count, 2)

        reopened = self.reopen()
        reopened.stop(self.budget)
        with self.assertRaises(ContainmentRejected):
            reopened.capture(self.budget, expected_log=LOGGER)
        self.capture_console.reset_mock()
        self.capture_console.return_value = captured
        self.assertEqual(reopened.capture(self.budget, expected_log=LOGGER), captured)
        self.capture_console.assert_called_once()
        self.assertEqual(self.capture_console.call_args.args, (BOOT_POLICY, PurePosixPath(CONSOLE)))
        self.assertEqual(self.capture_console.call_args.kwargs["expected_identity"], CONSOLE_IDENTITY)
        self.assertEqual(self.capture_console.call_args.kwargs["directory_identity"], DIRECTORY)
        self.assertEqual(self.capture_console.call_args.kwargs["max_bytes"], simulator_console.MAX_SIMULATOR_STARTUP_BYTES)
        reopened.reset(self.budget)
        self.assertTrue(reopened.verify_idle(self.budget))
        self.assertEqual(self.provider.inactive, BASELINE)
        self.assertEqual(self.provider.writes, [(operation, RUN) for operation in (
            Mutation.RESTORE, Mutation.DEFINE_SIMULATOR_PROBE, Mutation.START_PAUSED, Mutation.RESUME,
            Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET,
        )])
        self.assertIsNone(self.journal.pending())
        self.assertTrue(all(self.journal.acknowledged(RUN, operation) for operation, _ in self.provider.writes))

    def test_qualify_returns_verified_readiness_and_console_after_blank_cleanup(self):
        captured = self.arrange_ready_console()
        self.capture_console.return_value = captured
        result = self.control.qualify(self.budget, cleanup_timeout_seconds=5)
        self.assertEqual(result.startup.console.ready.readiness.world_sha256, self.world.sha256)
        self.assertEqual(result.console, captured)
        self.assertEqual(self.provider.inactive, BASELINE)
        self.assertTrue(self.journal.acknowledged(RUN, Mutation.RESET))
        self.assertTrue(self.control.verify_idle(self.budget))

    def test_qualification_cancellation_during_startup_still_stops_and_restores(self):
        cancellation = Event()

        def cancel_after_resume(*_args, **_kwargs):
            self.assertTrue(self.journal.acknowledged(RUN, Mutation.RESUME))
            cancellation.set()
            return self.read_prefix.return_value

        self.read_prefix.side_effect = cancel_after_resume
        with self.assertRaises(RunCancelled):
            self.control.qualify(replace(self.budget, cancellation=cancellation), cleanup_timeout_seconds=5)
        self.assertIsNone(self.journal.pending())
        self.assertIsNone(self.journal.simulator_ready(RUN))
        self.assertEqual(self.provider.writes[-3:], [(op, RUN) for op in (Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET)])
        self.assertEqual(self.provider.inactive, BASELINE)
        self.capture_console.assert_called_once()
        self.assertTrue(self.control.verify_idle(self.budget))

    def test_requires_operator_authorization_and_a_journal_bound_to_this_image(self):
        for unauthorized in (False, 1):
            with self.subTest(authorization=unauthorized), self.assertRaises(ContainmentRejected):
                self.reopen(operator_authorized=unauthorized)
        changed_manifest = replace(self.lab.image, runtime_manifest_sha256="f" * 64)
        with self.assertRaises(ValueError):
            self.reopen(lab=replace(self.lab, image=changed_manifest))
        self.assertEqual((self.provider.reads, self.provider.writes), ([], []))

    def test_start_checks_same_run_restore_before_preparation_or_provider_reads(self):
        self.control.restore(self.other)
        old_reads = list(self.provider.reads)
        with self.assertRaises(RecoveryRequired):
            self.reopen().prepare_start(self.budget)
        self.assertEqual(self.provider.reads, old_reads)
        self.assertEqual(self.provider.writes, [(Mutation.RESTORE, OTHER_RUN)])
        self.assertIsNone(self.journal.identity(RUN))
        self.reserve.assert_not_called()

        self.journal.bind_host_boot(RUN, HOST_BOOT_ID)
        with self.assertRaises(ContainmentRejected):
            self.reopen().prepare_start(self.budget)
        self.assertEqual(self.provider.reads, old_reads)
        self.reserve.assert_not_called()

    def test_unverified_restore_postcondition_persists_a_fence_against_startup(self):
        storage = replace(STORAGE, lab_binding_sha256=BINDING.sha256)
        changed = replace(storage, qcow2=replace(storage.qcow2, snapshot_id="2"))
        with (
            patch.object(libvirt_control, "inspect_storage", side_effect=(storage, changed)),
            self.assertRaisesRegex(libvirt_control.LibvirtControlError, "changed during restore"),
        ):
            self.control.restore(self.budget)
        pending = self.journal.pending()
        self.assertIsNotNone(pending)
        self.assertEqual((pending.run_id, pending.operation), (RUN, Mutation.RESTORE))
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.RESTORE))
        reads = list(self.provider.reads)
        with self.assertRaises(RecoveryRequired):
            self.reopen().prepare_start(self.budget)
        self.reserve.assert_not_called()
        self.assertEqual(self.provider.reads, reads)
        self.assertEqual(self.provider.writes, [(Mutation.RESTORE, RUN)])

    def test_reset_checks_snapshot_metadata_across_blank_definition_before_reverting(self):
        self.prepare()
        self.control.stop(self.budget)
        storage = replace(STORAGE, lab_binding_sha256=BINDING.sha256)
        changed = replace(storage, qcow2=replace(storage.qcow2, snapshot_id="2"))
        with (
            patch.object(libvirt_control, "inspect_storage", side_effect=(storage, changed)),
            self.assertRaisesRegex(libvirt_control.LibvirtControlError, "changed before restore"),
        ):
            self.control.reset(self.budget)
        self.assertEqual(self.provider.writes[-1], (Mutation.DEFINE_BLANK, RUN))
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.RESET))

    def test_wrong_run_or_missing_resume_ack_refuses_polling_without_console_read(self):
        paused = self.prepare()
        with self.assertRaises(ContainmentRejected):
            self.control.poll_startup(self.budget)
        self.control.resume(self.budget, paused)
        with self.assertRaises(RecoveryRequired):
            self.control.poll_startup(self.other)
        with self.assertRaises(ContainmentRejected):
            self.reopen().poll_startup(self.budget)
        self.read_prefix.assert_not_called()

    def test_rejects_forged_paused_receipt_without_resuming(self):
        paused = self.prepare()
        old_reads = list(self.provider.reads)
        with self.assertRaises(ContainmentRejected):
            self.control.resume(self.budget, replace(paused, world_sha256="f" * 64))
        self.assertEqual(self.provider.reads, old_reads)
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.RESUME))
        self.assertEqual(self.provider.reason, b"paused (user)")

    def test_resume_revalidates_and_invalidates_the_token_after_generation_drift(self):
        paused = self.prepare()
        self.provider.runtime = replace(RUNTIME, start_ticks=RUNTIME.start_ticks + 1)
        with self.assertRaises(ContainmentRejected):
            self.control.resume(self.budget, paused)
        self.provider.runtime = RUNTIME
        with self.assertRaises(ContainmentRejected):
            self.control.resume(self.budget, paused)
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.RESUME))
        self.assertEqual(self.provider.reason, b"paused (user)")

    def test_lost_start_reply_quarantines_after_reopen(self):
        self.control.restore(self.budget)
        self.provider.lost_ack = Mutation.START_PAUSED
        with self.assertRaises(TimeoutError):
            self.control.prepare_start(self.budget)
        self.assertEqual(self.provider.reason, b"paused (user)")
        self.assert_quarantined(Mutation.START_PAUSED)

    def test_lost_resume_reply_quarantines_even_though_guest_is_running(self):
        paused = self.prepare()
        self.provider.lost_ack = Mutation.RESUME
        with self.assertRaises(TimeoutError):
            self.control.resume(self.budget, paused)
        self.assertEqual(self.provider.reason, b"running (unpaused)")
        self.assert_quarantined(Mutation.RESUME)

    def assert_quarantined(self, operation):
        self.assertEqual(self.journal.pending().operation, operation)
        self.assertFalse(self.journal.acknowledged(RUN, operation))
        reads, writes = list(self.provider.reads), list(self.provider.writes)
        reopened = self.reopen()
        for callback in (reopened.verify_idle, reopened.poll_startup, reopened.stop, reopened.capture, reopened.reset):
            with self.subTest(operation=callback.__name__), self.assertRaises(RecoveryRequired):
                callback(self.budget)
        self.assertEqual(self.provider.reads, reads)
        self.assertEqual(self.provider.writes, writes)
        self.read_prefix.assert_not_called()
        self.capture_console.assert_not_called()

    def test_stop_rejects_generation_drift_without_destroying_the_observed_process(self):
        self.prepare()
        self.provider.runtime = replace(RUNTIME, start_ticks=RUNTIME.start_ticks + 1)
        writes = list(self.provider.writes)
        with self.assertRaises(RecoveryRequired):
            self.reopen().stop(self.budget)
        self.assertEqual(self.provider.writes, writes)
        self.assertEqual(self.provider.reason, b"paused (user)")

    def test_host_reboot_cannot_reuse_the_old_run_for_cleanup_or_polling(self):
        paused = self.prepare()
        self.control.resume(self.budget, paused)
        writes = list(self.provider.writes)
        self.host_boot.return_value = "22222222-2222-4222-8222-222222222222"
        with self.assertRaises(RecoveryRequired):
            self.control.poll_startup(self.budget)
        reopened = self.reopen()
        for operation in (reopened.stop, reopened.capture, reopened.reset):
            with self.subTest(operation=operation.__name__), self.assertRaises(RecoveryRequired):
                operation(self.budget)
        self.assertEqual(self.provider.writes, writes)
        self.read_prefix.assert_not_called()
        self.capture_console.assert_not_called()

    def test_stop_acknowledgement_alone_cannot_allow_capture_or_reset(self):
        self.prepare()
        self.provider.ignore_stop = True
        with self.assertRaises(RecoveryRequired):
            self.control.stop(self.budget)
        self.assertTrue(self.journal.acknowledged(RUN, Mutation.STOP))
        self.assertEqual(self.provider.reason, b"paused (user)")
        writes = list(self.provider.writes)
        for operation in (self.control.capture, self.control.reset):
            with self.subTest(operation=operation.__name__), self.assertRaises(RecoveryRequired):
                operation(self.budget)
        self.assertEqual(self.provider.writes, writes)
        self.capture_console.assert_not_called()
