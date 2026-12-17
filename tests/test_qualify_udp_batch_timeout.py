# SPDX-License-Identifier: GPL-3.0-or-later
"""Drive a native UDP resume deadline through the real runner and journal."""

from contextlib import closing, contextmanager, nullcontext, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_udp_peer_batch
from chameleon.controller import Budget, RecoveryRequired, RunCancelled
from chameleon.evidence_manifest import canonical_json
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_batch_journal import BatchGeneration, BatchOperation, BatchPhase, QemuBatchJournal
from chameleon.qemu_control_binding import QemuGuestControl
from chameleon.qemu_managed_batch import _ManagedResumeControl
from chameleon.qemu_monitor import open_qmp_monitor
from chameleon.qemu_native_launcher import NativeQemuEthernetBatch
from chameleon.qemu_udp_probe_batch_config import _batch_configuration
from tools import qualify_udp_batch_recovery as recovery, qualify_udp_batch_timeout as qualification
from tools.qualify_udp_batch_recovery import _Job
from tools.verify_udp_batch_recovery import _read_cut as read_saved_cut
from tools.udp_batch_recovery_journal import decode_resume_cut, observe_resume_cut, verify_retired_resume_cut
from test_qemu_batch_journal import _GUARD, BOOT, DEPLOYMENT, RUN
import test_qemu_monitor as qmp_fixture
from test_qemu_udp_probe_batch_config import _TOPOLOGY, batch_document


class UdpBatchTimeoutQualificationTests(unittest.TestCase):
    script = qmp_fixture.QmpMonitorTests.script

    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = root / "batch.sqlite3"
        topology, enrollment = batch_document()
        enrollment["state"]["deployment_sha256"] = DEPLOYMENT
        enrollment["namespace"]["boot_id"] = BOOT
        self.config = _batch_configuration(enrollment, {Path(_TOPOLOGY): validate_network_environment(topology)})
        info = root.stat()
        self.job = _Job(root / "lab.json", root, self.config, RUN, (info.st_dev, info.st_ino), 1, 10)
        self.journal = QemuBatchJournal(self.path, deployment_sha256=DEPLOYMENT, members=self.config.state.members)
        self.pins = {"namespace": self.config.namespace, "enrollment_sha256": self.job.enrollment_sha256}
        self.lease = SimpleNamespace(journal=self.journal, recheck=Mock())
        self.namespace = PinnedNetworkNamespace(24, 25, self.config.namespace)
        self.enterContext(patch.object(self.namespace, "recheck"))
        self.loopback_inventory = self.enterContext(patch("chameleon.qemu_native_launcher.require_loopback_only"))
        self.provider = Mock()
        self.provider.read_boot_id.return_value = BOOT
        self.provider.stop_verified.return_value = True
        self.batch = NativeQemuEthernetBatch(
            self.lease, self.provider, tuple(pair.environment for pair in self.config.pairs), self.namespace, {},
            policy=self.config.policy, prepare_inputs=Mock(), recovery_only=False,
        )
        self.first_port = self.config.pairs[0].receiver.guest.port
        self.clock_seconds = 100.0
        self.cancellation = Event()
        for module in (qualification, qemu_udp_peer_batch):
            self.enterContext(patch.object(module, "monotonic", self.clock))
        for qualified in ("chameleon.controller.monotonic", "chameleon.qemu_monitor.monotonic"):
            self.enterContext(patch(qualified, self.clock))
        self.sleep = self.enterContext(patch.object(qualification, "sleep", side_effect=self.advance_clock))

    def clock(self):
        return self.clock_seconds

    def advance_clock(self, seconds):
        self.assertGreater(seconds, 0)
        self.clock_seconds += seconds

    def record_paused_roster(self):
        owners = self.journal.reserve(RUN, BOOT, native_guard_required=True, native_namespace=self.config.namespace)
        generations = {}
        for index, owner in enumerate(owners, 1):
            intent = self.journal.begin(owner, BatchOperation.START_PAUSED)
            guard = replace(_GUARD, pid=3000 + index, start_ticks=100 + index, pidfd_inode=500 + index)
            generation = BatchGeneration(guard.pid, guard.start_ticks, f"{index:064x}")
            self.journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=self.config.namespace)
            self.journal.record_native_guard(intent, identity=guard, argv_sha256=generation.argv_sha256)
            self.journal.acknowledge(intent, generation=generation)
            generations[owner.member] = owner, generation
        return generations[self.job.first_receiver]

    def observe_cut(self):
        return observe_resume_cut(
            self.journal, run_id=RUN, first_receiver=self.job.first_receiver, acknowledged=True, **self.pins,
        )

    @contextmanager
    def reserve_packet(self, output, *, owner_uid, run_id):
        self.assertEqual((output, owner_uid, run_id), (self.job.output, self.config.policy.uid, RUN))
        self.assertIsNone(self.journal.active_run_id())
        directory = output / run_id
        directory.mkdir()
        original = self.portable_output_identity(directory, owner_uid)

        def recheck():
            self.assertEqual(self.portable_output_identity(directory, owner_uid), original)

        yield SimpleNamespace(_recheck=recheck)

    def begin_scripted_run(self, batch, namespace, *, budget, startup, **_options):
        self.assertIs(batch, self.batch)
        self.assertIs(namespace, self.namespace)
        self.assertEqual(budget, Budget(RUN, 101.0, self.cancellation))
        self.assertEqual(startup.order[0], self.first_port)
        owner, generation = self.record_paused_roster()

        def scenario(peer):
            peer.negotiate()
            peer.status("paused")
            peer.reply(peer.command("cont"))
            peer.expect_closed()

        with self.script(scenario) as channel, open_qmp_monitor(
            channel, expected_version=qmp_fixture.VERSION, budget=budget, operator_authorized=True,
        ) as monitor:
            control = QemuGuestControl(
                self.journal, owner, generation, Mock(), channel, self.namespace, Mock(), Mock(), monitor,
            )
            with patch.object(control, "_require_current_monitor"):
                self.provider.resume.side_effect = control.resume
                managed = _ManagedResumeControl(
                    self.journal, self.provider, {self.first_port: (owner, generation)}, native_namespace=self.namespace.identity,
                )
                self.assertIs(managed.resume_journaled(self.first_port, Mock(), budget), True)
                self.cut = self.observe_cut()
                startup.after_resume(self.first_port, budget)
        self.fail("The deadline hook returned to the remaining resume sequence")

    @contextmanager
    def scripted_native_run(self):
        with (
            patch.object(qualification, "_require_original"),
            patch.object(qualification, "_cancellation_signals", return_value=nullcontext(self.cancellation)),
            patch.object(qualification, "pin_network_namespace", return_value=nullcontext(self.namespace)),
            patch.object(qualification, "open_udp_probe_packet_output", side_effect=self.reserve_packet),
            patch.object(recovery, "_output_identity", self.portable_output_identity),
            patch.object(NativeQemuEthernetBatch, "serve", self.begin_scripted_run),
            patch.object(qemu_udp_peer_batch, "open_native_qemu_ethernet_batch", return_value=nullcontext(self.batch)),
            patch.object(qemu_udp_peer_batch, "open_native_udp_probe_console", side_effect=lambda *_a, **_k: nullcontext(Mock())),
            patch.object(self.batch, "require_clean_exits") as clean_exits,
        ):
            yield
            clean_exits.assert_not_called()

    def command(self):
        with redirect_stdout(StringIO()) as stdout:
            code = qualification.main([
                "--lab", str(self.job.lab), "--output", str(self.job.output), "--authorize-timeout",
                "--timeout", str(self.job.timeout), "--cleanup-timeout", str(self.job.cleanup_timeout),
            ])
        return code, json.loads(stdout.getvalue())

    @staticmethod
    def portable_output_identity(path, _uid):
        info = path.stat()
        return info.st_dev, info.st_ino

    def test_foreign_resume_namespace_blocks_the_provider_and_leaves_no_pending_intent(self):
        owner, generation = self.record_paused_roster()
        foreign = replace(self.config.namespace, inode=self.config.namespace.inode + 1)
        control = _ManagedResumeControl(
            self.journal, self.provider, {self.first_port: (owner, generation)}, native_namespace=foreign,
        )
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
            control.resume_journaled(self.first_port, Mock(), Budget(RUN, 110))
        self.provider.resume.assert_not_called()
        self.assertTrue(all(state.pending is None for state in self.journal.states(RUN)))

    def test_normal_runner_expires_after_the_first_ack_and_retires_under_a_fresh_budget(self):
        def reopen(state, *, operator_authorized):
            self.assertEqual(state, self.config.state)
            self.assertIs(operator_authorized, True)
            journal = QemuBatchJournal(self.path, deployment_sha256=DEPLOYMENT,
                                       members=self.config.state.members, existing_only=True)
            return nullcontext(SimpleNamespace(journal=journal))

        with (
            self.scripted_native_run(),
            patch.object(qualification, "_prepare_job", return_value=self.job),
            patch.object(qualification, "open_native_qemu_state", side_effect=reopen) as proof,
            patch.object(qualification, "_recover_failed_cut") as rescue,
            patch.object(recovery, "prove_qemu_guard_absent", return_value=True) as absent,
        ):
            code, report = self.command()
        self.assertEqual(code, 0)
        self.assertEqual((report["ok"], report["outcome"], report["run_id"]), (True, "timed-out", RUN))
        self.assertIs(report["retired"], True)
        self.assertIs(report["packet_published"], False)
        self.assertIs(report["original_process_absence_verified"], True)
        self.assertIs(self.cut.acknowledged, True)
        self.assertEqual(report["resume_cut_sha256"], self.cut.sha256)
        self.assertEqual(report["execution_deadline_ns"], 101_000_000_000)
        self.assertEqual(report["timeout_observed_ns"], 101_000_000_000)
        self.assertEqual(report["cleanup_deadline_ns"], 111_000_000_000)
        self.assertLessEqual(report["timeout_observed_ns"], report["cleanup_started_ns"])
        self.assertLessEqual(report["cleanup_started_ns"], report["cleanup_finished_ns"])
        self.assertLess(report["cleanup_finished_ns"], report["cleanup_deadline_ns"])
        self.provider.resume.assert_called_once()
        self.assertEqual(self.provider.stop_verified.call_count, len(self.config.state.members))
        budget = self.provider.stop_verified.call_args.args[1]
        self.assertEqual(budget, Budget(RUN, 111.0))
        self.assertTrue(all(call.args[1] is budget for call in self.provider.stop_verified.call_args_list))
        self.loopback_inventory.assert_called_once_with(deadline=budget.deadline)
        self.provider.prove_retired.assert_not_called()
        self.assertEqual([call.args[0] for call in absent.call_args_list], [member.guard for member in self.cut.members])
        proof.assert_called_once_with(self.config.state, operator_authorized=True)
        rescue.assert_not_called()
        self.assertEqual(tuple((self.job.output / RUN).iterdir()), ())
        retained = decode_resume_cut(canonical_json(report["resume_cut"]), expected_sha256=report["resume_cut_sha256"])
        self.assertEqual(retained.namespace, self.config.namespace)
        self.assertEqual(retained.enrollment_sha256, self.job.enrollment_sha256)
        self.assertEqual(retained, self.cut)
        saved = self.path.with_suffix(".json")
        raw = json.dumps(report, indent=2, sort_keys=True).encode()
        saved.write_bytes(raw)
        self.assertEqual(read_saved_cut(saved, sha256(raw).hexdigest()), retained)
        verify_retired_resume_cut(self.journal, retained, **self.pins)
        self.assertEqual(self.journal.native_namespace(RUN), self.config.namespace)
        self.sleep.assert_called()

    def test_missing_namespace_after_ordinary_cleanup_withholds_timeout_proof(self):
        def reopen(*args, **kwargs):
            self.assertIsNone(self.journal.active_run_id())
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("DELETE FROM batch_native_network_namespaces WHERE run_id = ?", (RUN,))
            return nullcontext(self.lease)

        with (
            self.scripted_native_run(),
            patch.object(qualification, "_prepare_job", return_value=self.job),
            patch.object(qualification, "open_native_qemu_state", side_effect=reopen),
            patch.object(qualification, "_recover_failed_cut", return_value=True),
            patch.object(recovery, "prove_qemu_guard_absent") as absent,
        ):
            code, report = self.command()
        self.assertEqual((code, report["ok"]), (1, False))
        self.assertIn("reserved network namespace", report["error"])
        self.assertNotIn("resume_cut", report)
        absent.assert_not_called()

    def test_empty_replacement_cannot_satisfy_the_original_packet_reservation(self):
        @contextmanager
        def replace_when_released(output, *, owner_uid, run_id):
            with self.reserve_packet(output, owner_uid=owner_uid, run_id=run_id) as reservation:
                yield reservation
            original = output / run_id
            original.rename(output / "original")
            original.mkdir()

        with (
            self.scripted_native_run(),
            patch.object(qualification, "open_udp_probe_packet_output", side_effect=replace_when_released),
            patch.object(qualification, "_prepare_job", return_value=self.job),
            patch.object(qualification, "_verify_timeout") as proof,
            patch.object(qualification, "_recover_failed_cut", return_value=True),
        ):
            code, report = self.command()
        self.assertEqual((code, report["ok"], report["idle_verified"]), (1, False, True))
        self.assertIn("packet directory changed after timeout", report["error"])
        proof.assert_called_once_with(self.job, self.cut)
        verify_retired_resume_cut(self.journal, self.cut, **self.pins)

    def test_deadline_hook_refuses_pending_acknowledgement_and_a_different_receiver(self):
        owner, _ = self.record_paused_roster()
        pending = self.journal.begin(owner, BatchOperation.RESUME, native_namespace=self.namespace.identity)
        budget = Budget(RUN, 101.0, self.cancellation)
        with self.assertRaisesRegex(RecoveryRequired, "expected first receiver phase"):
            qualification._expire_after_resume(self.batch, self.first_port, budget, job=self.job)

        self.journal.acknowledge(pending)
        with self.assertRaisesRegex(qualification.QualificationError, "original first receiver"):
            qualification._expire_after_resume(
                self.batch, self.config.pairs[1].receiver.guest.port, budget, job=self.job,
            )
        self.sleep.assert_not_called()

    def test_user_cancellation_during_wait_does_not_become_a_deadline_cut(self):
        owner, _ = self.record_paused_roster()
        self.journal.acknowledge(self.journal.begin(
            owner, BatchOperation.RESUME, native_namespace=self.namespace.identity,
        ))
        cut = self.observe_cut()
        self.sleep.side_effect = lambda _seconds: self.cancellation.set()
        with self.assertRaises(RunCancelled):
            qualification._expire_after_resume(
                self.batch, self.first_port, Budget(RUN, 101.0, self.cancellation), job=self.job,
            )
        self.assertEqual(self.clock_seconds, 100.0)
        self.assertEqual(self.observe_cut(), cut)

    def test_successful_rescue_cannot_promote_a_failed_ordinary_cleanup_to_success(self):
        self.provider.stop_verified.return_value = False

        def rescue(job):
            self.assertEqual(job, self.job)
            self.assertEqual(self.journal.active_run_id(), RUN)
            self.assertTrue(all(state.pending.operation is BatchOperation.STOP for state in self.journal.states(RUN)))
            self.provider.prove_retired.return_value = True
            self.batch.stop(budget=Budget(RUN, 111.0))
            return True

        with (
            self.scripted_native_run(),
            patch.object(qualification, "_prepare_job", return_value=self.job),
            patch.object(qualification, "_recover_failed_cut", side_effect=rescue) as recovered,
            patch.object(qualification, "_verify_timeout") as proof,
        ):
            code, report = self.command()
        self.assertEqual((code, report["ok"], report["run_id"], report["idle_verified"]), (1, False, RUN, True))
        self.assertIn("cleanup remains unresolved", report["error"])
        self.assertNotIn("outcome", report)
        recovered.assert_called_once_with(self.job)
        proof.assert_not_called()
        self.provider.resume.assert_called_once()
        self.assertTrue(all(state.phase is BatchPhase.RETIRED for state in self.journal.states(RUN)))
        verify_retired_resume_cut(self.journal, self.cut, **self.pins)
        self.assertEqual(tuple((self.job.output / RUN).iterdir()), ())
