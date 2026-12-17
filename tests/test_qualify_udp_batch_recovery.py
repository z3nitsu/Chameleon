# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the UDP recovery qualification with owned processes and scripted QMP."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from time import monotonic, monotonic_ns
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_udp_probe_batch_cli as batch_cli
from chameleon.controller import Budget, RecoveryRequired, RunCancelled
from chameleon.evidence_manifest import canonical_json
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_batch_journal import BatchGeneration, BatchOperation, QemuBatchJournal
from chameleon.qemu_control_binding import QemuGuestControl
from chameleon.qemu_monitor import QmpMonitorError, open_qmp_monitor
from chameleon.qemu_native_launcher import NativeQemuEthernetBatch
from chameleon.qemu_udp_probe_batch_config import _batch_configuration
from tools import qualify_udp_batch_recovery as qualification
from tools.verify_udp_batch_recovery import _read_cut as read_saved_cut
from tools.udp_batch_recovery_journal import decode_resume_cut, observe_resume_cut, verify_retired_resume_cut
from test_qemu_batch_journal import _GUARD, BOOT, DEPLOYMENT, NEXT_RUN, RUN
import test_qemu_monitor as qmp_fixture
from test_qemu_udp_probe_batch_config import _TOPOLOGY, batch_document


def _read_test_pipe(pipe, raw):
    with pipe:
        pipe.send_bytes(raw)
        try:
            pipe.recv_bytes(1)
        except EOFError:
            return


def _park_test_cut_worker(pipe, job):
    journal = QemuBatchJournal(
        job.output / "batch.sqlite3", deployment_sha256=job.config.state.deployment_sha256,
        members=job.config.state.members, existing_only=True,
    )
    state = next(state for state in journal.states(job.run_id) if state.owner.member == job.first_receiver)

    def scenario(peer):
        peer.negotiate()
        peer.status("paused")
        peer.reply(peer.command("cont"))
        peer.expect_closed()

    budget = Budget(job.run_id, monotonic() + 15)
    with pipe, qmp_fixture.QmpMonitorTests.script(unittest.TestCase(), scenario) as channel, open_qmp_monitor(
        channel, expected_version=qmp_fixture.VERSION, budget=budget, operator_authorized=True,
    ) as monitor:
        control = QemuGuestControl(journal, state.owner, state.generation, Mock(), channel, Mock(), Mock(), Mock(), monitor)
        with patch.object(control, "_require_current_monitor"):
            qualification._resume_then_park(
                control, state.pending, budget, resume=QemuGuestControl.resume, job=job, pipe=pipe,
            )


class UdpBatchRecoveryQualificationTests(unittest.TestCase):
    script = qmp_fixture.QmpMonitorTests.script

    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = root / "batch.sqlite3"
        topology, enrollment = batch_document()
        enrollment["state"]["deployment_sha256"] = DEPLOYMENT
        enrollment["namespace"]["boot_id"] = BOOT
        self.config = _batch_configuration(enrollment, {Path(_TOPOLOGY): validate_network_environment(topology)})
        info = root.stat()
        self.job = qualification._Job(root / "lab.json", root, self.config, RUN, (info.st_dev, info.st_ino), 20, 10)
        journal = self.journal()
        journal.reserve(RUN, BOOT, native_guard_required=True, native_namespace=self.config.namespace)
        for index, state in enumerate(journal.states(RUN), start=1):
            intent = journal.begin(state.owner, BatchOperation.START_PAUSED)
            guard = replace(_GUARD, pid=2000 + index, start_ticks=100 + index, pidfd_inode=500 + index)
            generation = BatchGeneration(guard.pid, guard.start_ticks, f"{index:064x}")
            journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=self.config.namespace)
            journal.record_native_guard(intent, identity=guard, argv_sha256=generation.argv_sha256)
            journal.acknowledge(intent, generation=generation)
            if state.owner.member == self.job.first_receiver:
                self.receiver = state.owner
        self.intent = journal.begin(self.receiver, BatchOperation.RESUME, native_namespace=self.config.namespace)
        self.pins = {"namespace": self.config.namespace, "enrollment_sha256": self.job.enrollment_sha256}
        self.cut = self.observe_cut()

    def journal(self):
        return QemuBatchJournal(self.path, deployment_sha256=DEPLOYMENT, members=self.config.state.members)

    def observe_cut(self):
        return observe_resume_cut(
            self.journal(), run_id=RUN, first_receiver=self.job.first_receiver, **self.pins,
        )

    def cut_message(self, *, run_id=RUN, digest=None, expires=None):
        return qualification._CUT_MESSAGE.pack(
            run_id.encode("ascii"), (self.cut.sha256 if digest is None else digest).encode("ascii"),
            monotonic_ns() + 4_000_000_000 if expires is None else expires,
        )

    def test_spawn_worker_exchanges_one_bounded_message_with_its_owned_child(self):
        expected = self.cut_message()
        with qualification._worker(_read_test_pipe, expected) as (pipe, child):
            self.assertEqual(qualification._receive(pipe, len(expected), 10, "The test child did not reply"), expected)
            self.assertTrue(child.is_alive())
            pipe.send_bytes(b"\x01")
            child.join(5)
            self.assertEqual(child.exitcode, 0)

    def test_bad_cut_notification_cannot_authorize_sigkill(self):
        for raw in (
            self.cut_message(run_id=NEXT_RUN), self.cut_message(digest="Z" * 64),
            self.cut_message(expires=monotonic_ns()), self.cut_message()[:-1],
        ):
            with self.subTest(raw=raw[:32]):
                pipe = Mock()
                pipe.poll.return_value = True
                pipe.recv_bytes.return_value = raw
                child = Mock()
                child.is_alive.return_value = True
                with patch.object(qualification, "_worker", return_value=nullcontext((pipe, child))):
                    with self.assertRaises(qualification.QualificationError):
                        qualification._interrupt(self.job)
                child.kill.assert_not_called()
                child.join.assert_not_called()
        self.assertEqual(self.observe_cut(), self.cut)

    @unittest.skipUnless(sys.platform == "linux", "Requires the Linux SIGKILL exit status")
    def test_owned_worker_death_preserves_the_qmp_resume_cut_in_sqlite(self):
        original = self.path.read_bytes()
        with patch.object(qualification, "_run_worker", _park_test_cut_worker):
            self.assertEqual(qualification._interrupt(self.job), self.cut.sha256)
        self.assertEqual(self.observe_cut(), self.cut)
        self.assertEqual(self.path.read_bytes(), original)

    def test_original_qmp_resume_is_acknowledged_once_before_the_handoff(self):
        def scenario(peer):
            peer.negotiate()
            peer.status("paused")
            peer.reply(peer.command("cont"))
            peer.expect_closed()

        budget = Budget(RUN, monotonic() + 5)
        pipe = Mock()
        pipe.poll.return_value = True

        def check_handoff(raw):
            self.assertEqual(self.observe_cut(), self.cut)
            run_id, digest, expires = qualification._CUT_MESSAGE.unpack(raw)
            self.assertEqual((run_id, digest), (RUN.encode("ascii"), self.cut.sha256.encode("ascii")))
            self.assertGreater(expires, monotonic_ns())

        pipe.send_bytes.side_effect = check_handoff
        with self.script(scenario) as channel, open_qmp_monitor(
            channel, expected_version=qmp_fixture.VERSION, budget=budget, operator_authorized=True,
        ) as monitor:
            control = QemuGuestControl(
                self.journal(), self.receiver, self.intent.generation, Mock(), channel, Mock(), Mock(), Mock(), monitor,
            )
            with patch.object(control, "_require_current_monitor"), self.assertRaises(RunCancelled):
                qualification._resume_then_park(
                    control, self.intent, budget, resume=QemuGuestControl.resume, job=self.job, pipe=pipe,
                )
        pipe.send_bytes.assert_called_once()
        self.assertEqual(self.observe_cut(), self.cut)

    def test_foreign_network_cannot_authorize_a_resume_or_handoff(self):
        foreign = replace(self.config.namespace, inode=self.config.namespace.inode + 1)
        job = replace(self.job, config=replace(self.config, namespace=foreign))
        resume, pipe = Mock(), Mock()
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
            qualification._resume_then_park(
                SimpleNamespace(_journal=self.journal()), self.intent, Budget(RUN, monotonic() + 5),
                resume=resume, job=job, pipe=pipe,
            )
        resume.assert_not_called()
        pipe.send_bytes.assert_not_called()

    def test_controller_readback_rejects_a_different_executable_on_the_same_network(self):
        policy = replace(self.config.policy, executable_sha256="3" * 64)
        other_job = replace(self.job, config=replace(self.config, policy=policy))
        self.assertNotEqual(other_job.enrollment_sha256, self.cut.enrollment_sha256)
        with (
            patch.object(qualification, "_require_original"),
            patch.object(qualification, "pin_network_namespace", return_value=nullcontext(Mock())),
            patch.object(qualification, "open_native_qemu_state", return_value=nullcontext(
                SimpleNamespace(journal=self.journal()),
            )),
            patch.object(qualification, "_wait_for_absence") as absence,
            self.assertRaisesRegex(qualification.QualificationError, "does not match the worker"),
        ):
            qualification._read_cut(other_job, self.cut.sha256)
        absence.assert_not_called()

    def test_missing_qmp_acknowledgement_cannot_send_a_cut(self):
        def scenario(peer):
            peer.negotiate()
            peer.status("paused")
            peer.command("cont")
            peer.channel.close()

        budget = Budget(RUN, monotonic() + 5)
        pipe = Mock()
        with self.script(scenario) as channel, open_qmp_monitor(
            channel, expected_version=qmp_fixture.VERSION, budget=budget, operator_authorized=True,
        ) as monitor:
            control = QemuGuestControl(
                self.journal(), self.receiver, self.intent.generation, Mock(), channel, Mock(), Mock(), Mock(), monitor,
            )
            with patch.object(control, "_require_current_monitor"), self.assertRaises(QmpMonitorError):
                qualification._resume_then_park(
                    control, self.intent, budget, resume=QemuGuestControl.resume, job=self.job, pipe=pipe,
                )
        pipe.send_bytes.assert_not_called()
        self.assertEqual(self.observe_cut(), self.cut)

    def test_readback_checks_the_durable_digest_before_using_the_guard_receipts(self):
        namespace = Mock()
        lease = SimpleNamespace(journal=self.journal())
        original = self.path.read_bytes()
        with (
            patch.object(qualification, "_require_original"),
            patch.object(qualification, "pin_network_namespace", return_value=nullcontext(namespace)),
            patch.object(qualification, "open_native_qemu_state", return_value=nullcontext(lease)),
            patch.object(qualification, "prove_qemu_guard_absent", return_value=True) as absent,
        ):
            with self.assertRaisesRegex(qualification.QualificationError, "does not match the worker"):
                qualification._read_cut(self.job, "2" * 64)
            absent.assert_not_called()
            namespace.recheck.assert_not_called()
            self.assertEqual(qualification._read_cut(self.job, self.cut.sha256), self.cut)
            self.assertEqual([call.args[0] for call in absent.call_args_list], [member.guard for member in self.cut.members])
            namespace.recheck.assert_called_once_with()
        self.assertEqual(self.path.read_bytes(), original)

    def test_recovery_rejects_a_receipt_for_a_foreign_or_unretired_run(self):
        with (patch.object(qualification, "_require_original"),
              patch.object(qualification, "recover_udp_probe_batch_command") as recover):
            for code, result in (
                (0, {"ok": True, "run_id": NEXT_RUN, "retired": True}),
                (0, {"ok": True, "run_id": RUN, "retired": False}),
                (1, {"ok": False, "run_id": RUN}),
            ):
                with self.subTest(result=result):
                    recover.return_value = (code, result)
                    with self.assertRaisesRegex(qualification.QualificationError, "retirement of the original run"):
                        qualification._recover(self.job)

    def test_failed_cut_recovery_refuses_a_different_active_run(self):
        journal = Mock()
        journal.active_run_id.return_value = NEXT_RUN
        with (
            patch.object(qualification, "_require_original"),
            patch.object(qualification, "open_native_qemu_state", return_value=nullcontext(SimpleNamespace(journal=journal))),
            patch.object(qualification, "_recover") as recover,
        ):
            self.assertFalse(qualification._recover_failed_cut(self.job))
            recover.assert_not_called()

    def test_cli_withholds_success_and_preserves_empty_packet_when_the_cut_does_not_match(self):
        (self.job.output / RUN).mkdir()
        idle_journal = Mock()
        with (
            redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr,
            patch.object(qualification, "sys", SimpleNamespace(platform="linux")),
            patch.object(qualification, "os", SimpleNamespace(geteuid=lambda: self.config.policy.uid)),
            patch.object(qualification, "_private_path", side_effect=lambda path, _label: path),
            patch.object(qualification, "_output_identity", return_value=self.job.output_identity),
            patch.object(qualification, "uuid4", return_value=SimpleNamespace(hex=RUN)),
            patch.object(qualification, "load_native_udp_probe_batch_config", return_value=self.config),
            patch.object(qualification, "_require_original"),
            patch.object(qualification, "pin_network_namespace", return_value=nullcontext(Mock())),
            patch.object(qualification, "open_native_qemu_state", side_effect=(
                nullcontext(SimpleNamespace(journal=idle_journal)), nullcontext(SimpleNamespace(journal=self.journal())),
            )),
            patch.object(qualification, "_interrupt", return_value="2" * 64),
            patch.object(qualification, "_recover_failed_cut", return_value=False) as failed_cut,
            patch.object(qualification, "_recover") as recover,
        ):
            code = qualification.main([
                "--lab", str(self.job.lab), "--output", str(self.job.output), "--authorize-process-death",
                "--timeout", str(self.job.timeout), "--cleanup-timeout", str(self.job.cleanup_timeout),
            ])
        self.assertEqual((code, stderr.getvalue()), (1, ""))
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["run_id"], RUN)
        self.assertIs(result["ok"], False)
        self.assertIn("does not match the worker", result["error"])
        self.assertNotIn("retired", result)
        self.assertNotIn("resume_cut", result)
        self.assertEqual(tuple((self.job.output / RUN).iterdir()), ())
        idle_journal.require_idle_launch_storage.assert_called_once_with()
        failed_cut.assert_called_once_with(self.job)
        recover.assert_not_called()

    def test_recovery_of_the_original_run_is_idempotent_against_the_real_journal(self):
        (self.job.output / RUN).mkdir()
        provider = Mock()
        provider.read_boot_id.return_value = BOOT
        provider.stop_verified.return_value = True
        provider.prove_retired.return_value = True
        environments = tuple(pair.environment for pair in self.config.pairs)
        recovery_states = []

        def reopen(*args, **options):
            self.assertEqual(args, (self.config.state, environments))
            self.assertIs(options["recover"], True)
            journal = self.journal()
            recovery_states.append((journal.active_run_id(), self.path.read_bytes()))
            return nullcontext(NativeQemuEthernetBatch(
                SimpleNamespace(journal=journal, recheck=Mock()), provider, environments,
                Mock(identity=self.config.namespace), {}, policy=self.config.policy,
                prepare_inputs=lambda _: nullcontext(), recovery_only=True,
            ))

        def portable_identity(path, _uid):
            info = path.stat()
            return info.st_dev, info.st_ino

        with (
            redirect_stdout(StringIO()) as stdout,
            patch.object(qualification, "_prepare_job", return_value=self.job),
            patch.object(qualification, "_require_original"),
            patch.object(qualification, "_output_identity", side_effect=portable_identity),
            patch.object(qualification, "_interrupt", return_value=self.cut.sha256),
            patch.object(qualification, "pin_network_namespace", return_value=nullcontext(Mock())),
            patch.object(qualification, "open_native_qemu_state", side_effect=lambda *args, **kw: nullcontext(
                SimpleNamespace(journal=QemuBatchJournal(self.path, deployment_sha256=DEPLOYMENT,
                                                        members=self.config.state.members, existing_only=True)),
            )),
            patch.object(qualification, "prove_qemu_guard_absent", return_value=True) as absence,
            patch.object(qualification, "_recover_failed_cut") as rescue,
            patch.object(batch_cli, "load_native_udp_probe_batch_config", return_value=self.config),
            patch.object(batch_cli, "_cancellation_signals", return_value=nullcontext()),
            patch.object(batch_cli, "pin_network_namespace", return_value=nullcontext(Mock())),
            patch.object(batch_cli, "open_native_qemu_ethernet_batch", side_effect=reopen),
            patch("chameleon.qemu_native_launcher.require_loopback_only") as inventory,
        ):
            code = qualification.main(["--lab", str(self.job.lab), "--output", str(self.job.output), "--authorize-process-death"])
        report = json.loads(stdout.getvalue())
        self.assertEqual((code, report["ok"], report["idempotent_recovery"]), (0, True, True))
        self.assertIs(report["original_process_absence_verified"], True)
        self.assertNotIn("acknowledged", report["resume_cut"])
        self.assertEqual(report["resume_cut"]["schema_version"], 2)
        retained = decode_resume_cut(canonical_json(report["resume_cut"]), expected_sha256=report["resume_cut_sha256"])
        self.assertEqual(retained.namespace, self.config.namespace)
        self.assertEqual(retained.enrollment_sha256, self.job.enrollment_sha256)
        self.assertEqual(retained, self.cut)
        saved = self.path.with_suffix(".json")
        raw = stdout.getvalue().encode()
        saved.write_bytes(raw)
        self.assertEqual(read_saved_cut(saved, sha256(raw).hexdigest()), retained)
        self.assertEqual([call.args[0] for call in absence.call_args_list], [member.guard for member in retained.members])
        rescue.assert_not_called()
        self.assertEqual(provider.stop_verified.call_count, len(self.config.state.members) - 1)
        provider.prove_retired.assert_called_once()
        ambiguous, _ = provider.prove_retired.call_args.args
        self.assertEqual(ambiguous.pending, self.intent)
        inventory.assert_called_once()
        self.assertEqual([active for active, _raw in recovery_states], [RUN, None])
        self.assertEqual(tuple((self.job.output / RUN).iterdir()), ())
        verify_retired_resume_cut(self.journal(), retained, **self.pins)
        self.assertEqual(self.path.read_bytes(), recovery_states[-1][1])
