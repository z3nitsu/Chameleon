# SPDX-License-Identifier: GPL-3.0-or-later
"""QMP control bound to a real journal with scripted native process proof."""

from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import socket
import unittest
from unittest.mock import Mock, patch

from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.probe_profile import UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchIntent, BatchMember, BatchOperation, BatchPhase, QemuBatchJournal
from chameleon.qemu_control_binding import open_journaled_qemu_control
from chameleon.qemu_monitor import QmpMonitorError
from chameleon.qemu_stream_attachment import QemuMonitorAttachment, QemuStreamAttachmentError
from chameleon.qemu_stream_launch import NativeQemuBinding
from chameleon.unix_stream_peer import _ObservedUnixStream
from test_network_policy import GHOST
from test_qemu_batch_journal import DEPLOYMENT, NEXT_BOOT, RUN
from test_qemu_dns_environment import NAMESPACE, candidate, environment, receipt
import test_qemu_monitor as qmp_fixture


START = BatchOperation.START_PAUSED
RESUME = BatchOperation.RESUME
STOP = BatchOperation.STOP
MONITOR_FD = 30


class QemuControlBindingTests(unittest.TestCase):
    script = qmp_fixture.QmpMonitorTests.script

    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        item = candidate(environment("control"), GHOST, 27)
        self.candidate = replace(item, profile=replace(item.profile, expected_monitor_fd=MONITOR_FD))
        self.port = self.candidate.enrollment.port
        self.ethernet = receipt(self.candidate, 1)
        self.monitor_pair = receipt(self.candidate, 2).pair
        self.generation = BatchGeneration(self.ethernet.pid, self.ethernet.start_ticks, self.ethernet.argv_sha256)
        monitor = QemuMonitorAttachment(self.generation.pid, self.generation.start_ticks, self.generation.argv_sha256,
                                        MONITOR_FD, self.monitor_pair)
        self.local_monitor = _ObservedUnixStream(self.monitor_pair.broker, 9, self.monitor_pair.namespace_cookie)
        self.namespace = PinnedNetworkNamespace(41, 42, NAMESPACE)
        self.enterContext(patch.object(self.namespace, "recheck"))
        self.budget = Budget(RUN, monotonic() + 7)
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.path = directory / "batch.sqlite3"
        self.member = BatchMember(self.port.instance_id, self.port.attachment.machine_id, item.enrollment.domain_uuid)
        self.journal().reserve(RUN, NAMESPACE.boot_id)
        self.owner = self.state().owner
        self.start = self.journal().begin(self.owner, START)

        self.process_exited = False
        self.pin = Mock(generation=self.generation)
        self.pin.verify_live.return_value = None
        self.pin.exited.side_effect = lambda _budget: self.process_exited
        self.pin.wait_for_exit.side_effect = self.confirm_exit
        self.pin_closed = Mock()
        self.pin_open = self.enterContext(patch("chameleon.qemu_control_binding.open_qemu_process_pin", side_effect=self.pin_context))
        self.inspect_monitor = self.enterContext(patch("chameleon.qemu_control_binding.inspect_pinned_qemu_monitor", return_value=monitor))
        self.observe_monitor = self.enterContext(patch("chameleon.qemu_control_binding._observe_stream", return_value=self.local_monitor))
        self.backend_connected = True

    def journal(self):
        return QemuBatchJournal(self.path, deployment_sha256=DEPLOYMENT, members=(self.member,))

    def state(self):
        state, = self.journal().states(RUN)
        return state

    def confirm_exit(self, _budget):
        self.process_exited = True

    @contextmanager
    def pin_context(self, **_kwargs):
        try:
            yield self.pin
        finally:
            self.pin_closed()

    def open(self, channel, **overrides):
        options = dict(start_intent=self.start, generation=self.generation, candidate=self.candidate, monitor=channel,
                       namespace=self.namespace, expected_version=qmp_fixture.VERSION, budget=self.budget, operator_authorized=True)
        return open_journaled_qemu_control(self.journal(), **(options | overrides))

    def native_candidate(self):
        profile = replace(
            self.candidate.profile, binding=NativeQemuBinding(self.member.domain_uuid), active_id=None,
            kernel_cmdline=UDP_PEER_PROBE_KERNEL_COMMAND_LINE, native_qemu_version=qmp_fixture.VERSION,
        )
        return replace(self.candidate, profile=profile)

    def monitor_after_backend_disconnect(self, *, backend_may_be_absent=False, **_kwargs):
        if not self.backend_connected and not backend_may_be_absent:
            raise QemuStreamAttachmentError("The pinned QEMU monitor attachment could not be verified")
        return self.inspect_monitor.return_value

    @staticmethod
    def startup(peer):
        peer.negotiate()
        peer.status("prelaunch")

    @staticmethod
    def resume(peer):
        peer.status("paused")
        peer.reply(peer.command("cont"))

    @contextmanager
    def untouched_monitor(self):
        # Closing a socketpair with an unread greeting can abort the peer on
        # Windows. Drain both directions after refusal and verify exact bytes.
        channel, peer = socket.socketpair()
        with channel, peer:
            peer.settimeout(4)
            greeting = qmp_fixture.greeting_frame()
            peer.sendall(greeting)
            yield channel
            channel.settimeout(4)
            peer.shutdown(socket.SHUT_WR)
            with channel.makefile("rb") as reader:
                self.assertEqual(reader.read(len(greeting) + 1), greeting, "QMP greeting consumed")
            channel.shutdown(socket.SHUT_WR)
            self.assertEqual(peer.recv(1), b"", "Unexpected QMP command")

    def test_untouched_monitor_detects_partial_reads_and_writes(self):
        with self.assertRaisesRegex(AssertionError, "QMP greeting consumed"), self.untouched_monitor() as channel:
            self.assertEqual(channel.recv(1), b"{")
        with self.assertRaisesRegex(AssertionError, "Unexpected QMP command"), self.untouched_monitor() as channel:
            channel.sendall(b"{")

    def test_real_qmp_advances_only_matching_durable_phases_and_verified_exit(self):
        def scenario(peer):
            self.startup(peer)
            peer.status("prelaunch")  # Explicit paused verification of the attached broker.
            self.resume(peer)
            peer.reply(peer.command("quit"))
            peer.expect_closed()

        with self.script(scenario) as channel:
            with self.open(channel) as control:
                self.assertEqual(self.state().pending, self.start)
                self.journal().acknowledge(self.start, generation=self.generation)
                self.assertTrue(control.verify_paused(self.port, self.ethernet, self.budget))
                resume = self.journal().begin(self.owner, RESUME)
                self.assertTrue(control.resume(resume, self.budget))
                self.assertEqual(self.state().pending, resume)
                self.journal().acknowledge(resume)
                self.assertEqual(self.state().phase, BatchPhase.RUNNING)

                stop = self.journal().begin(self.owner, STOP)
                self.assertTrue(control.stop_verified(stop, self.budget))
                self.pin.wait_for_exit.assert_called_once_with(self.budget)
                self.assertTrue(self.process_exited)
                self.assertEqual(self.state().pending, stop)
                self.journal().acknowledge(stop)
            self.assertEqual(channel.fileno(), -1)
        self.pin_closed.assert_called_once_with()
        self.pin_open.assert_called_once_with(generation=self.generation, process_dir=self.candidate.process_dir,
                                              executable=self.candidate.executable, namespace=self.namespace,
                                              budget=self.budget, operator_authorized=True)
        self.assertEqual(self.state().phase, BatchPhase.RETIRED)
        self.journal().finish(RUN)
        self.assertIsNone(self.journal().active_run_id())

    def test_wrong_owner_boot_role_and_generation_cannot_open_or_send_qmp(self):
        wrong_boot = PinnedNetworkNamespace(41, 42, replace(NAMESPACE, boot_id=NEXT_BOOT))
        foreign_port = replace(self.port, attachment=replace(self.port.attachment, machine_id="other-member"))
        for changes, error in (
            ({"namespace": wrong_boot}, ContainmentRejected),
            ({"generation": replace(self.generation, start_ticks=self.generation.start_ticks + 1)}, ContainmentRejected),
            ({"candidate": replace(self.candidate, enrollment=replace(self.candidate.enrollment,
                                                                     domain_uuid=NEXT_BOOT))}, ContainmentRejected),
            ({"candidate": replace(self.candidate, enrollment=replace(self.candidate.enrollment,
                                                                     port=foreign_port))}, ContainmentRejected),
            ({"start_intent": replace(self.start, owner=replace(self.owner, launch_id="0" * 32))}, RecoveryRequired),
            ({"operator_authorized": False}, ContainmentRejected),
        ):
            with self.subTest(changes=changes), self.untouched_monitor() as channel:
                with self.assertRaises(error), self.open(channel, **changes):
                    self.fail("Stale or foreign enrollment exposed a QMP control")
                self.assertGreaterEqual(channel.fileno(), 0)
        self.pin_open.assert_not_called()
        self.inspect_monitor.assert_not_called()
        self.assertEqual(self.state().pending, self.start)

    def test_wrong_monitor_process_or_endpoint_refuses_before_protocol_adoption(self):
        genuine = self.inspect_monitor.return_value
        for label, monitor, endpoint in (
            ("wrong generation", replace(genuine, pid=genuine.pid + 1), self.local_monitor),
            ("wrong slot", replace(genuine, monitor_fd=MONITOR_FD + 1), self.local_monitor),
            ("broker drift", genuine, replace(self.local_monitor, identity=self.ethernet.pair.broker)),
        ):
            with self.subTest(label=label), self.untouched_monitor() as channel:
                self.inspect_monitor.return_value = monitor
                self.observe_monitor.return_value = endpoint
                with self.assertRaises(ContainmentRejected), self.open(channel):
                    self.fail("Mismatched monitor receipt exposed a control")
                self.assertGreaterEqual(channel.fileno(), 0)
        self.assertEqual(self.pin_closed.call_count, 3)
        self.assertEqual(self.state().pending, self.start)

    def test_uuid_only_binding_requires_diskless_monitor_admission_and_matching_version(self):
        native = self.native_candidate()
        profile = native.profile
        for changes in (
            {"candidate": replace(native, profile=replace(profile, active_id=2))},
            {"candidate": native, "expected_version": (10, 2, 1)},
        ):
            with self.subTest(changes=changes), self.untouched_monitor() as channel:
                with self.assertRaises(ContainmentRejected), self.open(channel, **changes):
                    self.fail("An incompatible native binding reached a monitor session")
        self.pin_open.assert_not_called()
        self.inspect_monitor.assert_not_called()

        def scenario(peer):
            self.startup(peer)
            peer.expect_closed()

        with self.script(scenario) as channel, self.open(channel, candidate=native):
            self.assertIs(self.inspect_monitor.call_args.kwargs["profile"], profile)

    def test_paused_proof_and_mutations_reject_unbound_receipts_or_stale_intents_without_qmp(self):
        def scenario(peer):
            self.startup(peer)
            peer.expect_closed()

        with self.script(scenario) as channel, self.open(channel) as control:
            self.journal().acknowledge(self.start, generation=self.generation)
            for attachment in (
                replace(self.ethernet, start_ticks=self.ethernet.start_ticks + 1),
                replace(self.ethernet, backend_fd=self.ethernet.backend_fd + 1),
                replace(self.ethernet, pair=self.monitor_pair),
            ):
                self.assertFalse(control.verify_paused(self.port, attachment, self.budget))
            with self.assertRaises(RecoveryRequired):
                control.resume(BatchIntent(self.owner, RESUME, self.generation), self.budget)
            pending = self.journal().begin(self.owner, RESUME)
            wrong = replace(pending, generation=replace(self.generation, argv_sha256="f" * 64))
            with self.assertRaises(RecoveryRequired):
                control.resume(wrong, self.budget)
            with self.assertRaises(RecoveryRequired):
                control.stop_verified(BatchIntent(self.owner, STOP, self.generation), self.budget)
            self.assertEqual(self.state().pending, pending)

    def test_monitor_peer_drift_after_admission_blocks_a_durable_resume(self):
        def scenario(peer):
            self.startup(peer)
            peer.expect_closed()

        with self.script(scenario) as channel, self.open(channel) as control:
            self.journal().acknowledge(self.start, generation=self.generation)
            resume = self.journal().begin(self.owner, RESUME)
            original = self.inspect_monitor.return_value
            changed_peer = replace(original.pair.peer, cookie=original.pair.peer.cookie + 1)
            self.inspect_monitor.return_value = replace(original, pair=replace(original.pair, peer=changed_peer))
            with self.assertRaises(ContainmentRejected):
                control.resume(resume, self.budget)
            self.assertEqual(self.state().pending, resume)
        self.assertGreaterEqual(self.inspect_monitor.call_count, 2)

    def test_durable_intent_settled_during_proof_is_not_replayed_on_the_monitor(self):
        def scenario(peer):
            self.startup(peer)
            peer.expect_closed()

        with self.script(scenario) as channel, self.open(channel) as control:
            self.journal().acknowledge(self.start, generation=self.generation)
            resume = self.journal().begin(self.owner, RESUME)
            original = self.inspect_monitor.return_value

            def settle_during_observation(**_kwargs):
                self.journal().acknowledge(resume)
                return original

            self.inspect_monitor.side_effect = settle_during_observation
            with self.assertRaises(RecoveryRequired):
                control.resume(resume, self.budget)
            self.assertEqual((self.state().phase, self.state().pending), (BatchPhase.RUNNING, None))

    def test_missing_native_backend_still_blocks_startup_and_resume(self):
        self.inspect_monitor.side_effect = self.monitor_after_backend_disconnect
        native = self.native_candidate()
        self.backend_connected = False
        with self.untouched_monitor() as channel:
            with self.assertRaises(QemuStreamAttachmentError), self.open(channel, candidate=native):
                self.fail("Missing backend exposed a QMP session at startup")
        self.assertEqual(self.state().pending, self.start)

        def scenario(peer):
            self.startup(peer)
            peer.expect_closed()

        self.backend_connected = True
        with self.script(scenario) as channel, self.open(channel, candidate=native) as control:
            self.journal().acknowledge(self.start, generation=self.generation)
            self.backend_connected = False
            with self.assertRaises(QemuStreamAttachmentError):
                control.verify_paused(self.port, self.ethernet, self.budget)
            resume = self.journal().begin(self.owner, RESUME)
            with self.assertRaises(QemuStreamAttachmentError):
                control.resume(resume, self.budget)
            self.assertEqual(self.state().pending, resume)
        self.assertTrue(all(not request.kwargs.get("backend_may_be_absent")
                            for request in self.inspect_monitor.call_args_list))

    def test_exact_native_stop_uses_original_monitor_and_pidfd_after_backend_disconnect(self):
        def scenario(peer):
            self.startup(peer)
            self.resume(peer)
            peer.reply(peer.command("quit"))
            peer.expect_closed()

        self.inspect_monitor.side_effect = self.monitor_after_backend_disconnect
        with self.script(scenario) as channel, self.open(channel, candidate=self.native_candidate()) as control:
            self.journal().acknowledge(self.start, generation=self.generation)
            resume = self.journal().begin(self.owner, RESUME)
            self.assertTrue(control.resume(resume, self.budget))
            self.journal().acknowledge(resume)
            self.backend_connected = False
            with self.assertRaises(RecoveryRequired):
                control.stop_verified(BatchIntent(self.owner, STOP, self.generation), self.budget)
            self.assertFalse(self.inspect_monitor.call_args.kwargs.get("backend_may_be_absent"))

            stop = self.journal().begin(self.owner, STOP)
            self.assertTrue(control.stop_verified(stop, self.budget))
            self.assertIs(self.inspect_monitor.call_args.kwargs["backend_may_be_absent"], True)
            self.pin.wait_for_exit.assert_called_once_with(self.budget)
            self.assertEqual(self.state().pending, stop)
            self.assertTrue(self.process_exited)
            self.journal().acknowledge(stop)
        self.journal().finish(RUN)
        self.assertEqual(self.state().phase, BatchPhase.RETIRED)
        self.assertIsNone(self.journal().active_run_id())

    def test_disconnected_native_stop_refuses_changed_process_or_monitor_without_sending_quit(self):
        def scenario(peer):
            self.startup(peer)
            peer.expect_closed()

        self.inspect_monitor.side_effect = self.monitor_after_backend_disconnect
        with self.script(scenario) as channel, self.open(channel, candidate=self.native_candidate()) as control:
            self.journal().acknowledge(self.start, generation=self.generation)
            stop = self.journal().begin(self.owner, STOP)
            self.backend_connected = False
            self.pin.verify_live.side_effect = ContainmentRejected("different process generation")
            with self.assertRaisesRegex(ContainmentRejected, "different process generation"):
                control.stop_verified(stop, self.budget)
            self.inspect_monitor.assert_called_once()
            self.pin.verify_live.side_effect = None

            original = self.inspect_monitor.return_value
            peer = replace(original.pair.peer, cookie=original.pair.peer.cookie + 1)
            self.inspect_monitor.return_value = replace(original, pair=replace(original.pair, peer=peer))
            with self.assertRaisesRegex(ContainmentRejected, "no longer matches the admitted endpoint pair"):
                control.stop_verified(stop, self.budget)
            self.assertEqual(self.state().pending, stop)
        self.pin.wait_for_exit.assert_not_called()

    def test_quit_ack_alone_does_not_release_a_process_when_exit_wait_fails(self):
        def scenario(peer):
            self.startup(peer)
            peer.reply(peer.command("quit"))
            peer.expect_closed()

        self.inspect_monitor.side_effect = self.monitor_after_backend_disconnect
        self.pin.wait_for_exit.side_effect = TimeoutError("scripted process still active")
        with self.script(scenario) as channel, self.open(channel, candidate=self.native_candidate()) as control:
            self.journal().acknowledge(self.start, generation=self.generation)
            stop = self.journal().begin(self.owner, STOP)
            self.backend_connected = False
            with self.assertRaises(RecoveryRequired):
                control.stop_verified(stop, self.budget)
            self.assertFalse(self.process_exited)
            self.assertEqual(self.state().pending, stop)
            self.assertEqual(self.state().phase, BatchPhase.PAUSED)
            self.assertFalse(control.prove_retired(self.state(), self.budget))
        self.pin.wait_for_exit.assert_called_once_with(self.budget)

    def test_lost_quit_ack_can_only_settle_with_independent_process_exit(self):
        def scenario(peer):
            self.startup(peer)
            peer.command("quit")
            peer.channel.shutdown(socket.SHUT_WR)
            peer.expect_closed()

        with self.script(scenario) as channel, self.open(channel) as control:
            self.journal().acknowledge(self.start, generation=self.generation)
            stop = self.journal().begin(self.owner, STOP)
            self.assertTrue(control.stop_verified(stop, self.budget))
            self.pin.wait_for_exit.assert_called_once_with(self.budget)
            self.assertTrue(self.process_exited)
            self.assertEqual(self.state().pending, stop)
            self.journal().acknowledge(stop)
        self.assertEqual(self.state().phase, BatchPhase.RETIRED)

    def test_lost_resume_ack_preserves_exact_intent_until_pinned_exit(self):
        def scenario(peer):
            self.startup(peer)
            peer.status("paused")
            peer.command("cont")
            peer.channel.shutdown(socket.SHUT_WR)
            peer.expect_closed()

        with self.script(scenario) as channel, self.open(channel) as control:
            self.journal().acknowledge(self.start, generation=self.generation)
            stale = self.state()
            resume = self.journal().begin(self.owner, RESUME)
            with self.assertRaises(QmpMonitorError):
                control.resume(resume, self.budget)
            current = self.state()
            self.assertEqual(current.pending, resume)
            self.assertFalse(control.prove_retired(current, self.budget))
            self.process_exited = True
            self.assertFalse(control.prove_retired(stale, self.budget))
            self.assertTrue(control.prove_retired(current, self.budget))
            self.journal().mark_retired(current)
        self.assertEqual(self.state().phase, BatchPhase.RETIRED)


if __name__ == "__main__":
    unittest.main()
