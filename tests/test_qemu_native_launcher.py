# SPDX-License-Identifier: GPL-3.0-or-later
"""Exact native QEMU launch ownership with scripted descriptors and child effects."""

from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import signal
import socket
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import MagicMock, Mock, call, patch

from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.network_environment import validate_network_environment
from chameleon.probe_profile import SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOperation, QemuBatchJournal
from chameleon.qemu_managed_batch import ManagedQemuEthernetBatch
from chameleon.qemu_native_launcher import NativeQemuGuest, NativeQemuLaunchPolicy, _open_direct_qemu_guest, open_native_qemu_ethernet_batch
from test_boot_artifacts import UID, policy as boot_policy
from test_qemu_batch_journal import DEPLOYMENT, RUN
from test_qemu_dns_environment import EXECUTABLE, NAMESPACE, candidate, environment


_PROC_ROOT = 24
_EXECUTABLE_FD, _KERNEL_FD, _INITRD_FD, _SERIAL_FD = 31, 32, 33, 34
_ETHERNET_PARENT, _ETHERNET_CHILD, _MONITOR_PARENT, _MONITOR_CHILD = 35, 36, 37, 38
_PIDFD, _PROCESS_DIR, _PID = 39, 40, 60027
_GATE_READER, _GATE_WRITER = 42, 43
_START_TICKS = 2**54 + 17


class NativeQemuLauncherTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        self.namespace = PinnedNetworkNamespace(_PROC_ROOT, 41, NAMESPACE)
        self.enterContext(patch.object(self.namespace, "recheck"))
        self.native_guard = self.enterContext(patch("chameleon.qemu_native_launcher._require_native_launch"))
        original = environment("native-fixture")
        plan = original.plan.settings()
        plan["machines"] = [entry for entry in plan["machines"] if entry["network"] is not None]
        self.environment = replace(original, plan=validate_network_environment(plan))
        candidates = tuple(candidate(self.environment, item.machine_id, index)
                           for index, item in enumerate(self.environment.attachments, 20))
        self.guests = tuple(NativeQemuGuest(
            item.profile.binding, item.enrollment.port, boot_policy(f"/var/lib/chameleon/{item.profile.domain_name}"),
            SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE, 1, 512, 5,
        ) for item in candidates)
        members = tuple(BatchMember(guest.port.instance_id, guest.port.attachment.machine_id, guest.binding.domain_uuid)
                        for guest in self.guests)
        path = Path(self.enterContext(TemporaryDirectory())) / "batch.sqlite3"
        self.journal = QemuBatchJournal(path, deployment_sha256=DEPLOYMENT, members=members)
        self.policy = NativeQemuLaunchPolicy(EXECUTABLE.sha256, UID, "chameleon-qemu", 64 * 1024, 2, 1024)
        self.open_console = Mock(side_effect=AssertionError("Factory must not acquire a console before launch"))
        self.budget = Budget(RUN, monotonic() + 10)

    def open_batch(self, **overrides):
        options = dict(guests=self.guests, policy=self.policy, namespace=self.namespace,
                       open_console=self.open_console, operator_authorized=True)
        return open_native_qemu_ethernet_batch(self.journal, (self.environment,), **(options | overrides))

    def test_factory_admits_exact_aggregate_resources_without_launch_or_console_effects(self):
        with patch("chameleon.qemu_native_launcher._open_direct_qemu_guest") as launch, self.open_batch() as managed:
            self.assertIsInstance(managed, ManagedQemuEthernetBatch)
            self.assertIsNone(self.journal.active_run_id())
            launch.assert_not_called()
            self.open_console.assert_not_called()

    def test_factory_rejects_authority_roster_and_aggregate_resources_before_launch(self):
        first = self.guests[0]
        for overrides in (
            dict(operator_authorized=False), dict(guests=(first,)), dict(guests=(first, first)),
            dict(policy=replace(self.policy, max_vcpus=1)), dict(policy=replace(self.policy, max_memory_mib=512)),
        ):
            with self.subTest(overrides=overrides), patch("chameleon.qemu_native_launcher._open_direct_qemu_guest") as launch:
                with self.assertRaises(ContainmentRejected), self.open_batch(**overrides):
                    self.fail("Invalid or over-budget guest roster exposed a launcher")
                launch.assert_not_called()
                self.assertIsNone(self.journal.active_run_id())
        self.open_console.assert_not_called()

    def test_stale_attachment_is_refused_before_opening_the_provider(self):
        first, second = self.guests
        stale = replace(second.port, attachment=replace(second.port.attachment, generation="stale-generation"))
        guests = first, replace(second, port=stale)
        with patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider") as provider:
            with self.assertRaisesRegex(ContainmentRejected, "attachment"), self.open_batch(guests=guests):
                self.fail("A stale attachment exposed a native provider")
            provider.assert_not_called()
        self.open_console.assert_not_called()
        self.assertIsNone(self.journal.active_run_id())

    def make_channels(self):
        self.trace = []
        channels = []
        for label, descriptor in (
            ("ethernet-parent", _ETHERNET_PARENT), ("ethernet-child", _ETHERNET_CHILD),
            ("monitor-parent", _MONITOR_PARENT), ("monitor-child", _MONITOR_CHILD),
        ):
            channel = MagicMock(spec=socket.socket, name=label, family=socket.AF_UNIX)
            channel.fileno.return_value = descriptor

            def closed(channel=channel, label=label):
                self.trace.append(label + "-closed")
                channel.fileno.return_value = -1

            channel.close.side_effect = closed
            channel.__enter__.return_value = channel

            def exit_channel(*_exc, channel=channel):
                if channel.fileno() != -1:
                    channel.close()

            channel.__exit__.side_effect = exit_channel
            channels.append(channel)
        return tuple(channels)

    def script_native_launch(self):
        self.channels = self.make_channels()
        self.broker, self.ethernet_child, self.monitor, self.monitor_child = self.channels
        self.child = Mock(pid=_PID)
        self.child.poll.return_value = None
        self.child.wait.side_effect = self.wait_for_child
        self.enterContext(patch("chameleon.qemu_native_launcher.open_qemu_launch_executable",
                                return_value=nullcontext((_EXECUTABLE_FD, EXECUTABLE))))
        self.enterContext(patch("chameleon.qemu_native_launcher.open_qemu_boot_inputs",
                                return_value=nullcontext((_KERNEL_FD, _INITRD_FD, None))))
        self.check_serial = self.enterContext(patch("chameleon.qemu_native_launcher._check_serial", return_value=LogIdentity(9, 54)))
        self.socketpair = self.enterContext(patch("chameleon.qemu_native_launcher.socket.socketpair",
                                                   side_effect=(self.channels[:2], self.channels[2:])))
        self.spawn = self.enterContext(patch("chameleon.qemu_native_launcher.spawn_guarded_qemu", side_effect=self.spawn_child))
        self.enterContext(patch("chameleon.qemu_native_launcher._open_directory", return_value=_PROCESS_DIR))
        self.enterContext(patch.object(os, "O_CLOEXEC", getattr(os, "O_CLOEXEC", 0o2000000), create=True))
        self.pipe2 = self.enterContext(patch("chameleon.qemu_native_launcher.os.pipe2", return_value=(_GATE_READER, _GATE_WRITER), create=True))
        self.pidfd_open = self.enterContext(patch("chameleon.qemu_native_launcher.os.pidfd_open", side_effect=self.open_owned_pidfd, create=True))
        self.inheritable = self.enterContext(patch("chameleon.qemu_native_launcher.os.get_inheritable", side_effect=self.inheritable_fd))
        self.close_fd = self.enterContext(patch("chameleon.qemu_native_launcher.os.close", side_effect=self.close_descriptor))
        self.release = self.enterContext(patch("chameleon.qemu_native_launcher.os.write", side_effect=self.release_guard))
        self.raw_pid_kill = self.enterContext(patch("chameleon.qemu_native_launcher.os.kill"))
        self.enterContext(patch.object(signal, "SIGKILL", getattr(signal, "SIGKILL", 9), create=True))
        self.signal_pidfd = self.enterContext(patch("chameleon.qemu_native_launcher.signal.pidfd_send_signal", create=True))
        self.await_child = self.enterContext(patch("chameleon.qemu_native_launcher._await_confined_qemu", side_effect=self.observe_child))

    def spawn_child(self, *_args, **_kwargs):
        self.trace.append("spawn")
        for endpoint in self.channels:
            endpoint.close.assert_not_called()
        return self.child

    def open_owned_pidfd(self, _pid, _flags):
        self.trace.append("pidfd-open")
        return _PIDFD

    def inheritable_fd(self, descriptor):
        if descriptor == _PIDFD:
            self.trace.append("pidfd-checked")
        return False

    def close_descriptor(self, descriptor):
        self.trace.append(f"close-fd-{descriptor}")

    def release_guard(self, descriptor, value):
        self.trace.append("release")
        self.assertIn("pidfd-open", self.trace)
        self.assertIn("pidfd-checked", self.trace)
        self.assertIn(f"close-fd-{_GATE_READER}", self.trace)
        self.assertNotIn(f"close-fd-{_GATE_WRITER}", self.trace)
        self.assertEqual((descriptor, value), (_GATE_WRITER, b"\x01"))
        return 1

    def wait_for_child(self, *, timeout):
        self.trace.append("wait")
        return -9

    def observe_child(self, child, pidfd, process, expected_argv, executable, policy, namespace, budget):
        self.trace.append("observe")
        self.assertEqual((child, pidfd, process, executable, policy, namespace, budget),
                         (self.child, _PIDFD, _PROCESS_DIR, EXECUTABLE, self.policy, self.namespace, self.budget))
        self.ethernet_child.close.assert_called_once_with()
        self.monitor_child.close.assert_called_once_with()
        self.release.assert_called_once_with(_GATE_WRITER, b"\x01")
        self.close_fd.assert_any_call(_GATE_WRITER)
        self.broker.close.assert_not_called()
        self.monitor.close.assert_not_called()
        argv, = self.spawn.call_args.args
        self.expected_argv = b"\0".join(word.encode("ascii") for word in argv) + b"\0"
        self.assertEqual(expected_argv, self.expected_argv)
        return BatchGeneration(_PID, _START_TICKS, sha256(expected_argv).hexdigest())

    def open_guest(self):
        owners = self.journal.reserve(RUN, NAMESPACE.boot_id)
        role = self.guests[0].port.attachment.machine_id
        owner = next(item for item in owners if item.member.machine_id == role)
        intent = self.journal.begin(owner, BatchOperation.START_PAUSED)
        return _open_direct_qemu_guest(intent, guest=self.guests[0], policy=self.policy, namespace=self.namespace,
                                       serial_fd=_SERIAL_FD, budget=self.budget)

    def assert_child_reaped_through_owned_pidfd(self):
        self.pidfd_open.assert_called_once_with(_PID, 0)
        self.assertEqual(self.signal_pidfd.call_count, 1)
        self.assertEqual(self.signal_pidfd.call_args.args[:2], (_PIDFD, signal.SIGKILL))
        self.child.wait.assert_called_once()
        self.assertGreater(self.child.wait.call_args.kwargs["timeout"], 0)
        self.close_fd.assert_any_call(_PIDFD)
        self.raw_pid_kill.assert_not_called()
        self.child.kill.assert_not_called()
        self.child.terminate.assert_not_called()
        self.child.send_signal.assert_not_called()

    def test_only_enrolled_descriptors_survive_spawn_and_owned_child_retires(self):
        self.script_native_launch()
        with self.open_guest() as guest:
            self.assertEqual(self.trace[0], "spawn")
            for event in ("ethernet-child-closed", "monitor-child-closed", "release", f"close-fd-{_GATE_WRITER}"):
                self.assertLess(self.trace.index(event), self.trace.index("observe"))
            self.assertIs(guest.started.candidate.broker, self.broker)
            self.assertIs(guest.monitor, self.monitor)
            self.assertEqual(guest.started.generation, BatchGeneration(_PID, _START_TICKS, sha256(self.expected_argv).hexdigest()))
            self.assertEqual((guest.started.candidate.profile.expected_backend_fd, guest.started.candidate.profile.expected_monitor_fd),
                             (_ETHERNET_CHILD, _MONITOR_CHILD))
            self.assertEqual(guest.started.candidate.enrollment.port, self.guests[0].port)
            self.signal_pidfd.assert_not_called()
        argv, = self.spawn.call_args.args
        self.assertEqual(argv[1:4], ("-S", "-nodefaults", "-no-user-config"))
        self.assertEqual((argv[argv.index("-kernel") + 1], argv[argv.index("-initrd") + 1]),
                         (f"/proc/self/fd/{_KERNEL_FD}", f"/proc/self/fd/{_INITRD_FD}"))
        self.spawn.assert_called_once_with(argv, executable_fd=_EXECUTABLE_FD,
                                          inherited=(_KERNEL_FD, _INITRD_FD, _SERIAL_FD, _ETHERNET_CHILD, _MONITOR_CHILD),
                                          release_fd=_GATE_READER,
                                          serial_limit_bytes=self.policy.serial_limit_bytes, source_uid=UID, budget=self.budget)
        self.pipe2.assert_called_once_with(os.O_CLOEXEC)
        self.assertEqual(self.socketpair.call_args_list, [call(socket.AF_UNIX, socket.SOCK_STREAM)] * 2)
        self.assert_child_reaped_through_owned_pidfd()
        self.broker.close.assert_called_once_with()
        self.monitor.close.assert_called_once_with()

    def test_launch_fault_after_spawn_reaps_the_exact_child_and_closes_both_pairs(self):
        self.script_native_launch()
        fault = ContainmentRejected("scripted paused runtime did not match its launch")
        self.await_child.side_effect = fault
        with self.assertRaises(ContainmentRejected) as caught, self.open_guest():
            self.fail("Unverified process was handed to batch control")
        self.assertIs(caught.exception, fault)
        self.release.assert_called_once_with(_GATE_WRITER, b"\x01")
        for event in ("ethernet-child-closed", "monitor-child-closed", f"close-fd-{_GATE_WRITER}"):
            self.assertLess(self.trace.index(event), self.trace.index("wait"))
        self.assert_child_reaped_through_owned_pidfd()
        for endpoint in self.channels:
            endpoint.close.assert_called_once_with()

    def test_changed_serial_inode_refuses_before_spawn_and_releases_both_pairs(self):
        self.script_native_launch()
        self.check_serial.side_effect = (LogIdentity(9, 54), LogIdentity(9, 55))
        with self.assertRaisesRegex(ContainmentRejected, "serial inode changed"), self.open_guest():
            self.fail("Changed console inode was used for launch")
        self.assertEqual(self.check_serial.call_args_list, [call(_SERIAL_FD, UID)] * 2)
        self.spawn.assert_not_called()
        self.pidfd_open.assert_not_called()
        for endpoint in self.channels:
            endpoint.close.assert_called_once_with()

    def assert_unreleased_guard_reaped(self):
        self.release.assert_not_called()
        self.await_child.assert_not_called()
        self.assertEqual(self.close_fd.call_args_list.count(call(_GATE_READER)), 1)
        self.assertEqual(self.close_fd.call_args_list.count(call(_GATE_WRITER)), 1)
        self.assertLess(self.trace.index(f"close-fd-{_GATE_WRITER}"), self.trace.index("wait"))
        self.child.wait.assert_called_once_with(timeout=5)
        self.raw_pid_kill.assert_not_called()
        self.child.kill.assert_not_called()
        self.child.terminate.assert_not_called()
        self.child.send_signal.assert_not_called()
        for endpoint in self.channels:
            endpoint.close.assert_called_once_with()

    def test_lost_pidfd_authority_closes_release_gate_and_reaps_without_raw_signalling(self):
        self.script_native_launch()
        self.pidfd_open.side_effect = OSError("scripted process pin unavailable")
        with self.assertRaises(RecoveryRequired), self.open_guest():
            self.fail("A process without a pidfd reached batch control")
        self.pidfd_open.assert_called_once_with(_PID, 0)
        self.signal_pidfd.assert_not_called()
        self.assert_unreleased_guard_reaped()

    def test_inheritable_pidfd_is_not_sufficient_to_release_the_guard(self):
        self.script_native_launch()
        self.inheritable.side_effect = lambda descriptor: descriptor == _PIDFD
        with self.assertRaisesRegex(RecoveryRequired, "pidfd is inheritable"), self.open_guest():
            self.fail("An inheritable pidfd authorized QEMU execution")
        self.inheritable.assert_any_call(_PIDFD)
        self.assert_unreleased_guard_reaped()

    def test_cancellation_during_spawn_closes_release_gate_and_reaps_owned_guard(self):
        self.script_native_launch()
        cancelled = Event()
        self.budget = replace(self.budget, cancellation=cancelled)

        def spawn_then_cancel(*args, **kwargs):
            child = self.spawn_child(*args, **kwargs)
            cancelled.set()
            return child

        self.spawn.side_effect = spawn_then_cancel
        with self.assertRaises(RunCancelled), self.open_guest():
            self.fail("Cancelled launch reached batch control")
        self.spawn.assert_called_once()
        self.assert_unreleased_guard_reaped()


if __name__ == "__main__":
    unittest.main()
