# SPDX-License-Identifier: GPL-3.0-or-later
"""Pinned QEMU stream attachment with only scripted process and socket metadata."""

import errno
import socket
import stat
import unittest
from dataclasses import replace
from hashlib import sha256
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

from chameleon import qemu_stream_attachment as attachment
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.probe_profile import PROBE_KERNEL_COMMAND_LINE, UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchMember, BatchOwner
from chameleon.qemu_direct_launch import build_direct_qemu_argv
from chameleon.qemu_executable import QemuExecutableError, QemuExecutableFacts
from chameleon.qemu_stream_launch import NativeQemuBinding, QemuStreamLaunchProfile
from chameleon.unix_stream_diag import UnixSocketIdentity
from chameleon.unix_stream_peer import UnixStreamPair, UnixStreamPeerError
from test_qemu_runtime import BINDING, CMDLINE, DOMAIN, INITRD, KERNEL, PID, UUID, proc_stat
from test_qemu_stream_launch import ACTIVE_ID, BACKEND, BACKEND_FD, GUEST_MAC, MONITOR_FD, NIC, PCI_SLOT, stream_argv


PROC_ROOT = 20
PROCESS_DIR = 21
PROC_FDS = 22
PIDFD = 23
DUPLICATE = 24
OBSERVED_PROCESS_DIR = 25
BROKER_FD = 26
LOCAL_TID = 1972
START_TICKS = 8413
SOCKET_DEV = 17
SOCKET_INODE = 893211
BACKEND_INODE = 893212
NAMESPACE = NetworkNamespaceIdentity(boot_id="b0835684-ecdd-43fc-9ef3-d8a65dca06d7", device=3, inode=41)
PAIR = UnixStreamPair(NAMESPACE, 443811, UnixSocketIdentity(893210, 9011), UnixSocketIdentity(SOCKET_INODE, 9012))
EXECUTABLE = QemuExecutableFacts("/usr/bin/qemu-system-x86_64", "b" * 64, 31, 214, 1024, 0, 0, 0o755, 12, 13)
ARGV = stream_argv()
PROFILE = QemuStreamLaunchProfile(
    binding=BINDING, domain_name=DOMAIN, active_id=ACTIVE_ID, kernel_path=KERNEL, initrd_path=INITRD,
    kernel_cmdline=PROBE_KERNEL_COMMAND_LINE, expected_mac=GUEST_MAC, expected_backend_fd=BACKEND_FD,
    pci_slot=PCI_SLOT,
)
MONITOR_OWNER = BatchOwner("a" * 32, NAMESPACE.boot_id, BatchMember("alpha", "sender", UUID), "b" * 32)
MONITOR_PROFILE = replace(
    PROFILE, binding=NativeQemuBinding(UUID), active_id=None, domain_name=f"chameleon-{MONITOR_OWNER.launch_id}",
    kernel_cmdline=UDP_PEER_PROBE_KERNEL_COMMAND_LINE, expected_monitor_fd=MONITOR_FD,
    firmware_directory="/var/lib/chameleon/lab/firmware",
)
MONITOR_ARGV = "\0".join((
    *build_direct_qemu_argv(MONITOR_OWNER, MONITOR_PROFILE, serial_fd=33, vcpus=1, memory_mib=256), "",
)).encode("ascii")


class QemuStreamAttachmentTests(unittest.TestCase):
    def setUp(self):
        self.cancel = Event()
        self.budget = Budget("fixture-run", monotonic() + 5, self.cancel)
        self.namespace = PinnedNetworkNamespace(PROC_ROOT, -1, NAMESPACE)
        self.calls = Mock()
        self.observed_argv = ARGV
        self.socket_inode = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o777, st_dev=SOCKET_DEV, st_ino=SOCKET_INODE)
        self.proc_dir_inode = SimpleNamespace(st_mode=stat.S_IFDIR | 0o555, st_dev=4, st_ino=321)
        self.fd_dir_inode = SimpleNamespace(st_mode=stat.S_IFDIR | 0o500, st_dev=4, st_ino=322)
        self.read = Mock(side_effect=self.read_entry)
        self.stat = Mock(side_effect=self.stat_entry)
        self.fstat = Mock(side_effect=self.fstat_entry)
        self.readlink = Mock(return_value=f"socket:[{SOCKET_INODE}]")
        self.close = Mock()
        self.inheritable = Mock(return_value=False)
        self.pidfd = Mock(return_value=PIDFD)
        self.os = SimpleNamespace(pidfd_open=self.pidfd, get_inheritable=self.inheritable,
                                  close=self.close, readlink=self.readlink, fstat=self.fstat, stat=self.stat)
        self.poll = Mock()
        self.poll.poll.return_value = []
        self.select = SimpleNamespace(poll=Mock(return_value=self.poll), POLLIN=1)
        self.syscall = Mock(side_effect=[DUPLICATE, 0, 0])
        self.libc = Mock(return_value=SimpleNamespace(syscall=self.syscall))
        self.peer = MagicMock()
        self.peer.__enter__.return_value = self.peer
        self.peer.fileno.return_value = DUPLICATE
        self.socket_constructor = Mock(return_value=self.peer)
        self.broker = Mock(spec=socket.socket, family=1)
        self.broker.fileno.return_value = BROKER_FD
        self.socket_module = SimpleNamespace(socket=self.socket_constructor, AF_UNIX=1, SOCK_STREAM=1, SOCK_NONBLOCK=2048)
        self.pair = Mock(return_value=PAIR)
        self.open_dir = Mock(side_effect=self.open_directory)
        self.require_procfs = Mock()
        self.require_pidns = Mock()
        self.executable = Mock()
        self.recheck = Mock()
        self.native = Mock(return_value=True)
        for name, mock in (
            ("pidfd", self.pidfd), ("syscall", self.syscall), ("pair", self.pair), ("executable", self.executable),
            ("link", self.readlink), ("candidate", self.socket_constructor), ("read", self.read),
        ):
            self.calls.attach_mock(mock, name)
        for name, value in (
            ("_native_abi", self.native), ("os", self.os), ("select", self.select), ("socket", self.socket_module),
            ("_open_directory", self.open_dir), ("_require_procfs", self.require_procfs),
            ("_require_caller_pid_namespace", self.require_pidns), ("_read_entry", self.read),
            ("_recheck_qemu_executable", self.executable), ("inspect_unix_stream_pair", self.pair),
            ("get_native_id", Mock(return_value=LOCAL_TID)),
        ):
            self.enterContext(patch.object(attachment, name, value))
        self.enterContext(patch.object(attachment.ctypes, "CDLL", self.libc))
        self.enterContext(patch.object(self.namespace, "recheck", self.recheck))

    def read_entry(self, directory, name, _limit):
        self.assertEqual(directory, OBSERVED_PROCESS_DIR)
        return {"stat": proc_stat(), "cmdline": self.observed_argv}[name]

    def fstat_entry(self, fd):
        return {PROCESS_DIR: self.proc_dir_inode, OBSERVED_PROCESS_DIR: self.proc_dir_inode,
                PROC_FDS: self.fd_dir_inode, DUPLICATE: self.socket_inode}[fd]

    def stat_entry(self, name, *, dir_fd, follow_symlinks):
        self.assertFalse(follow_symlinks)
        return {(PROC_ROOT, str(PID)): self.proc_dir_inode, (OBSERVED_PROCESS_DIR, "fd"): self.fd_dir_inode}[dir_fd, name]

    def open_directory(self, _stack, name, *, parent=None):
        return {(PROC_ROOT, str(PID)): OBSERVED_PROCESS_DIR, (OBSERVED_PROCESS_DIR, "fd"): PROC_FDS}[parent, name]

    def inspect(self, **overrides):
        inputs = {
            "broker": self.broker, "process_dir": PROCESS_DIR, "profile": PROFILE, "pid": PID,
            "start_ticks": START_TICKS, "executable": EXECUTABLE, "namespace": self.namespace,
            "budget": self.budget, "operator_authorized": True,
        }
        return attachment.inspect_pinned_qemu_stream(**(inputs | overrides))

    def inspect_monitor(self, **options):
        self.observed_argv = MONITOR_ARGV
        return attachment.inspect_pinned_qemu_monitor(
            monitor=self.broker, process_dir=PROCESS_DIR, profile=MONITOR_PROFILE, pid=PID, start_ticks=START_TICKS,
            executable=EXECUTABLE, namespace=self.namespace, budget=self.budget, operator_authorized=True, **options,
        )

    def read_monitor_slots(self, *backend_observations):
        observations = iter(backend_observations)

        def readlink(name, *, dir_fd):
            self.assertEqual(dir_fd, PROC_FDS)
            if name == str(MONITOR_FD):
                return f"socket:[{SOCKET_INODE}]"
            self.assertEqual(name, str(BACKEND_FD))
            observation = next(observations)
            if isinstance(observation, OSError):
                raise observation
            return observation

        self.readlink.side_effect = readlink

    def syscall_args(self):
        return [tuple(getattr(arg, "value", arg) for arg in request.args) for request in self.syscall.call_args_list]

    def test_brackets_exact_remote_slot_with_kcmp_and_reciprocal_pair_check(self):
        result = self.inspect()
        self.assertEqual((result.pid, result.start_ticks, result.argv_sha256, result.backend_fd, result.pair),
                         (PID, START_TICKS, sha256(ARGV).hexdigest(), BACKEND_FD, PAIR))
        self.pidfd.assert_called_once_with(PID, 0)
        kcmp = (312, PID, LOCAL_TID, 0, BACKEND_FD, DUPLICATE)
        self.assertEqual(self.syscall_args(), [(438, PIDFD, BACKEND_FD, 0), kcmp, kcmp])
        self.socket_constructor.assert_called_once_with(1, 1 | 2048, 0, fileno=DUPLICATE)
        self.pair.assert_called_once_with(self.broker, self.peer, namespace=self.namespace, budget=self.budget,
                                         operator_authorized=True)
        self.require_procfs.assert_called_once_with(PROCESS_DIR)
        self.require_pidns.assert_called_once_with(PROC_ROOT)
        steps = [item[0] for item in self.calls.mock_calls]
        duplicate, first_kcmp, last_kcmp = [index for index, name in enumerate(steps) if name == "syscall"]
        self.assertLess(steps.index("executable"), duplicate)
        self.assertLess(first_kcmp, steps.index("pair"))
        self.assertLess(steps.index("pair"), last_kcmp)
        self.assertTrue(all(request.args[0] == str(BACKEND_FD) for request in self.readlink.call_args_list))
        self.assertGreaterEqual(self.recheck.call_count, 2)
        self.assert_released_duplicate()

    def assert_released_duplicate(self):
        self.assertEqual(self.close.call_args_list.count(call(PIDFD)), 1)
        duplicate_closures = self.close.call_args_list.count(call(DUPLICATE)) + self.peer.close.call_count
        duplicate_closures += self.peer.__exit__.call_count
        self.assertEqual(duplicate_closures, 1)
        self.assertNotIn(call(PROCESS_DIR), self.close.call_args_list)
        self.peer.recv.assert_not_called()
        self.peer.send.assert_not_called()
        self.peer.settimeout.assert_not_called()
        self.peer.setblocking.assert_not_called()
        self.broker.recv.assert_not_called()
        self.broker.send.assert_not_called()
        self.broker.close.assert_not_called()

    def test_missing_backend_refuses_strict_monitor_observation(self):
        self.read_monitor_slots(FileNotFoundError(errno.ENOENT, "backend closed"))
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect_monitor()
        self.syscall.assert_not_called()
        self.pair.assert_not_called()

    def test_native_stop_reobserves_exact_qmp_slot_after_backend_closes(self):
        missing = FileNotFoundError(errno.ENOENT, "backend closed")
        for first in (missing, f"socket:[{BACKEND_INODE}]"):
            with self.subTest(first=first):
                for mock in (self.close, self.peer, self.pair, self.syscall):
                    mock.reset_mock()
                self.syscall.side_effect = [DUPLICATE, 0, 0]
                self.read_monitor_slots(first, missing)

                result = self.inspect_monitor(backend_may_be_absent=True)

                self.assertEqual(result, attachment.QemuMonitorAttachment(
                    PID, START_TICKS, sha256(MONITOR_ARGV).hexdigest(), MONITOR_FD, PAIR,
                ))
                monitor_kcmp = (312, PID, LOCAL_TID, 0, MONITOR_FD, DUPLICATE)
                self.assertEqual(self.syscall_args(), [(438, PIDFD, MONITOR_FD, 0), monitor_kcmp, monitor_kcmp])
                self.pair.assert_called_once_with(self.broker, self.peer, namespace=self.namespace, budget=self.budget,
                                                 operator_authorized=True)
                self.assert_released_duplicate()

    def test_native_stop_refuses_backend_errors_or_unexpected_present_slots(self):
        original = f"socket:[{BACKEND_INODE}]"
        missing = FileNotFoundError(errno.ENOENT, "backend closed")
        for reason, observations, pair_count in (
            ("permission denied", (PermissionError(errno.EACCES, "backend access denied"),), 0),
            ("wrong type", ("anon_inode:[eventpoll]",), 0),
            ("monitor alias", (f"socket:[{SOCKET_INODE}]",), 0),
            ("present again", (missing, original), 1),
            ("replaced while observing", (original, f"socket:[{BACKEND_INODE + 1}]"), 1),
        ):
            with self.subTest(reason=reason):
                for mock in (self.close, self.peer, self.pair, self.syscall):
                    mock.reset_mock()
                self.syscall.side_effect = [DUPLICATE, 0, 0]
                self.read_monitor_slots(*observations)

                with self.assertRaises(attachment.QemuStreamAttachmentError):
                    self.inspect_monitor(backend_may_be_absent=True)

                self.assertEqual(self.pair.call_count, pair_count)
                if pair_count:
                    self.assert_released_duplicate()
                else:
                    self.syscall.assert_not_called()
                    self.close.assert_called_once_with(PIDFD)

    def test_does_not_duplicate_when_generation_or_executable_is_unverified(self):
        def stale_entry(directory, name, limit):
            return proc_stat(START_TICKS + 1) if name == "stat" else self.read_entry(directory, name, limit)

        self.read.side_effect = stale_entry
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.read.side_effect = self.read_entry
        self.executable.side_effect = QemuExecutableError("unexpected mapped executable owner")
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.syscall.assert_not_called()
        self.pair.assert_not_called()

    def test_rejects_executable_facts_for_a_different_path_before_observation(self):
        executable = replace(EXECUTABLE, path="/opt/reviewed-qemu/bin/qemu-system-x86_64")
        with self.assertRaisesRegex(attachment.QemuStreamAttachmentError, "differs from the enrolled stream launch path"):
            self.inspect(executable=executable)
        self.require_procfs.assert_not_called()
        self.pidfd.assert_not_called()

    def test_rejects_valid_argv_for_a_different_launch_enrollment_before_acquiring_pidfd(self):
        other_uuid = "12345678-1234-4234-8234-123456789abd"
        other_mac = bytes.fromhex("525400123457")
        other_fd = BACKEND_FD + 1
        cases = (
            ("UUID", replace(PROFILE, binding=replace(BINDING, domain_uuid=other_uuid)),
             stream_argv(baseline=tuple(other_uuid if word == UUID else word for word in CMDLINE))),
            ("MAC", replace(PROFILE, expected_mac=other_mac), stream_argv(nic=NIC | {"mac": other_mac.hex(":")})),
            ("FD", replace(PROFILE, expected_backend_fd=other_fd),
             stream_argv(backend=BACKEND | {"addr": {"type": "fd", "str": str(other_fd)}})),
        )
        for changed, other_profile, other_argv in cases:
            with self.subTest(changed=changed):
                self.assertNotEqual(other_argv, ARGV)
                self.assertEqual(other_profile.inspect(other_argv).argv_sha256, sha256(other_argv).hexdigest())
                self.observed_argv = other_argv
                with self.assertRaises(attachment.QemuStreamAttachmentError):
                    self.inspect()
        self.pidfd.assert_not_called()
        self.syscall.assert_not_called()
        self.pair.assert_not_called()

    def test_valid_but_different_raw_argv_after_peer_verification_refuses_receipt(self):
        reordered_argv = stream_argv(backend=dict(reversed(tuple(BACKEND.items()))))
        self.assertNotEqual(reordered_argv, ARGV)
        self.assertEqual(PROFILE.inspect(reordered_argv).backend_fd, BACKEND_FD)
        snapshots = iter((ARGV, reordered_argv))

        def read_changing_argv(directory, name, limit):
            self.assertEqual(directory, OBSERVED_PROCESS_DIR)
            return next(snapshots) if name == "cmdline" else self.read_entry(directory, name, limit)

        self.read.side_effect = read_changing_argv
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.pair.assert_called_once()
        self.assertEqual(len(self.syscall_args()), 2)
        self.assert_released_duplicate()

    def test_failed_descriptor_acquisition_releases_owned_references(self):
        self.syscall.side_effect = [-1]
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.assertEqual(self.syscall_args(), [(438, PIDFD, BACKEND_FD, 0)])
        self.close.assert_called_once_with(PIDFD)
        self.socket_constructor.assert_not_called()
        self.pair.assert_not_called()

    def test_exited_process_refuses_and_preserves_the_borrowed_process_anchor(self):
        self.poll.poll.return_value = [(PIDFD, 1)]
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.syscall.assert_not_called()
        self.close.assert_called_once_with(PIDFD)

    def test_proc_replacement_after_pidfd_refuses_prior_to_the_duplicate(self):
        replacement = SimpleNamespace(**(vars(self.proc_dir_inode) | {"st_ino": self.proc_dir_inode.st_ino + 1}))
        self.stat.side_effect = [self.proc_dir_inode, replacement]
        with self.assertRaisesRegex(attachment.QemuStreamAttachmentError, "anchored proc directory"):
            self.inspect()
        self.syscall.assert_not_called()
        self.close.assert_called_once_with(PIDFD)

    def test_inheritable_pidfd_or_duplicate_never_reaches_peer_inspection(self):
        self.inheritable.return_value = True
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.syscall.assert_not_called()
        self.close.assert_called_once_with(PIDFD)
        self.close.reset_mock()

        self.inheritable.side_effect = [False, True]
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.assertEqual(self.syscall_args(), [(438, PIDFD, BACKEND_FD, 0)])
        self.socket_constructor.assert_not_called()
        self.pair.assert_not_called()
        self.assert_released_duplicate()

    def test_refuses_nonmatching_remote_inode_and_duplicate_identity(self):
        self.readlink.return_value = "anon_inode:[eventpoll]"
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.pair.assert_not_called()

        self.close.reset_mock()
        self.syscall.side_effect = [DUPLICATE, 0, 0]
        self.readlink.return_value = f"socket:[{SOCKET_INODE}]"
        self.fstat.side_effect = lambda fd: (
            SimpleNamespace(**(vars(self.socket_inode) | {"st_ino": SOCKET_INODE + 1})) if fd == DUPLICATE
            else self.fstat_entry(fd)
        )
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.pair.assert_not_called()
        self.assert_released_duplicate()

    def test_refuses_changed_slot_on_either_side_of_peer_verification(self):
        for statuses, pair_count in (([DUPLICATE, 1], 0), ([DUPLICATE, 0, 1], 1)):
            with self.subTest(statuses=statuses):
                for mock in (self.close, self.peer, self.pair):
                    mock.reset_mock()
                self.syscall.side_effect = statuses
                with self.assertRaises(attachment.QemuStreamAttachmentError):
                    self.inspect()
                self.assertEqual(self.pair.call_count, pair_count)
                self.assert_released_duplicate()

    def test_refuses_a_different_socket_inode_after_valid_reciprocal_evidence(self):
        self.readlink.side_effect = [f"socket:[{SOCKET_INODE}]", f"socket:[{SOCKET_INODE + 1}]"]
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.pair.assert_called_once()
        self.assertEqual(len(self.syscall_args()), 2)
        self.assert_released_duplicate()

    def test_foreign_peer_and_late_namespace_change_refuse(self):
        self.pair.return_value = replace(PAIR, peer=replace(PAIR.peer, inode=PAIR.peer.inode + 1))
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.assert_released_duplicate()

        self.close.reset_mock()
        self.peer.reset_mock()
        self.syscall.side_effect = [DUPLICATE, 0, 0]
        self.pair.return_value = PAIR
        self.recheck.side_effect = [None, HostLinkIdentityError("observed namespace changed")]
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.assert_released_duplicate()

    def test_peer_rejection_or_cancellation_does_not_return_a_receipt_and_still_closes(self):
        self.pair.side_effect = UnixStreamPeerError("not reciprocal")
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.assert_released_duplicate()

        self.close.reset_mock()
        self.peer.reset_mock()
        self.syscall.side_effect = [DUPLICATE, 0, 0]

        def cancel_during_pair(*_args, **_kwargs):
            self.cancel.set()
            return PAIR

        self.pair.side_effect = cancel_during_pair
        with self.assertRaises(RunCancelled):
            self.inspect()
        self.assert_released_duplicate()

    def test_refuses_missing_authentication_or_platform_without_observing_descriptors(self):
        for opts in ({"operator_authorized": 1}, {"namespace": object()}, {"pid": True}, {"broker": object()},
                     {"profile": PROFILE.inspect(ARGV)}):
            with self.subTest(opts=opts), self.assertRaises(attachment.QemuStreamAttachmentError):
                self.inspect(**opts)
        self.broker.family = socket.AF_INET
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.broker.family = self.socket_module.AF_UNIX
        self.broker.fileno.return_value = -1
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.native.return_value = False
        with self.assertRaises(attachment.QemuStreamAttachmentError):
            self.inspect()
        self.pidfd.assert_not_called()
        self.read.assert_not_called()
        self.pair.assert_not_called()


if __name__ == "__main__":
    unittest.main()
