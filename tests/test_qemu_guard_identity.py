# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic Linux observations for a QEMU guard held before exec."""

from contextlib import ExitStack
from dataclasses import FrozenInstanceError, replace
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import qemu_guard_identity as guard
from chameleon.controller import Budget, ContainmentRejected, RunCancelled
from chameleon.virtualization import PreflightError


PID, INPUT_FD, DUP_FD = 351, 8, 17
PROC, CALLER, FDINFO, PROCESS = 20, 21, 22, 23
PID_NS, TIME_NS = (10, 200), (10, 201)
PIDFS = (11, 2**40 + 1)
BOOT = "bc102136-6324-4781-87ca-96ee49ffca82"
FDINFO_BYTES = f"pos:\t0\nflags:\t02000002\nmnt_id:\t6\nino:\t{PIDFS[1]}\nPid:\t351\nNSpid:\t351\n".encode("ascii")
IDENTITY = guard.QemuGuardIdentity(PID, BOOT, 321, 3, 88, *PID_NS, *TIME_NS, 3, 1, *PIDFS)


def metadata(device, inode):
    return SimpleNamespace(st_dev=device, st_ino=inode)


def process_stat(ticks):
    return b"351 (Linux guard (owned)) S " + b"0 " * 18 + f"{ticks}\n".encode("ascii")


class GuardIdentityTests(unittest.TestCase):
    def setUp(self):
        self.cancel = Event()
        self.budget = Budget("guard-observation", monotonic() + 5, self.cancel)
        self.flags = SimpleNamespace(POLLIN=1, poll=Mock())
        self.watcher = self.flags.poll.return_value
        self.watcher.poll.return_value = []
        self.os = SimpleNamespace(
            close=Mock(), getpid=Mock(return_value=401),
            fstat=Mock(side_effect={PROC: metadata(3, 1), PROCESS: metadata(3, 88)}.__getitem__),
            stat=Mock(return_value=metadata(3, 1)),
        )
        self.duplicate = Mock(return_value=DUP_FD)
        self.pidfs = Mock(return_value=PIDFS)
        self.read = Mock(side_effect=self._default_read)
        self.caller_context = Mock()
        self.anchor = Mock()
        self.namespaces = Mock(return_value=(PID_NS, TIME_NS))
        self.boot = Mock(return_value=BOOT)
        self.enterContext(patch.multiple(
            guard, os=self.os, select=self.flags, _native_abi=Mock(return_value=True), get_native_id=Mock(return_value=402),
            _duplicate_pidfd=self.duplicate, _pidfs_identity=self.pidfs,
            _require_procfs=Mock(), _require_caller_pid_namespace=self.caller_context,
            _open_directory=Mock(side_effect=[PROC, FDINFO, PROCESS]), _descend=Mock(return_value=CALLER),
            _read_entry=self.read, _namespace_identities=self.namespaces, _boot_id=self.boot,
            _require_process_anchor=self.anchor,
        ))

    @staticmethod
    def _default_read(directory, name, limit):
        return {
            (FDINFO, str(DUP_FD), guard._MAX_FDINFO): FDINFO_BYTES,
            (PROCESS, "stat", guard._MAX_STAT): process_stat(321),
        }[(directory, name, limit)]

    def test_two_bracketed_samples_use_one_private_pidfd_and_enter_original_context(self):
        identity = guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        self.assertEqual(identity, IDENTITY)
        with self.assertRaises(FrozenInstanceError):
            identity.pid = 999
        self.duplicate.assert_called_once_with(INPUT_FD)
        self.assertEqual(self.pidfs.call_args_list, [call(DUP_FD)] * 2)
        self.watcher.register.assert_called_once_with(DUP_FD, 1)
        self.assertEqual(self.watcher.poll.call_args_list, [call(0), call(0)])
        self.assertEqual(self.caller_context.call_args_list, [call(PROC), call(PROC)])
        self.assertEqual(self.anchor.call_args_list, [call(PROC, PID, PROCESS, PROCESS)] * 2)
        self.assertEqual([sample.args[1:] for sample in self.namespaces.call_args_list], [(PROC, CALLER), (PROC, PROCESS)] * 2)
        self.assertEqual(self.read.call_args_list, [
            call(FDINFO, str(DUP_FD), guard._MAX_FDINFO),
            call(PROCESS, "stat", guard._MAX_STAT),
            call(PROCESS, "stat", guard._MAX_STAT),
            call(FDINFO, str(DUP_FD), guard._MAX_FDINFO),
        ])
        self.os.close.assert_called_once_with(DUP_FD)

    def test_refuses_unrelated_pidfd_before_opening_target(self):
        self.read.side_effect = None
        self.read.return_value = FDINFO_BYTES.replace(b"351", b"354")
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        self.assertEqual(guard._open_directory.call_count, 2)
        self.anchor.assert_not_called()
        self.os.close.assert_called_once_with(DUP_FD)

    def test_rejects_ready_pidfd_before_any_proc_read(self):
        self.watcher.poll.return_value = [(DUP_FD, 1)]
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        guard._open_directory.assert_not_called()
        self.os.close.assert_called_once_with(DUP_FD)

    def test_rejects_exit_after_sampling(self):
        self.watcher.poll.side_effect = [[], [(DUP_FD, 1)]]
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        self.assertEqual(self.anchor.call_count, 2)
        self.os.close.assert_called_once_with(DUP_FD)

    def test_changed_pidfs_identity_refuses_even_when_pid_and_proc_match(self):
        self.pidfs.side_effect = [PIDFS, (PIDFS[0], PIDFS[1] + 1)]
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        self.assertEqual(self.anchor.call_count, 2)
        self.os.close.assert_called_once_with(DUP_FD)

    def test_rejects_foreign_time_namespace(self):
        self.namespaces.side_effect = [(PID_NS, TIME_NS), (PID_NS, (10, 206))]
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        self.anchor.assert_not_called()

    def test_rejects_changed_caller_and_process_time_namespace(self):
        self.namespaces.side_effect = [(PID_NS, TIME_NS)] * 2 + [(PID_NS, (10, 206))] * 2
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        self.assertEqual(self.anchor.call_count, 2)

    def test_rejects_changed_start_ticks(self):
        self.read.side_effect = [FDINFO_BYTES, process_stat(321), process_stat(322), FDINFO_BYTES]
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)

    def test_rejects_changed_boot_or_noncanonical_boot_id(self):
        self.boot.side_effect = [BOOT, "bc102136-6324-4781-87ca-96ee49ffca83"]
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        self.boot.side_effect = None
        self.boot.return_value = BOOT.upper()
        guard._open_directory.side_effect = [PROC, FDINFO, PROCESS]
        with self.assertRaisesRegex(guard.QemuGuardIdentityError, "UUID"):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)

    def test_rejects_a_changed_proc_root_or_foreign_proc_view(self):
        self.os.stat.side_effect = [metadata(3, 1), metadata(89, 1)]
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        self.caller_context.side_effect = PreflightError("unexpected PID namespace")
        guard._open_directory.side_effect = [PROC, FDINFO, PROCESS]
        with self.assertRaises(guard.QemuGuardIdentityError):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)

    def test_cancellation_and_invalid_identity_refuse_before_duplication(self):
        for pid, fd in ((True, INPUT_FD), (1, INPUT_FD), (PID, False), (PID, -1)):
            with self.subTest(pid=pid, fd=fd), self.assertRaises(guard.QemuGuardIdentityError):
                guard.read_qemu_guard_identity(pid, fd, self.budget)
        self.cancel.set()
        with self.assertRaises(RunCancelled):
            guard.read_qemu_guard_identity(PID, INPUT_FD, self.budget)
        self.duplicate.assert_not_called()


class IdentityValueTests(unittest.TestCase):
    def test_rejects_invalid_persisted_values_in_every_identity_field(self):
        for edits in (
            {"pid": True}, {"pid": 2**31}, {"boot_id": BOOT.upper()},
            {"boot_id": "00000000-0000-0000-0000-000000000000"}, {"boot_id": "x" * 36},
            {"start_ticks": 0}, {"process_device": 4}, {"process_inode": -1}, {"pid_namespace_device": True},
            {"pid_namespace_inode": 2**64}, {"time_namespace_device": -1}, {"time_namespace_inode": False},
            {"proc_mount_device": 2**64}, {"proc_mount_inode": 0}, {"pidfd_device": True}, {"pidfd_inode": 2**64},
        ):
            with self.subTest(edits=edits), self.assertRaises(guard.QemuGuardIdentityError):
                replace(IDENTITY, **edits)


class PidfdInfoTests(unittest.TestCase):
    def test_pidfd_info_requires_exact_process_and_single_level_pid_namespace(self):
        guard._require_pidfd_info(FDINFO_BYTES, PID, PIDFS[1])
        for bad in (
            FDINFO_BYTES.replace(b"Pid:\t351", b"Pid:\t-1"),
            FDINFO_BYTES.replace(b"NSpid:\t351", b"NSpid:\t351\t9"),
            FDINFO_BYTES.replace(b"02000002", b"02000202"),
            FDINFO_BYTES.replace(str(PIDFS[1]).encode("ascii"), b"1"),
            FDINFO_BYTES + b"Pid:\t351\n",
            FDINFO_BYTES.removesuffix(b"\n"),
            b"pos:\t0\nflags:\t02000002\n",
        ):
            with self.subTest(bad=bad), self.assertRaises(guard.QemuGuardIdentityError):
                guard._require_pidfd_info(bad, PID, PIDFS[1])

    def test_pidfs_requires_the_right_filesystem_before_reading_the_full_inode(self):
        for magic, status in ((guard._PID_FS_MAGIC, 0), (0x09041934, 0), (guard._PID_FS_MAGIC, -1)):
            def fstatfs(_descriptor, result):
                result[0] = magic
                return status

            with (
                self.subTest(magic=magic, status=status),
                patch.object(guard.ctypes, "sizeof", return_value=8),
                patch.object(guard.ctypes, "CDLL", return_value=SimpleNamespace(fstatfs=Mock(side_effect=fstatfs))) as cdll,
                patch.object(guard, "os", SimpleNamespace(fstat=Mock(return_value=metadata(*PIDFS)))),
            ):
                if magic == guard._PID_FS_MAGIC and status == 0:
                    self.assertEqual(guard._pidfs_identity(DUP_FD), PIDFS)
                    guard.os.fstat.assert_called_once_with(DUP_FD)
                else:
                    with self.assertRaises(guard.QemuGuardIdentityError):
                        guard._pidfs_identity(DUP_FD)
                    guard.os.fstat.assert_not_called()
                self.assertEqual(cdll.return_value.fstatfs.call_args.args[0], DUP_FD)


class ControllerGuardIdentityTests(unittest.TestCase):
    def setUp(self):
        self.budget = Budget("controller-guard", monotonic() + 5, Event())
        self.namespace = SimpleNamespace(identity=SimpleNamespace(boot_id=BOOT), _proc_fd=PROC, recheck=Mock())
        self.os = SimpleNamespace(
            getpid=Mock(return_value=PID), pidfd_open=Mock(return_value=INPUT_FD), get_inheritable=Mock(return_value=False),
            fstat=Mock(return_value=metadata(IDENTITY.proc_mount_device, IDENTITY.proc_mount_inode)), close=Mock(),
        )
        self.observe = Mock(return_value=IDENTITY)
        self.enterContext(patch.multiple(guard, os=self.os, read_qemu_guard_identity=self.observe))

    def test_controller_sample_closes_its_fd_and_checks_original_scope(self):
        guard.require_current_qemu_guard_identity(self.namespace, self.budget)
        self.os.pidfd_open.assert_called_once_with(PID, 0)
        self.observe.assert_called_once_with(PID, INPUT_FD, self.budget)
        self.os.fstat.assert_called_once_with(PROC)
        self.os.close.assert_called_once_with(INPUT_FD)
        self.assertEqual(self.namespace.recheck.call_count, 2)

    def test_controller_checks_open_failures_and_flags_before_inspection(self):
        self.os.pidfd_open.side_effect = PermissionError("scripted pidfd open refusal")
        with self.assertRaisesRegex(guard.QemuGuardIdentityError, "controller's Linux pidfd"):
            guard.require_current_qemu_guard_identity(self.namespace, self.budget)
        self.os.close.assert_not_called()
        self.os.pidfd_open.side_effect = None
        self.os.get_inheritable.return_value = True
        with self.assertRaisesRegex(guard.QemuGuardIdentityError, "close-on-exec"):
            guard.require_current_qemu_guard_identity(self.namespace, self.budget)
        self.observe.assert_not_called()
        self.os.close.assert_called_once_with(INPUT_FD)

    def test_controller_closes_its_fd_when_guard_inspection_or_scope_comparison_fails(self):
        self.observe.side_effect = guard.QemuGuardIdentityError("scripted missing pidfs")
        with self.assertRaisesRegex(guard.QemuGuardIdentityError, "missing pidfs"):
            guard.require_current_qemu_guard_identity(self.namespace, self.budget)
        self.os.close.assert_called_once_with(INPUT_FD)
        self.observe.side_effect = None
        self.os.fstat.return_value = metadata(3, 2)
        with self.assertRaisesRegex(guard.QemuGuardIdentityError, "pinned host scope"):
            guard.require_current_qemu_guard_identity(self.namespace, self.budget)
        self.assertEqual(self.os.close.call_args_list, [call(INPUT_FD)] * 2)


class NamespaceTests(unittest.TestCase):
    def test_guard_uses_original_proc_scope_for_both_namespace_types(self):
        with (
            patch.object(guard, "_open_proc_namespace", side_effect=((51, PID_NS), (52, TIME_NS))) as observe,
            ExitStack() as stack,
        ):
            self.assertEqual(guard._namespace_identities(stack, PROC, PROCESS), (PID_NS, TIME_NS))
        self.assertEqual(observe.call_args_list, [call(PROC, PROCESS, "pid", stack), call(PROC, PROCESS, "time", stack)])

    def test_owned_guest_requires_the_original_network_namespace_device_and_inode(self):
        expected = SimpleNamespace(device=13, inode=97)
        scope = SimpleNamespace(_proc_fd=PROC, identity=expected)
        for changed in ((14, 97), (13, 98)):
            with self.subTest(changed=changed), patch.object(guard, "_open_proc_namespace", return_value=(51, changed)) as observe:
                with self.assertRaisesRegex(ContainmentRejected, "outside the enclosed host network namespace"):
                    guard._require_guest_namespace(PROCESS, scope)
                self.assertEqual(observe.call_args.args[:3], (PROC, PROCESS, "net"))


if __name__ == "__main__":
    unittest.main()
