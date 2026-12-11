# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic checks of Linux guard absence without native process operations."""

from contextlib import ExitStack
from dataclasses import replace
import errno
import os
from pathlib import Path
import platform
import subprocess
import sys
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import qemu_guard_retirement as retirement
from chameleon.controller import Budget, RunCancelled
from chameleon.qemu_guard_identity import QemuGuardIdentity, QemuGuardIdentityError, _pidfs_identity, read_qemu_guard_identity
from chameleon.virtualization import PreflightError


PID, PROC, THREAD = 351, 81, 82
BOOT = "bc102136-6324-4781-87ca-96ee49ffca82"
PID_NS, TIME_NS = (11, 0xEFFFFFFC), (11, 712)
PROC_ROOT = SimpleNamespace(st_dev=4, st_ino=1)
RECEIPT = QemuGuardIdentity(PID, BOOT, 321, 4, 88, *PID_NS, *TIME_NS, 4, 1, 51, 2**40)
STATUS = b"Name:\tpython3\nTracerPid:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\n"


class QemuGuardRetirementTests(unittest.TestCase):
    def setUp(self):
        self.cancel = Event()
        self.budget = Budget("guard-retirement", monotonic() + 5, self.cancel)
        self.calls = Mock()
        self.os = SimpleNamespace(
            pidfd_open=self.calls.pidfd_open, close=self.calls.close,
            fstat=Mock(return_value=PROC_ROOT), stat=Mock(return_value=PROC_ROOT), getpid=Mock(return_value=401),
        )
        self.os.pidfd_open.side_effect = ProcessLookupError(errno.ESRCH, "scripted absent")
        self.status = self.calls.status
        self.status.return_value = STATUS
        self.boot = Mock(return_value=BOOT)
        self.namespaces = Mock(return_value=(PID_NS, TIME_NS))
        self.caller_namespace = Mock()
        self.enterContext(patch.multiple(
            retirement, os=self.os, _native_abi=Mock(return_value=True), get_native_id=Mock(return_value=402),
            _open_directory=Mock(return_value=PROC), _require_procfs=Mock(), _descend=Mock(return_value=THREAD),
            _read_entry=self.status, _boot_id=self.boot, _namespace_identities=self.namespaces,
            _require_caller_pid_namespace=self.caller_namespace,
        ))

    def test_launch_scope_requires_the_initial_pid_namespace_and_unmediated_status(self):
        with ExitStack() as stack:
            self.assertEqual(retirement._require_recoverable_scope(stack, PROC, THREAD, STATUS), (PID_NS, TIME_NS))
            self.namespaces.return_value = ((11, 0xF0000000), TIME_NS)
            with self.assertRaisesRegex(QemuGuardIdentityError, "initial Linux PID namespace"):
                retirement._require_recoverable_scope(stack, PROC, THREAD, STATUS)
            self.namespaces.return_value = (PID_NS, TIME_NS)
            for bad in (STATUS.replace(b"Seccomp:\t0", b"Seccomp:\t2"),
                        STATUS.replace(b"TracerPid:\t0", b"TracerPid:\t17")):
                with self.subTest(status=bad), self.assertRaisesRegex(QemuGuardIdentityError, "untraced, seccomp-free"):
                    retirement._require_recoverable_scope(stack, PROC, THREAD, bad)
        self.os.pidfd_open.assert_not_called()

    def test_exact_scope_and_unmediated_thread_bracket_one_esrch(self):
        self.assertTrue(retirement.prove_qemu_guard_absent(RECEIPT, self.budget))
        self.assertEqual(self.calls.mock_calls, [
            call.status(THREAD, "status", retirement._MAX_STATUS),
            call.pidfd_open(PID, 0),
            call.status(THREAD, "status", retirement._MAX_STATUS),
        ])
        retirement._require_procfs.assert_called_once_with(PROC)
        self.assertEqual(retirement._descend.call_args.args[1:], (PROC, "401", "task", "402"))
        self.assertEqual(self.caller_namespace.call_args_list, [call(PROC)] * 2)
        self.assertEqual(self.boot.call_args_list, [call(PROC)] * 2)
        self.assertEqual([item.args[1:] for item in self.namespaces.call_args_list], [(PROC, THREAD), (PROC, THREAD)])

    def test_successfully_opened_pidfd_is_closed_before_further_observation(self):
        self.os.pidfd_open.side_effect = None
        self.os.pidfd_open.return_value = 37
        self.assertFalse(retirement.prove_qemu_guard_absent(RECEIPT, self.budget))
        self.assertEqual(self.calls.mock_calls, [
            call.status(THREAD, "status", retirement._MAX_STATUS),
            call.pidfd_open(PID, 0), call.close(37),
            call.status(THREAD, "status", retirement._MAX_STATUS),
        ])

    def test_only_esrch_from_pidfd_open_can_prove_absence(self):
        for error in (errno.EPERM, errno.ENOENT, errno.ENOSYS, errno.EINTR, errno.EMFILE):
            with self.subTest(error=error), self.assertRaises(QemuGuardIdentityError):
                self.os.pidfd_open.side_effect = OSError(error, "scripted unavailable")
                retirement.prove_qemu_guard_absent(RECEIPT, self.budget)
        self.os.pidfd_open.reset_mock()
        self.status.side_effect = ProcessLookupError(errno.ESRCH, "scripted proc failure")
        with self.assertRaises(QemuGuardIdentityError):
            retirement.prove_qemu_guard_absent(RECEIPT, self.budget)
        self.os.pidfd_open.assert_not_called()

    def test_matching_nested_pid_namespace_still_cannot_rule_out_an_ancestor_tracer(self):
        self.namespaces.return_value = ((11, 0xF0000000), TIME_NS)
        nested = replace(RECEIPT, pid_namespace_inode=0xF0000000)
        with self.assertRaises(QemuGuardIdentityError):
            retirement.prove_qemu_guard_absent(nested, self.budget)
        self.os.pidfd_open.assert_not_called()

    def test_changes_in_boot_time_namespace_or_proc_root_refuse_esrch(self):
        paths = (
            (self.boot, [BOOT, "bc102136-6324-4781-87ca-96ee49ffca83"]),
            (self.namespaces, [(PID_NS, TIME_NS), (PID_NS, (11, 713))]),
            (self.os.stat, [PROC_ROOT, SimpleNamespace(st_dev=7, st_ino=1)]),
        )
        for mock, observations in paths:
            with self.subTest(observations=observations), self.assertRaises(QemuGuardIdentityError):
                mock.side_effect = observations
                try:
                    retirement.prove_qemu_guard_absent(RECEIPT, self.budget)
                finally:
                    mock.side_effect = None
        self.assertEqual(self.os.pidfd_open.call_args_list, [call(PID, 0)] * len(paths))

    def test_seccomp_tracing_or_missing_direct_observations_refuse_before_probe(self):
        for bad_status in (
            STATUS.replace(b"Seccomp:\t0", b"Seccomp:\t2"),
            STATUS.replace(b"Seccomp_filters:\t0", b"Seccomp_filters:\t1"),
            STATUS.replace(b"TracerPid:\t0", b"TracerPid:\t712"),
            STATUS.replace(b"Seccomp_filters:\t0\n", b""),
            STATUS + b"TracerPid:\t0\n", STATUS.removesuffix(b"\n"),
        ):
            with self.subTest(status=bad_status), self.assertRaises(QemuGuardIdentityError):
                self.status.return_value = bad_status
                retirement.prove_qemu_guard_absent(RECEIPT, self.budget)
        self.os.pidfd_open.assert_not_called()

    def test_seccomp_after_esrch_and_wrong_caller_pid_view_both_refuse(self):
        self.status.side_effect = [STATUS, STATUS.replace(b"Seccomp:\t0", b"Seccomp:\t2")]
        with self.assertRaises(QemuGuardIdentityError):
            retirement.prove_qemu_guard_absent(RECEIPT, self.budget)
        self.os.pidfd_open.assert_called_once_with(PID, 0)
        self.os.pidfd_open.reset_mock()
        self.caller_namespace.side_effect = PreflightError("scripted wrong proc PID namespace")
        with self.assertRaises(QemuGuardIdentityError):
            retirement.prove_qemu_guard_absent(RECEIPT, self.budget)
        self.os.pidfd_open.assert_not_called()

    def test_expiry_and_cancellation_never_prove_absence_and_release_live_descriptor(self):
        with self.assertRaises(TimeoutError):
            retirement.prove_qemu_guard_absent(RECEIPT, replace(self.budget, deadline=monotonic() - 1))
        self.os.pidfd_open.assert_not_called()

        def cancel_with_open_descriptor(*_args):
            self.cancel.set()
            return 38

        self.os.pidfd_open.side_effect = cancel_with_open_descriptor
        with self.assertRaises(RunCancelled):
            retirement.prove_qemu_guard_absent(RECEIPT, self.budget)
        self.os.close.assert_called_once_with(38)


@unittest.skipUnless(
    sys.platform == "linux" and platform.machine() == "x86_64" and hasattr(os, "pidfd_open"),
    "requires Linux x86-64 with pidfd_open",
)
class NativeQemuGuardRetirementTests(unittest.TestCase):
    def test_owned_child_is_observed_live_then_absent_after_reaping(self):
        if os.readlink("/proc/thread-self/ns/pid") != "pid:[4026531836]":
            self.skipTest("requires the initial Linux PID namespace")
        with Path("/proc/thread-self/status").open("rb") as stream:
            status = stream.read(retirement._MAX_STATUS + 1).splitlines()
        if any(marker not in status for marker in (b"TracerPid:\t0", b"Seccomp:\t0", b"Seccomp_filters:\t0")):
            self.skipTest("requires direct proc observations of an untraced, seccomp-free calling thread")

        child = subprocess.Popen(
            (sys.executable, "-I", "-S", "-B", "-c", "import sys; sys.stdin.buffer.read(1)"),
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            try:
                pidfd = os.pidfd_open(child.pid, 0)
            except OSError as exc:
                if exc.errno == errno.ENOSYS:
                    self.skipTest("running kernel does not expose pidfd_open")
                raise
            try:
                try:
                    _pidfs_identity(pidfd)
                except QemuGuardIdentityError as exc:
                    if str(exc) == "The supplied guard pidfd requires Linux pidfs with a stable inode":
                        self.skipTest("running kernel does not provide suitable pidfs-backed pidfds")
                    raise
                budget = Budget("owned-child", monotonic() + 5)
                identity = read_qemu_guard_identity(child.pid, pidfd, budget)
                self.assertFalse(retirement.prove_qemu_guard_absent(identity, budget))
            finally:
                os.close(pidfd)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
                raise
        self.assertEqual(child.returncode, 0)
        self.assertTrue(retirement.prove_qemu_guard_absent(identity, Budget("owned-child", monotonic() + 5)))


if __name__ == "__main__":
    unittest.main()
