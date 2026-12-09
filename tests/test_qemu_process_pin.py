# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the exact held QEMU process lifecycle through scripted Linux observations."""

from dataclasses import replace
from hashlib import sha256
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch
import unittest

from chameleon import qemu_process_pin as monitor
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.qemu_batch_journal import BatchGeneration
from chameleon.qemu_executable import QemuExecutableFacts


_PROC, _INPUT, _PRIVATE, _PIDFD = 41, 42, 43, 44
_IN, _HUP = 1, 16
_ARGV = b"/usr/bin/qemu-system-x86_64\0-S\0"
_GENERATION = BatchGeneration(2005, 3019, sha256(_ARGV).hexdigest())
_EXECUTABLE = QemuExecutableFacts("/usr/bin/qemu-system-x86_64", "a" * 64, 4, 5, 100, 0, 0, 0o755, 6, 7)


class QemuProcessPinTests(unittest.TestCase):
    def setUp(self):
        self.namespace = PinnedNetworkNamespace(_PROC, 20, NetworkNamespaceIdentity(
            boot_id="186fbe51-4243-43b4-9ad6-000000000001", device=7, inode=8,
        ))
        self.cancellation = Event()
        self.budget = Budget("fixture", monotonic() + 10, self.cancellation)
        self.pidfd = Mock(return_value=_PIDFD)
        self.close = Mock()
        self.poll = Mock()
        self.poll.poll.return_value = []
        self.anchor = Mock()
        self.argv = Mock(return_value=_ARGV)
        self.exe = Mock()
        self.scope = Mock()
        self.enterContext(patch.object(self.namespace, "recheck", self.scope))

        def open_proc(stack, name, *, parent):
            self.assertEqual((name, parent), (str(_GENERATION.pid), _PROC))
            stack.callback(self.close, _PRIVATE)
            return _PRIVATE

        for name, value in (
            ("_native_abi", Mock(return_value=True)), ("_require_procfs", Mock()),
            ("_require_caller_pid_namespace", Mock()), ("_open_directory", Mock(side_effect=open_proc)),
            ("_require_process_anchor", self.anchor), ("_read_generation_argv", self.argv),
            ("_recheck_qemu_executable", self.exe),
            ("select", SimpleNamespace(poll=lambda: self.poll, POLLIN=_IN, POLLHUP=_HUP)),
            ("os", SimpleNamespace(pidfd_open=self.pidfd, close=self.close, get_inheritable=lambda _: False, getpid=lambda: 112)),
        ):
            self.enterContext(patch.object(monitor, name, value))

    def _open(self, **options):
        return monitor.open_qemu_process_pin(**({
            "generation": _GENERATION, "process_dir": _INPUT, "executable": _EXECUTABLE,
            "namespace": self.namespace, "budget": self.budget, "operator_authorized": True,
        } | options))

    def test_exit_observation_needs_only_the_held_pidfd_after_proc_disappears(self):
        with self._open() as pin:
            self.assertIs(pin.generation, _GENERATION)
            self.pidfd.assert_called_once_with(_GENERATION.pid, 0)
            self.poll.register.assert_called_once_with(_PIDFD, _IN)
            pin.verify_live(self.budget)
            self.assertFalse(pin.exited(self.budget))
            for proc_check in (self.anchor, self.argv, self.exe):
                proc_check.side_effect = FileNotFoundError("Original process is reaped")
            self.poll.poll.return_value = [(_PIDFD, _HUP | _IN)]
            self.assertTrue(pin.exited(self.budget))
            self.assertIsNone(pin.wait_for_exit(self.budget))
            self.assertLessEqual(self.poll.poll.call_args.args[0], 50)
        self.assertEqual(self.close.call_args_list, [call(_PIDFD), call(_PRIVATE)])
        for observe in (pin.verify_live, pin.exited, pin.wait_for_exit):
            with self.assertRaises(monitor.QemuProcessPinError):
                observe(self.budget)

    def test_refuses_generation_drift_and_releases_private_handles_before_yield(self):
        self.argv.side_effect = [_ARGV, _ARGV, b"different\0"]
        with self.assertRaises(monitor.QemuProcessPinError), self._open():
            self.fail("A changed process received a pin")
        self.pidfd.assert_called_once_with(_GENERATION.pid, 0)
        self.assertEqual(self.close.call_args_list, [call(_PIDFD), call(_PRIVATE)])

    def test_refuses_already_exited_process_before_yield(self):
        self.poll.poll.return_value = [(_PIDFD, _IN)]
        with self.assertRaises(monitor.QemuProcessPinError), self._open():
            self.fail("An exited process received a live pin")
        self.assertEqual(self.close.call_args_list, [call(_PIDFD), call(_PRIVATE)])

    def test_does_not_equate_poll_errors_or_other_descriptors_with_exit(self):
        with self._open() as pin:
            for event in ((_PIDFD, 8), (_PIDFD, _IN | 32), (_PIDFD + 1, _IN), (_PIDFD, 0)):
                self.poll.poll.return_value = [event]
                with self.subTest(event=event), self.assertRaises(monitor.QemuProcessPinError):
                    pin.exited(self.budget)

    def test_wait_preserves_cancellation_and_deadline(self):
        with self._open() as pin:
            with self.assertRaises(TimeoutError):
                pin.wait_for_exit(replace(self.budget, deadline=0))

            def cancelled(_timeout):
                self.cancellation.set()
                return []

            self.poll.poll.side_effect = cancelled
            with self.assertRaises(RunCancelled):
                pin.wait_for_exit(self.budget)
            self.assertLessEqual(self.poll.poll.call_args.args[0], 50)


if __name__ == "__main__":
    unittest.main()
