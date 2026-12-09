# SPDX-License-Identifier: GPL-3.0-or-later

import ctypes
import errno
import unittest
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import tap_descriptor as descriptor
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.tap_descriptor import TapDescriptorError, TapDescriptorFacts
from test_tap_descriptor import LINK, NAMESPACE


QEMU_PID = 3321
CALLING_TID = 4421
TARGET_FD = 31
PIDFD = 38
PROCESS_DIR = 42
START_TICKS = 4321
RAW_STAT = b"synthetic anchored QEMU stat bytes\n"
LOCAL_TAP_FD = 0
RUN_ID = "a" * 32
FACTS = TapDescriptorFacts(NAMESPACE, LINK, 0x5802)


class QemuTapDescriptorTests(unittest.TestCase):
    def setUp(self):
        self.pinned = PinnedNetworkNamespace(9, 10, NAMESPACE)
        self.effects = Mock()
        self.pidfd_open = Mock(return_value=PIDFD)
        self.close = Mock()
        self.inheritable = Mock(return_value=False)
        self.native_tid = Mock(return_value=CALLING_TID)
        self.os = SimpleNamespace(
            pidfd_open=self.pidfd_open, close=self.close, get_inheritable=self.inheritable,
        )
        self.watcher = Mock()
        self.watcher.poll.return_value = []
        self.select = SimpleNamespace(POLLIN=1, poll=Mock(return_value=self.watcher))
        self.syscall = Mock(side_effect=(LOCAL_TAP_FD, 0))
        self.cdll = Mock(return_value=SimpleNamespace(syscall=self.syscall))
        self.inspect_tap = Mock(return_value=FACTS)
        self.recheck = Mock()
        self.read_stat = Mock(return_value=RAW_STAT)
        self.parse_stat = Mock(return_value=START_TICKS)
        self.native_abi = Mock(return_value=True)
        for name, mocked in (
            ("open", self.pidfd_open), ("close", self.close), ("inheritable", self.inheritable),
            ("register", self.watcher.register), ("poll", self.watcher.poll), ("syscall", self.syscall),
            ("inspect", self.inspect_tap), ("recheck", self.recheck), ("tid", self.native_tid),
            ("read_stat", self.read_stat), ("parse_stat", self.parse_stat),
        ):
            self.effects.attach_mock(mocked, name)
        for patcher in (
            patch.object(descriptor, "os", self.os), patch.object(descriptor, "select", self.select),
            patch.object(descriptor, "_native_abi", self.native_abi), patch.object(descriptor.ctypes, "CDLL", self.cdll),
            patch.object(descriptor, "inspect_tap_descriptor", self.inspect_tap),
            patch.object(descriptor, "get_native_id", self.native_tid), patch.object(self.pinned, "recheck", self.recheck),
            patch.object(descriptor, "_read_entry", self.read_stat), patch.object(descriptor, "_start_ticks", self.parse_stat),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def observe(self, budget=None):
        return descriptor._inspect_qemu_tap_descriptor(
            self.pinned, QEMU_PID, TARGET_FD, LINK.ifindex, expected_name=LINK.name,
            process_dir=PROCESS_DIR, start_ticks=START_TICKS,
            budget=Budget(RUN_ID, monotonic() + 5) if budget is None else budget,
        )

    def syscall_arguments(self):
        return [tuple(getattr(argument, "value", argument) for argument in entry.args) for entry in self.syscall.call_args_list]

    def test_exact_passive_calls_bracket_one_private_tap_and_close_both_local_references(self):
        self.assertIs(self.observe(), FACTS)
        self.cdll.assert_called_once_with(None, use_errno=True)
        self.assertEqual(self.syscall.argtypes, (ctypes.c_long,))
        self.assertIs(self.syscall.restype, ctypes.c_long)
        self.pidfd_open.assert_called_once_with(QEMU_PID, 0)
        self.watcher.register.assert_called_once_with(PIDFD, 1)
        self.assertEqual(self.watcher.poll.call_args_list, [call(0), call(0)])
        self.read_stat.assert_called_once_with(PROCESS_DIR, "stat", 4096)
        self.parse_stat.assert_called_once_with(RAW_STAT, QEMU_PID)
        self.assertEqual(self.inheritable.call_args_list, [call(PIDFD), call(LOCAL_TAP_FD)])
        self.assertEqual(self.syscall_arguments(), [
            (438, PIDFD, TARGET_FD, 0), (312, QEMU_PID, CALLING_TID, 0, TARGET_FD, LOCAL_TAP_FD),
        ])
        self.assertEqual([tuple(type(arg) for arg in entry.args[1:]) for entry in self.syscall.call_args_list], [
            (ctypes.c_int, ctypes.c_int, ctypes.c_uint),
            (ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong),
        ])
        self.inspect_tap.assert_called_once_with(
            self.pinned, LOCAL_TAP_FD, LINK.ifindex, expected_name=LINK.name, operator_authorized=True,
        )
        self.assertEqual(self.close.call_args_list, [call(LOCAL_TAP_FD), call(PIDFD)])
        self.assertEqual([entry[0] for entry in self.effects.mock_calls], [
            "recheck", "open", "register", "inheritable", "poll", "read_stat", "parse_stat", "syscall", "inheritable", "inspect",
            "tid", "syscall", "poll", "recheck", "close", "close",
        ])

    def test_generation_mismatch_after_pidfd_open_prevents_getfd_and_closes_only_pidfd(self):
        self.parse_stat.return_value = START_TICKS + 1
        with self.assertRaisesRegex(TapDescriptorError, "generation"):
            self.observe()
        self.watcher.poll.assert_called_once_with(0)
        self.read_stat.assert_called_once_with(PROCESS_DIR, "stat", 4096)
        self.parse_stat.assert_called_once_with(RAW_STAT, QEMU_PID)
        self.syscall.assert_not_called()
        self.inspect_tap.assert_not_called()
        self.close.assert_called_once_with(PIDFD)

    def test_disappeared_anchored_proc_entry_prevents_getfd_and_closes_only_pidfd(self):
        self.read_stat.side_effect = FileNotFoundError(errno.ENOENT, "anchored task exited")
        with self.assertRaises(TapDescriptorError):
            self.observe()
        self.read_stat.assert_called_once_with(PROCESS_DIR, "stat", 4096)
        self.parse_stat.assert_not_called()
        self.syscall.assert_not_called()
        self.inspect_tap.assert_not_called()
        self.close.assert_called_once_with(PIDFD)

    def test_refuses_unsupported_native_abi_or_no_pidfd_support_without_calls(self):
        self.native_abi.return_value = False
        with self.assertRaises(TapDescriptorError):
            self.observe()
        self.native_abi.return_value = True
        del self.os.pidfd_open
        with self.assertRaises(TapDescriptorError):
            self.observe()
        self.cdll.assert_not_called()
        self.assertEqual(self.effects.mock_calls, [])

    def test_refuses_denied_or_unavailable_pidfd_open_before_inspection(self):
        for error in (PermissionError(errno.EPERM, "denied"), OSError(errno.ENOSYS, "not supported")):
            self.pidfd_open.side_effect = error
            with self.subTest(error=error.errno), self.assertRaises(TapDescriptorError) as caught:
                self.observe()
            self.assertIs(caught.exception.__cause__, error)
        self.syscall.assert_not_called()
        self.inspect_tap.assert_not_called()
        self.close.assert_not_called()

    def test_negative_pidfd_getfd_and_kcmp_results_fail_closed(self):
        self.syscall.side_effect = (-1,)
        with self.assertRaisesRegex(TapDescriptorError, "did not permit"):
            self.observe()
        self.assertEqual(self.syscall_arguments(), [(438, PIDFD, TARGET_FD, 0)])
        self.inspect_tap.assert_not_called()
        self.close.assert_called_once_with(PIDFD)

        self.effects.reset_mock()
        self.syscall.side_effect = (LOCAL_TAP_FD, -1)
        with self.assertRaisesRegex(TapDescriptorError, "could not compare"):
            self.observe()
        self.inspect_tap.assert_called_once()
        self.assertEqual(self.close.call_args_list, [call(LOCAL_TAP_FD), call(PIDFD)])

    def test_nonzero_kcmp_refuses_a_replaced_target_slot_after_local_verification(self):
        for comparison in (1, 2, 3):
            self.effects.reset_mock()
            self.syscall.side_effect = (LOCAL_TAP_FD, comparison)
            with self.subTest(comparison=comparison), self.assertRaisesRegex(TapDescriptorError, "slot or process changed"):
                self.observe()
            self.inspect_tap.assert_called_once()
            self.assertEqual(self.close.call_args_list, [call(LOCAL_TAP_FD), call(PIDFD)])

    def test_refuses_inheritable_pidfd_or_tap_before_passing_reference_to_inspector(self):
        self.inheritable.return_value = True
        with self.assertRaises(TapDescriptorError):
            self.observe()
        self.syscall.assert_not_called()
        self.inspect_tap.assert_not_called()
        self.close.assert_called_once_with(PIDFD)

        self.effects.reset_mock()
        self.inheritable.side_effect = (False, True)
        with self.assertRaisesRegex(TapDescriptorError, "close-on-exec"):
            self.observe()
        self.inspect_tap.assert_not_called()
        self.assertEqual(self.syscall_arguments(), [(438, PIDFD, TARGET_FD, 0)])
        self.assertEqual(self.close.call_args_list, [call(LOCAL_TAP_FD), call(PIDFD)])

    def test_refuses_exited_qemu_before_getfd_or_after_inspecting_the_tap(self):
        self.watcher.poll.side_effect = ([(PIDFD, 1)],)
        with self.assertRaises(TapDescriptorError):
            self.observe()
        self.syscall.assert_not_called()
        self.inspect_tap.assert_not_called()
        self.close.assert_called_once_with(PIDFD)

        self.effects.reset_mock()
        self.watcher.poll.side_effect = ([], [(PIDFD, 16)])
        with self.assertRaisesRegex(TapDescriptorError, "slot or process changed"):
            self.observe()
        self.inspect_tap.assert_called_once()
        self.assertEqual(self.watcher.poll.call_args_list, [call(0), call(0)])
        self.assertEqual(self.close.call_args_list, [call(LOCAL_TAP_FD), call(PIDFD)])

    def test_tap_observation_error_releases_both_references_without_kcmp(self):
        error = TapDescriptorError("the descriptor belongs to a different device namespace")
        self.inspect_tap.side_effect = error
        with self.assertRaises(TapDescriptorError) as caught:
            self.observe()
        self.assertIs(caught.exception, error)
        self.assertEqual(self.syscall_arguments(), [(438, PIDFD, TARGET_FD, 0)])
        self.assertEqual(self.close.call_args_list, [call(LOCAL_TAP_FD), call(PIDFD)])

    def test_expired_or_cancelled_budget_refuses_before_opening_a_pidfd(self):
        cancellation = Event()
        cancellation.set()
        for budget, error in ((Budget(RUN_ID, monotonic() - 1), TimeoutError),
                              (Budget(RUN_ID, monotonic() + 5, cancellation), RunCancelled)):
            with self.subTest(error=error), self.assertRaises(error):
                self.observe(budget)
        self.cdll.assert_not_called()
        self.assertEqual(self.effects.mock_calls, [])

    def test_cancellation_after_tap_inspection_closes_both_references(self):
        cancellation = Event()

        def cancel(_pinned, _fd, _index, **_options):
            cancellation.set()
            return FACTS

        self.inspect_tap.side_effect = cancel
        with self.assertRaises(RunCancelled):
            self.observe(Budget(RUN_ID, monotonic() + 5, cancellation))
        self.assertEqual(self.syscall_arguments(), [(438, PIDFD, TARGET_FD, 0)])
        self.assertEqual(self.close.call_args_list, [call(LOCAL_TAP_FD), call(PIDFD)])

    def test_deadline_after_tap_inspection_closes_both_references(self):
        now = Mock(return_value=10.0)

        def expire(_pinned, _fd, _index, **_options):
            now.return_value = 12.0
            return FACTS

        self.inspect_tap.side_effect = expire
        with patch("chameleon.controller.monotonic", now), self.assertRaises(TimeoutError):
            self.observe(Budget(RUN_ID, 11.0))
        self.assertEqual(self.syscall_arguments(), [(438, PIDFD, TARGET_FD, 0)])
        self.assertEqual(self.close.call_args_list, [call(LOCAL_TAP_FD), call(PIDFD)])

    def test_cancellation_during_file_description_comparison_prevents_return(self):
        cancellation = Event()

        def native_call(number, *_arguments):
            if number == 312:
                cancellation.set()
                return 0
            return LOCAL_TAP_FD

        self.syscall.side_effect = native_call
        with self.assertRaises(RunCancelled):
            self.observe(Budget(RUN_ID, monotonic() + 5, cancellation))
        self.assertEqual(self.syscall.call_count, 2)
        self.assertEqual(self.close.call_args_list, [call(LOCAL_TAP_FD), call(PIDFD)])
