# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded network checks and the pre-release thread scope of owned guards."""

from contextlib import ExitStack
import os
import select
import subprocess
import sys
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, call, patch

from chameleon import windows_paused_inspection as inspection
from chameleon.controller import Budget, ContainmentRejected, RunCancelled
from chameleon.host_link_identity import _open_directory, pin_network_namespace
from chameleon.route_netlink import RouteNetlinkError


class WindowsInspectionScopeTests(unittest.TestCase):
    def setUp(self):
        self.namespace = Mock()
        self.network = self.enterContext(patch.object(inspection, "require_loopback_only"))
        self.cancel = Event()
        self.budget = Budget("inspection", monotonic() + 10, self.cancel)

    def test_network_query_is_bracketed_by_budget_and_namespace_checks(self):
        events = Mock()
        events.attach_mock(self.namespace.recheck, "pin")
        events.attach_mock(self.network, "network")
        with patch.object(Budget, "check") as check:
            events.attach_mock(check, "budget")
            inspection._check_network(self.namespace, self.budget)
        self.assertEqual(events.mock_calls, [
            call.budget(), call.pin(), call.network(deadline=self.budget.deadline), call.pin(), call.budget(),
        ])

    def test_expired_and_cancelled_budgets_prevent_even_the_first_namespace_check(self):
        with self.assertRaises(TimeoutError):
            inspection._check_network(self.namespace, Budget("expired", monotonic() - 1))
        self.cancel.set()
        with self.assertRaises(RunCancelled):
            inspection._check_network(self.namespace, self.budget)
        self.namespace.recheck.assert_not_called()
        self.network.assert_not_called()

    def test_observation_failures_reject_containment_but_preserve_interruption(self):
        for error, expected in ((ValueError, ContainmentRejected), (OSError, ContainmentRejected),
                                (RouteNetlinkError, ContainmentRejected), (TimeoutError, TimeoutError),
                                (RunCancelled, RunCancelled)):
            with self.subTest(error=error), self.assertRaises(expected):
                self.network.side_effect = error("scripted failure")
                inspection._check_network(self.namespace, self.budget)

    def test_namespace_failure_before_or_after_observation_is_fatal(self):
        self.namespace.recheck.side_effect = OSError()
        with self.assertRaises(ContainmentRejected):
            inspection._check_network(self.namespace, self.budget)
        self.network.assert_not_called()
        self.namespace.recheck.side_effect = [None, ValueError()]
        with self.assertRaises(ContainmentRejected):
            inspection._check_network(self.namespace, self.budget)
        self.network.assert_called_once_with(deadline=self.budget.deadline)

    def test_cancellation_during_a_failed_query_takes_precedence(self):
        def interrupted(*, deadline):
            self.cancel.set()
            raise RouteNetlinkError("interrupted")

        self.network.side_effect = interrupted
        with self.assertRaises(RunCancelled):
            inspection._check_network(self.namespace, self.budget)


_GUARD = """
import os, signal, sys, threading
signal.alarm(10)
stop = threading.Event()
if sys.argv[1] == "worker":
    ready = threading.Event()
    def sleep():
        ready.set()
        stop.wait()
    threading.Thread(target=sleep).start()
    ready.wait()
os.write(1, b"1")
os.read(0, 1)
stop.set()
"""


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and
                     os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private child observation opt-in")
class WindowsGuardScopeTests(unittest.TestCase):
    def test_owned_guard_requires_only_the_leader_before_release(self):
        with pin_network_namespace() as ns:
            for mode in ("leader", "worker"):
                with self.subTest(mode=mode), ExitStack() as stack:
                    child = stack.enter_context(subprocess.Popen(
                        [sys.executable, "-I", "-S", "-B", "-c", _GUARD, mode],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    ))
                    try:
                        self.assertTrue(select.select([child.stdout], [], [], 4)[0])
                        self.assertEqual(child.stdout.read(1), b"1")
                        process = _open_directory(stack, str(child.pid), parent=ns._proc_fd)
                        if mode == "worker":
                            with self.assertRaises(ContainmentRejected):
                                inspection._check_guard_scope(process, child.pid, ns)
                        else:
                            self.assertIsNone(inspection._check_guard_scope(process, child.pid, ns))
                        self.assertIsNone(child.poll())
                    finally:
                        child.stdin.close()
                        try:
                            child.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait(timeout=3)
                            raise
                    self.assertEqual(child.returncode, 0)
