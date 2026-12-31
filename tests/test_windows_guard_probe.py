# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the provider-free Windows guard with no restore or execution token."""

import os
import platform
import stat
import subprocess
import sys
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import windows_guard_probe as probe
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.host_link_identity import pin_network_namespace
from chameleon.qemu_exec_guard import _ISOLATED_PYTHON
from chameleon.windows_exec_guard import _GUARD


PROFILE = "chameleon-probe"


class GuardProbeAuthorizationTests(unittest.TestCase):
    def test_only_explicit_approval_reaches_platform_checks(self):
        with patch.object(probe, "_require_platform") as platform_check:
            for authorized in (False, None, 1, "yes"):
                with self.subTest(authorized=authorized), self.assertRaises(ContainmentRejected):
                    probe.require_guard_startup(
                        Mock(), Budget("guard", monotonic() + 5), profile=PROFILE, operator_authorized=authorized,
                    )
            platform_check.assert_not_called()


@unittest.skipUnless(
    sys.platform == "linux" and platform.machine() == "x86_64" and os.geteuid() != 0
    and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1",
    "Requires opted-in unprivileged x86-64 Linux with pidfds and KCMP_FILE",
)
class GuardProbeChildTests(unittest.TestCase):
    """The guard, namespace, descriptor checks and exit are real. Network inventory and AppArmor are mocked."""

    def setUp(self):
        self.namespace = self.enterContext(pin_network_namespace())
        self.inventory = self.enterContext(patch("chameleon.qemu_transport_preflight.require_loopback_only"))
        self.controller = self.enterContext(patch.object(probe, "_require_controller_apparmor"))
        self.label = self.enterContext(patch("chameleon.windows_inspection_threads._require_apparmor"))
        self.children = []
        self.popen = subprocess.Popen
        self.before = set(os.listdir("/proc/self/fd"))

    def launch(self, command, **kwargs):
        import fcntl

        placeholder, reader = kwargs["pass_fds"]
        self.assertNotEqual(placeholder, reader)
        self.assertTrue(os.path.samestat(os.stat(os.devnull), os.fstat(placeholder)))
        self.assertTrue(stat.S_ISFIFO(os.fstat(reader).st_mode))
        for fd in (placeholder, reader):
            self.assertGreaterEqual(fd, 3)
            self.assertFalse(os.get_inheritable(fd))
            self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETFL) & (os.O_ACCMODE | os.O_PATH | os.O_NONBLOCK), os.O_RDONLY)
        self.assertEqual(tuple(command), (
            *_ISOLATED_PYTHON, probe._GUARD, str(os.getpid()), str(os.geteuid()), str(os.getegid()),
            str(placeholder), str(reader), "0",
        ))
        self.assertEqual(kwargs["env"], {})
        self.assertTrue(kwargs["close_fds"])
        child = self.popen(command, **kwargs)
        self.children.append(child)
        return child

    def check(self):
        with (
            patch.object(subprocess, "Popen", side_effect=self.launch),
            patch.object(os, "write", side_effect=AssertionError("The probe must never write a release token")),
        ):
            return probe.require_guard_startup(
                self.namespace, Budget("guard", monotonic() + 6), profile=PROFILE, operator_authorized=True,
            )

    def assert_retired(self):
        self.assertEqual(set(os.listdir("/proc/self/fd")), self.before)
        child, = self.children
        self.assertIsNotNone(child.returncode)
        self.assertTrue(child.stdout.closed)
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)

    def test_ineligible_controller_cannot_start_the_guard(self):
        for name in ("_require_no_launch_capabilities", "_require_recoverable_scope"):
            with self.subTest(check=name), patch(
                "chameleon.qemu_transport_preflight." + name, side_effect=ContainmentRejected("invalid controller"),
            ), self.assertRaises(ContainmentRejected):
                self.check()
        self.assertEqual(self.children, [])
        self.assertEqual(set(os.listdir("/proc/self/fd")), self.before)

    def test_real_guard_is_observed_then_aborted_with_eof(self):
        self.assertIs(probe._GUARD, _GUARD)
        self.assertIsNone(self.check())
        self.assert_retired()
        self.assertEqual(self.children[0].returncode, 126)
        self.inventory.assert_called()
        self.controller.assert_called()
        self.label.assert_called()
        self.assertEqual(self.label.call_args.args[-1], PROFILE)

    def test_exit_126_without_readiness_is_refused_and_reaped(self):
        with patch.object(probe, "_GUARD", "import os; os._exit(126)"), self.assertRaises(ContainmentRejected):
            self.check()
        self.assert_retired()
        self.label.assert_not_called()

    def test_label_refusal_after_readiness_retires_the_waiting_child(self):
        self.label.side_effect = ContainmentRejected("unexpected label")
        with self.assertRaises(ContainmentRejected):
            self.check()
        self.label.assert_called()
        self.assert_retired()

    def test_wrong_exit_after_readiness_cannot_certify_refusal(self):
        setup, delimiter, _ = _GUARD.partition("    try:\n        if os.read(gate, 2)")
        self.assertTrue(delimiter)
        abort = setup + "    os.read(gate, 2)\n    os._exit(0)\nexcept Exception:\n    os._exit(125)\n"
        with patch.object(probe, "_GUARD", abort), self.assertRaises(RecoveryRequired):
            self.check()
        self.assert_retired()
        self.assertEqual(self.children[0].returncode, 0)

    def test_cancel_after_readiness_does_not_release_or_leak(self):
        self.label.side_effect = RunCancelled("cancelled")
        with self.assertRaises(RunCancelled):
            self.check()
        self.assert_retired()
        self.assertEqual(self.children[0].returncode, 126)

    def test_pidfd_failure_closes_gate_without_signalling_by_pid(self):
        with (
            patch.object(os, "pidfd_open", side_effect=OSError("unavailable")),
            patch.object(probe, "_reap_child", wraps=probe._reap_child) as reap,
            self.assertRaises(ContainmentRejected),
        ):
            self.check()
        self.assert_retired()
        reap.assert_called_once_with(self.children[0], None)
