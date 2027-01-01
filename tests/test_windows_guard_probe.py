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
from chameleon import windows_paused_inspection as inspection
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.host_link_identity import pin_network_namespace
from chameleon.qemu_exec_guard import _ISOLATED_PYTHON
from chameleon.windows_boot_assignment import encode_assignment
from chameleon.windows_exec_guard import _GUARD
from test_windows_export_frame import transfer


PROFILE = "chameleon-probe"
_ASSIGNMENT = unittest.skipUnless(
    sys.platform == "linux" and tuple(map(int, os.uname().release.split(".")[:2])) >= (6, 10),
    "Requires Linux 6.10+ for the sealed assignment",
)


class GuardProbeAuthorizationTests(unittest.TestCase):
    def test_only_explicit_approval_reaches_platform_checks(self):
        with patch.object(probe, "_require_platform") as platform_check:
            for authorized in (False, None, 1, "yes"):
                with self.subTest(authorized=authorized), self.assertRaises(ContainmentRejected):
                    probe.require_guard_startup(
                        Mock(), Budget("guard", monotonic() + 5), profile=PROFILE, operator_authorized=authorized,
                    )
            platform_check.assert_not_called()

    def test_assigned_guard_requires_literal_approval(self):
        with transfer() as (binding, *_), patch.object(probe, "_require_platform") as platform_check:
            for authorized in (False, 1):
                with self.subTest(authorized=authorized), self.assertRaises(ContainmentRejected):
                    probe.require_assigned_guard_startup(
                        Mock(), Budget(binding.trial.experiment_id, monotonic() + 5), profile=PROFILE,
                        operator_authorized=authorized, binding=binding,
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

    def launch(self, command, *, assigned=None, extra=False, **kwargs):
        import fcntl

        placeholder, reader, *trial = kwargs["pass_fds"]
        if assigned is None:
            self.assertFalse(trial)
        else:
            source, self.writer = trial
            self.assertEqual(len(set(kwargs["pass_fds"])), 4)
            for fd in trial:
                self.assertGreaterEqual(fd, 3)
                self.assertFalse(os.get_inheritable(fd))
            self.assertEqual(os.pread(source, len(assigned) + 1, 0), assigned)
            self.assertEqual(fcntl.fcntl(source, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
            seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
            self.assertEqual(fcntl.fcntl(source, fcntl.F_GET_SEALS) & seals, seals)
            self.assertTrue(stat.S_ISFIFO(os.fstat(self.writer).st_mode))
            self.assertFalse(os.path.samestat(os.fstat(reader), os.fstat(self.writer)))
            flags = fcntl.fcntl(self.writer, fcntl.F_GETFL)
            self.assertEqual(flags & (os.O_ACCMODE | os.O_NONBLOCK | os.O_APPEND),
                             os.O_WRONLY | os.O_NONBLOCK | os.O_APPEND)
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
        if extra:
            with open(os.devnull, "rb") as unexpected:
                kwargs["pass_fds"] = (*kwargs["pass_fds"], unexpected.fileno())
                child = self.popen(command, **kwargs)
        else:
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

    def check_assigned(self, *, extra=False):
        with transfer() as (binding, *_):
            wire = encode_assignment(binding)
            write = os.write

            def write_assignment(fd, data):
                self.assertEqual(data, wire, "Only the assignment may be written")
                self.assertTrue(stat.S_ISREG(os.fstat(fd).st_mode))
                return write(fd, data)

            def launch(command, **kwargs):
                return self.launch(command, assigned=wire, extra=extra, **kwargs)

            with patch.object(subprocess, "Popen", side_effect=launch), patch.object(os, "write", write_assignment):
                return probe.require_assigned_guard_startup(
                    self.namespace, Budget(binding.trial.experiment_id, monotonic() + 6),
                    profile=PROFILE, operator_authorized=True, binding=binding,
                )

    @_ASSIGNMENT
    def test_assigned_guard_receives_only_sealed_source_and_export_writer_besides_gate_and_placeholder(self):
        self.assertIs(probe._GUARD, _GUARD)
        self.assertIsNone(self.check_assigned())
        self.assert_retired()
        self.assertEqual(self.children[0].returncode, 126)
        self.assertEqual(self.label.call_args.args[-1], PROFILE)

    @_ASSIGNMENT
    def test_assigned_guard_rejects_wrong_run_or_post_transfer_before_launch(self):
        for after in (False, True):
            with self.subTest(after=after), transfer(after=after) as (binding, *_):
                run = binding.trial.experiment_id if after else "other"
                with patch.object(subprocess, "Popen") as launch, self.assertRaises(ContainmentRejected):
                    probe.require_assigned_guard_startup(
                        self.namespace, Budget(run, monotonic() + 6), profile=PROFILE,
                        operator_authorized=True, binding=binding,
                    )
                launch.assert_not_called()
        self.assertEqual(set(os.listdir("/proc/self/fd")), self.before)

    @_ASSIGNMENT
    def test_assigned_guard_rejects_an_extra_inherited_slot(self):
        with self.assertRaises(probe.GuardStartupRejected) as error:
            self.check_assigned(extra=True)
        self.assertEqual(error.exception.stage, "waiting_files")
        self.assert_retired()

    @_ASSIGNMENT
    def test_anonymous_mount_exception_never_applies_to_the_writer(self):
        read = inspection._read_entry
        changed = False

        def zero_mount(parent, name, bound):
            nonlocal changed
            raw = read(parent, name, bound)
            if name == str(getattr(self, "writer", None)):
                record = inspection._FDINFO.fullmatch(raw)
                self.assertIsNotNone(record)
                changed = True
                return raw[:record.start(3)] + b"0" + raw[record.end(3):]
            return raw

        with patch.object(inspection, "_read_entry", zero_mount), self.assertRaises(probe.GuardStartupRejected) as error:
            self.check_assigned()
        self.assertTrue(changed)
        self.assertEqual(error.exception.stage, "waiting_files")
        self.assert_retired()

    @_ASSIGNMENT
    def test_assigned_guard_rejects_writer_flag_change_after_readiness(self):
        import fcntl

        def remove_append(*args, **kwargs):
            fcntl.fcntl(self.writer, fcntl.F_SETFL, os.O_NONBLOCK)

        self.label.side_effect = remove_append
        with self.assertRaises(probe.GuardStartupRejected) as error:
            self.check_assigned()
        self.assertEqual(error.exception.stage, "waiting_files")
        self.label.assert_called()
        self.assert_retired()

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
