# SPDX-License-Identifier: GPL-3.0-or-later
"""Check guarded version and launch-profile observations without running QEMU."""

import builtins
from dataclasses import replace
import os
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import qemu_executable_version as version
from chameleon.controller import Budget, RunCancelled
from chameleon.qemu_executable import PinnedQemuExecutable, QemuExecutableError, QemuExecutableFacts
from chameleon.virtualization import _QEMU_EMULATOR


_UID, _GID = 1001, 1002
_PARENT, _CHILD = 402, 403
_EXECUTABLE_FD, _READER, _WRITER, _OUTPUT, _PIDFD = range(11, 16)
_EXECUTABLE_FACTS = QemuExecutableFacts(_QEMU_EMULATOR, "a" * 64, 1, 2, 8192, 0, 0, 0o755, 30, 40)
_ALTERNATE_PATH = "/opt/reviewed/qemu/bin/qemu-system-x86_64"
_COPYRIGHT = b"Copyright (c) 2003-2026 Fabrice Bellard and the QEMU Project developers\n"
_UBUNTU = b"QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu2)\n" + _COPYRIGHT
_UPSTREAM = b"QEMU emulator version 11.0.0\n" + _COPYRIGHT
_ACCELERATORS = b"Accelerators supported in QEMU binary:\ntcg\nkvm\n"
_MACHINE_HEADER = b"Supported machines are:\n"
_Q35_DESCRIPTION = b"Standard PC (Q35 + ICH9, 2009)"


def _machines(machine: bytes) -> bytes:
    return (_MACHINE_HEADER + b"microvm              microvm (i386)\n"
            + b"q35                  " + _Q35_DESCRIPTION + b" (alias of " + machine + b")\n"
            + machine.ljust(21) + _Q35_DESCRIPTION + b"\n"
            + b"none                 empty machine\n")


def _shim_exec(launch: tuple[str, ...]):
    """Run the fixed script with in-memory syscalls and return its attempted exec."""
    child_os = SimpleNamespace(
        getresuid=lambda: (_UID,) * 3, getresgid=lambda: (_GID,) * 3, getppid=lambda: _PARENT,
        set_inheritable=Mock(), get_inheritable=lambda _fd: False, read=lambda _fd, _size: b"\x01", close=Mock(),
        execve=Mock(side_effect=SystemExit(0)), _exit=Mock(side_effect=SystemExit),
    )
    prctl = Mock(side_effect=(0, 0, 1))
    modules = {
        "os": child_os,
        "ctypes": SimpleNamespace(CDLL=lambda *_a, **_k: SimpleNamespace(prctl=prctl), c_int=int, c_ulong=int),
        "resource": SimpleNamespace(RLIMIT_CORE=4, RLIMIT_FSIZE=1, setrlimit=Mock()),
        "signal": SimpleNamespace(SIGKILL=9),
        "sys": SimpleNamespace(argv=["-c", *launch[6:]]),
    }

    def imported(name, *_args):
        return modules[name]

    try:
        exec(launch[5], {"__builtins__": vars(builtins) | {"__import__": imported}})
    except SystemExit as exc:
        if exc.code != 0:
            raise AssertionError("The guarded query did not reach descriptor exec") from exc
    return child_os.execve.call_args


class QemuExecutableVersionTests(unittest.TestCase):
    def setUp(self):
        self.executable = PinnedQemuExecutable(_EXECUTABLE_FD, _EXECUTABLE_FACTS, Mock())
        self.cancel = Event()
        self.budget = Budget("a" * 32, monotonic() + 10, self.cancel)
        self.child = Mock(pid=_CHILD, stdout=Mock(fileno=Mock(return_value=_OUTPUT)))
        self.popen = self.enterContext(patch.object(version.subprocess, "Popen", return_value=self.child))
        self.child.wait.return_value = 0
        execve = Mock()
        self.status = SimpleNamespace(si_pid=_CHILD, si_signo=17, si_code=1, si_status=0)
        self.os = SimpleNamespace(
            O_CLOEXEC=0o2000000, P_PIDFD=3, WEXITED=4, WNOHANG=1, WNOWAIT=0x01000000, CLD_EXITED=1,
            execve=execve, supports_fd={execve}, getpid=Mock(return_value=_PARENT),
            getresuid=Mock(return_value=(_UID,) * 3), getresgid=Mock(return_value=(_GID,) * 3),
            pipe2=Mock(return_value=(_READER, _WRITER)), close=Mock(), set_blocking=Mock(),
            pidfd_open=Mock(return_value=_PIDFD), get_inheritable=Mock(return_value=False),
            waitid=Mock(side_effect=(None, self.status)), write=Mock(return_value=1), read=Mock(side_effect=(_UBUNTU, b"")),
        )
        self.signals = SimpleNamespace(SIGCHLD=17, SIGKILL=9, SIG_DFL=0, getsignal=Mock(return_value=0), pidfd_send_signal=Mock())
        self.output = Mock(poll=Mock(side_effect=([(_OUTPUT, 1)], [(_OUTPUT, 16)])))
        self.exit = Mock(poll=Mock(return_value=[(_PIDFD, 1)]))
        self.pollers = SimpleNamespace(POLLIN=1, POLLHUP=16, poll=Mock(side_effect=(self.output, self.exit)))
        self.enterContext(patch.object(version, "_native_abi", return_value=True))
        self.enterContext(patch.object(version, "os", self.os))
        self.enterContext(patch.object(version, "signal", self.signals))
        self.enterContext(patch.object(version, "select", self.pollers))
        self.trace = Mock()
        for name in ("waitid", "close", "write", "read"):
            self.trace.attach_mock(getattr(self.os, name), name)
        self.trace.attach_mock(self.child.wait, "reap")

    def require(self, *, expected_version=(10, 2, 1), source_uid=_UID, budget=None, executable=None):
        return version.require_qemu_executable_version(
            self.executable if executable is None else executable,
            expected_version=expected_version, source_uid=source_uid, budget=self.budget if budget is None else budget,
        )

    def require_profile(self, *, expected_version=(10, 2, 1), budget=None):
        return version.require_qemu_executable_profile(
            self.executable, expected_version=expected_version, source_uid=_UID, budget=self.budget if budget is None else budget,
        )

    def test_version_only_passes_only_exact_executable_and_gate_to_an_owned_child(self):
        self.assertIsNone(self.require())
        self.popen.assert_called_once_with(
            ("/proc/self/exe", "-I", "-S", "-B", "-c", version._VERSION_SHIM, str(_PARENT), str(_UID), str(_GID),
             str(_EXECUTABLE_FD), str(_READER), _QEMU_EMULATOR),
            executable="/proc/self/exe", cwd="/", env={}, close_fds=True, pass_fds=(_EXECUTABLE_FD, _READER),
            stdin=version.subprocess.DEVNULL, stdout=version.subprocess.PIPE, stderr=version.subprocess.DEVNULL,
        )
        self.os.pidfd_open.assert_called_once_with(_CHILD, 0)
        self.assertEqual(self.os.waitid.call_args_list, [call(self.os.P_PIDFD, _PIDFD, 0x21000005)] * 2)
        self.os.write.assert_called_once_with(_WRITER, b"\x01")
        self.assertLess(self.trace.mock_calls.index(call.waitid(self.os.P_PIDFD, _PIDFD, 0x21000005)),
                        self.trace.mock_calls.index(call.write(_WRITER, b"\x01")))
        self.assertEqual(self.os.close.call_args_list, [call(_READER), call(_WRITER), call(_PIDFD)])
        self.os.set_blocking.assert_called_once_with(_OUTPUT, False)
        self.child.stdout.close.assert_called_once_with()
        self.assertGreater(self.child.wait.call_args.kwargs["timeout"], 0)
        self.assertLessEqual(self.child.wait.call_args.kwargs["timeout"], version._MAX_SECONDS)
        self.executable.recheck.assert_has_calls([call(), call()])
        self.signals.pidfd_send_signal.assert_not_called()

    def test_alternate_enrolled_path_is_an_argv_value_and_not_a_spawn_target(self):
        alternate = replace(self.executable, facts=replace(_EXECUTABLE_FACTS, path=_ALTERNATE_PATH))
        for path in ("/opt//qemu", "relative-qemu", "/opt/qemu\0"):
            with self.subTest(path=path), self.assertRaises(version.QemuExecutableVersionError):
                self.require(executable=replace(alternate, facts=replace(alternate.facts, path=path)))
        self.os.pipe2.assert_not_called()
        self.popen.assert_not_called()
        self.assertIsNone(self.require(executable=alternate))
        self.assertEqual(self.popen.call_args.args[0][-3:], (str(_EXECUTABLE_FD), str(_READER), _ALTERNATE_PATH))
        self.assertEqual(self.popen.call_args.kwargs["executable"], "/proc/self/exe")
        self.assertEqual(self.popen.call_args.kwargs["pass_fds"], (_EXECUTABLE_FD, _READER))

    def test_mismatched_recognized_version_reports_only_the_contract_error(self):
        with self.assertRaisesRegex(version.QemuExecutableVersionError, "version differs") as caught:
            self.require(expected_version=(11, 0, 0))
        self.assertNotIn("Debian", str(caught.exception))
        self.signals.pidfd_send_signal.assert_not_called()
        self.assertEqual(self.executable.recheck.call_count, 2)

    def test_needs_one_complete_canonical_banner_with_no_trailing_records(self):
        for data in (_UPSTREAM[:-1], _UPSTREAM + _UPSTREAM, _UPSTREAM.replace(b"11.0.0", b"11.0.00"), b"private\x00banner\n"):
            with self.subTest(case=data), patch.object(version, "_probe", return_value=data):
                with self.assertRaisesRegex(version.QemuExecutableVersionError, "unrecognized.*banner"):
                    self.require(expected_version=(11, 0, 0))
        with patch.object(version, "_probe", return_value=_UPSTREAM):
            self.assertIsNone(self.require(expected_version=(11, 0, 0)))

    def test_refuses_bad_authority_or_deadline_before_opening_gate(self):
        for kwargs in ({"source_uid": 0}, {"expected_version": (10, 2, True)}, {"executable": replace(self.executable, fd=2)},
                       {"budget": replace(self.budget, deadline=float("inf"))}):
            with self.subTest(kwargs=kwargs), self.assertRaises(version.QemuExecutableVersionError):
                self.require(**kwargs)
        self.cancel.set()
        with self.assertRaises(RunCancelled):
            self.require()
        self.os.pipe2.assert_not_called()
        self.popen.assert_not_called()

    def test_missing_exact_pidfd_never_releases_or_signals_a_child(self):
        self.os.waitid.side_effect = ChildProcessError("unknown child")
        with self.assertRaises(version.QemuExecutableVersionError):
            self.require()
        self.os.write.assert_not_called()
        self.os.read.assert_not_called()
        self.signals.pidfd_send_signal.assert_not_called()
        self.assertEqual(self.os.close.call_args_list, [call(_READER), call(_WRITER), call(_PIDFD)])
        self.child.wait.assert_called_once_with(timeout=version._REAP_SECONDS)

    def test_oversize_banner_stops_and_reaps_only_the_owned_pidfd(self):
        self.os.read.side_effect = (b"x" * (version._MAX_BYTES + 1),)
        with self.assertRaisesRegex(version.QemuExecutableVersionError, "exceeded its byte limit"):
            self.require()
        self.os.read.assert_called_once_with(_OUTPUT, version._MAX_BYTES + 1)
        self.signals.pidfd_send_signal.assert_called_once_with(_PIDFD, self.signals.SIGKILL)
        self.child.stdout.close.assert_called_once_with()
        self.child.wait.assert_called_once_with(timeout=version._REAP_SECONDS)

    def test_cancelled_read_does_not_wait_for_remaining_execution_budget(self):
        def cancel_while_polling(_milliseconds):
            self.cancel.set()
            return []

        self.output.poll.side_effect = cancel_while_polling
        with self.assertRaises(RunCancelled):
            self.require()
        self.os.read.assert_not_called()
        self.signals.pidfd_send_signal.assert_called_once_with(_PIDFD, self.signals.SIGKILL)
        self.child.wait.assert_called_once_with(timeout=version._REAP_SECONDS)

    def test_possibly_synthetic_subprocess_success_without_exact_kernel_zero_refuses(self):
        self.os.waitid.side_effect = (None, None)
        with self.assertRaisesRegex(version.QemuExecutableVersionError, "normal zero exit"):
            self.require()
        self.signals.pidfd_send_signal.assert_called_once_with(_PIDFD, self.signals.SIGKILL)
        self.child.wait.assert_called_once_with(timeout=version._REAP_SECONDS)

    def test_profile_runs_only_fixed_queries_with_the_original_executable_and_owned_gate(self):
        self.os.read.side_effect = (_UBUNTU, b"", _ACCELERATORS, b"", _machines(b"pc-q35-10.2"), b"")
        self.os.waitid.side_effect = (None, self.status) * 3
        self.output.poll.side_effect = ([(_OUTPUT, 1)], [(_OUTPUT, 16)]) * 3
        self.pollers.poll.side_effect = (self.output, self.exit) * 3
        self.assertIsNone(self.require_profile())

        queries = (("--version", "-no-user-config"), ("-no-user-config", "-accel", "help"), ("-no-user-config", "-machine", "help"))
        for launch, query in zip(self.popen.call_args_list, queries, strict=True):
            self.assertEqual(launch.args[0][:5], ("/proc/self/exe", "-I", "-S", "-B", "-c"))
            self.assertEqual(launch.kwargs, {
                "executable": "/proc/self/exe", "cwd": "/", "env": {}, "close_fds": True,
                "pass_fds": (_EXECUTABLE_FD, _READER), "stdin": version.subprocess.DEVNULL,
                "stdout": version.subprocess.PIPE, "stderr": version.subprocess.DEVNULL,
            })
            self.assertEqual(_shim_exec(launch.args[0]), call(_EXECUTABLE_FD, (_QEMU_EMULATOR, *query), {}))
        self.assertEqual(self.os.pidfd_open.call_args_list, [call(_CHILD, 0)] * 3)
        identity_check = call.waitid(self.os.P_PIDFD, _PIDFD, 0x21000005)
        self.assertEqual([entry for entry in self.trace.mock_calls if entry[0] in ("write", "waitid")],
                         [identity_check, call.write(_WRITER, b"\x01"), identity_check] * 3)
        self.assertEqual(self.child.wait.call_count, 3)
        self.assertEqual(self.executable.recheck.call_count, 6)
        self.assertEqual([entry.args[1] for entry in self.os.read.call_args_list[::2]],
                         [version._MAX_BYTES + 1, version._MAX_BYTES + 1, version._MAX_MACHINE_BYTES + 1])
        self.signals.pidfd_send_signal.assert_not_called()

    def test_upstream_profile_accepts_reordered_rows_and_additional_native_choices(self):
        accelerators = b"Accelerators supported in QEMU binary:\nkvm\nxen\ntcg\n"
        machines = _MACHINE_HEADER + b"\n".join(_machines(b"pc-q35-11.0").splitlines()[1:][::-1]) + b"\n"
        with patch.object(version, "_probe", side_effect=(_UPSTREAM, accelerators, machines)) as probe:
            self.assertIsNone(self.require_profile(expected_version=(11, 0, 0)))
        self.assertEqual([entry.kwargs.get("query", "version") for entry in probe.call_args_list], ["version", "accel", "machine"])
        self.assertTrue(all(entry.args[0] is self.executable for entry in probe.call_args_list))
        self.assertTrue(all(entry.args[3] is probe.call_args_list[0].args[3] for entry in probe.call_args_list))
        self.assertLessEqual(probe.call_args_list[0].args[3].deadline, self.budget.deadline)

    def test_missing_or_malformed_kvm_listing_never_runs_the_machine_query(self):
        for label, listing, diagnostic in (
            ("only tcg", _ACCELERATORS.replace(b"kvm\n", b""), "does not list KVM"),
            ("near token", _ACCELERATORS.replace(b"kvm\n", b"kvm-other\n"), "does not list KVM"),
            ("duplicate", _ACCELERATORS + b"kvm\n", "accelerator listing"),
            ("truncated", _ACCELERATORS[:-1], "accelerator listing"),
            ("malformed", _ACCELERATORS.replace(b"kvm\n", b"kvm debug\n"), "accelerator listing"),
        ):
            with self.subTest(label=label), patch.object(version, "_probe", side_effect=(_UBUNTU, listing)) as probe:
                with self.assertRaisesRegex(version.QemuExecutableVersionError, diagnostic):
                    self.require_profile()
                self.assertEqual(probe.call_count, 2)

    def test_requires_exact_canonical_machine_row(self):
        expected = b"pc-q35-10.2"
        advertised = _machines(expected)
        canonical = expected.ljust(21) + _Q35_DESCRIPTION + b"\n"
        for label, listing, diagnostic in (
            ("other revision and q35 alias", _machines(b"pc-q35-10.1"), "does not list the enrolled canonical machine"),
            ("default points to exact name", advertised.replace(canonical, b"pc                   Generic (default)\n"),
             "does not list the enrolled canonical machine"),
            ("selector itself aliases another machine", advertised.replace(canonical, canonical[:-1] + b" (alias of pc)\n"),
             "does not list the enrolled canonical machine"),
            ("duplicate", advertised + canonical, "machine listing"),
            ("truncated", advertised[:-1], "machine listing"),
            ("malformed", advertised.replace(canonical, expected + b"\n"), "machine listing"),
        ):
            with self.subTest(label=label), patch.object(version, "_probe", side_effect=(_UBUNTU, _ACCELERATORS, listing)):
                with self.assertRaisesRegex(version.QemuExecutableVersionError, diagnostic):
                    self.require_profile()

    def test_profile_uses_one_deadline_and_stops_after_expiry_or_cancellation(self):
        for failure, exception in (("expired", TimeoutError), ("cancelled", RunCancelled)):
            with self.subTest(failure=failure), patch.object(version, "monotonic", return_value=100.0) as clock, \
                 patch("chameleon.controller.monotonic", side_effect=clock):
                self.cancel.clear()

                def probe(_executable, _uid, _gid, stage, *, query="version"):
                    self.assertEqual((stage.run_id, stage.deadline), (self.budget.run_id, 102.0))
                    if query == "version":
                        return _UBUNTU
                    self.assertEqual(query, "accel")
                    if failure == "expired":
                        clock.return_value = 102.0
                    else:
                        self.cancel.set()
                    return _ACCELERATORS

                with patch.object(version, "_probe", side_effect=probe) as query:
                    with self.assertRaises(exception):
                        self.require_profile(budget=replace(self.budget, deadline=102.0))
                    self.assertEqual(query.call_count, 2)

    def test_identity_change_after_accelerator_query_blocks_remaining_execution(self):
        self.executable.recheck.side_effect = (None, None, None, QemuExecutableError("The pinned executable changed"))
        with patch.object(version, "_probe", side_effect=(_UBUNTU, _ACCELERATORS)) as probe:
            with self.assertRaisesRegex(QemuExecutableError, "pinned executable changed"):
                self.require_profile()
            self.assertEqual(probe.call_count, 2)


@unittest.skipUnless(
    version._native_abi() and hasattr(os, "pidfd_open") and getattr(os, "geteuid", lambda: 0)() != 0,
    "requires unprivileged Linux with pidfds",
)
class NativeVersionShimTests(unittest.TestCase):
    def test_real_guard_reaps_inert_python_executable_when_it_rejects_the_fixed_arguments(self):
        # This descriptor is a stand-in for the already pinned QEMU ELF. The
        # current trusted interpreter exits nonzero on QEMU's -no-user-config.
        fd = os.open("/proc/self/exe", os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        executable = PinnedQemuExecutable(fd, replace(_EXECUTABLE_FACTS, path=_ALTERNATE_PATH), Mock())
        with self.assertRaisesRegex(version.QemuExecutableVersionError, "normal zero exit"):
            version.require_qemu_executable_version(
                executable, expected_version=(10, 2, 1), source_uid=os.geteuid(), budget=Budget("b" * 32, monotonic() + 5),
            )
        executable.recheck.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
