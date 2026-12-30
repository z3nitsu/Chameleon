# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the private exec guard and its descriptor handoff."""

from contextlib import ExitStack
import errno
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import qemu_exec_guard as guard
from chameleon.controller import Budget, RunCancelled


_ARGV = ("/usr/bin/qemu-system-x86_64", "-S", "-nodefaults", "-no-user-config", "-display", "none")
_ALTERNATE_PATH = "/opt/reviewed/qemu/bin/qemu-system-x86_64"
_PARENT = 431
_UID = 1001
_GID = 1002
_EXEC = 12
_INHERITED = (17, 18, 19, 20, 21)
_RELEASE = 22
_FIRMWARE = 23
_LIMIT = 128 * 1024


class GuardedQemuSpawnTests(unittest.TestCase):
    def setUp(self):
        self.cancel = Event()
        self.budget = Budget("guard-test", monotonic() + 5, self.cancel)
        execve = Mock()
        self.os = SimpleNamespace(
            execve=execve, supports_fd={execve}, getresuid=Mock(return_value=(_UID,) * 3),
            getresgid=Mock(return_value=(_GID,) * 3), getpid=Mock(return_value=_PARENT),
        )
        self.resource = SimpleNamespace(RLIMIT_FSIZE=1, RLIM_INFINITY=-1, getrlimit=Mock(return_value=(16, -1)))
        self.enterContext(patch.object(guard, "_native_abi", return_value=True))
        self.enterContext(patch.object(guard, "os", self.os))
        self.enterContext(patch.dict(sys.modules, {"resource": self.resource}))
        self.popen = self.enterContext(patch.object(guard.subprocess, "Popen"))
        self.claim = Mock()

    def _spawn(self, argv=_ARGV, **overrides):
        params = dict(
            executable_fd=_EXEC, inherited=_INHERITED, release_fd=_RELEASE, firmware_fd=_FIRMWARE,
            serial_limit_bytes=_LIMIT, source_uid=_UID, budget=self.budget, claim_dispatch=self.claim,
        )
        return guard.spawn_guarded_qemu(argv, **(params | overrides))

    def test_spawns_fixed_shim_with_exact_descriptors_and_returns_child_after_cancellation(self):
        child = Mock()

        def dispatch(*_args, **_kwargs):
            self.claim.assert_called_once_with()
            self.cancel.set()
            return child

        self.popen.side_effect = dispatch
        self.assertIs(self._spawn(), child)
        self.popen.assert_called_once_with(
            ("/proc/self/exe", "-I", "-S", "-B", "-c", guard._EXEC_SHIM,
             str(_PARENT), str(_UID), str(_GID), str(_EXEC), str(_LIMIT), str(_RELEASE), str(_FIRMWARE), *_ARGV),
            executable="/proc/self/exe", cwd="/", env={}, close_fds=True,
            pass_fds=(_EXEC, *_INHERITED, _RELEASE, _FIRMWARE),
            stdin=guard.subprocess.DEVNULL, stdout=guard.subprocess.DEVNULL, stderr=guard.subprocess.DEVNULL,
        )

    def test_blackout_requires_four_descriptors_and_an_explicit_network_refusal(self):
        argv = (*_ARGV, "-nic", "none")
        for args, fds in ((_ARGV, _INHERITED[:4]), (argv, _INHERITED), (argv, _INHERITED[:3]),
                          ((*_ARGV, "-netdev", "user", "-nic", "none"), _INHERITED[:4])):
            with self.assertRaises(guard.QemuExecGuardError):
                self._spawn(args, inherited=fds, blackout=True)
        self.popen.assert_not_called()
        self._spawn(argv, inherited=_INHERITED[:4], blackout=True)
        self.assertEqual(self.popen.call_args.kwargs["pass_fds"], (_EXEC, *_INHERITED[:4], _RELEASE, _FIRMWARE))

    def test_shared_uart_requires_the_distinct_enrolled_descriptor_and_no_nic(self):
        args = (*_ARGV, "-chardev", "socket,id=sharedsvc,fd=21,server=off", "-device",
                "isa-serial,id=serial1,index=1,chardev=sharedsvc", "-nic", "none")
        for argv, fd in ((args, 20), (args, 22), (args[:-2], 21), ((*args[:-1], "user"), 21),
                         ((*args[:-3], "other", *args[-2:]), 21)):
            with self.assertRaises(guard.QemuExecGuardError):
                self._spawn(argv, inherited=_INHERITED[:4], blackout=True, service_fd=fd)
        self.popen.assert_not_called()
        self._spawn(args, inherited=_INHERITED[:4], blackout=True, service_fd=21)
        self.assertEqual(self.popen.call_args.kwargs["pass_fds"], (_EXEC, *_INHERITED, _RELEASE, _FIRMWARE))

    def test_alternate_argv0_must_exactly_match_the_enrolled_path_before_dispatch(self):
        alternate_argv = (_ALTERNATE_PATH, *_ARGV[1:])
        for argv, path in (
            (_ARGV, _ALTERNATE_PATH), (alternate_argv, _ARGV[0]), (("/opt/../qemu", *_ARGV[1:]), "/opt/../qemu"),
        ):
            with self.subTest(path=path), self.assertRaisesRegex(guard.QemuExecGuardError, "paused QEMU executable argv"):
                self._spawn(argv, executable_path=path)
        self.claim.assert_not_called()
        self.popen.assert_not_called()

        self.assertIs(self._spawn(alternate_argv, executable_path=_ALTERNATE_PATH), self.popen.return_value)
        self.claim.assert_called_once_with()
        self.assertEqual(self.popen.call_args.args[0][-len(alternate_argv):], alternate_argv)
        self.assertEqual(self.popen.call_args.kwargs["executable"], "/proc/self/exe")
        self.assertEqual(self.popen.call_args.kwargs["pass_fds"], (_EXEC, *_INHERITED, _RELEASE, _FIRMWARE))

    def test_refuses_wrong_credentials_argv_descriptor_or_limit_before_popen(self):
        for edits in (
            {"source_uid": 0}, {"source_uid": _UID + 1}, {"inherited": (_EXEC, *_INHERITED[1:])},
            {"claim_dispatch": None},
            {"inherited": _INHERITED[:-1]}, {"executable_fd": 1}, {"executable_fd": True},
            {"release_fd": _EXEC}, {"release_fd": _INHERITED[0]}, {"release_fd": True}, {"release_fd": 2},
            {"firmware_fd": _EXEC}, {"firmware_fd": _INHERITED[4]}, {"firmware_fd": _RELEASE},
            {"firmware_fd": True}, {"firmware_fd": 2},
            {"serial_limit_bytes": guard.MAX_CONSOLE_BYTES + 1}, {"serial_limit_bytes": True},
            {"argv": ("/bin/other", *_ARGV[1:])}, {"argv": (_ARGV[0], *_ARGV[2:])},
            {"argv": (*_ARGV, "option\0value")}, {"argv": (*_ARGV, "x" * guard._MAX_ARGV)},
        ):
            with self.subTest(edits=edits), self.assertRaises(guard.QemuExecGuardError):
                self._spawn(**edits)
        self.os.getresgid.return_value = (_GID, _GID + 1, _GID)
        with self.assertRaises(guard.QemuExecGuardError):
            self._spawn()
        self.claim.assert_not_called()
        self.popen.assert_not_called()

    def test_cancellation_and_infinite_deadline_never_spawn(self):
        with self.assertRaises(guard.QemuExecGuardError):
            self._spawn(budget=Budget("guard-test", float("inf")))
        self.cancel.set()
        with self.assertRaises(RunCancelled):
            self._spawn()
        self.claim.assert_not_called()
        self.popen.assert_not_called()

    def test_failed_durable_claim_prevents_spawn(self):
        failure = OSError("scripted durable claim write failure")
        self.claim.side_effect = failure
        with self.assertRaises(OSError) as caught:
            self._spawn()
        self.assertIs(caught.exception, failure)
        self.claim.assert_called_once_with()
        self.popen.assert_not_called()

    def test_read_only_preflight_accepts_exact_hard_limit_even_with_lower_soft_limit(self):
        self.resource.getrlimit.return_value = (16, _LIMIT)

        self.assertIsNone(guard.require_qemu_guard_preflight(source_uid=_UID, serial_limit_bytes=_LIMIT))

        self.resource.getrlimit.assert_called_once_with(self.resource.RLIMIT_FSIZE)
        self.popen.assert_not_called()

    def test_preflight_refuses_unsupported_execution_or_mixed_group_before_limits(self):
        with patch.object(guard, "_native_abi", return_value=False):
            with self.assertRaisesRegex(guard.QemuExecGuardError, "descriptor-based exec"):
                guard.require_qemu_guard_preflight(source_uid=_UID, serial_limit_bytes=_LIMIT)
        with patch.object(self.os, "supports_fd", set()):
            with self.assertRaisesRegex(guard.QemuExecGuardError, "descriptor-based exec"):
                guard.require_qemu_guard_preflight(source_uid=_UID, serial_limit_bytes=_LIMIT)
        self.os.getresgid.return_value = (_GID, _GID + 1, _GID)
        with self.assertRaisesRegex(guard.QemuExecGuardError, "group credentials"):
            guard.require_qemu_guard_preflight(source_uid=_UID, serial_limit_bytes=_LIMIT)
        self.resource.getrlimit.assert_not_called()
        self.popen.assert_not_called()

    def test_preflight_and_spawn_refuse_insufficient_or_unavailable_hard_limit(self):
        self.resource.getrlimit.return_value = (_LIMIT - 1, _LIMIT - 1)
        with self.assertRaisesRegex(guard.QemuExecGuardError, "below the enrolled serial limit"):
            guard.require_qemu_guard_preflight(source_uid=_UID, serial_limit_bytes=_LIMIT)
        with self.assertRaisesRegex(guard.QemuExecGuardError, "below the enrolled serial limit"):
            self._spawn()
        self.resource.getrlimit.side_effect = OSError("scripted unavailable limit")
        with self.assertRaisesRegex(guard.QemuExecGuardError, "Could not read") as error:
            guard.require_qemu_guard_preflight(source_uid=_UID, serial_limit_bytes=_LIMIT)
        self.assertIsInstance(error.exception.__cause__, OSError)
        self.popen.assert_not_called()


class _ChildExit(BaseException):
    pass


class _ExecReplaced(BaseException):
    pass


class ExecShimTests(unittest.TestCase):
    def setUp(self):
        self.os = SimpleNamespace(
            getresuid=lambda: (_UID,) * 3, getresgid=lambda: (_GID,) * 3, getppid=Mock(return_value=_PARENT),
            set_inheritable=Mock(), get_inheritable=Mock(return_value=False), execve=Mock(side_effect=_ExecReplaced),
            read=Mock(return_value=b"\x01"), fchdir=Mock(), close=Mock(), _exit=Mock(side_effect=_ChildExit),
        )
        self.limits = {0: (-1, -1), 1: (16, -1)}
        self.resource = SimpleNamespace(
            RLIMIT_CORE=0, RLIMIT_FSIZE=1, RLIM_INFINITY=-1,
            setrlimit=Mock(side_effect=self.limits.__setitem__), getrlimit=Mock(side_effect=self.limits.__getitem__),
        )
        self.prctl = Mock(side_effect=(0, 0, 1))
        self.modules = {
            "os": self.os, "resource": self.resource, "signal": SimpleNamespace(SIGKILL=9),
            "ctypes": SimpleNamespace(CDLL=Mock(return_value=SimpleNamespace(prctl=self.prctl)), c_int=int, c_ulong=int),
            "sys": SimpleNamespace(argv=[
                "-c", str(_PARENT), str(_UID), str(_GID), str(_EXEC), str(_LIMIT), str(_RELEASE), str(_FIRMWARE), *_ARGV,
            ]),
        }

    def _run_shim(self):
        code = compile(guard._EXEC_SHIM, "<qemu-exec-guard>", "exec")
        with patch.dict(sys.modules, self.modules):
            exec(code, {})

    def _blackout(self):
        self.modules["sys"].argv.extend(("-nic", "none"))
        self.resource.RLIMIT_CPU = 2
        lib = Mock()
        lib.seccomp_syscall_resolve_name.return_value = 1
        lib.seccomp_rule_add.return_value = lib.seccomp_load.return_value = 0
        ctypes = self.modules["ctypes"]
        ctypes.c_uint32 = ctypes.c_void_p = ctypes.c_uint = int
        ctypes.CDLL.side_effect = (SimpleNamespace(prctl=self.prctl), lib)
        probes = (Mock(), Mock())
        for probe in probes:
            probe.connect_ex.return_value = errno.EPERM
        denied = [PermissionError(errno.EPERM, "denied") for _ in range(5)]
        self.modules["socket"] = SimpleNamespace(
            AF_INET=2, AF_INET6=10, AF_UNIX=1, AF_PACKET=17, AF_NETLINK=16, SOCK_DGRAM=2,
            socket=Mock(side_effect=(*probes, *denied)),
        )
        return lib, probes

    def test_blackout_refuses_failed_filter_installation_before_connect_or_exec(self):
        lib, probes = self._blackout()
        lib.seccomp_load.return_value = -1
        with self.assertRaises(_ChildExit):
            self._run_shim()
        lib.seccomp_load.assert_called_once_with(lib.seccomp_init.return_value)
        for probe in probes:
            probe.connect_ex.assert_not_called()
        self.os._exit.assert_called_once_with(126)
        self.os.execve.assert_not_called()

    def test_blackout_refuses_inconclusive_loopback_denial(self):
        lib, (ipv4, ipv6) = self._blackout()
        ipv6.connect_ex.return_value = errno.ENETUNREACH
        with self.assertRaises(_ChildExit):
            self._run_shim()
        lib.seccomp_load.assert_called_once_with(lib.seccomp_init.return_value)
        for probe, address in ((ipv4, "127.0.0.1"), (ipv6, "::1")):
            probe.bind.assert_called_once_with((address, 0))
            probe.connect_ex.assert_called_once_with(probe.getsockname.return_value)
        self.os._exit.assert_called_once_with(126)
        self.os.execve.assert_not_called()

    def test_blackout_refuses_inconclusive_socket_creation_denial(self):
        _, probes = self._blackout()
        create = self.modules["socket"].socket
        create.side_effect = (*probes, OSError(errno.EAFNOSUPPORT, "unsupported family"))
        with self.assertRaises(_ChildExit):
            self._run_shim()
        for probe in probes:
            probe.close.assert_called_once_with()
        self.assertEqual(create.call_count, 3)
        self.os._exit.assert_called_once_with(126)
        self.os.execve.assert_not_called()

    def test_shim_applies_guards_and_enters_firmware_directory_after_release(self):
        ordered = Mock()
        ordered.attach_mock(self.prctl, "prctl")
        ordered.attach_mock(self.resource.setrlimit, "setrlimit")
        for name in ("set_inheritable", "getppid", "read", "close", "fchdir", "execve"):
            ordered.attach_mock(getattr(self.os, name), name)
        with self.assertRaises(_ExecReplaced):
            self._run_shim()
        self.assertEqual(self.limits, {0: (0, 0), 1: (_LIMIT, _LIMIT)})
        self.assertEqual(ordered.mock_calls, [
            call.prctl(1, 9, 0, 0, 0), call.getppid(), call.prctl(38, 1, 0, 0, 0), call.prctl(39, 0, 0, 0, 0),
            call.setrlimit(0, (0, 0)), call.setrlimit(1, (_LIMIT, _LIMIT)), call.set_inheritable(_EXEC, False),
            call.read(_RELEASE, 1), call.close(_RELEASE), call.getppid(),
            call.fchdir(_FIRMWARE), call.close(_FIRMWARE), call.execve(_EXEC, list(_ARGV), {}),
        ])

    def test_shim_refuses_closed_pipe_or_incorrect_release_byte(self):
        for value in (b"", b"\x00"):
            with self.subTest(value=value), self.assertRaises(_ChildExit):
                self.prctl.side_effect = (0, 0, 1)
                self.os.read.return_value = value
                self._run_shim()
        self.assertEqual(self.os.read.call_args_list, [call(_RELEASE, 1)] * 2)
        self.assertEqual(self.os.close.call_args_list, [call(_RELEASE)] * 2)
        self.assertEqual(self.os._exit.call_args_list, [call(126)] * 2)
        self.os.fchdir.assert_not_called()
        self.os.execve.assert_not_called()

    def test_shim_refuses_failed_directory_change(self):
        self.os.fchdir.side_effect = NotADirectoryError("scripted invalid directory descriptor")
        with self.assertRaises(_ChildExit):
            self._run_shim()
        self.os.fchdir.assert_called_once_with(_FIRMWARE)
        self.assertEqual(self.os.close.call_args_list, [call(_RELEASE), call(_FIRMWARE)])
        self.os._exit.assert_called_once_with(126)
        self.os.execve.assert_not_called()

    def test_shim_refuses_parent_change_while_awaiting_release(self):
        self.os.getppid.side_effect = (_PARENT, _PARENT + 1)
        with self.assertRaises(_ChildExit):
            self._run_shim()
        self.os.close.assert_called_once_with(_RELEASE)
        self.os._exit.assert_called_once_with(126)
        self.os.execve.assert_not_called()

    def test_shim_refuses_parent_change_immediately_after_death_guard(self):
        self.os.getppid.return_value = _PARENT + 1
        with self.assertRaises(_ChildExit):
            self._run_shim()
        self.prctl.assert_called_once_with(1, 9, 0, 0, 0)
        self.os.read.assert_not_called()
        self.os._exit.assert_called_once_with(126)
        self.os.execve.assert_not_called()

    def test_shim_refuses_inexact_hard_limit_and_never_execs(self):
        self.limits[1] = (_LIMIT - 1, _LIMIT - 1)
        with self.assertRaises(_ChildExit):
            self._run_shim()
        self.resource.setrlimit.assert_called_once_with(0, (0, 0))
        self.os.read.assert_not_called()
        self.os._exit.assert_called_once_with(126)
        self.os.execve.assert_not_called()

    def test_shim_refuses_missing_new_privilege_guard_observation(self):
        self.prctl.side_effect = (0, 0, 0)
        with self.assertRaises(_ChildExit):
            self._run_shim()
        self.resource.setrlimit.assert_not_called()
        self.os.read.assert_not_called()
        self.os._exit.assert_called_once_with(126)
        self.os.execve.assert_not_called()


@unittest.skipUnless(
    guard._native_abi() and os.execve in os.supports_fd and getattr(os, "geteuid", lambda: 0)() != 0,
    "requires unprivileged x86-64 Linux with descriptor-based exec",
)
class NativeExecShimTests(unittest.TestCase):
    def test_inert_child_uses_pinned_directory_and_does_not_inherit_its_descriptor(self):
        probe = """
import errno
import os
import sys

fd, device, inode = map(int, sys.argv[1:])
cwd = os.stat('.')
assert (cwd.st_dev, cwd.st_ino) == (device, inode)
try:
    os.fstat(fd)
except OSError as exc:
    assert exc.errno == errno.EBADF
else:
    raise AssertionError('The firmware directory descriptor survived exec')
"""
        self._run_probe(probe)

    def test_inert_child_inherits_blackout_filter_after_exec(self):
        import ctypes

        try:
            ctypes.CDLL("libseccomp.so.2")
        except OSError:
            self.skipTest("requires libseccomp.so.2")
        # The shim performs its own loopback controls. After exec, check
        # creation and an invalid descriptor without contacting any endpoint.
        probe = """
import ctypes
import errno
import socket

for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, socket.AF_PACKET, socket.AF_NETLINK):
    try:
        socket.socket(family, socket.SOCK_DGRAM).close()
    except OSError as exc:
        assert exc.errno == errno.EPERM, (family, exc)
    else:
        raise AssertionError(f'Socket creation allowed for family {family}')
libc = ctypes.CDLL(None, use_errno=True)
assert libc.connect(-1, None, 0) == -1 and ctypes.get_errno() == errno.EPERM
print("denied")
"""
        self.assertEqual(self._run_probe(probe, "-nic", "none"), b"denied\n")

    def _run_probe(self, probe, *args):
        import fcntl

        with ExitStack() as stack:
            root = Path(stack.enter_context(TemporaryDirectory()))
            firmware = root / "firmware"
            firmware.mkdir()
            original_fd = os.open(firmware, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            stack.callback(os.close, original_fd)
            firmware_fd = fcntl.fcntl(original_fd, fcntl.F_DUPFD_CLOEXEC, 64)
            stack.callback(os.close, firmware_fd)
            pinned = os.fstat(firmware_fd)
            firmware.rename(root / "original")
            firmware.mkdir()
            executable = os.open("/proc/self/exe", os.O_RDONLY | os.O_CLOEXEC)
            stack.callback(os.close, executable)
            release_fd, writer = os.pipe2(os.O_CLOEXEC)
            stack.callback(os.close, release_fd)
            stack.callback(os.close, writer)
            self.assertEqual(os.write(writer, b"\x01"), 1)
            child = subprocess.run(
                (
                    "/proc/self/exe", "-I", "-S", "-B", "-c", guard._EXEC_SHIM,
                    str(os.getpid()), str(os.getuid()), str(os.getgid()), str(executable), str(_LIMIT),
                    str(release_fd), str(firmware_fd),
                    "/proc/self/exe", "-I", "-S", "-B", "-c", probe,
                    str(firmware_fd), str(pinned.st_dev), str(pinned.st_ino), *args,
                ),
                executable="/proc/self/exe", cwd="/", env={}, close_fds=True,
                pass_fds=(executable, release_fd, firmware_fd), stdin=subprocess.DEVNULL,
                capture_output=True, timeout=5, check=False,
            )
        self.assertEqual(child.returncode, 0, child.stderr.decode("utf-8", errors="replace"))
        return child.stdout


if __name__ == "__main__":
    unittest.main()
