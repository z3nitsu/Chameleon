# SPDX-License-Identifier: GPL-3.0-or-later
"""Closed launch roles and the Windows guard's inert Linux exec contract."""

from contextlib import ExitStack
from dataclasses import replace
import os
import platform
import subprocess
import sys
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon.controller import Budget, ContainmentRejected
from chameleon.host_link_identity import _identity, _open_directory
from chameleon.qemu_exec_guard import _ISOLATED_PYTHON
from chameleon.qemu_executable import PinnedQemuExecutable, QemuExecutableFacts
from chameleon.windows_exec_guard import _GUARD, _provider_for, _spawn_guard
from chameleon.windows_installer import RestoredProfile
from chameleon.windows_paused_inspection import (
    InspectionPlan, _ReleasePipe, _check_waiting_files, _inspection_children, _wait_guard_ready,
)
from chameleon.windows_provider import PinnedWindowsProvider
from test_windows_installer import VM_UUID, profile
from test_windows_provider import QEMU, TPM


def plan_for(fds):
    monitor, link, code, variables, disk, control, state, emulator, tpm = fds
    machine = RestoredProfile(VM_UUID, "pc-q35-10.2", 2, 4096, 2**36, 3653632, 540672,
                              code, variables, disk, monitor, link)

    def pin(fd, entry):
        facts = QemuExecutableFacts(*entry, 5, fd, 101, 0, 0, 0o755, 1, 2)
        return PinnedQemuExecutable(fd, facts, Mock())

    provider = PinnedWindowsProvider(pin(emulator, QEMU), pin(tpm, TPM))
    qemu, swtpm = _inspection_children(machine, state, control, provider)
    return InspectionPlan("guard-test", machine, "e" * 64, (10, 2, 0), qemu, swtpm, (1, 2, 3, 4),
                          claim_record_sha256="a" * 64)


class WindowsGuardPlanTests(unittest.TestCase):
    def test_only_exact_disk_only_roles_and_distinct_slots_are_accepted(self):
        plan = plan_for(range(3, 12))
        self.assertIs(_provider_for(plan).qemu, plan.qemu.executable)
        for role in ("qemu", "tpm"):
            child = getattr(plan, role)
            for change in (
                dict(executable=None), dict(role="wrong"), dict(pass_fds=child.pass_fds[:-1]),
                dict(arguments=child.arguments + ("--unexpected",)), dict(arguments=child.arguments[::-1]),
                dict(pass_fds=(11, *child.pass_fds[1:])),
            ):
                with self.subTest(role=role, change=tuple(change)), self.assertRaises(ContainmentRejected):
                    _provider_for(replace(plan, **{role: replace(child, **change)}))
        with self.assertRaises(ContainmentRejected):
            _provider_for(replace(plan, profile=profile()))
        with self.assertRaises(ContainmentRejected):
            _provider_for(replace(plan, profile=replace(plan.profile, memory_mib=8192)))

    def test_refuses_swapped_executable_names_and_wrong_role_descriptors(self):
        plan = plan_for(range(3, 12))
        with self.assertRaises(ValueError):
            _provider_for(replace(plan, qemu=replace(plan.qemu, executable=plan.tpm.executable),
                                  tpm=replace(plan.tpm, executable=plan.qemu.executable)))
        for role in ("qemu", "tpm"):
            child = getattr(plan, role)
            with self.assertRaises(ContainmentRejected):
                _provider_for(replace(plan, **{role: replace(child, pass_fds=child.pass_fds[::-1])}))


_PROBE = """
import errno, os, resource, socket, sys
executable, gate = map(int, sys.argv[1:])
for fd in (executable, gate):
    try:
        os.fstat(fd)
    except OSError as exc:
        assert exc.errno == errno.EBADF
    else:
        sys.exit(10)
assert os.getcwd() == '/' and os.umask(0o077) == 0o077
assert os.getenv('CHAMELEON_TEST_WINDOWS_CHANNELS') is None
assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
assert resource.getrlimit(resource.RLIMIT_FSIZE) == (16777216, 16777216)
for key, limit in ((resource.RLIMIT_NOFILE, 512), (resource.RLIMIT_CPU, 30)):
    soft, hard = resource.getrlimit(key)
    assert 0 < soft == hard <= limit
with open('/proc/self/status', 'rb') as status:
    fields = dict(line.strip().split(b':',1) for line in status if b':' in line)
assert fields[b'NoNewPrivs'].strip() == b'1' and fields[b'Seccomp'].strip() == b'2'
for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
    try:
        socket.socket(family).close()
    except OSError as exc:
        assert exc.errno == errno.EPERM
    else:
        sys.exit(11)
first, second = socket.socketpair()
with first, second:
    assert socket.send_fds(first, [b'X'], [0]) == 1
    data, received, flags, _ = socket.recv_fds(second, 1, 1)
    assert data == b'X' and len(received) == 1 and not flags & socket.MSG_CTRUNC
    os.close(received[0])
assert os.path.samefile('/proc/self/fd/1', '/dev/null')
"""


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and platform.machine() == "x86_64",
                     "Requires unprivileged x86-64 Linux")
class WindowsGuardDispatchTests(unittest.TestCase):
    def setUp(self):
        fds = [self.enterContext(open(os.devnull, "rb")).fileno() for _ in range(9)]
        self.plan = plan_for(fds)
        self.reader, self.writer = os.pipe2(os.O_CLOEXEC)
        self.addCleanup(os.close, self.reader)
        self.addCleanup(os.close, self.writer)
        self.budget = Budget("guard", monotonic() + 5)
        self.network = self.enterContext(patch("chameleon.windows_exec_guard._check_network"))
        self.spawn = self.enterContext(patch("chameleon.windows_exec_guard.subprocess.Popen"))

    def test_only_the_role_descriptors_and_its_gate_reach_the_interpreter(self):
        for child, extent in ((self.plan.qemu, 2**36), (self.plan.tpm, 2**24)):
            with self.subTest(role=child.role):
                result = _spawn_guard(self.plan, child, self.reader, self.network, self.budget)
                self.assertIs(result, self.spawn.return_value)
                command, = self.spawn.call_args.args
                self.assertEqual(command[:6], ("/proc/self/exe", "-I", "-S", "-B", "-c", _GUARD))
                self.assertEqual(command[6:12], tuple(map(str, (os.getpid(), os.getuid(), os.getgid(),
                                                              child.executable.fd, self.reader, extent))))
                self.assertEqual(command[12:], (child.executable.facts.path, *child.arguments))
                self.assertEqual(self.spawn.call_args.kwargs, dict(
                    executable="/proc/self/exe", cwd="/", env={}, close_fds=True,
                    pass_fds=(*child.pass_fds, child.executable.fd, self.reader),
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                ))
        self.assertEqual(self.network.call_count, 2)
        for child in (self.plan.qemu, self.plan.tpm):
            self.assertEqual(child.executable.recheck.call_count, 2)

    def test_forged_role_gate_and_failed_preflight_do_not_spawn(self):
        q = self.plan.qemu
        for child, gate in ((replace(q), self.reader), (q, self.writer), (q, q.pass_fds[0]), (q, False)):
            with self.assertRaises(ContainmentRejected):
                _spawn_guard(self.plan, child, gate, self.network, self.budget)
        for check in (self.network, self.plan.tpm.executable.recheck):
            check.side_effect = ContainmentRejected("refused")
            with self.assertRaises(ContainmentRejected):
                _spawn_guard(self.plan, q, self.reader, self.network, self.budget)
            check.side_effect = None
        self.spawn.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and platform.machine() == "x86_64"
                     and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private guard opt-in")
class WindowsGuardExecTests(unittest.TestCase):
    def test_empty_environment_resolves_the_controllers_python_installation(self):
        script = """
import ctypes, os, resource, signal, socket, sys
assert sys.executable and os.path.samefile(sys.executable, "/proc/self/exe")
assert os.path.samefile(sys.base_prefix, sys.argv[1])
assert os.path.samefile(sys.base_exec_prefix, sys.argv[2])
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
ctypes.CDLL("libseccomp.so.2")
"""
        subprocess.run(
            (*_ISOLATED_PYTHON, script, sys.base_prefix, sys.base_exec_prefix),
            executable="/proc/self/exe", cwd="/", env={}, close_fds=True,
            stdin=subprocess.DEVNULL, timeout=6, check=True,
        )

    def test_actual_dispatch_waits_and_refuses_eof_with_reused_tpm_control_slot(self):
        # No executable or guest files are supplied. Exercise the actual
        # startup handshake and abort both roles without ever allowing exec.
        with ExitStack() as stack, patch("chameleon.windows_exec_guard._check_network"):
            slots = [stack.enter_context(open(os.devnull, "rb")) for _ in range(9)]
            plan = plan_for([s.fileno() for s in slots])
            for child in (plan.tpm, plan.qemu):
                reader, writer = os.pipe2(os.O_CLOEXEC)
                with ExitStack() as gate:
                    gate.callback(os.close, writer)
                    if child is plan.qemu:
                        control = plan.tpm.pass_fds[0]
                        slots[5].close()
                        os.dup2(reader, control, inheritable=False)
                        os.close(reader)
                        reader = control
                    gate.callback(os.close, reader)
                    budget = Budget("inert-guard", monotonic() + 5)
                    # Exercise a runtime-held close-on-exec descriptor even
                    # on systems whose loader leaves none open.
                    guard = _GUARD
                    if child is plan.qemu:
                        guard = "import os; os.open(os.devnull, os.O_RDONLY)\n" + guard
                    with patch("chameleon.windows_exec_guard._GUARD", guard):
                        process = _spawn_guard(plan, child, reader, Mock(), budget)
                    try:
                        _wait_guard_ready(process.stdout.fileno(), budget)
                        self.assertIsNone(process.poll())
                        pidfd = os.pidfd_open(process.pid)
                        gate.callback(os.close, pidfd)
                        proc = _open_directory(gate, f"/proc/{process.pid}")
                        table = _open_directory(gate, "fd", parent=proc)
                        inherited = {fd: _identity(os.fstat(fd)) for fd in child.pass_fds}
                        pipe = _ReleasePipe(reader, writer, os.fstat(reader))
                        observed = pipe.check(proc, table, inherited)
                        _check_waiting_files(proc, table, process.pid, pidfd, observed,
                                             inherited=inherited, reader=reader, executable=child.executable.fd)
                        gate.close()
                        self.assertEqual(process.wait(timeout=3), 126)
                    finally:
                        process.stdout.close()
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=3)

    def run_probe(self, token, *, parent=None):
        with ExitStack() as stack:
            executable = stack.enter_context(open("/proc/self/exe", "rb")).fileno()
            reader, writer = os.pipe2(os.O_CLOEXEC)
            stack.callback(os.close, reader)
            with os.fdopen(writer, "wb", buffering=0) as release:
                release.write(token)
            result = subprocess.run(
                ("/proc/self/exe", "-I", "-S", "-B", "-c", _GUARD, str(parent or os.getpid()), str(os.getuid()),
                 str(os.getgid()), str(executable), str(reader), "16777216",
                 "/proc/self/exe", "-I", "-S", "-B", "-c", _PROBE, str(executable), str(reader)),
                executable="/proc/self/exe", pass_fds=(executable, reader), cwd="/", env={},
                stdin=subprocess.DEVNULL, capture_output=True, timeout=6,
            )
            return result.returncode, result.stdout, result.stderr

    def test_only_one_ascii_release_executes_the_confined_probe(self):
        self.assertEqual(self.run_probe(b"1"), (0, b"R", b""))
        for token in (b"", b"0", b"\x01", b"11", b"1\n"):
            with self.subTest(token=token):
                self.assertEqual(self.run_probe(token), (126, b"R", b""))
        self.assertEqual(self.run_probe(b"1", parent=1), (126, b"", b""))
