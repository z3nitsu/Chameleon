# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the Windows provider guard with an inert executable and no VM."""

from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
from time import monotonic, sleep
import traceback
import unittest

import test_qemu_exec_guard_parent_death as guard_test


_PROBE = """
import os, struct, sys
ready, lifetime = map(int, sys.argv[1:])
assert os.write(ready, struct.pack('!II', os.getpid(), os.getppid())) == 8
os.close(ready)
assert os.read(lifetime, 1) == b''
"""
_CHECK = """
import runpy, sys
source, directory, guard, phase = sys.argv[1:]
sys.path.insert(0, directory)
runpy.run_path(source)['_check'](guard, phase)
"""


def _pipe(stack):
    reader, writer = os.pipe2(os.O_CLOEXEC)
    return (stack.enter_context(os.fdopen(reader, "rb", buffering=0)),
            stack.enter_context(os.fdopen(writer, "wb", buffering=0)))


def _controller(guard, gate, ready, lifetime):
    with open("/proc/self/exe", "rb", buffering=0) as executable:
        args = (
            "/proc/self/exe", "-I", "-S", "-B", "-c", guard,
            str(os.getpid()), str(os.getuid()), str(os.getgid()), str(executable.fileno()), str(gate.fileno()),
            "16777216", "/proc/self/exe", "-I", "-S", "-B", "-c", _PROBE, str(ready.fileno()), str(lifetime.fileno()),
        )
        child = subprocess.Popen(
            args, executable="/proc/self/exe", cwd="/", env={}, stdin=subprocess.DEVNULL,
            pass_fds=(executable.fileno(), gate.fileno(), ready.fileno(), lifetime.fileno()),
        )
    # On x86-64, syscall 0 is read. Do not race startup or an unrelated import read.
    deadline = monotonic() + 3
    while monotonic() < deadline and child.poll() is None:
        fields = Path(f"/proc/{child.pid}/syscall").read_bytes().split()
        if len(fields) >= 2 and fields[0] == b"0" and int(fields[1], 0) == gate.fileno():
            break
        sleep(0.01)
    else:
        raise AssertionError("Guard did not reach the release pipe")
    gate.close()
    assert ready.write(guard_test._READY.pack(child.pid, os.getpid())) == guard_test._READY.size
    ready.close()
    assert lifetime.read(1) == b""
    child.wait(timeout=3)


def _check(guard, phase):
    # Only this disposable supervisor becomes a subreaper.
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    assert prctl(36, 1, 0, 0, 0) == 0, ("PR_SET_CHILD_SUBREAPER", ctypes.get_errno())
    with ExitStack() as stack:
        reader, ready = _pipe(stack)
        lifetime, stop = _pipe(stack)
        gate, release = _pipe(stack)
        controller = os.fork()
        if controller == 0:
            try:
                reader.close()
                stop.close()
                release.close()
                _controller(guard, gate, ready, lifetime)
            except BaseException:
                traceback.print_exc()
                os._exit(1)
            os._exit(0)

        ready.close()
        lifetime.close()
        gate.close()
        try:
            parent_fd = os.pidfd_open(controller)
            stack.callback(os.close, parent_fd)
            assert guard_test._poll_readable(reader.fileno(), 5000), "Missing guard acknowledgement"
            child, parent = guard_test._READY.unpack(reader.read(guard_test._READY.size))
            assert child > 1 and child != controller and parent == controller
            child_fd = os.pidfd_open(child)
            stack.callback(os.close, child_fd)
            if phase == "after-exec":
                assert release.write(b"1") == 1
                release.close()
                assert guard_test._poll_readable(reader.fileno(), 3000), "Missing probe acknowledgement"
                assert guard_test._READY.unpack(reader.read(guard_test._READY.size)) == (child, controller)
            # Keep the current phase's blocking pipe open until death is proven.
            # EOF must not explain the guard's exit in either phase.
            assert not guard_test._poll_readable(parent_fd, 0)
            assert not guard_test._poll_readable(child_fd, 0)
            signal.pidfd_send_signal(parent_fd, signal.SIGKILL)
            guard_test._require_sigkill(controller, parent_fd)
            guard_test._require_sigkill(child, child_fd)
            if phase == "before-release":
                assert not guard_test._poll_readable(reader.fileno(), 500), "Probe ran before approval"
                os.set_blocking(reader.fileno(), False)
                assert reader.read(1) == b"", "Guard acknowledgement pipe did not close"
        finally:
            release.close()
            stop.close()
            guard_test._reap_remaining_children()


@unittest.skipUnless(
    sys.platform == "linux" and platform.machine() == "x86_64" and os.geteuid() != 0
    and os.execve in os.supports_fd and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")
    and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1",
    "Requires opted-in unprivileged x86-64 Linux with descriptor exec and pidfds",
)
class WindowsGuardParentDeathTests(unittest.TestCase):
    def test_controller_death_kills_the_blocked_guard_and_the_descriptor_exec_probe(self):
        from chameleon.windows_exec_guard import _GUARD

        source = Path(__file__).resolve()
        for phase in ("before-release", "after-exec"):
            with self.subTest(phase=phase):
                result = subprocess.run(
                    [sys.executable, "-I", "-S", "-B", "-c", _CHECK, str(source), str(source.parent), _GUARD, phase],
                    cwd="/", env={}, stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
                )
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
