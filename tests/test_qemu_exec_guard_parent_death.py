# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify Linux parent-death delivery through the real exec guard without a VM."""

from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import platform
import select
import signal
from struct import Struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import traceback
import unittest


_READY = Struct("!II")
_PROBE = """
import os
import struct
import sys

ready, lifetime, device, inode = map(int, sys.argv[1:])
current = os.stat('.')
assert (current.st_dev, current.st_ino) == (device, inode)
assert os.write(ready, struct.pack('!II', os.getpid(), os.getppid())) == 8
os.close(ready)
assert os.read(lifetime, 1) == b''
"""
_RUN_CHECK = """
import runpy
import sys

source, shim, firmware = sys.argv[1:]
runpy.run_path(source)['_check_parent_death'](shim, firmware)
"""


def _run_controller(shim, firmware, ready, lifetime):
    with ExitStack() as descriptors:
        executable = os.open("/proc/self/exe", os.O_RDONLY | os.O_CLOEXEC)
        descriptors.callback(os.close, executable)
        directory = os.open(firmware, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        descriptors.callback(os.close, directory)
        pinned = os.fstat(directory)
        release_reader, release_writer = os.pipe2(os.O_CLOEXEC)
        descriptors.callback(os.close, release_reader)
        release = descriptors.enter_context(os.fdopen(release_writer, "wb", buffering=0))
        guarded = subprocess.Popen(
            (
                "/proc/self/exe", "-I", "-S", "-B", "-c", shim,
                str(os.getpid()), str(os.getuid()), str(os.getgid()), str(executable), "131072",
                str(release_reader), str(directory),
                "/proc/self/exe", "-I", "-S", "-B", "-c", _PROBE,
                str(ready.fileno()), str(lifetime.fileno()), str(pinned.st_dev), str(pinned.st_ino),
            ),
            executable="/proc/self/exe", cwd="/", env={}, close_fds=True,
            pass_fds=(executable, directory, release_reader, ready.fileno(), lifetime.fileno()),
            stdin=subprocess.DEVNULL,
        )
        ready.close()
        assert release.write(b"\x01") == 1
        release.close()
    # The supervisor closes this pipe to end both owned children on failure.
    # The guarded process stays unreaped until then, so its PID cannot be reused.
    assert lifetime.read(1) == b""
    guarded.wait(timeout=3)


def _poll_readable(descriptor, timeout_ms):
    waiter = select.poll()
    waiter.register(descriptor, select.POLLIN)
    events = waiter.poll(timeout_ms)
    if not events:
        return False
    [(reported, flags)] = events
    assert reported == descriptor and not flags & ~(select.POLLIN | select.POLLHUP), events
    return bool(flags & select.POLLIN)


def _require_sigkill(pid, pidfd):
    assert _poll_readable(pidfd, 3000), "An owned process did not exit within its deadline"
    observed_pid, status = os.waitpid(pid, os.WNOHANG)
    assert observed_pid == pid and os.waitstatus_to_exitcode(status) == -signal.SIGKILL, (observed_pid, status)


def _reap_remaining_children():
    deadline = monotonic() + 3
    while monotonic() < deadline:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            sleep(0.01)
    raise AssertionError("The subreaper could not reap its owned processes within the cleanup deadline")


def _check_parent_death(shim, firmware):
    # This fresh supervisor owns the controller and adopts its child on death.
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    prctl.restype = ctypes.c_int
    assert prctl(36, 1, 0, 0, 0) == 0, ("PR_SET_CHILD_SUBREAPER", ctypes.get_errno())
    with ExitStack() as pipes:
        ready_reader_fd, ready_writer_fd = os.pipe2(os.O_CLOEXEC)
        ready_reader = pipes.enter_context(os.fdopen(ready_reader_fd, "rb", buffering=0))
        ready_writer = pipes.enter_context(os.fdopen(ready_writer_fd, "wb", buffering=0))
        lifetime_reader_fd, lifetime_writer_fd = os.pipe2(os.O_CLOEXEC)
        lifetime_reader = pipes.enter_context(os.fdopen(lifetime_reader_fd, "rb", buffering=0))
        lifetime_writer = pipes.enter_context(os.fdopen(lifetime_writer_fd, "wb", buffering=0))
        controller = os.fork()
        if controller == 0:
            try:
                ready_reader.close()
                lifetime_writer.close()
                _run_controller(shim, firmware, ready_writer, lifetime_reader)
            except BaseException:
                traceback.print_exc()
                os._exit(1)
            os._exit(0)

        ready_writer.close()
        lifetime_reader.close()
        try:
            controller_pidfd = os.pidfd_open(controller)
            pipes.callback(os.close, controller_pidfd)
            assert _poll_readable(ready_reader_fd, 3000), "The guarded child did not acknowledge exec"
            child, parent = _READY.unpack(ready_reader.read(_READY.size))
            assert child > 1 and child != controller and parent == controller, (child, parent)
            child_pidfd = os.pidfd_open(child)
            pipes.callback(os.close, child_pidfd)
            assert not _poll_readable(controller_pidfd, 0) and not _poll_readable(child_pidfd, 0)

            signal.pidfd_send_signal(controller_pidfd, signal.SIGKILL)
            _require_sigkill(controller, controller_pidfd)
            _require_sigkill(child, child_pidfd)
        finally:
            lifetime_writer.close()
            _reap_remaining_children()


@unittest.skipUnless(
    sys.platform == "linux" and platform.machine() == "x86_64" and os.execve in os.supports_fd
    and getattr(os, "geteuid", lambda: 0)() != 0 and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
    "requires unprivileged x86-64 Linux with descriptor-based exec and pidfds",
)
class NativeExecGuardParentDeathTests(unittest.TestCase):
    def test_guarded_child_dies_by_kernel_signal_when_its_owned_controller_is_killed(self):
        from chameleon.qemu_exec_guard import _EXEC_SHIM

        with TemporaryDirectory() as firmware:
            result = subprocess.run(
                (sys.executable, "-I", "-S", "-B", "-c", _RUN_CHECK,
                 str(Path(__file__).resolve()), _EXEC_SHIM, str(Path(firmware).resolve())),
                cwd="/", env={}, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()
