# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the zero-NIC simulator qualification worker from the reviewed guest init."""

from __future__ import annotations

import ctypes
import os
import signal
import stat
import subprocess
import sys
from collections.abc import Callable
from contextlib import ExitStack
from time import monotonic
from typing import NoReturn

from .host_link_identity import _open_directory, _read_entry, _require_procfs
from .simulator_guest import SIMULATOR_GID, SIMULATOR_UID, _STARTUP_ALLOWANCE_SECONDS
from .worlds import MAX_TIMEOUT_SECONDS


_PYTHON = "/usr/bin/python3.14"
_TTY = "/dev/ttyS0"
_BOOT_MARKER = b"chameleon.simulator=probe-v1"
_WORKER_SECONDS = MAX_TIMEOUT_SECONDS + _STARTUP_ALLOWANCE_SECONDS + 5
_STOP_SECONDS = 3.0
_PR_SET_NO_NEW_PRIVS = 38


class SimulatorInitError(RuntimeError):
    """The guest init could not establish the reviewed worker handoff."""


def _require_probe_boot() -> None:
    with ExitStack() as anchors:
        proc = _open_directory(anchors, "/proc")
        _require_procfs(proc)
        cmdline = _read_entry(proc, "cmdline", 4096)
    parameters = cmdline.split()
    if b"--" in parameters:
        parameters = parameters[:parameters.index(b"--")]
    markers = [value for value in parameters if value.split(b"=", 1)[0] == b"chameleon.simulator"]
    if markers != [_BOOT_MARKER] or sorted(os.listdir("/sys/class/net")) != ["lo"]:
        raise SimulatorInitError("Simulator init requires the reviewed zero-NIC probe boot")


def _open_console(owners: ExitStack) -> int:
    import termios

    fd = os.open(_TTY, os.O_WRONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW)
    owners.callback(os.close, fd)
    info = os.fstat(fd)
    path_info = os.stat(_TTY, follow_symlinks=False)
    if (
        not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or info.st_mode & stat.S_IRWXO
        or (info.st_gid == SIMULATOR_GID and info.st_mode & stat.S_IRWXG)
        or (os.major(info.st_rdev), os.minor(info.st_rdev)) != (4, 64)
        or not os.path.samestat(info, path_info)
    ):
        raise SimulatorInitError("The guest console is outside the reviewed UART profile")
    attrs = termios.tcgetattr(fd)
    attrs[0] &= ~(termios.IXON | termios.IXOFF | termios.IXANY)
    attrs[1] &= ~termios.OPOST
    attrs[2] = (attrs[2] & ~(termios.CRTSCTS | termios.CSIZE | termios.PARENB | termios.CSTOPB)) | (
        termios.CLOCAL | termios.CS8
    )
    attrs[4] = attrs[5] = termios.B115200
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return fd


def _require_no_new_privileges() -> None:
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, *([ctypes.c_ulong] * 4))
    prctl.restype = ctypes.c_int
    if prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise SimulatorInitError("Could not establish no new privileges for the simulator worker")


def _start_worker(namespace: int, console: int) -> subprocess.Popen:
    if (namespace, console) != (3, 4):
        raise SimulatorInitError("The simulator init descriptors differ from the reviewed handoff")
    _require_no_new_privileges()
    return subprocess.Popen(
        (_PYTHON, "-I", "-S", "-B", "-m", "chameleon.simulator_entry"),
        cwd="/", env={}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True, pass_fds=(namespace, console), user=SIMULATOR_UID, group=SIMULATOR_GID,
        extra_groups=(), umask=0o077, start_new_session=True,
    )


def _wait_for_worker(worker: subprocess.Popen, stop_requested: Callable[[], bool]) -> int:
    deadline = monotonic() + _WORKER_SECONDS
    while not stop_requested() and (remaining := deadline - monotonic()) > 0:
        try:
            return worker.wait(timeout=min(0.25, remaining))
        except subprocess.TimeoutExpired:
            continue
    worker.terminate()
    try:
        return worker.wait(timeout=_STOP_SECONDS)
    except subprocess.TimeoutExpired:
        worker.kill()
        return worker.wait(timeout=_STOP_SECONDS)


def _park() -> NoReturn:
    # Exiting PID 1 would panic the guest. The controller can stop a parked VM.
    while True:
        signal.pause()


def _poweroff() -> NoReturn:
    try:
        subprocess.run(
            ("/bin/busybox", "poweroff", "-f"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=False, timeout=2.0, close_fds=True, env={},
        )
    finally:
        _park()


def main() -> int:
    """Enter the qualification path only through the reviewed Linux PID 1."""
    if (
        sys.platform != "linux" or len(sys.argv) != 1 or os.getpid() != 1 or os.geteuid() != 0
        or os.uname().machine != "x86_64" or sys.executable != _PYTHON
    ):
        return 2
    try:
        _require_probe_boot()
    except (OSError, ValueError, RuntimeError):
        _park()

    stopped = False

    def request_stop(*_: object) -> None:
        nonlocal stopped
        stopped = True

    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, request_stop)
        with ExitStack() as owners:
            namespace = os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
            owners.callback(os.close, namespace)
            console = _open_console(owners)
            worker = _start_worker(namespace, console)
            try:
                _wait_for_worker(worker, lambda: stopped)
            finally:
                status = worker.poll()
                if status is not None:
                    try:
                        os.write(console, f"\nCHAMELEON_SIMULATOR_INIT_V1 WORKER_EXIT {status}\n".encode("ascii"))
                    except OSError:
                        pass
    finally:
        _poweroff()


if __name__ == "__main__":
    raise SystemExit(main())
