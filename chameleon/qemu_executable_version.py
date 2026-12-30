# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe fixed build information from a pinned QEMU executable without launching a guest."""

from __future__ import annotations

from contextlib import ExitStack
from math import ceil, inf
import os
import re
import select
import signal
import subprocess
import sys
from time import monotonic
from typing import Literal

from .controller import Budget
from .qemu_exec_guard import _ISOLATED_PYTHON
from .qemu_executable import PinnedQemuExecutable, QemuExecutableFacts, _native_abi
from .qemu_runtime import _MAX_NUMBER
from .qemu_stream_launch import QemuStreamLaunchError, _native_qemu_machine
from .virtualization import PreflightError, _is_canonical_executable_path


_MAX_BYTES = 1024
_MAX_MACHINE_BYTES = 64 * 1024
_MAX_SECONDS = 5.0
_REAP_SECONDS = 1.0
_WAIT_SAME_THREAD = 0x20000000  # Linux __WNOTHREAD excludes other threads' children.
_VERSION = re.compile(
    rb"QEMU emulator version (0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
    rb"(?: \([\x20-\x7e]{1,200}\))?\n"
    rb"Copyright \(c\) [0-9]{4}(?:-[0-9]{4})? Fabrice Bellard and the QEMU Project developers\n",
)
_ACCEL_HEADER = b"Accelerators supported in QEMU binary:\n"
_MACHINE_HEADER = b"Supported machines are:\n"
_NAME = rb"[A-Za-z0-9][A-Za-z0-9._+-]*"
_ACCEL_NAME = re.compile(_NAME)
_MACHINE_ROW = re.compile(rb"(" + _NAME + rb")[ \t]+([!-~](?:[ -~]*[!-~])?)")
_MACHINE_ALIAS = re.compile(rb" \(alias of (" + _NAME + rb")\)$")

type _ProbeQuery = Literal["version", "accel", "machine"]


_VERSION_SHIM = """\
import os

try:
    import ctypes
    import resource
    import signal
    import sys

    parent, uid, gid, executable, release = map(int, sys.argv[1:6])
    executable_path = sys.argv[6]
    if len(sys.argv) == 7:
        arguments = ("--version", "-no-user-config")
    elif len(sys.argv) == 8:
        arguments = {
            "accel": ("-no-user-config", "-accel", "help"),
            "machine": ("-no-user-config", "-machine", "help"),
        }[sys.argv[7]]
    else:
        os._exit(126)
    if os.getresuid() != (uid,) * 3 or os.getresgid() != (gid,) * 3:
        os._exit(126)
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    prctl.restype = ctypes.c_int
    if prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        os._exit(126)
    if prctl(38, 1, 0, 0, 0) != 0 or prctl(39, 0, 0, 0, 0) != 1:
        os._exit(126)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    os.set_inheritable(executable, False)
    try:
        token = os.read(release, 1)
    finally:
        os.close(release)
    if token != b"\\x01" or os.getppid() != parent or os.get_inheritable(executable):
        os._exit(126)
    os.execve(executable, (executable_path, *arguments), {})
except Exception:
    pass
os._exit(126)
"""


class QemuExecutableVersionError(PreflightError):
    """The original executable did not confirm the enrolled build safely."""


def _controller_gid(source_uid: int) -> int:
    if (
        not _native_abi() or sys.implementation.name != "cpython" or os.execve not in os.supports_fd
        or not all(hasattr(os, name) for name in ("pidfd_open", "waitid", "P_PIDFD", "pipe2"))
        or not hasattr(signal, "pidfd_send_signal") or not hasattr(select, "poll")
    ):
        raise QemuExecutableVersionError("The QEMU probe requires native Linux descriptor execution and pidfds.")
    if type(source_uid) is not int or not 1 <= source_uid < 2**32 - 1 or os.getresuid() != (source_uid,) * 3:
        raise QemuExecutableVersionError("The QEMU probe requires the enrolled unprivileged controller.")
    gid, effective_gid, saved_gid = os.getresgid()
    if gid != effective_gid or gid != saved_gid or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise QemuExecutableVersionError("The QEMU probe requires stable controller groups and child ownership.")
    return gid


def _wait_readable(watcher: select.poll, fd: int, flags: int, budget: Budget) -> None:
    while True:
        budget.check()
        remaining_ms = max(0, ceil((budget.deadline - monotonic()) * 1000))
        events = watcher.poll(min(remaining_ms, 50))
        if not events:
            continue
        if len(events) != 1 or events[0][0] != fd or not events[0][1] or events[0][1] & ~flags:
            raise QemuExecutableVersionError("The owned QEMU probe returned an unexpected descriptor event.")
        budget.check()
        return


def _read_probe_output(fd: int, budget: Budget, limit: int) -> bytes:
    os.set_blocking(fd, False)
    watcher = select.poll()
    watcher.register(fd, select.POLLIN)
    data = bytearray()
    while True:
        _wait_readable(watcher, fd, select.POLLIN | select.POLLHUP, budget)
        try:
            chunk = os.read(fd, limit + 1 - len(data))
        except BlockingIOError:
            continue
        if not chunk:
            return bytes(data)
        data.extend(chunk)
        if len(data) > limit:
            raise QemuExecutableVersionError("The owned QEMU probe output exceeded its byte limit.")


def _require_probe_exit(child: subprocess.Popen[bytes], pidfd: int, budget: Budget) -> None:
    watcher = select.poll()
    watcher.register(pidfd, select.POLLIN)
    _wait_readable(watcher, pidfd, select.POLLIN, budget)
    status = os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT | _WAIT_SAME_THREAD)
    if (
        status is None or status.si_pid != child.pid or status.si_signo != signal.SIGCHLD
        or status.si_code != os.CLD_EXITED or status.si_status != 0
    ):
        raise QemuExecutableVersionError("The owned QEMU probe did not confirm a normal zero exit.")
    budget.check()
    try:
        exit_code = child.wait(timeout=max(0, budget.deadline - monotonic()))
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError("The owned QEMU probe could not be reaped within its deadline.") from exc
    if type(exit_code) is not int or exit_code != 0:
        raise QemuExecutableVersionError("The owned QEMU probe did not reap with status zero.")


def _retire_probe(child: subprocess.Popen[bytes], owned_pidfd: int | None) -> None:
    try:
        try:
            if owned_pidfd is not None:
                try:
                    signal.pidfd_send_signal(owned_pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        finally:
            child.wait(timeout=_REAP_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise QemuExecutableVersionError("The owned QEMU probe could not be reaped within the cleanup bound.") from exc


def _probe(
    executable: PinnedQemuExecutable, uid: int, gid: int, budget: Budget, *, query: _ProbeQuery = "version",
) -> bytes:
    if type(query) is not str or query not in ("version", "accel", "machine"):
        raise QemuExecutableVersionError("The pinned QEMU executable requires a reviewed probe query.")
    selector = () if query == "version" else (query,)
    limit = _MAX_MACHINE_BYTES if query == "machine" else _MAX_BYTES
    executable_fd = executable.fd
    with ExitStack() as parent, ExitStack() as inherited, ExitStack() as gate:
        reader, writer = os.pipe2(os.O_CLOEXEC)
        inherited.callback(os.close, reader)
        gate.callback(os.close, writer)
        if min(reader, writer) < 3:
            raise QemuExecutableVersionError("The owned QEMU probe gate overlaps a standard descriptor.")
        budget.check()
        child = subprocess.Popen(
            (*_ISOLATED_PYTHON, _VERSION_SHIM, str(os.getpid()), str(uid), str(gid),
             str(executable_fd), str(reader), executable.facts.path, *selector),
            executable="/proc/self/exe", cwd="/", env={}, close_fds=True, pass_fds=(executable_fd, reader),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        owned_pidfd = None
        reaped = False
        try:
            assert child.stdout is not None
            inherited.close()
            pidfd = os.pidfd_open(child.pid, 0)
            parent.callback(os.close, pidfd)
            if os.get_inheritable(pidfd) or os.waitid(
                os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT | _WAIT_SAME_THREAD,
            ) is not None:
                raise QemuExecutableVersionError("The QEMU probe child was not pinned alive by its creating thread.")
            owned_pidfd = pidfd
            budget.check()
            if os.write(writer, b"\x01") != 1:
                raise QemuExecutableVersionError("The owned QEMU probe child did not accept its authorization.")
            gate.close()
            data = _read_probe_output(child.stdout.fileno(), budget, limit)
            _require_probe_exit(child, pidfd, budget)
            reaped = True
            return data
        finally:
            # Without a pinned child, closing the gate makes exec impossible.
            # With one, a failed probe can signal only that original process.
            try:
                gate.close()
                if child.stdout is not None:
                    child.stdout.close()
            finally:
                if not reaped:
                    _retire_probe(child, owned_pidfd)


def _verification_stage(
    executable: PinnedQemuExecutable, expected_version: tuple[int, int, int], budget: Budget,
) -> tuple[Budget, str]:
    if (
        type(executable) is not PinnedQemuExecutable or type(executable.facts) is not QemuExecutableFacts
        or not _is_canonical_executable_path(executable.facts.path)
        or type(executable.fd) is not int or not 3 <= executable.fd <= _MAX_NUMBER
        or type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf
    ):
        raise QemuExecutableVersionError("The QEMU probe requires a pinned executable and finite deadline.")
    try:
        machine = _native_qemu_machine(expected_version)
    except QemuStreamLaunchError as exc:
        raise QemuExecutableVersionError("QEMU version verification requires a reviewed exact version.") from exc
    return Budget(budget.run_id, min(budget.deadline, monotonic() + _MAX_SECONDS), budget.cancellation), machine


def _observe_query(
    executable: PinnedQemuExecutable, uid: int, gid: int, stage: Budget, *, query: _ProbeQuery = "version",
) -> bytes:
    stage.check()
    executable.recheck()
    try:
        raw = _probe(executable, uid, gid, stage, query=query)
    except TimeoutError:
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        if query == "version":
            raise QemuExecutableVersionError("The version of the pinned QEMU executable could not be observed.") from exc
        raise QemuExecutableVersionError("The build capabilities of the pinned QEMU executable could not be observed.") from exc
    executable.recheck()
    stage.check()
    return raw


def _require_version_banner(raw: bytes, expected_version: tuple[int, int, int]) -> None:
    match = _VERSION.fullmatch(raw)
    if match is None:
        raise QemuExecutableVersionError("The pinned executable returned an unrecognized QEMU version banner.")
    if tuple(int(part) for part in match.groups()) != expected_version:
        raise QemuExecutableVersionError("The pinned QEMU executable version differs from the enrolled version.")


def _listing_rows(raw: bytes, header: bytes, maximum: int, *, kind: str) -> list[bytes]:
    if type(raw) is not bytes or len(raw) > maximum or not raw.startswith(header) or not raw.endswith(b"\n"):
        raise QemuExecutableVersionError(f"The pinned executable returned an invalid QEMU {kind} listing.")
    return raw[len(header):].split(b"\n")[:-1]


def _require_kvm_listing(raw: bytes) -> None:
    names: set[bytes] = set()
    for name in _listing_rows(raw, _ACCEL_HEADER, _MAX_BYTES, kind="accelerator"):
        if _ACCEL_NAME.fullmatch(name) is None or name in names:
            raise QemuExecutableVersionError("The pinned executable returned an invalid QEMU accelerator listing.")
        names.add(name)
    if b"kvm" not in names:
        raise QemuExecutableVersionError("The pinned QEMU executable does not list KVM support.")


def _require_machine_listing(raw: bytes, machine: str) -> None:
    names: set[bytes] = set()
    expected = machine.encode("ascii")
    available = False
    for line in _listing_rows(raw, _MACHINE_HEADER, _MAX_MACHINE_BYTES, kind="machine"):
        row = _MACHINE_ROW.fullmatch(line)
        if row is None or row[1] in names:
            raise QemuExecutableVersionError("The pinned executable returned an invalid QEMU machine listing.")
        name, description = row.groups()
        alias = _MACHINE_ALIAS.search(description)
        if description.count(b"(alias of") != int(alias is not None) or (alias is not None and alias[1] == name):
            raise QemuExecutableVersionError("The pinned executable returned an invalid QEMU machine listing.")
        names.add(name)
        if name == expected and alias is None:
            available = True
    if not available:
        raise QemuExecutableVersionError("The pinned QEMU executable does not list the enrolled canonical machine.")


def require_qemu_executable_version(
    executable: PinnedQemuExecutable, *, expected_version: tuple[int, int, int], source_uid: int, budget: Budget,
) -> None:
    """Confirm the configured version under the caller's already verified launch scope."""
    stage, _ = _verification_stage(executable, expected_version, budget)
    stage.check()
    gid = _controller_gid(source_uid)
    _require_version_banner(_observe_query(executable, source_uid, gid, stage), expected_version)


def require_qemu_executable_profile(
    executable: PinnedQemuExecutable, *, expected_version: tuple[int, int, int], source_uid: int, budget: Budget,
) -> None:
    """Confirm that the same enrolled binary lists KVM and the exact canonical machine."""
    stage, machine = _verification_stage(executable, expected_version, budget)
    stage.check()
    gid = _controller_gid(source_uid)
    _require_version_banner(_observe_query(executable, source_uid, gid, stage), expected_version)
    _require_kvm_listing(_observe_query(executable, source_uid, gid, stage, query="accel"))
    _require_machine_listing(_observe_query(executable, source_uid, gid, stage, query="machine"), machine)
