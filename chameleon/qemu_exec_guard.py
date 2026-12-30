# SPDX-License-Identifier: GPL-3.0-or-later
"""Launch one reviewed QEMU argv through a fixed Linux exec guard."""

from __future__ import annotations

from collections.abc import Callable
from math import inf
import os
import subprocess
import sys

from .console_capture import MAX_CONSOLE_BYTES
from .controller import Budget
from .qemu_executable import _native_abi
from .qemu_runtime import _MAX_ARGV, _MAX_NUMBER
from .virtualization import PreflightError, _QEMU_EMULATOR, _is_canonical_executable_path


class QemuExecGuardError(PreflightError):
    """The guarded QEMU launch request is outside the reviewed provider scope."""


# An empty environment has no PATH. Give CPython an absolute argv[0] so
# it can locate the same installation and native extensions after exec.
_ISOLATED_PYTHON = ("/proc/self/exe", "-I", "-S", "-B", "-c")


# The descriptor numbers and the previously compiled argv are data arguments.
_EXEC_SHIM = """\
import os

try:
    import ctypes
    import resource
    import signal
    import sys

    parent, uid, gid, executable, serial_limit, release_fd, firmware_fd = map(int, sys.argv[1:8])
    identity = (uid, uid, uid), (gid, gid, gid)
    if (os.getresuid(), os.getresgid()) != identity:
        os._exit(126)

    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    prctl.restype = ctypes.c_int
    set_pdeathsig, set_nnp, get_nnp = 1, 38, 39
    if prctl(set_pdeathsig, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        os._exit(126)
    if prctl(set_nnp, 1, 0, 0, 0) != 0 or prctl(get_nnp, 0, 0, 0, 0) != 1:
        os._exit(126)

    for key, limit in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, serial_limit)):
        _, hard = resource.getrlimit(key)
        if hard != resource.RLIM_INFINITY and hard < limit:
            os._exit(126)
        resource.setrlimit(key, (limit, limit))
        if resource.getrlimit(key) != (limit, limit):
            os._exit(126)

    os.set_inheritable(executable, False)
    if os.get_inheritable(executable):
        os._exit(126)
    try:
        token = os.read(release_fd, 1)
    finally:
        os.close(release_fd)
    if token != b"\\x01" or os.getppid() != parent:
        os._exit(126)
    try:
        os.fchdir(firmware_fd)
    finally:
        os.close(firmware_fd)
    if sys.argv[-2:] == ["-nic", "none"]:
        # Keep the already connected QMP socketpair. Prohibit new endpoints
        # before the emulator or any of its worker threads can run.
        import errno
        import socket
        probes = []
        for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            probe = socket.socket(family, socket.SOCK_DGRAM)
            probe.bind((address, 0))
            probes.append(probe)
        lib = ctypes.CDLL("libseccomp.so.2")
        lib.seccomp_init.argtypes = [ctypes.c_uint32]
        lib.seccomp_init.restype = ctypes.c_void_p
        lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
        lib.seccomp_load.argtypes = [ctypes.c_void_p]
        lib.seccomp_release.argtypes = [ctypes.c_void_p]
        lib.seccomp_release.restype = None
        ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
        if not ctx:
            os._exit(126)
        for syscall in (b"socket", b"bind", b"connect", b"listen", b"accept", b"accept4", b"io_uring_setup"):
            nr = lib.seccomp_syscall_resolve_name(syscall)
            if nr < 0 or lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, nr, 0):
                os._exit(126)
        if lib.seccomp_load(ctx):
            os._exit(126)
        lib.seccomp_release(ctx)
        # Negative controls target only these freshly bound local sockets.
        # UDP connect sends no payload. Close both descriptors before exec.
        for probe in probes:
            if probe.connect_ex(probe.getsockname()) != errno.EPERM:
                os._exit(126)
            probe.close()
        for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, socket.AF_PACKET, socket.AF_NETLINK):
            try:
                socket.socket(family, socket.SOCK_DGRAM).close()
            except OSError as exc:
                if exc.errno == errno.EPERM:
                    continue
            os._exit(126)
        resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    os.execve(executable, sys.argv[8:], {})
    os._exit(126)
except Exception:
    os._exit(126)
"""


def _checked_guard_gid(*, source_uid: int, serial_limit_bytes: int) -> int:
    if not _native_abi() or sys.implementation.name != "cpython" or os.execve not in os.supports_fd:
        raise QemuExecGuardError("Guarded QEMU launch requires x86-64 Linux CPython with descriptor-based exec")
    if type(source_uid) is not int or not 1 <= source_uid < 2**32 - 1 or os.getresuid() != (source_uid,) * 3:
        raise QemuExecGuardError("Guarded QEMU launch requires the enrolled unprivileged UID")
    gid, effective_gid, saved_gid = os.getresgid()
    if gid != effective_gid or gid != saved_gid or not 0 <= gid < 2**32 - 1:
        raise QemuExecGuardError("Guarded QEMU launch requires unchanged process group credentials")
    if type(serial_limit_bytes) is not int or not 1 <= serial_limit_bytes <= MAX_CONSOLE_BYTES:
        raise QemuExecGuardError("Guarded QEMU launch requires a bounded serial output size")
    try:
        import resource

        _, hard_file_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
    except (ImportError, OSError, ValueError) as exc:
        raise QemuExecGuardError("Could not read the guarded QEMU hard file size limit") from exc
    if hard_file_limit != resource.RLIM_INFINITY and hard_file_limit < serial_limit_bytes:
        raise QemuExecGuardError("The guarded QEMU hard file size limit is below the enrolled serial limit")
    return gid


def require_qemu_guard_preflight(*, source_uid: int, serial_limit_bytes: int) -> None:
    """Check the host context needed by the fixed exec guard without spawning.

    The launcher repeats these checks. The child still checks its inherited
    credentials and limits and verifies that its own guards take effect.
    """
    _checked_guard_gid(source_uid=source_uid, serial_limit_bytes=serial_limit_bytes)


def spawn_guarded_qemu(
    argv: tuple[str, ...], *, executable_fd: int, inherited: tuple[int, ...],
    release_fd: int, firmware_fd: int, serial_limit_bytes: int, source_uid: int, budget: Budget,
    claim_dispatch: Callable[[], None], executable_path: str = _QEMU_EMULATOR, blackout: bool = False,
    service_fd: int | None = None,
) -> subprocess.Popen[bytes]:
    """Launch the caller's prevalidated QEMU argv as a directly owned child.

    The caller pins the executable, validates the closed argv and descriptors,
    and holds the launch identity and deployment lease. The dispatch callback
    must durably consume the exact START claim and is called immediately
    before spawning. The caller supplies the read
    end of a fresh private pipe and keeps sole ownership of its writer. After
    acquiring the child's pidfd and registering cleanup, the caller may send
    one byte (0x01) to allow QEMU to execute. Closing the writer without that
    byte causes guard exit. The guard changes to the pinned firmware directory
    and closes its descriptor before exec. The caller retains and reaps the
    returned child.
    """
    if not callable(claim_dispatch):
        raise QemuExecGuardError("Guarded QEMU launch requires a durable dispatch claim")
    gid = _checked_guard_gid(source_uid=source_uid, serial_limit_bytes=serial_limit_bytes)
    if type(blackout) is not bool or type(inherited) is not tuple or len(inherited) != (4 if blackout else 5):
        raise QemuExecGuardError("Guarded QEMU launch requires the exact inherited guest descriptors")
    if service_fd is not None:
        if (not blackout or type(service_fd) is not int or type(argv) is not tuple or argv[-6:] != (
            "-chardev", f"socket,id=sharedsvc,fd={service_fd},server=off",
            "-device", "isa-serial,id=serial1,index=1,chardev=sharedsvc",
            "-nic", "none",
        )):
            raise QemuExecGuardError("Unexpected shared service descriptor")
        inherited = (*inherited, service_fd)
    descriptors = (executable_fd, *inherited, release_fd, firmware_fd)
    if any(type(fd) is not int or not 3 <= fd <= _MAX_NUMBER for fd in descriptors) or len(set(descriptors)) != len(descriptors):
        raise QemuExecGuardError("Guarded QEMU launch requires distinct inherited descriptors")
    if (
        not _is_canonical_executable_path(executable_path)
        or type(argv) is not tuple or not 4 <= len(argv) <= _MAX_ARGV // 2
        or any(type(arg) is not str or not arg or len(arg) > _MAX_ARGV or not arg.isascii() or not arg.isprintable() for arg in argv)
        or argv[:4] != (executable_path, "-S", "-nodefaults", "-no-user-config")
        or (argv[-2:] == ("-nic", "none")) != blackout
        or (blackout and (argv.count("-nic") != 1 or "-netdev" in argv or "-net" in argv))
        or sum(len(arg) + 1 for arg in argv) > _MAX_ARGV
    ):
        raise QemuExecGuardError("Guarded QEMU launch requires the bounded, paused QEMU executable argv")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
        raise QemuExecGuardError("Guarded QEMU launch requires a finite stage deadline")

    parent = os.getpid()
    command = (
        *_ISOLATED_PYTHON, _EXEC_SHIM,
        str(parent), str(source_uid), str(gid), str(executable_fd), str(serial_limit_bytes), str(release_fd),
        str(firmware_fd), *argv,
    )
    budget.check()
    claim_dispatch()
    return subprocess.Popen(
        command, executable="/proc/self/exe", cwd="/", env={}, close_fds=True, pass_fds=descriptors,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
