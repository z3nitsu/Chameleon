# SPDX-License-Identifier: GPL-3.0-or-later
"""Linux descriptor-based launch for the two roles of a paused Windows inspection."""

import os
import stat
import subprocess
from threading import get_native_id

from .controller import Budget, ContainmentRejected
from .host_link_identity import PinnedNetworkNamespace
from .qemu_exec_guard import _ISOLATED_PYTHON
from .qemu_executable import PinnedQemuExecutable
from .qemu_runtime import _MAX_NUMBER
from .qemu_transport_preflight import _require_platform
from .windows_inspection_threads import require_inspection_groups
from .windows_installer import RestoredProfile
from .windows_paused_inspection import InspectionChild, InspectionPlan, _check_network, _inspection_children
from .windows_provider import PinnedWindowsProvider, WindowsProviderPins
from .windows_snapshot import _LIMITS


# The interpreter runs without site or import paths supplied by the controller.
# The two providers share a filter and a private, single-use release protocol.
_GUARD = """\
import os

try:
    import ctypes
    import errno
    import resource
    import signal
    import socket
    import sys

    parent, uid, gid, executable, gate, extent = map(int, sys.argv[1:7])
    if not uid or not gid or os.getresuid() != (uid,) * 3 or os.getresgid() != (gid,) * 3:
        os._exit(126)
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    if prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent:  # PR_SET_PDEATHSIG
        os._exit(126)
    if prctl(38, 1, 0, 0, 0) or prctl(39, 0, 0, 0, 0) != 1:  # PR_SET/GET_NO_NEW_PRIVS
        os._exit(126)

    os.umask(0o077)
    for key, maximum in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, extent),
                         (resource.RLIMIT_CPU, 30), (resource.RLIMIT_NOFILE, 512)):
        soft, _ = resource.getrlimit(key)
        limit = maximum if soft == resource.RLIM_INFINITY else min(soft, maximum)
        if key == resource.RLIMIT_FSIZE and limit != extent:
            os._exit(126)
        resource.setrlimit(key, (limit, limit))
        if resource.getrlimit(key) != (limit, limit):
            os._exit(126)

    os.set_inheritable(executable, False)
    if os.get_inheritable(executable):
        os._exit(126)
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    ctx = lib.seccomp_init(0x7fff0000)
    if not ctx:
        os._exit(126)
    # QEMU needs socketpair and sendmsg to pass a private TPM data stream.
    for name in (b"socket", b"connect", b"bind", b"listen", b"accept", b"accept4", b"io_uring_setup",
                 b"setns", b"unshare", b"pidfd_getfd", b"ptrace"):
        nr = lib.seccomp_syscall_resolve_name(name)
        if nr < 0 or lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, nr, 0):
            os._exit(126)
    if lib.seccomp_load(ctx):
        os._exit(126)
    lib.seccomp_release(ctx)
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, socket.AF_PACKET, socket.AF_NETLINK):
        try:
            socket.socket(family, socket.SOCK_DGRAM).close()
        except OSError as exc:
            if exc.errno == errno.EPERM:
                continue
        os._exit(126)
    if libc.connect(-1, None, 0) != -1 or ctypes.get_errno() != errno.EPERM:
        os._exit(126)

    # A loaded library can retain a private file until exec. Drop those
    # references now so the controller can require an exact waiting table.
    for fd in map(int, os.listdir("/proc/self/fd")):
        if fd < 3 or fd == executable:
            continue
        try:
            inherited = os.get_inheritable(fd)
        except OSError as exc:
            if exc.errno == errno.EBADF:  # listdir already closed its own fd
                continue
            raise
        if not inherited:
            os.close(fd)

    # A single readiness byte, then replace the pipe with the null device.
    if os.write(1, b"R") != 1:
        os._exit(126)
    os.dup2(0, 1)
    try:
        if os.read(gate, 2) != b"1" or os.read(gate, 1) != b"":
            os._exit(126)
    finally:
        os.close(gate)
    if os.getppid() != parent:
        os._exit(126)
    os.execve(executable, sys.argv[7:], {})
except Exception:
    os._exit(126)
"""


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected("The Windows inspection guard does not match the approved launch plan")


def _provider_for(plan: InspectionPlan) -> PinnedWindowsProvider:
    """Recompile the closed roles from the disk-only profile before dispatch."""
    _require(type(plan) is InspectionPlan and type(plan.profile) is RestoredProfile)
    q, t = plan.qemu, plan.tpm
    _require(type(q) is InspectionChild and type(t) is InspectionChild)
    _require(type(q.executable) is PinnedQemuExecutable and type(t.executable) is PinnedQemuExecutable)
    _require(type(q.pass_fds) is tuple and type(t.pass_fds) is tuple and len(t.pass_fds) == 2)
    descriptors = (*q.pass_fds, *t.pass_fds, q.executable.fd, t.executable.fd)
    _require(all(type(fd) is int and 3 <= fd <= _MAX_NUMBER for fd in descriptors))
    _require(len(set(descriptors)) == len(descriptors))
    provider = PinnedWindowsProvider(q.executable, t.executable)
    a, b = provider.qemu.facts, provider.swtpm.facts
    WindowsProviderPins((a.path, a.sha256), (b.path, b.sha256))
    _require((a.device, a.inode) != (b.device, b.inode))
    control, state = t.pass_fds
    _require((q, t) == _inspection_children(plan.profile, state, control, provider))
    return provider


def _spawn_guard(
    plan: InspectionPlan, child: InspectionChild, release_fd: int, namespace: PinnedNetworkNamespace, budget: Budget,
) -> subprocess.Popen[bytes]:
    """Called only by the enrolled supervisor after external containment approval."""
    import fcntl

    budget.check()
    uid, gid = _require_platform()
    require_inspection_groups()
    _require(os.execve in os.supports_fd and get_native_id() == os.getpid())
    provider = _provider_for(plan)
    _require(child is plan.qemu or child is plan.tpm)
    executable = child.executable
    _require(type(release_fd) is int and 3 <= release_fd <= _MAX_NUMBER)
    # The parent's old swtpm control slot may have been reused by the QEMU gate.
    inherited = (*child.pass_fds, executable.fd, release_fd)
    _require(len(set(inherited)) == len(inherited) and not any(os.get_inheritable(fd) for fd in inherited))
    _require(stat.S_ISFIFO(os.fstat(release_fd).st_mode))
    _require(fcntl.fcntl(release_fd, fcntl.F_GETFL) & (os.O_ACCMODE | os.O_PATH | os.O_NONBLOCK) == os.O_RDONLY)
    extent = (max(plan.profile.disk_bytes, plan.profile.vars_bytes) if child is plan.qemu
              else _LIMITS["tpm2-00.permall"])
    _check_network(namespace, budget)
    provider.recheck()
    budget.check()
    command = (
        *_ISOLATED_PYTHON, _GUARD,
        str(os.getpid()), str(uid), str(gid), str(executable.fd), str(release_fd), str(extent),
        executable.facts.path, *child.arguments,
    )
    return subprocess.Popen(
        command, executable="/proc/self/exe", cwd="/", env={}, close_fds=True, pass_fds=inherited,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
