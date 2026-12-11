# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the pre-exec Linux identity of one pinned QEMU guard process."""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
from math import inf
import os
import re
import select
from threading import Event, get_native_id
from uuid import UUID

from .connected_qemu_runtime import _require_caller_pid_namespace
from .controller import Budget, ContainmentRejected
from .host_link_identity import (
    PinnedNetworkNamespace, _NS_GET_NSTYPE, _boot_id, _descend, _identity, _open_directory, _read_entry, _require_procfs,
)
from .link_topology import LinkTopologyError
from .qemu_runtime import _MAX_LABEL, _MAX_NUMBER, _MAX_STAT, _start_ticks
from .qemu_stream_attachment import _require_process_anchor
from .tap_descriptor import _native_abi
from .virtualization import PreflightError


_MAX_FDINFO = 1024
_MAX_U64 = 2**64 - 1
_PID_FS_MAGIC = 0x50494446  # Linux UAPI PID_FS_MAGIC.
_PIDFD_THREAD = 0o200  # Linux x86-64 PIDFD_THREAD is O_EXCL.
_WAIT_SAME_THREAD = 0x20000000  # Linux __WNOTHREAD excludes other threads' children.
_NAMESPACE_TYPES = (("pid", 0x20000000), ("time", 0x00000080))  # CLONE_NEWPID, CLONE_NEWTIME.


class QemuGuardIdentityError(PreflightError):
    """The live guard's process or Linux namespace identity could not be established."""


def _require_apparmor(
    stack: ExitStack, task: int, profile: str,
) -> None:
    attributes = _open_directory(stack, "attr", parent=task)
    apparmor = _open_directory(stack, "apparmor", parent=attributes)
    label = _read_entry(apparmor, "current", _MAX_LABEL).removesuffix(b"\n")
    if label != f"{profile} (enforce)".encode("ascii"):
        raise ContainmentRejected("QEMU launch requires the enrolled enforcing AppArmor profile")


def _require_no_launch_capabilities(status: bytes) -> None:
    names = {b"CapInh", b"CapPrm", b"CapEff", b"CapAmb"}
    observed = []
    for line in status.splitlines():
        name, _, value = line.partition(b":")
        if name in names:
            observed.append((name, value.split()))
    if sorted(observed) != [(name, [b"0000000000000000"]) for name in sorted(names)]:
        raise ContainmentRejected("The native QEMU launcher must hold no inheritable, permitted, effective or ambient capabilities")


def _require_guest_namespace(process: int, namespace: PinnedNetworkNamespace) -> None:
    expected = namespace.identity
    with ExitStack() as handles:
        entries = _open_directory(handles, "ns", parent=process)
        # This magic link intentionally opens the child's Linux namespace.
        descriptor = os.open("net", os.O_RDONLY | os.O_CLOEXEC, dir_fd=entries)
        handles.callback(os.close, descriptor)
        info = os.fstat(descriptor)
        if (
            (info.st_dev, info.st_ino) != (expected.device, expected.inode)
            or os.readlink("net", dir_fd=entries) != f"net:[{expected.inode}]"
        ):
            raise ContainmentRejected("The owned QEMU process is outside the enclosed host network namespace")


@dataclass(frozen=True, slots=True)
class QemuGuardIdentity:
    pid: int
    boot_id: str
    start_ticks: int
    process_device: int
    process_inode: int
    pid_namespace_device: int
    pid_namespace_inode: int
    time_namespace_device: int
    time_namespace_inode: int
    proc_mount_device: int
    proc_mount_inode: int
    pidfd_device: int
    pidfd_inode: int

    def __post_init__(self) -> None:
        if type(self.pid) is not int or not 1 < self.pid <= _MAX_NUMBER:
            raise QemuGuardIdentityError("The guard identity requires an exact Linux PID")
        devices = (self.process_device, self.pid_namespace_device, self.time_namespace_device, self.proc_mount_device, self.pidfd_device)
        inodes = (self.process_inode, self.pid_namespace_inode, self.time_namespace_inode, self.proc_mount_inode, self.pidfd_inode)
        if (
            any(type(value) is not int or not 0 <= value <= _MAX_U64 for value in devices)
            or any(type(value) is not int or not 1 <= value <= _MAX_U64 for value in (self.start_ticks, *inodes))
            or self.process_device != self.proc_mount_device
        ):
            raise QemuGuardIdentityError("The guard identity requires bounded ticks and consistent proc and namespace identities")
        if type(self.boot_id) is not str or len(self.boot_id) != 36:
            raise QemuGuardIdentityError("The Linux boot identifier is not a canonical nonzero UUID")
        try:
            parsed_boot_id = UUID(self.boot_id)
        except ValueError as exc:
            raise QemuGuardIdentityError("The Linux boot identifier is not a canonical nonzero UUID") from exc
        if parsed_boot_id.int == 0 or str(parsed_boot_id) != self.boot_id:
            raise QemuGuardIdentityError("The Linux boot identifier is not a canonical nonzero UUID")


def _duplicate_pidfd(pidfd: int) -> int:
    import fcntl

    return fcntl.fcntl(pidfd, fcntl.F_DUPFD_CLOEXEC, 3)


def _pidfs_identity(pidfd: int) -> tuple[int, int]:
    # f_type is the first Linux native long. Reserve aligned storage for the
    # entire statfs result even though the remaining fields are unused.
    if ctypes.sizeof(ctypes.c_long) != 8:
        raise QemuGuardIdentityError("Guard identity inspection requires the native 64-bit Linux statfs ABI")
    result = (ctypes.c_long * 32)()
    try:
        fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
        fstatfs.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_long))
        fstatfs.restype = ctypes.c_int
        status = fstatfs(pidfd, result)
    except (AttributeError, OSError) as exc:
        raise QemuGuardIdentityError("Could not inspect the guard's Linux pidfd filesystem") from exc
    if status != 0 or result[0] != _PID_FS_MAGIC:
        raise QemuGuardIdentityError("The supplied guard pidfd requires Linux pidfs with a stable inode")
    return _identity(os.fstat(pidfd))


def _require_pidfd_info(raw: bytes, pid: int, inode: int) -> None:
    fields: dict[bytes, list[bytes]] = {}
    for line in raw.split(b"\n"):
        name, _, value = line.partition(b":")
        if name in (b"Pid", b"NSpid", b"flags", b"ino"):
            if name in fields:
                raise QemuGuardIdentityError("The Linux pidfd information contains duplicate fields")
            fields[name] = value.split()
    expected = [str(pid).encode("ascii")]
    flags = fields.get(b"flags", [])
    if (
        not raw.endswith(b"\n") or fields.get(b"Pid") != expected or fields.get(b"NSpid") != expected
        or fields.get(b"ino") != [str(inode).encode("ascii")]
        or len(flags) != 1 or not re.fullmatch(rb"0[0-7]{1,11}", flags[0]) or int(flags[0], 8) & _PIDFD_THREAD
    ):
        raise QemuGuardIdentityError("The supplied descriptor does not identify a live process in the calling PID namespace")


def _namespace_identities(stack: ExitStack, process: int) -> tuple[tuple[int, int], tuple[int, int]]:
    import fcntl

    entries = _open_directory(stack, "ns", parent=process)
    identities = []
    for name, kind in _NAMESPACE_TYPES:
        before = os.readlink(name, dir_fd=entries)
        # These fixed proc magic links intentionally cross into namespace fds.
        descriptor = os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=entries)
        stack.callback(os.close, descriptor)
        identity = _identity(os.fstat(descriptor))
        expected = f"{name}:[{identity[1]}]"
        if before != expected or fcntl.ioctl(descriptor, _NS_GET_NSTYPE) != kind or os.readlink(name, dir_fd=entries) != expected:
            raise QemuGuardIdentityError("The fixed Linux PID or time namespace changed or has the wrong type")
        identities.append(identity)
    return identities[0], identities[1]


def _sample(
    stack: ExitStack, proc: int, caller: int, process: int, pid: int, pidfs: tuple[int, int],
) -> QemuGuardIdentity:
    namespace_ids = _namespace_identities(stack, caller)
    if _namespace_identities(stack, process) != namespace_ids:
        raise QemuGuardIdentityError("The guard is outside the caller's PID or time namespace")
    (pid_dev, pid_ino), (time_dev, time_ino) = namespace_ids
    # Linux presents stat start ticks relative to the reader's time namespace.
    ticks = _start_ticks(_read_entry(process, "stat", _MAX_STAT), pid)
    boot_id = _boot_id(proc)
    _require_process_anchor(proc, pid, process, process)
    proc_dev, proc_ino = _identity(os.fstat(proc))
    if _identity(os.stat("/proc", follow_symlinks=False)) != (proc_dev, proc_ino):
        raise QemuGuardIdentityError("The caller's Linux proc mount changed during guard inspection")
    process_dev, process_ino = _identity(os.fstat(process))
    return QemuGuardIdentity(
        pid, boot_id, ticks, process_dev, process_ino, pid_dev, pid_ino, time_dev, time_ino, proc_dev, proc_ino, *pidfs,
    )


def read_qemu_guard_identity(pid: int, pidfd: int, budget: Budget) -> QemuGuardIdentity:
    """Require two matching identity samples for the caller's held live pidfd.

    The caller establishes ownership of the process and retains its pidfd.
    The returned facts are a snapshot for exact-context comparison, with no
    command line, execution, or exit claim. Proc mount identity is its root
    device and inode, so equivalent bind mounts may expose the same identity.
    A Linux 64-bit pidfs inode binds the process independently of its PID.
    """
    if not _native_abi() or not hasattr(select, "poll"):
        raise QemuGuardIdentityError("Guard identity inspection requires native x86-64 Linux with pidfds")
    if type(pid) is not int or not 1 < pid <= _MAX_NUMBER or type(pidfd) is not int or not 0 <= pidfd <= _MAX_NUMBER:
        raise QemuGuardIdentityError("Guard identity inspection requires an exact PID and pidfd")
    if (
        type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf
        or (budget.cancellation is not None and type(budget.cancellation) is not Event)
    ):
        raise QemuGuardIdentityError("Guard identity inspection requires a finite monotonic budget")
    budget.check()
    with ExitStack() as stack:
        try:
            pinned_pidfd = _duplicate_pidfd(pidfd)
            stack.callback(os.close, pinned_pidfd)
            pidfs = _pidfs_identity(pinned_pidfd)
            watcher = select.poll()
            watcher.register(pinned_pidfd, select.POLLIN)
            if watcher.poll(0):
                raise QemuGuardIdentityError("The supplied QEMU guard pidfd is no longer live")

            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            _require_caller_pid_namespace(proc)
            caller = _descend(stack, proc, str(os.getpid()), "task", str(get_native_id()))
            fdinfo = _open_directory(stack, "fdinfo", parent=caller)
            _require_pidfd_info(_read_entry(fdinfo, str(pinned_pidfd), _MAX_FDINFO), pid, pidfs[1])
            process = _open_directory(stack, str(pid), parent=proc)
            first = _sample(stack, proc, caller, process, pid, pidfs)
            budget.check()
            second = _sample(stack, proc, caller, process, pid, pidfs)
            _require_pidfd_info(_read_entry(fdinfo, str(pinned_pidfd), _MAX_FDINFO), pid, pidfs[1])
            _require_caller_pid_namespace(proc)
            if _pidfs_identity(pinned_pidfd) != pidfs or watcher.poll(0) or first != second:
                raise QemuGuardIdentityError("The QEMU guard identity changed during inspection")
        except (QemuGuardIdentityError, TimeoutError):
            raise
        except (OSError, ValueError, LinkTopologyError) as exc:
            raise QemuGuardIdentityError("Could not safely establish the live QEMU guard identity") from exc
    budget.check()
    return second


def require_current_qemu_guard_identity(namespace: PinnedNetworkNamespace, budget: Budget) -> None:
    """Exercise the guard's pidfs and proc checks on the controller before reservation."""
    budget.check()
    namespace.recheck()
    pid = os.getpid()
    try:
        with ExitStack() as stack:
            pidfd = os.pidfd_open(pid, 0)
            stack.callback(os.close, pidfd)
            if os.get_inheritable(pidfd):
                raise QemuGuardIdentityError("The controller's pidfd must be close-on-exec")
            observed = read_qemu_guard_identity(pid, pidfd, budget)
            proc_mount = _identity(os.fstat(namespace._proc_fd))
    except TimeoutError:
        raise
    except (AttributeError, OSError) as exc:
        raise QemuGuardIdentityError("Could not open or check the controller's Linux pidfd") from exc
    if (
        observed.pid != pid or observed.boot_id != namespace.identity.boot_id
        or (observed.proc_mount_device, observed.proc_mount_inode) != proc_mount
    ):
        raise QemuGuardIdentityError("The controller's guard identity differs from its pinned host scope")
    namespace.recheck()
    budget.check()
