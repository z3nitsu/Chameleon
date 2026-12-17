# SPDX-License-Identifier: GPL-3.0-or-later
"""Read pinned Linux network namespace identity and per-link IP controls."""

from __future__ import annotations

import ctypes
import os
import re
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from math import inf
from threading import current_thread, get_native_id
from time import monotonic

from .link_topology import LinkTopologyError, NetworkNamespaceIdentity
from .route_netlink import LinkIdentity, inspect_link

_PROC_SUPER_MAGIC = 0x9FA0
_NSFS_MAGIC = 0x6E736673
_NS_GET_NSTYPE = 0xB703  # Linux UAPI _IO(0xb7, 0x3).
_CLONE_NEWNET = 0x40000000
_NAMESPACE_TYPES = {
    "net": _CLONE_NEWNET, "pid": 0x20000000, "time": 0x00000080,
    "mnt": 0x00020000, "cgroup": 0x02000000,
}
_NAMESPACE_FDINFO = re.compile(
    rb"pos:\t0\nflags:\t0([0-7]{1,11})\nmnt_id:\t([1-9][0-9]{0,9})\nino:\t([1-9][0-9]{0,19})\n"
)
_LINK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,14}")


class HostLinkIdentityError(LinkTopologyError):
    """An attributable Linux namespace or link control could not be established."""


def link_query_deadline(deadline: float | None, timeout: float) -> float:
    """Limit a host query to the remaining stage budget and its own local timeout."""
    now = monotonic()
    limit = now + timeout
    if deadline is None:
        return limit
    if type(deadline) not in (int, float) or not -inf < deadline < inf:
        raise HostLinkIdentityError("The link observation requires a finite monotonic deadline")
    if deadline <= now:
        raise HostLinkIdentityError("The link observation timed out before the query")
    return min(deadline, limit)


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _require_procfs(fd: int) -> None:
    # f_type is the first native long in Linux's 64-bit libc statfs ABI.
    # Keep aligned space for the entire result, including fields we do not use.
    if ctypes.sizeof(ctypes.c_long) != 8:
        raise HostLinkIdentityError("Namespace inspection requires the native 64-bit Linux statfs ABI")
    result = (ctypes.c_long * 32)()
    try:
        fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
        fstatfs.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_long))
        fstatfs.restype = ctypes.c_int
        status = fstatfs(fd, result)
    except (AttributeError, OSError) as exc:
        raise HostLinkIdentityError("Could not inspect the Linux proc filesystem") from exc
    if status != 0 or result[0] != _PROC_SUPER_MAGIC:
        raise HostLinkIdentityError("The fixed /proc directory must be a Linux proc filesystem")


def _open_directory(stack: ExitStack, path: str, *, parent: int | None = None) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    opened = os.fstat(fd)
    if (
        not stat.S_ISDIR(opened.st_mode)
        or (parent is not None and opened.st_dev != os.fstat(parent).st_dev)
        or _identity(os.stat(path, dir_fd=parent, follow_symlinks=False)) != _identity(opened)
    ):
        raise HostLinkIdentityError("A pinned proc directory changed or crossed a filesystem boundary")
    return fd


def _descend(stack: ExitStack, parent: int, *parts: str) -> int:
    for part in parts:
        parent = _open_directory(stack, part, parent=parent)
    return parent


def _read_entry(parent: int, name: str, limit: int) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(name, flags, dir_fd=parent)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_dev != os.fstat(parent).st_dev:
            raise HostLinkIdentityError("A proc setting is not a regular entry in its expected filesystem")
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > limit or _identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _identity(opened):
            raise HostLinkIdentityError("A bounded proc observation changed or exceeded its size limit")
        return bytes(data)
    finally:
        os.close(fd)


def _boot_id(proc: int) -> str:
    with ExitStack() as stack:
        random = _descend(stack, proc, "sys", "kernel", "random")
        value = _read_entry(random, "boot_id", 37)
    if len(value) != 37 or not value.endswith(b"\n") or not value.isascii():
        raise HostLinkIdentityError("Linux boot UUID has invalid framing")
    return value[:-1].decode("ascii")


def read_host_boot_id() -> str:
    """Read the current Linux boot identity through the fixed proc mount."""
    if sys.platform != "linux":
        raise HostLinkIdentityError("Host boot identity inspection requires Linux")
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        return _boot_id(proc)


class _LinuxStatFs(ctypes.Structure):
    _fields_ = (
        ("f_type", ctypes.c_long),
        ("_unused", ctypes.c_long * 6),
        ("f_fsid", ctypes.c_uint32 * 2),
        ("_tail", ctypes.c_long * 24),
    )


def _namespace_device(fd: int) -> int:
    if ctypes.sizeof(ctypes.c_long) != 8:
        raise HostLinkIdentityError("Namespace inspection requires the native 64-bit Linux statfs ABI")
    result = _LinuxStatFs()
    try:
        fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
        fstatfs.argtypes = (ctypes.c_int, ctypes.POINTER(_LinuxStatFs))
        fstatfs.restype = ctypes.c_int
        status = fstatfs(fd, ctypes.byref(result))
    except (AttributeError, OSError) as exc:
        raise HostLinkIdentityError("Could not inspect the Linux namespace filesystem") from exc
    if status != 0 or result.f_type != _NSFS_MAGIC:
        raise HostLinkIdentityError("The fixed namespace descriptor must be on Linux nsfs")
    # nsfs uses simple_statfs, which puts huge_encode_dev(s_dev) in f_fsid.
    # This is the same unsigned device encoding returned in st_dev by stat.
    device, high = result.f_fsid
    if high != 0:
        raise HostLinkIdentityError("The Linux namespace filesystem has an invalid device identity")
    return device


def _legacy_namespace_device(stack: ExitStack, descriptors: int, slot: str, name: str, inode: int) -> int:
    import fcntl

    # Older nsfs versions leave f_fsid zero. Open the object of the still-held
    # slot and require its actual stat and namespace ioctl in that case only.
    fd = os.open(slot, os.O_RDONLY | os.O_CLOEXEC, dir_fd=descriptors)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if info.st_dev == 0 or info.st_ino != inode or fcntl.ioctl(fd, _NS_GET_NSTYPE) != _NAMESPACE_TYPES[name]:
        raise HostLinkIdentityError("The readable Linux namespace differs from the held descriptor")
    return info.st_dev


def _calling_proc_thread(proc: int, holder: ExitStack) -> int:
    # Resolve the known thread-self link to exact numeric proc directories.
    # A proc mount from a different PID namespace is not supported.
    pid, tid = str(os.getpid()), str(get_native_id())
    if os.readlink("thread-self", dir_fd=proc) != f"{pid}/task/{tid}":
        raise HostLinkIdentityError("The fixed proc thread reference differs from the calling Linux thread")
    return _descend(holder, proc, pid, "task", tid)


def _namespace_fd_identity_at(fdinfo: int, descriptors: int, fd: int, name: str) -> tuple[int, int]:
    slot = str(fd)
    record = _read_entry(fdinfo, slot, 128)
    match = _NAMESPACE_FDINFO.fullmatch(record)
    if (
        match is None or int(match[1], 8) != (os.O_PATH | os.O_CLOEXEC)
        or int(match[2]) > 2**31 - 1 or int(match[3]) > 2**64 - 1
    ):
        raise HostLinkIdentityError("The Linux namespace descriptor has invalid proc fdinfo")
    inode = int(match[3])
    if os.readlink(slot, dir_fd=descriptors) != f"{name}:[{inode}]":
        raise HostLinkIdentityError("The held Linux namespace descriptor has the wrong type or inode")
    device = _namespace_device(fd)
    if device == 0:
        with ExitStack() as stack:
            device = _legacy_namespace_device(stack, descriptors, slot, name, inode)
    if _read_entry(fdinfo, slot, 128) != record:
        raise HostLinkIdentityError("The held Linux namespace descriptor changed")
    return device, inode


def _calling_descriptor_dirs(proc: int, holder: ExitStack) -> tuple[int, int]:
    caller = _calling_proc_thread(proc, holder)
    fdinfo = _open_directory(holder, "fdinfo", parent=caller)
    descriptors = _open_directory(holder, "fd", parent=caller)
    return fdinfo, descriptors


def _namespace_fd_identity(proc: int, fd: int, name: str) -> tuple[int, int]:
    with ExitStack() as stack:
        fdinfo, descriptors = _calling_descriptor_dirs(proc, stack)
        return _namespace_fd_identity_at(fdinfo, descriptors, fd, name)


def _open_namespace_entry(
    holder: ExitStack, entries: int, name: str, *, fdinfo: int, descriptors: int,
) -> tuple[int, tuple[int, int]]:
    """Pin a typed namespace entry using the caller's already held proc directories."""
    if name not in _NAMESPACE_TYPES:
        raise HostLinkIdentityError("Unknown Linux namespace type")
    before = os.readlink(name, dir_fd=entries)
    # Follow only the fixed proc magic link. Keep the target pinned without
    # needing a readable or ioctl-capable handle on the internal mount.
    fd = os.open(name, os.O_PATH | os.O_CLOEXEC, dir_fd=entries)
    holder.callback(os.close, fd)
    identity = _namespace_fd_identity_at(fdinfo, descriptors, fd, name)
    expected = f"{name}:[{identity[1]}]"
    if before != expected or os.readlink(name, dir_fd=entries) != expected:
        raise HostLinkIdentityError("The fixed Linux namespace changed or differs from the held descriptor")
    return fd, identity


def _open_proc_namespace(proc: int, process: int, name: str, holder: ExitStack) -> tuple[int, tuple[int, int]]:
    with ExitStack() as stack:
        entries = _open_directory(stack, "ns", parent=process)
        fdinfo, descriptors = _calling_descriptor_dirs(proc, stack)
        return _open_namespace_entry(holder, entries, name, fdinfo=fdinfo, descriptors=descriptors)


def _open_namespace(proc: int, holder: ExitStack) -> tuple[int, tuple[int, int]]:
    with ExitStack() as stack:
        thread = _calling_proc_thread(proc, stack)
        return _open_proc_namespace(proc, thread, "net", holder)


class PinnedNetworkNamespace:
    """An open Linux namespace bound to the calling thread and a fixed proc mount."""

    def __init__(self, proc_fd: int, ns_fd: int, identity: NetworkNamespaceIdentity) -> None:
        self._proc_fd = proc_fd
        self._ns_fd = ns_fd
        self._identity = identity
        self._pid = os.getpid()
        self._thread = current_thread()
        self._closed = False

    @property
    def identity(self) -> NetworkNamespaceIdentity:
        return self._identity

    def recheck(self) -> None:
        """Require the same calling thread, proc mount, boot UUID and net namespace."""
        if self._closed or self._pid != os.getpid() or current_thread() is not self._thread:
            raise HostLinkIdentityError("The network namespace pin is closed or belongs to another thread")
        try:
            if _identity(os.stat("/proc", follow_symlinks=False)) != _identity(os.fstat(self._proc_fd)):
                raise HostLinkIdentityError("The pinned Linux proc mount changed during inspection")
            with ExitStack() as stack:
                _, current = _open_namespace(self._proc_fd, stack)
                expected = self.identity.device, self.identity.inode
                if (
                    current != expected or _namespace_fd_identity(self._proc_fd, self._ns_fd, "net") != expected
                    or _boot_id(self._proc_fd) != self.identity.boot_id
                ):
                    raise HostLinkIdentityError("The Linux boot or network namespace changed during inspection")
        except OSError as exc:
            raise HostLinkIdentityError("Could not recheck the pinned Linux network namespace") from exc


@contextmanager
def pin_network_namespace(*, expected: NetworkNamespaceIdentity | None = None) -> Iterator[PinnedNetworkNamespace]:
    """Hold the current thread's Linux network namespace for one observation bracket."""
    if sys.platform != "linux":
        raise HostLinkIdentityError("Namespace inspection requires Linux")
    if expected is not None and type(expected) is not NetworkNamespaceIdentity:
        raise HostLinkIdentityError("Expected a typed Linux network namespace enrollment")
    with ExitStack() as stack:
        try:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            ns, (device, inode) = _open_namespace(proc, stack)
            identity = NetworkNamespaceIdentity(boot_id=_boot_id(proc), device=device, inode=inode)
        except (OSError, LinkTopologyError) as exc:
            raise HostLinkIdentityError("Could not pin the calling thread's Linux network namespace") from exc
        if expected is not None and identity != expected:
            raise HostLinkIdentityError("Current Linux network namespace differs from enrollment")
        pinned = PinnedNetworkNamespace(proc, ns, identity)
        try:
            pinned.recheck()
            yield pinned
            pinned.recheck()
        finally:
            pinned._closed = True


@dataclass(frozen=True, slots=True)
class LinkSysctlObservation:
    """Bracketed IP controls, with proxy settings combined across all and the link.

    Proxy settings describe configuration. Replies also depend on forwarding,
    neighbors, routes, and any separate bridge controls.
    """

    namespace: NetworkNamespaceIdentity
    link: LinkIdentity
    ipv6_disabled: bool
    proxy_arp: bool
    proxy_arp_pvlan: bool
    proxy_ndp: bool


@dataclass(frozen=True, slots=True)
class _LinkControls:
    ipv6_disabled: bool
    proxy_arp_all: bool
    proxy_arp_link: bool
    proxy_arp_pvlan_all: bool
    proxy_arp_pvlan_link: bool
    proxy_ndp_all: bool
    proxy_ndp_link: bool


def _read_switch(directory: int, name: str) -> bool:
    value = _read_entry(directory, name, 2)
    if value not in (b"0\n", b"1\n"):
        raise HostLinkIdentityError("Linux returned a missing or non-boolean link control")
    return value == b"1\n"


def _read_controls(proc: int, expected_name: str) -> _LinkControls:
    with ExitStack() as stack:
        net = _descend(stack, proc, "sys", "net")
        ipv4 = _descend(stack, net, "ipv4", "conf")
        ipv6 = _descend(stack, net, "ipv6", "conf")
        v4_all = _open_directory(stack, "all", parent=ipv4)
        v4_link = _open_directory(stack, expected_name, parent=ipv4)
        v6_all = _open_directory(stack, "all", parent=ipv6)
        v6_link = _open_directory(stack, expected_name, parent=ipv6)
        return _LinkControls(
            ipv6_disabled=_read_switch(v6_link, "disable_ipv6"),
            proxy_arp_all=_read_switch(v4_all, "proxy_arp"),
            proxy_arp_link=_read_switch(v4_link, "proxy_arp"),
            proxy_arp_pvlan_all=_read_switch(v4_all, "proxy_arp_pvlan"),
            proxy_arp_pvlan_link=_read_switch(v4_link, "proxy_arp_pvlan"),
            proxy_ndp_all=_read_switch(v6_all, "proxy_ndp"),
            proxy_ndp_link=_read_switch(v6_link, "proxy_ndp"),
        )


def inspect_link_sysctls(
    pinned: PinnedNetworkNamespace, ifindex: int, *, expected_name: str, paired: bool = False,
    deadline: float | None = None,
) -> LinkSysctlObservation:
    """Read exact link controls between matching queries of one enrolled interface."""
    if type(pinned) is not PinnedNetworkNamespace:
        raise HostLinkIdentityError("An open Linux network namespace pin is required")
    if (
        type(expected_name) is not str or not 1 <= len(expected_name) <= 15
        or not _LINK_NAME.fullmatch(expected_name) or expected_name in ("all", "default")
    ):
        raise HostLinkIdentityError("An exact Linux interface name is required for per-link controls")
    pinned.recheck()
    try:
        before = inspect_link(ifindex, expected_name=expected_name, paired=paired, deadline=deadline)
        first = _read_controls(pinned._proc_fd, expected_name)
        second = _read_controls(pinned._proc_fd, expected_name)
        after = inspect_link(ifindex, expected_name=expected_name, paired=paired, deadline=deadline)
    except OSError as exc:
        raise HostLinkIdentityError("Could not read the exact Linux interface controls") from exc
    if before != after or first != second:
        raise HostLinkIdentityError("Linux interface identity or controls changed during inspection")
    pinned.recheck()
    return LinkSysctlObservation(
        pinned.identity, after, second.ipv6_disabled, second.proxy_arp_all or second.proxy_arp_link,
        second.proxy_arp_pvlan_all or second.proxy_arp_pvlan_link, second.proxy_ndp_all or second.proxy_ndp_link,
    )
