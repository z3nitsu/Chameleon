# SPDX-License-Identifier: GPL-3.0-or-later
"""Read visible upper links from an operator-enrolled Linux sysfs view.

The operator must establish that the enrolled mount was created in the pinned
network namespace. A mount ID and matching interface indices do not establish
that provenance. Sysfs omits cross-namespace adjacencies. Interface ownership,
cross-namespace paths, and containment require separate checks. The two reads
can detect changed observations but cannot reveal transient changes between them.
"""

from __future__ import annotations

import ctypes
import os
import re
import stat
from contextlib import ExitStack
from dataclasses import dataclass
from threading import get_native_id

from .host_link_identity import PinnedNetworkNamespace, _descend, _identity, _open_directory, _read_entry
from .link_topology import LinkTopologyError, LinkTopologyPolicy, NetworkNamespaceIdentity

_SYSFS_MAGIC = 0x62656572
_MAX_U64 = 2**64 - 1
_MAX_MOUNT_ID = 2**31 - 1
_MAX_DIRECTORY_ENTRIES = 256
_FDINFO = re.compile(
    rb"pos:\t[0-9]{1,20}\nflags:\t[0-7]{1,12}\nmnt_id:\t([1-9][0-9]{0,9})\nino:\t([1-9][0-9]{0,19})\n"
)


class LinkUpperStateError(LinkTopologyError):
    """The enrolled sysfs view or upper-link relationship could not be established."""


@dataclass(frozen=True, slots=True)
class SysfsNetworkView:
    """Operator enrollment of the mounted sysfs view for a known namespace."""

    namespace: NetworkNamespaceIdentity
    mount_device: int
    mount_inode: int
    mount_id: int

    def __post_init__(self) -> None:
        if type(self.namespace) is not NetworkNamespaceIdentity:
            raise LinkUpperStateError("Sysfs enrollment requires an exact network namespace identity")
        for value, maximum in (
            (self.mount_device, _MAX_U64), (self.mount_inode, _MAX_U64), (self.mount_id, _MAX_MOUNT_ID),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise LinkUpperStateError("Sysfs enrollment requires bounded positive mount identifiers")


def _require_sysfs(fd: int) -> None:
    # The first native long in the Linux 64-bit statfs ABI contains f_type.
    # Use aligned storage large enough for the complete result.
    if ctypes.sizeof(ctypes.c_long) != 8:
        raise LinkUpperStateError("Upper-link inspection requires the native 64-bit Linux statfs ABI")
    value = (ctypes.c_long * 32)()
    fstatfs = ctypes.CDLL(None).fstatfs
    fstatfs.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_long))
    fstatfs.restype = ctypes.c_int
    if fstatfs(fd, value) != 0 or value[0] != _SYSFS_MAGIC:
        raise LinkUpperStateError("The fixed /sys path must be a genuine sysfs mount")


def _mount_id(fdinfo: int, fd: int, inode: int) -> int:
    data = _read_entry(fdinfo, str(fd), 128)
    match = _FDINFO.fullmatch(data)
    if match is None or int(match[2]) != inode or int(match[1]) > _MAX_MOUNT_ID:
        raise LinkUpperStateError("Missing or inconsistent sysfs descriptor mount identity")
    return int(match[1])


def _require_mount(view: SysfsNetworkView, fdinfo: int, fd: int) -> os.stat_result:
    metadata = os.fstat(fd)
    if metadata.st_dev != view.mount_device or _mount_id(fdinfo, fd, metadata.st_ino) != view.mount_id:
        raise LinkUpperStateError("Sysfs path escaped the enrolled mount")
    return metadata


def observe_sysfs_network_view(pinned: PinnedNetworkNamespace) -> SysfsNetworkView:
    """Sample the fixed mount; its namespace provenance is supplied by the operator."""
    pinned.recheck()
    try:
        with ExitStack() as stack:
            root = _open_directory(stack, "/sys")
            _require_sysfs(root)
            opened = os.fstat(root)
            fdinfo = _descend(stack, pinned._proc_fd, str(os.getpid()), "task", str(get_native_id()), "fdinfo")
            view = SysfsNetworkView(pinned.identity, opened.st_dev, opened.st_ino, _mount_id(fdinfo, root, opened.st_ino))
            pinned.recheck()
            return view
    except (AttributeError, OSError) as exc:
        raise LinkUpperStateError("Could not sample the fixed Linux sysfs mount") from exc


def _open_net_directory(stack: ExitStack, fdinfo: int, view: SysfsNetworkView) -> int:
    parent = _open_directory(stack, "/sys")
    _require_sysfs(parent)
    root = _require_mount(view, fdinfo, parent)
    if root.st_ino != view.mount_inode:
        raise LinkUpperStateError("The fixed /sys directory differs from its enrolled inode")
    for part in ("devices", "virtual", "net"):
        parent = _open_directory(stack, part, parent=parent)
        _require_mount(view, fdinfo, parent)
    return parent


def _verify_ifindex(view: SysfsNetworkView, fdinfo: int, directory: int, expected: int) -> tuple[int, int]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open("ifindex", flags, dir_fd=directory)
    try:
        info = _require_mount(view, fdinfo, fd)
        if not stat.S_ISREG(info.st_mode):
            raise LinkUpperStateError("Expected one regular sysfs ifindex attribute")
        data = os.read(fd, 12)
        if data != f"{expected}\n".encode("ascii") or os.read(fd, 1):
            raise LinkUpperStateError("Sysfs interface index differs from enrollment")
        if _identity(os.stat("ifindex", dir_fd=directory, follow_symlinks=False)) != _identity(info):
            raise LinkUpperStateError("The sysfs ifindex attribute changed during inspection")
        return _identity(info)
    finally:
        os.close(fd)


def _upper_names(directory: int) -> tuple[str, ...]:
    names: list[str] = []
    with os.scandir(directory) as entries:
        for count, entry in enumerate(entries, 1):
            if count > _MAX_DIRECTORY_ENTRIES:
                raise LinkUpperStateError("The sysfs interface exceeds the upper-link scan bound")
            if entry.name.startswith("upper_"):
                names.append(entry.name)
    return tuple(sorted(names))


def _verify_upper(
    view: SysfsNetworkView, fdinfo: int, directory: int, name: str, bridge_name: str,
) -> tuple[int, int]:
    # This pins the symbolic link itself. Never follow the kernel-provided path.
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    try:
        info = _require_mount(view, fdinfo, fd)
        if not stat.S_ISLNK(info.st_mode) or os.readlink("", dir_fd=fd) != f"../{bridge_name}":
            raise LinkUpperStateError("The TAP upper link does not name the enrolled bridge sibling")
        if _identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) != _identity(info):
            raise LinkUpperStateError("The TAP upper link changed during inspection")
        return _identity(info)
    finally:
        os.close(fd)


@dataclass(frozen=True, slots=True)
class _LinkSample:
    directory: tuple[int, int]
    ifindex_file: tuple[int, int]
    upper_link: tuple[int, int] | None


def _inspect_once(
    stack: ExitStack, fdinfo: int, policy: LinkTopologyPolicy, view: SysfsNetworkView,
) -> tuple[_LinkSample, ...]:
    parent = _open_net_directory(stack, fdinfo, view)
    bridge = policy.link.bridge
    members = (
        (bridge.name, bridge.ifindex),
        (policy.link.analysis.tap_name, policy.analysis_ifindex),
        (policy.link.simulator.tap_name, policy.simulator_ifindex),
    )
    samples: list[_LinkSample] = []
    for name, ifindex in members:
        directory = _open_directory(stack, name, parent=parent)
        metadata = _require_mount(view, fdinfo, directory)
        attribute = _verify_ifindex(view, fdinfo, directory, ifindex)
        expected = () if ifindex == bridge.ifindex else (f"upper_{bridge.name}",)
        if _upper_names(directory) != expected:
            raise LinkUpperStateError("Unexpected bridge or TAP upper links in the enrolled sysfs view")
        upper = None
        if expected:
            upper = _verify_upper(view, fdinfo, directory, expected[0], bridge.name)
            # The literal sibling target must still be the previously pinned bridge.
            sibling = os.stat(bridge.name, dir_fd=parent, follow_symlinks=False)
            if _identity(sibling) != samples[0].directory:
                raise LinkUpperStateError("The enrolled sysfs bridge changed during upper-link inspection")
        if _identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _identity(metadata):
            raise LinkUpperStateError("The enrolled sysfs interface changed during inspection")
        samples.append(_LinkSample(_identity(metadata), attribute, upper))
    return tuple(samples)


def inspect_link_uppers(
    pinned: PinnedNetworkNamespace, policy: LinkTopologyPolicy, view: SysfsNetworkView,
) -> dict[int, tuple[int, ...]]:
    """Return matching, visible same-namespace upper observations by enrolled index."""
    if (
        type(pinned) is not PinnedNetworkNamespace or type(policy) is not LinkTopologyPolicy
        or type(view) is not SysfsNetworkView
    ):
        raise LinkUpperStateError("A namespace pin and enrolled topology and sysfs view are required")
    if view.namespace != pinned.identity or view.namespace != policy.namespace:
        raise LinkUpperStateError("The enrolled sysfs view and topology require the pinned network namespace")
    pinned.recheck()
    try:
        with ExitStack() as stack:
            fdinfo = _descend(stack, pinned._proc_fd, str(os.getpid()), "task", str(get_native_id()), "fdinfo")
            first = _inspect_once(stack, fdinfo, policy, view)
            second = _inspect_once(stack, fdinfo, policy, view)
            if first != second:
                raise LinkUpperStateError("The enrolled sysfs upper-link identities changed during inspection")
            pinned.recheck()
    except (AttributeError, OSError) as exc:
        raise LinkUpperStateError("Could not read upper links from the enrolled Linux sysfs view") from exc
    bridge = policy.link.bridge.ifindex
    return {bridge: (), policy.analysis_ifindex: (bridge,), policy.simulator_ifindex: (bridge,)}
