# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe a provider-supplied TAP descriptor without changing it or its link."""

from __future__ import annotations

import os
import platform
import stat
import sys
from contextlib import ExitStack
from dataclasses import dataclass
from struct import Struct, calcsize

from .host_link_identity import (
    PinnedNetworkNamespace, _CLONE_NEWNET, _LINK_NAME, _NS_GET_NSTYPE, _identity,
)
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity
from .route_netlink import LinkIdentity, _require_ifindex, inspect_link


_TUNGETIFF = 0x800454D2  # _IOR('T', 210, unsigned int), returns a full ifreq.
_TUNGETDEVNETNS = 0x54E3  # _IO('T', 227), returns a new namespace descriptor.
_IFREQ = Struct("=16sH22s")
# IFF_TAP | IFF_PERSIST | IFF_NO_PI | IFF_VNET_HDR for this libvirt profile.
# IFF_NOFILTER shares the IFF_NO_PI bit. Verify actual framing through rtnetlink.
_REVIEWED_FLAGS = 0x5802


class TapDescriptorError(LinkTopologyError):
    """A supplied descriptor could not be bound to the enrolled TAP."""


@dataclass(frozen=True, slots=True)
class TapDescriptorFacts:
    """Link identity and native driver flags observed on one supplied descriptor."""

    namespace: NetworkNamespaceIdentity
    link: LinkIdentity
    native_flags: int


def _native_abi() -> bool:
    return sys.platform == "linux" and platform.machine() == "x86_64" and calcsize("@P") == 8


def _descriptor_flags(fd: int, name: str, namespace: NetworkNamespaceIdentity) -> int:
    import fcntl

    raw = bytearray(_IFREQ.size)
    status = fcntl.ioctl(fd, _TUNGETIFF, raw, True)
    observed_name, flags, reserved = _IFREQ.unpack(raw)
    if status != 0 or observed_name.rstrip(b"\0") != name.encode("ascii") or any(reserved):
        raise TapDescriptorError("The TAP driver returned an unexpected interface record")
    if flags != _REVIEWED_FLAGS:
        raise TapDescriptorError("The descriptor is outside the persistent single-queue TAP profile")

    ns_fd = fcntl.ioctl(fd, _TUNGETDEVNETNS, 0)
    try:
        if (
            os.get_inheritable(ns_fd) or (fcntl.fcntl(ns_fd, fcntl.F_GETFL) & os.O_ACCMODE) != os.O_RDONLY
            or fcntl.ioctl(ns_fd, _NS_GET_NSTYPE, 0) != _CLONE_NEWNET
            or _identity(os.fstat(ns_fd)) != (namespace.device, namespace.inode)
        ):
            raise TapDescriptorError("The TAP descriptor belongs to a different device namespace")
    finally:
        os.close(ns_fd)
    return flags


def inspect_tap_descriptor(
    pinned: PinnedNetworkNamespace, tap_fd: int, ifindex: int, *, expected_name: str, operator_authorized: bool,
) -> TapDescriptorFacts:
    """Check the already-open descriptor and its enrolled link in a bounded bracket.

    The caller keeps the supplied FD open and stable and holds the deployment
    lease with link, namespace and descriptor writers excluded. The operator
    needs CAP_NET_ADMIN in the device namespace's owning user namespace. These
    ioctls acquire kernel locks, so the caller also owns any external watchdog.
    Provider provenance must independently establish that this is the open file
    description given to the endpoint. This check samples the link by its name
    in the pinned namespace and carries no execution or containment authority.
    """
    if operator_authorized is not True:
        raise TapDescriptorError("TAP device namespace inspection requires explicit operator authorization")
    if not _native_abi():
        raise TapDescriptorError("TAP descriptor inspection requires native x86-64 Linux")
    if type(pinned) is not PinnedNetworkNamespace:
        raise TapDescriptorError("An open Linux network namespace pin is required")
    if type(tap_fd) is not int or not 0 <= tap_fd < 2**31:
        raise TapDescriptorError("An already-open provider TAP descriptor is required")
    if type(expected_name) is not str or not _LINK_NAME.fullmatch(expected_name):
        raise TapDescriptorError("An exact enrolled TAP name is required")

    import fcntl

    try:
        _require_ifindex(ifindex)
        pinned.recheck()
        with ExitStack() as stack:
            fd = os.dup(tap_fd)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISCHR(info.st_mode) or info.st_rdev != os.makedev(10, 200):
                raise TapDescriptorError("The provider descriptor is outside the Linux TUN/TAP character device")
            if (fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE) != os.O_RDWR:
                raise TapDescriptorError("The provider TAP descriptor must allow read-write access")

            before = inspect_link(ifindex, expected_name=expected_name)
            if (
                before.kind != "tun" or before.tun_mode != "tap" or before.persistent is not True
                or before.num_tx_queues != 1 or before.tun_packet_info is not False
            ):
                raise TapDescriptorError("The enrolled link lacks the explicit single-queue TAP framing")

            _descriptor_flags(fd, expected_name, pinned.identity)
            flags = _descriptor_flags(fd, expected_name, pinned.identity)
            after = inspect_link(ifindex, expected_name=expected_name)
            if before != after:
                raise TapDescriptorError("The enrolled TAP identity changed during inspection")
            pinned.recheck()
            return TapDescriptorFacts(pinned.identity, after, flags)
    except TapDescriptorError:
        raise
    except (OSError, LinkTopologyError):
        raise TapDescriptorError("The supplied TAP descriptor or its enrolled namespace could not be verified") from None
