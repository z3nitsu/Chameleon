# SPDX-License-Identifier: GPL-3.0-or-later
"""Read one enrolled interface identity from the current Linux net namespace."""

from __future__ import annotations

import re
import socket
import sys
from dataclasses import dataclass
from struct import Struct
from time import monotonic
from typing import Literal

from .link_topology import LinkTopologyError


# Linux UAPI in netlink.h, rtnetlink.h, if.h, if_link.h and if_tun.h.
_NLMSG_HEADER = Struct("=IHHII")
_IFINFO = Struct("=BBHiII")
_ATTRIBUTE = Struct("=HH")
_U32 = Struct("=I")
_NLM_F_REQUEST = 1
_NLMSG_ERROR = 2
_RTM_NEWLINK = 16
_RTM_GETLINK = 18
_IFF_UP = 1
_IFLA_IFNAME = 3
_IFLA_MASTER = 10
_IFLA_LINKINFO = 18
_IFLA_INFO_KIND = 1
_IFLA_INFO_DATA = 2
_IFLA_TUN_TYPE = 3
_IFLA_TUN_PERSIST = 6
_IFF_TUN = 1
_IFF_TAP = 2
_NLA_F_NESTED = 1 << 15
_NLA_TYPE_MASK = (1 << 14) - 1

_IFNAME = re.compile(rb"[A-Za-z0-9][A-Za-z0-9_-]{0,14}")
_KIND = re.compile(rb"[a-z0-9][a-z0-9_-]{0,31}")
_MAX_IFINDEX = 2**31 - 1
_MAX_PORT_ID = 2**32 - 1
_MAX_REPLY_BYTES = 64 * 1024
_TIMEOUT_SECONDS = 1.0
_SEQUENCE = 1  # Each socket carries exactly one request and no subscriptions.


class RouteNetlinkError(LinkTopologyError):
    """The scoped Linux link identity could not be read or validated."""


@dataclass(frozen=True, slots=True)
class LinkIdentity:
    """Kernel link fields observed by one direct interface query."""

    ifindex: int
    name: str
    admin_up: bool
    master_ifindex: int | None
    kind: str | None
    tun_mode: Literal["tun", "tap"] | None
    persistent: bool | None


def _attributes(
    data: memoryview, *, scalars: tuple[int, ...], nests: tuple[int, ...] = (),
) -> dict[int, memoryview]:
    selected: dict[int, memoryview] = {}
    start = 0
    while start < len(data):
        if len(data) - start < _ATTRIBUTE.size:
            raise RouteNetlinkError("Truncated Linux link attribute header.")
        length, encoded_type = _ATTRIBUTE.unpack_from(data, start)
        next_start = start + ((length + 3) & ~3)
        if length < _ATTRIBUTE.size or next_start > len(data):
            raise RouteNetlinkError("Malformed Linux link attribute length.")

        kind = encoded_type & _NLA_TYPE_MASK
        flags = encoded_type & ~_NLA_TYPE_MASK
        if kind in scalars or kind in nests:
            if kind in selected or (flags and (kind not in nests or flags != _NLA_F_NESTED)):
                raise RouteNetlinkError("Duplicate or invalid flags on a selected Linux link attribute.")
            selected[kind] = data[start + _ATTRIBUTE.size:start + length]
        start = next_start
    return selected


def _ascii_attribute(data: memoryview | None, pattern: re.Pattern[bytes], maximum: int) -> str:
    if data is not None and 2 <= len(data) <= maximum + 1 and data[-1] == 0:
        value = bytes(data[:-1])
        if pattern.fullmatch(value) is not None:
            return value.decode("ascii")
    raise RouteNetlinkError("Linux returned a missing or noncanonical link name or kind.")


def _kind_and_tun_fields(
    data: memoryview | None,
) -> tuple[str | None, Literal["tun", "tap"] | None, bool | None]:
    if data is None:
        return None, None, None
    info = _attributes(data, scalars=(_IFLA_INFO_KIND,), nests=(_IFLA_INFO_DATA,))
    kind_data = info.get(_IFLA_INFO_KIND)
    kind = _ascii_attribute(kind_data, _KIND, 32) if kind_data is not None else None
    tun_data = info.get(_IFLA_INFO_DATA)
    if kind is None and tun_data is not None:
        raise RouteNetlinkError("Linux returned link-specific data without a link kind.")
    if kind != "tun":
        return kind, None, None
    if tun_data is None:
        raise RouteNetlinkError("Linux did not report TUN/TAP attributes.")
    tun = _attributes(tun_data, scalars=(_IFLA_TUN_TYPE, _IFLA_TUN_PERSIST))
    mode = tun.get(_IFLA_TUN_TYPE)
    persistent = tun.get(_IFLA_TUN_PERSIST)
    if mode is None or len(mode) != 1 or mode[0] not in (_IFF_TUN, _IFF_TAP):
        raise RouteNetlinkError("Linux did not report a supported TUN/TAP mode.")
    if persistent is None or len(persistent) != 1 or persistent[0] not in (0, 1):
        raise RouteNetlinkError("Linux did not report valid TUN/TAP persistence.")
    return kind, "tap" if mode[0] == _IFF_TAP else "tun", bool(persistent[0])


def _identity(data: bytes, *, port_id: int, ifindex: int, expected_name: str) -> LinkIdentity:
    if not _NLMSG_HEADER.size <= len(data) <= _MAX_REPLY_BYTES:
        raise RouteNetlinkError("Linux link reply has an invalid length.")
    length, message_type, flags, sequence, destination = _NLMSG_HEADER.unpack_from(data)
    if length != len(data) or sequence != _SEQUENCE or destination != port_id:
        raise RouteNetlinkError("Linux link reply does not match the request framing or identity.")
    if message_type == _NLMSG_ERROR:
        raise RouteNetlinkError("The kernel did not provide the requested link identity.")

    attributes_start = _NLMSG_HEADER.size + _IFINFO.size
    if message_type != _RTM_NEWLINK or flags or length < attributes_start:
        raise RouteNetlinkError("Linux did not return one complete direct link reply.")
    family, padding, _, observed_index, observed_flags, change = _IFINFO.unpack_from(data, _NLMSG_HEADER.size)
    if family or padding or observed_index != ifindex or change:
        raise RouteNetlinkError("Linux link reply has an unexpected interface header.")

    attributes = _attributes(memoryview(data)[attributes_start:], scalars=(_IFLA_IFNAME, _IFLA_MASTER),
                             nests=(_IFLA_LINKINFO,))
    name = _ascii_attribute(attributes.get(_IFLA_IFNAME), _IFNAME, 15)
    if name != expected_name:
        raise RouteNetlinkError("Linux link reply has a different name from the enrolled interface.")
    master_index = None
    master = attributes.get(_IFLA_MASTER)
    if master is not None:
        if len(master) != _U32.size:
            raise RouteNetlinkError("Linux returned a malformed interface master.")
        master_index = _U32.unpack(master)[0]
        if not 0 < master_index <= _MAX_IFINDEX or master_index == ifindex:
            raise RouteNetlinkError("Linux returned an invalid interface master index.")

    kind, tun_mode, persistent = _kind_and_tun_fields(attributes.get(_IFLA_LINKINFO))
    return LinkIdentity(ifindex, name, bool(observed_flags & _IFF_UP), master_index, kind, tun_mode, persistent)


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def inspect_link(ifindex: int, *, expected_name: str) -> LinkIdentity:
    """Query an enrolled ifindex and confirm its exact name using the local kernel.

    This is a single observation. Namespace enrollment, link generation, bridge
    policy, and TAP ownership require independent checks.
    """
    if type(ifindex) is not int or not 0 < ifindex <= _MAX_IFINDEX:
        raise RouteNetlinkError("An enrolled positive Linux ifindex is required.")
    if (
        type(expected_name) is not str or not 1 <= len(expected_name) <= 15
        or not expected_name.isascii() or _IFNAME.fullmatch(expected_name.encode("ascii")) is None
    ):
        raise RouteNetlinkError("An enrolled canonical Linux interface name is required.")
    if sys.platform != "linux" or not hasattr(socket, "AF_NETLINK") or not hasattr(socket, "NETLINK_ROUTE"):
        raise RouteNetlinkError("A Linux NETLINK_ROUTE socket is required to read link identity.")

    deadline = monotonic() + _TIMEOUT_SECONDS
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as client:
            client.bind((0, 0))
            port_id, groups = client.getsockname()
            if not 0 < port_id <= _MAX_PORT_ID or groups != 0:
                raise RouteNetlinkError("Linux did not assign a private unicast netlink port.")
            request = _NLMSG_HEADER.pack(
                _NLMSG_HEADER.size + _IFINFO.size, _RTM_GETLINK, _NLM_F_REQUEST, _SEQUENCE, port_id,
            ) + _IFINFO.pack(0, 0, 0, ifindex, 0, 0)
            client.settimeout(_remaining(deadline))
            if client.sendto(request, (0, 0)) != len(request):
                raise RouteNetlinkError("The complete Linux link query could not be sent.")
            client.settimeout(_remaining(deadline))
            reply, ancillary, message_flags, sender = client.recvmsg(_MAX_REPLY_BYTES)
            _remaining(deadline)
    except TimeoutError:
        raise RouteNetlinkError("The Linux link query timed out.") from None
    except OSError:
        raise RouteNetlinkError("The Linux link query was unavailable.") from None

    if sender != (0, 0) or ancillary or message_flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise RouteNetlinkError("Linux link reply has an unexpected sender or was truncated.")
    return _identity(reply, port_id=port_id, ifindex=ifindex, expected_name=expected_name)
