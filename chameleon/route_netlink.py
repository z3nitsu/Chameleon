# SPDX-License-Identifier: GPL-3.0-or-later
"""Read bounded link facts from the current Linux network namespace."""

from __future__ import annotations

import re
import socket
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from math import inf
from struct import Struct
from time import monotonic
from typing import Literal

from .link_topology import LinkTopologyError


# Linux UAPI in netlink.h, rtnetlink.h, if.h, if_link.h and if_tun.h.
_NLMSG_HEADER = Struct("=IHHII")
_IFINFO = Struct("=BBHiII")
_BR_VLAN_INFO = Struct("=BBHI")
_TCMSG = Struct("=BBHiIII")
_ATTRIBUTE = Struct("=HH")
_I32 = Struct("=i")
_U32 = Struct("=I")
_LINK_COUNTERS = Struct("=8Q")
_STATS64_MIN_BYTES = 25 * 8  # rtnl_link_stats64 through rx_otherhost_dropped.
_NLM_F_REQUEST = 1
_NLM_F_MULTI = 2
_NLM_F_DUMP_INTR = 0x10
_NLM_F_DUMP_FILTERED = 0x20
_NLM_F_DUMP = 0x300
_NLMSG_ERROR = 2
_NLMSG_DONE = 3
_RTM_NEWLINK = 16
_RTM_GETLINK = 18
_RTM_NEWADDR = 20
_RTM_GETADDR = 22
_RTM_NEWROUTE = 24
_RTM_GETROUTE = 26
_RTM_NEWNEIGH = 28
_RTM_GETNEIGH = 30
_RTM_NEWQDISC = 36
_RTM_GETQDISC = 38
_RTM_NEWNEXTHOP = 104
_RTM_GETNEXTHOP = 106
_RTM_NEWVLAN = 112
_RTM_GETVLAN = 114
_AF_BRIDGE = 7
_SOL_NETLINK = 270
_NETLINK_GET_STRICT_CHK = 12
_IFF_UP = 1
_IFF_LOOPBACK = 0x8
_ARPHRD_ETHER = 1
_ARPHRD_LOOPBACK = 772
_IFLA_ADDRESS = 1
_IFLA_IFNAME = 3
_IFLA_MASTER = 10
_IFLA_LINKINFO = 18
_IFLA_STATS64 = 23
_IFLA_NUM_TX_QUEUES = 31
_IFLA_XDP = 43
_IFLA_XDP_ATTACHED = 2
_IFLA_XDP_PROG_ID = 4
_XDP_MODE_PROGRAM_IDS = (5, 6, 7)  # Driver, software, hardware.
_XDP_ATTACHED_NONE = 0
_XDP_ATTACHED_MULTI = 4
_IFLA_INFO_KIND = 1
_IFLA_INFO_DATA = 2
_IFLA_TUN_OWNER = 1
_IFLA_TUN_TYPE = 3
_IFLA_TUN_PI = 4
_IFLA_TUN_VNET_HDR = 5
_IFLA_TUN_PERSIST = 6
_IFLA_TUN_MULTI_QUEUE = 7
_IFF_TUN = 1
_IFF_TAP = 2
_TCA_DUMP_INVISIBLE = 10
_NLA_F_NESTED = 1 << 15
_NLA_TYPE_MASK = (1 << 14) - 1

_IFNAME = re.compile(rb"[A-Za-z0-9][A-Za-z0-9_-]{0,14}")
_KIND = re.compile(rb"[a-z0-9][a-z0-9_-]{0,31}")
_MAX_IFINDEX = 2**31 - 1
_MAX_PORT_ID = 2**32 - 1
_MAX_REPLY_BYTES = 64 * 1024
_MAX_DUMP_REQUEST_BYTES = 256
_MAX_DUMP_BYTES = 2 * 1024 * 1024
_MAX_DUMP_RECORDS = 4096
_MAX_DUMP_DATAGRAMS = 256
_TIMEOUT_SECONDS = 1.0
_SEQUENCE = 1  # Each socket carries exactly one request and no subscriptions.
_LINK_DUMP_REQUEST = bytes(_IFINFO.size)
_QDISC_DUMP_REQUEST = bytes(_TCMSG.size) + _ATTRIBUTE.pack(_ATTRIBUTE.size, _TCA_DUMP_INVISIBLE)

# Expected response type and fixed header size for each admitted dump request.
_DUMP_QUERIES = {
    _RTM_GETLINK: (_RTM_NEWLINK, _IFINFO.size),
    _RTM_GETADDR: (_RTM_NEWADDR, 8),  # ifaddrmsg
    _RTM_GETROUTE: (_RTM_NEWROUTE, 12),  # rtmsg
    _RTM_GETNEIGH: (_RTM_NEWNEIGH, 12),  # ndmsg
    _RTM_GETQDISC: (_RTM_NEWQDISC, _TCMSG.size),
    _RTM_GETNEXTHOP: (_RTM_NEWNEXTHOP, 8),  # nhmsg
    _RTM_GETVLAN: (_RTM_NEWVLAN, _BR_VLAN_INFO.size),
}


class RouteNetlinkError(LinkTopologyError):
    """A bounded Linux route netlink query could not complete or validate."""


class LoopbackInventoryMismatch(RouteNetlinkError):
    """A complete link dump violated the loopback-only policy."""


@dataclass(frozen=True, slots=True)
class LinkIdentity:
    """Kernel link fields, with None for unavailable optional metadata."""

    ifindex: int
    name: str
    admin_up: bool
    master_ifindex: int | None
    kind: str | None
    tun_mode: Literal["tun", "tap"] | None
    persistent: bool | None
    xdp_attached: bool | None = None
    num_tx_queues: int | None = None
    tun_packet_info: bool | None = None


@dataclass(frozen=True, slots=True)
class LinkCounters:
    """Cumulative link totals in kernel receive and transmit directions."""

    rx_packets: int
    tx_packets: int
    rx_bytes: int
    tx_bytes: int
    rx_errors: int
    tx_errors: int
    rx_dropped: int
    tx_dropped: int


def _attribute_entries(data: memoryview) -> Iterator[tuple[int, int, memoryview]]:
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
        yield kind, flags, data[start + _ATTRIBUTE.size:start + length]
        start = next_start


def _attributes(
    data: memoryview, *, scalars: tuple[int, ...], nests: tuple[int, ...] = (), reject_unknown: bool = False,
) -> dict[int, memoryview]:
    selected: dict[int, memoryview] = {}
    for kind, flags, value in _attribute_entries(data):
        if kind in scalars or kind in nests:
            if kind in selected or (flags and (kind not in nests or flags != _NLA_F_NESTED)):
                raise RouteNetlinkError("Duplicate or invalid flags on a selected Linux link attribute.")
            selected[kind] = value
        elif reject_unknown:
            raise RouteNetlinkError("Unexpected attribute in the Linux link metadata.")
    return selected


def _ascii_attribute(data: memoryview | None, pattern: re.Pattern[bytes], maximum: int) -> str:
    if data is not None and 2 <= len(data) <= maximum + 1 and data[-1] == 0:
        value = bytes(data[:-1])
        if pattern.fullmatch(value) is not None:
            return value.decode("ascii")
    raise RouteNetlinkError("Linux returned a missing or noncanonical link name or kind.")


def _require_paired_tap(data: memoryview) -> None:
    # Linux omits an unset owner. Without either owner or group the TUN
    # attachment check imposes no credential restriction on an existing TAP.
    # Accept only the provisioned UID and single-queue framing. A group or
    # multi-queue counters would be additional attributes outside this profile.
    fields = _attributes(data, scalars=(
        _IFLA_TUN_OWNER, _IFLA_TUN_TYPE, _IFLA_TUN_PI, _IFLA_TUN_VNET_HDR, _IFLA_TUN_PERSIST, _IFLA_TUN_MULTI_QUEUE,
    ), reject_unknown=True)
    if fields.get(_IFLA_TUN_OWNER) != _U32.pack(0):
        raise RouteNetlinkError("Each paired TAP requires an explicit owner UID of zero.")
    if (
        fields.get(_IFLA_TUN_TYPE) != bytes((_IFF_TAP,)) or fields.get(_IFLA_TUN_PERSIST) != b"\1"
        or fields.get(_IFLA_TUN_PI) != b"\0" or fields.get(_IFLA_TUN_VNET_HDR) != b"\1"
        or fields.get(_IFLA_TUN_MULTI_QUEUE) != b"\0"
    ):
        raise RouteNetlinkError("The paired TAP lacks the required persistent single-queue virtio framing.")


def _kind_and_tun_fields(
    data: memoryview | None, *, paired: bool,
) -> tuple[str | None, Literal["tun", "tap"] | None, bool | None, bool | None]:
    if data is None:
        return None, None, None, None
    info = _attributes(data, scalars=(_IFLA_INFO_KIND,), nests=(_IFLA_INFO_DATA,))
    kind_data = info.get(_IFLA_INFO_KIND)
    kind = _ascii_attribute(kind_data, _KIND, 32) if kind_data is not None else None
    tun_data = info.get(_IFLA_INFO_DATA)
    if kind is None and tun_data is not None:
        raise RouteNetlinkError("Linux returned link-specific data without a link kind.")
    if kind != "tun":
        return kind, None, None, None
    if tun_data is None:
        raise RouteNetlinkError("Linux did not report TUN/TAP attributes.")
    if paired:
        _require_paired_tap(tun_data)
        return kind, "tap", True, False
    tun = _attributes(tun_data, scalars=(_IFLA_TUN_TYPE, _IFLA_TUN_PERSIST, _IFLA_TUN_PI))
    mode = tun.get(_IFLA_TUN_TYPE)
    persistent = tun.get(_IFLA_TUN_PERSIST)
    packet_info = tun.get(_IFLA_TUN_PI)
    if mode is None or len(mode) != 1 or mode[0] not in (_IFF_TUN, _IFF_TAP):
        raise RouteNetlinkError("Linux did not report a supported TUN/TAP mode.")
    if persistent is None or len(persistent) != 1 or persistent[0] not in (0, 1):
        raise RouteNetlinkError("Linux did not report valid TUN/TAP persistence.")
    if packet_info is not None and (len(packet_info) != 1 or packet_info[0] not in (0, 1)):
        raise RouteNetlinkError("Linux did not report a valid TUN/TAP packet information setting.")
    return kind, "tap" if mode[0] == _IFF_TAP else "tun", bool(persistent[0]), (
        None if packet_info is None else bool(packet_info[0])
    )


def _xdp_attachment(data: memoryview | None) -> bool | None:
    if data is None:
        return None
    fields = _attributes(
        data, scalars=(_IFLA_XDP_ATTACHED, _IFLA_XDP_PROG_ID, *_XDP_MODE_PROGRAM_IDS), reject_unknown=True,
    )
    attachment = fields.pop(_IFLA_XDP_ATTACHED, None)
    if attachment is None or len(attachment) != 1 or attachment[0] > _XDP_ATTACHED_MULTI:
        raise RouteNetlinkError("Linux did not report a supported XDP attachment mode.")
    mode = attachment[0]
    if mode == _XDP_ATTACHED_NONE:
        if fields:
            raise RouteNetlinkError("Linux reported XDP program IDs without an attachment.")
        return False
    if any(len(raw) != _U32.size or _U32.unpack(raw)[0] == 0 for raw in fields.values()):
        raise RouteNetlinkError("Linux reported a malformed XDP program ID.")

    # Linux v7 reports the aggregate ID only when exactly one mode is active.
    aggregate = fields.pop(_IFLA_XDP_PROG_ID, None)
    if mode == _XDP_ATTACHED_MULTI:
        consistent = aggregate is None and len(fields) >= 2
    else:
        consistent = len(fields) == 1 and aggregate is not None and fields.get(_XDP_MODE_PROGRAM_IDS[mode - 1]) == aggregate
    if not consistent:
        raise RouteNetlinkError("Linux reported XDP program IDs inconsistent with the attachment mode.")
    return True


def _link_header(payload: bytes, ifindex: int | None) -> tuple[int, bool]:
    if not _IFINFO.size <= len(payload) <= _MAX_REPLY_BYTES - _NLMSG_HEADER.size:
        raise RouteNetlinkError("Linux link reply has an invalid payload length.")
    family, padding, _, observed_index, observed_flags, change = _IFINFO.unpack_from(payload)
    if family or padding or not 0 < observed_index <= _MAX_IFINDEX or change:
        raise RouteNetlinkError("Linux link reply has an unexpected interface header.")
    if ifindex is not None and observed_index != ifindex:
        raise RouteNetlinkError("Linux link reply has a different index from the requested interface.")
    return observed_index, bool(observed_flags & _IFF_UP)


def _link_identity(
    payload: bytes, ifindex: int | None = None, expected_name: str | None = None, *, paired: bool = False,
) -> LinkIdentity:
    observed_index, admin_up = _link_header(payload, ifindex)
    attributes = _attributes(
        memoryview(payload)[_IFINFO.size:], scalars=(_IFLA_IFNAME, _IFLA_MASTER, _IFLA_NUM_TX_QUEUES),
        nests=(_IFLA_LINKINFO, _IFLA_XDP),
    )
    name = _ascii_attribute(attributes.get(_IFLA_IFNAME), _IFNAME, 15)
    if expected_name is not None and name != expected_name:
        raise RouteNetlinkError("Linux link reply has a different name from the enrolled interface.")
    master_index = None
    master = attributes.get(_IFLA_MASTER)
    if master is not None:
        if len(master) != _U32.size:
            raise RouteNetlinkError("Linux returned a malformed interface master.")
        master_index = _U32.unpack(master)[0]
        if not 0 < master_index <= _MAX_IFINDEX or master_index == observed_index:
            raise RouteNetlinkError("Linux returned an invalid interface master index.")

    kind, tun_mode, persistent, packet_info = _kind_and_tun_fields(attributes.get(_IFLA_LINKINFO), paired=paired)
    xdp = _xdp_attachment(attributes.get(_IFLA_XDP))
    queues = attributes.get(_IFLA_NUM_TX_QUEUES)
    num_tx_queues = None
    if queues is not None:
        if len(queues) != _U32.size:
            raise RouteNetlinkError("Linux returned a malformed TX queue count.")
        num_tx_queues = _U32.unpack(queues)[0]
        if num_tx_queues == 0:
            raise RouteNetlinkError("Linux returned an invalid TX queue count.")
    if paired and kind == "tun" and num_tx_queues != 1:
        raise RouteNetlinkError("Each paired TAP must report exactly one TX queue.")
    return LinkIdentity(
        observed_index, name, admin_up, master_index, kind, tun_mode, persistent, xdp, num_tx_queues, packet_info,
    )


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _require_ifindex(ifindex: int) -> None:
    if type(ifindex) is not int or not 0 < ifindex <= _MAX_IFINDEX:
        raise RouteNetlinkError("An enrolled positive Linux ifindex is required.")


@contextmanager
def _request(
    message_type: int, payload: bytes, *, dump: bool = False, deadline: float | None = None,
) -> Iterator[tuple[socket.socket, int, float]]:
    if sys.platform != "linux" or not hasattr(socket, "AF_NETLINK") or not hasattr(socket, "NETLINK_ROUTE"):
        raise RouteNetlinkError("A Linux NETLINK_ROUTE socket is required to read link facts.")

    now = monotonic()
    query_deadline = now + _TIMEOUT_SECONDS
    if deadline is not None:
        if type(deadline) not in (int, float) or not -inf < deadline < inf:
            raise RouteNetlinkError("The Linux link query requires a finite monotonic deadline.")
        if deadline <= now:
            raise RouteNetlinkError("The Linux link query timed out.")
        query_deadline = min(query_deadline, deadline)
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as client:
            client.bind((0, 0))
            port_id, groups = client.getsockname()
            if not 0 < port_id <= _MAX_PORT_ID or groups != 0:
                raise RouteNetlinkError("Linux did not assign a private unicast netlink port.")
            flags = _NLM_F_REQUEST
            if dump:
                client.setsockopt(_SOL_NETLINK, _NETLINK_GET_STRICT_CHK, 1)
                flags |= _NLM_F_DUMP
            request = _NLMSG_HEADER.pack(
                _NLMSG_HEADER.size + len(payload), message_type, flags, _SEQUENCE, port_id,
            ) + payload
            client.settimeout(_remaining(query_deadline))
            if client.sendto(request, (0, 0)) != len(request):
                raise RouteNetlinkError("The complete Linux link query could not be sent.")
            yield client, port_id, query_deadline
    except TimeoutError:
        raise RouteNetlinkError("The Linux link query timed out.") from None
    except OSError:
        raise RouteNetlinkError("The Linux link query was unavailable.") from None


def _receive(client: socket.socket, deadline: float) -> bytes:
    client.settimeout(_remaining(deadline))
    reply, ancillary, flags, sender = client.recvmsg(_MAX_REPLY_BYTES)
    _remaining(deadline)
    if sender != (0, 0) or ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise RouteNetlinkError("Linux link reply has an unexpected sender or was truncated.")
    if not _NLMSG_HEADER.size <= len(reply) <= _MAX_REPLY_BYTES:
        raise RouteNetlinkError("Linux netlink datagram has an invalid length.")
    return reply


def _message_header(datagram: bytes, offset: int, port_id: int) -> tuple[int, int, int]:
    remaining = len(datagram) - offset
    if remaining < _NLMSG_HEADER.size:
        raise RouteNetlinkError("Linux netlink message header is truncated.")
    length, message_type, flags, sequence, destination = _NLMSG_HEADER.unpack_from(datagram, offset)
    if not _NLMSG_HEADER.size <= length <= remaining or sequence != _SEQUENCE or destination != port_id:
        raise RouteNetlinkError("Linux netlink reply does not match the request framing or identity.")
    return length, message_type, flags


def _read_link(ifindex: int, *, deadline: float | None = None) -> bytes:
    """Return a matching direct RTM_NEWLINK payload for a trusted collector."""
    _require_ifindex(ifindex)
    request = _IFINFO.pack(0, 0, 0, ifindex, 0, 0)
    with _request(_RTM_GETLINK, request, deadline=deadline) as (client, port_id, query_deadline):
        reply = _receive(client, query_deadline)
    length, message_type, flags = _message_header(reply, 0, port_id)
    if message_type == _NLMSG_ERROR:
        raise RouteNetlinkError("The kernel did not provide the requested link identity.")
    if message_type != _RTM_NEWLINK or flags or length != len(reply):
        raise RouteNetlinkError("Linux did not return one complete direct link reply.")
    payload = reply[_NLMSG_HEADER.size:]
    _link_header(payload, ifindex)
    return payload


def _dump(
    request_type: int, payload: bytes, reply_type: int, *, require_filtered: bool = False, deadline: float | None = None,
) -> tuple[bytes, ...]:
    """Read one supported GET dump to completion for a trusted internal collector."""
    query = _DUMP_QUERIES.get(request_type) if type(request_type) is int else None
    if query is None or type(reply_type) is not int or reply_type != query[0]:
        raise RouteNetlinkError("Unsupported Linux netlink dump request or reply type.")
    _, minimum_size = query
    if type(payload) is not bytes or not minimum_size <= len(payload) <= _MAX_DUMP_REQUEST_BYTES or len(payload) % 4:
        raise RouteNetlinkError("Linux netlink dump request has an invalid payload length.")
    if request_type == _RTM_GETVLAN:
        family, reserved_byte, reserved_short, ifindex = _BR_VLAN_INFO.unpack_from(payload)
        if len(payload) != _BR_VLAN_INFO.size or family != _AF_BRIDGE or reserved_byte or reserved_short:
            raise RouteNetlinkError("Linux VLAN dumps require an exact AF_BRIDGE header.")
        _require_ifindex(ifindex)
    qdisc_dump = request_type == _RTM_GETQDISC
    if qdisc_dump and (payload != _QDISC_DUMP_REQUEST or require_filtered):
        raise RouteNetlinkError("Linux qdisc dumps require the exact namespace-wide include-invisible request.")
    full_link_dump = request_type == _RTM_GETLINK and payload == _LINK_DUMP_REQUEST
    if full_link_dump and require_filtered:
        raise RouteNetlinkError("The namespace-wide link request cannot request a filtered dump.")
    allowed_flags = (_NLM_F_MULTI,) if qdisc_dump or full_link_dump else (_NLM_F_MULTI, _NLM_F_MULTI | _NLM_F_DUMP_FILTERED)

    records: list[bytes] = []
    wire_bytes = 0
    with _request(request_type, payload, dump=True, deadline=deadline) as (client, port_id, query_deadline):
        for _ in range(_MAX_DUMP_DATAGRAMS):
            datagram = _receive(client, query_deadline)
            wire_bytes += len(datagram)
            if wire_bytes > _MAX_DUMP_BYTES:
                raise RouteNetlinkError("Linux netlink dump exceeds its byte limit.")
            offset = 0
            while offset < len(datagram):
                length, message_type, flags = _message_header(datagram, offset, port_id)
                start = offset + _NLMSG_HEADER.size
                end = offset + length
                offset += (length + 3) & ~3
                if offset > len(datagram):
                    raise RouteNetlinkError("Linux netlink message padding is truncated.")
                if flags & _NLM_F_DUMP_INTR:
                    raise RouteNetlinkError("The kernel interrupted the Linux netlink dump.")
                if message_type == _NLMSG_ERROR:
                    raise RouteNetlinkError("The kernel reported an error during the Linux netlink dump.")
                if flags not in allowed_flags:
                    raise RouteNetlinkError("Linux netlink dump has unexpected message flags.")
                if message_type == _NLMSG_DONE:
                    if offset != len(datagram) or end - start != _I32.size or _I32.unpack_from(datagram, start)[0]:
                        raise RouteNetlinkError("Linux netlink dump did not complete successfully.")
                    _remaining(query_deadline)
                    return tuple(records)
                if message_type != reply_type or end - start < minimum_size:
                    raise RouteNetlinkError("Linux netlink dump returned an invalid data message.")
                if require_filtered and not flags & _NLM_F_DUMP_FILTERED:
                    raise RouteNetlinkError("Linux netlink dump returned a row without the required filter.")
                if len(records) >= _MAX_DUMP_RECORDS:
                    raise RouteNetlinkError("Linux netlink dump exceeds its record limit.")
                records.append(datagram[start:end])
    raise RouteNetlinkError("Linux netlink dump exceeded its datagram limit before completion.")


def _bridge_members(bridge_ifindex: int, *, deadline: float | None = None) -> list[tuple[LinkIdentity, bytes]]:
    _require_ifindex(bridge_ifindex)
    request = _IFINFO.pack(0, 0, 0, 0, 0, 0)
    request += _ATTRIBUTE.pack(_ATTRIBUTE.size + _U32.size, _IFLA_MASTER) + _U32.pack(bridge_ifindex)
    members: list[tuple[LinkIdentity, bytes]] = []
    indices: set[int] = set()
    names: set[str] = set()
    for payload in _dump(_RTM_GETLINK, request, _RTM_NEWLINK, require_filtered=True, deadline=deadline):
        identity = _link_identity(payload)
        if identity.master_ifindex != bridge_ifindex or identity.ifindex in indices or identity.name in names:
            raise RouteNetlinkError("Linux netlink dump returned a duplicate or unrelated bridge member.")
        indices.add(identity.ifindex)
        names.add(identity.name)
        members.append((identity, payload))
    members.sort(key=lambda member: member[0].ifindex)
    return members


def _bridge_member_payloads(bridge_ifindex: int, *, deadline: float | None = None) -> tuple[bytes, ...]:
    """Return validated filtered member payloads for a trusted collector."""
    return tuple(payload for _, payload in _bridge_members(bridge_ifindex, deadline=deadline))


def dump_bridge_members(bridge_ifindex: int) -> tuple[LinkIdentity, ...]:
    """List observed members of one enrolled bridge index in index order.

    The caller verifies the bridge identity independently. An empty result
    records a complete empty filtered dump in the current namespace.
    """
    return tuple(identity for identity, _ in _bridge_members(bridge_ifindex))


def _is_plain_loopback(payload: bytes, link: LinkIdentity) -> bool:
    _, _, hardware_type, _, flags, _ = _IFINFO.unpack_from(payload)
    return (
        hardware_type == _ARPHRD_LOOPBACK and bool(flags & _IFF_LOOPBACK)
        and link.master_ifindex is None and link.kind is None and link.xdp_attached is False
    )


def _is_ethernet(payload: bytes) -> bool:
    _, _, hardware_type, _, flags, _ = _IFINFO.unpack_from(payload)
    return hardware_type == _ARPHRD_ETHER and not flags & _IFF_LOOPBACK


def _paired_ethernet_identity(
    payload: bytes, ifindex: int | None = None, expected_name: str | None = None,
) -> LinkIdentity:
    # Owner, group and framing are absent from LinkIdentity. Check them on the
    # original reply so an otherwise identical later read cannot hide a change.
    identity = _link_identity(payload, ifindex, expected_name, paired=True)
    if not _is_ethernet(payload) or identity.xdp_attached is not False:
        raise RouteNetlinkError("Each paired link requires Ethernet framing and explicit XDP detach.")
    return identity


def require_paired_link_inventory(
    links: tuple[LinkIdentity, ...], *, deadline: float | None = None,
    idle_samples: dict[str, tuple[str, LinkCounters]] | None = None,
) -> None:
    """Check the complete enrolled inventory and optionally corroborate quiet transfer boundaries.

    Only the exclusive, guest-free controls expect unchanged addresses and
    counters between individual queries and the subsequent namespace dump.
    """
    if type(links) is not tuple or len(links) != 3 or any(type(link) is not LinkIdentity for link in links):
        raise RouteNetlinkError("The paired namespace inventory requires the observed bridge and both TAPs.")
    expected = {link.name: link for link in links}
    if len(expected) != 3 or "lo" in expected or len({link.ifindex for link in links}) != 3:
        raise RouteNetlinkError("The paired namespace inventory requires distinct enrolled link identities.")
    if idle_samples is not None and (type(idle_samples) is not dict or idle_samples.keys() != expected.keys()):
        raise RouteNetlinkError("Idle measurements must cover exactly the bridge and both TAPs.")

    records = _dump(_RTM_GETLINK, _LINK_DUMP_REQUEST, _RTM_NEWLINK, deadline=deadline)
    if len(records) != 4:
        raise RouteNetlinkError("The paired namespace must contain exactly loopback, the enrolled bridge, and both TAPs.")
    indices: set[int] = set()
    names: set[str] = set()
    for payload in records:
        link = _link_identity(payload, paired=True)
        if link.ifindex in indices or link.name in names:
            raise RouteNetlinkError("Linux returned a duplicate link in the paired namespace inventory.")
        indices.add(link.ifindex)
        names.add(link.name)
        if link.name == "lo":
            if not _is_plain_loopback(payload, link):
                raise RouteNetlinkError("The paired namespace loopback has unexpected identity or XDP state.")
        elif not _is_ethernet(payload) or expected.get(link.name) != link:
            raise RouteNetlinkError("The paired namespace inventory differs from the observed bridge and TAPs.")
        elif idle_samples is not None and _ethernet_sample(payload) != idle_samples[link.name]:
            raise RouteNetlinkError("A host MAC or link counter changed during the paired control sample.")


def require_loopback_only(*, deadline: float | None = None) -> None:
    """Require a complete loopback-only inventory in the calling thread's network namespace.

    The caller brackets the namespace identity and excludes concurrent network
    changes. This samples the link inventory independently of link admin state.
    A caller's absolute monotonic deadline may shorten the query's own limit.
    """
    records = _dump(_RTM_GETLINK, _LINK_DUMP_REQUEST, _RTM_NEWLINK, deadline=deadline)
    if len(records) != 1:
        raise LoopbackInventoryMismatch("The Linux network namespace must contain exactly one loopback link.")
    payload, = records
    link = _link_identity(payload)
    if link.name != "lo":
        raise LoopbackInventoryMismatch("The sole Linux interface has a different name.")
    if link.xdp_attached is None:
        raise RouteNetlinkError("The loopback XDP state is unavailable.")
    if not _is_plain_loopback(payload, link):
        raise LoopbackInventoryMismatch("The sole Linux link does not match the expected loopback identity and XDP state.")


def _enrolled_link_reply(
    ifindex: int, expected_name: str, *, paired: bool = False, deadline: float | None = None,
) -> tuple[LinkIdentity, bytes]:
    _require_ifindex(ifindex)
    if type(paired) is not bool:
        raise RouteNetlinkError("The paired link profile requires a boolean selection.")
    if (
        type(expected_name) is not str or not 1 <= len(expected_name) <= 15
        or not expected_name.isascii() or _IFNAME.fullmatch(expected_name.encode("ascii")) is None
    ):
        raise RouteNetlinkError("An enrolled canonical Linux interface name is required.")
    payload = _read_link(ifindex, deadline=deadline)
    read_identity = _paired_ethernet_identity if paired else _link_identity
    return read_identity(payload, ifindex, expected_name), payload


def inspect_link(
    ifindex: int, *, expected_name: str, paired: bool = False, deadline: float | None = None,
) -> LinkIdentity:
    """Query an enrolled ifindex and confirm its exact name using the local kernel.

    Paired reads enforce TAP ownership and framing before returning the
    identity. Namespace enrollment, generation and topology need separate checks.
    """
    identity, _ = _enrolled_link_reply(ifindex, expected_name, paired=paired, deadline=deadline)
    return identity


def _link_counters(stats: memoryview | None) -> LinkCounters:
    # New kernels can append counters. Require the entire supported layout
    # and whole native-endian u64 fields, even beyond the prefix we consume.
    if stats is None or len(stats) < _STATS64_MIN_BYTES or len(stats) % 8:
        raise RouteNetlinkError("Linux omitted or truncated the 64-bit link statistics.")
    return LinkCounters(*_LINK_COUNTERS.unpack_from(stats))


def inspect_link_counters(ifindex: int, *, expected_name: str) -> tuple[LinkIdentity, LinkCounters]:
    """Read identity and 64-bit counters from one direct kernel reply.

    The caller must pin the namespace and exclude link replacement. Aggregate
    counters alone cannot identify individual packets or establish delivery.
    """
    identity, payload = _enrolled_link_reply(ifindex, expected_name)
    attributes = _attributes(memoryview(payload)[_IFINFO.size:], scalars=(_IFLA_STATS64,))
    return identity, _link_counters(attributes.get(_IFLA_STATS64))


def inspect_ethernet_counters(
    ifindex: int, *, expected_name: str, paired: bool = False, deadline: float | None = None,
) -> tuple[LinkIdentity, str, LinkCounters]:
    """Read the enrolled host interface, its current MAC and counters in one reply.

    The caller pins the namespace and excludes link changes. A TAP's host MAC
    and its guest endpoint MAC are separate identities.
    """
    identity, payload = _enrolled_link_reply(ifindex, expected_name, paired=paired, deadline=deadline)
    if not _is_ethernet(payload) or identity.tun_mode == "tun":
        raise RouteNetlinkError("The enrolled link must be a non-loopback Ethernet interface.")
    address, counters = _ethernet_sample(payload)
    return identity, address, counters


def _ethernet_sample(payload: bytes) -> tuple[str, LinkCounters]:
    attributes = _attributes(memoryview(payload)[_IFINFO.size:], scalars=(_IFLA_ADDRESS, _IFLA_STATS64))
    address = attributes.get(_IFLA_ADDRESS)
    if address is None or len(address) != 6 or address[0] & 1 or not any(address):
        raise RouteNetlinkError("Linux did not report a nonzero unicast Ethernet address.")
    return address.hex(":"), _link_counters(attributes.get(_IFLA_STATS64))
