# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the enrolled bridge and TAP pair through scoped Linux netlink reads."""

from __future__ import annotations

from dataclasses import dataclass
from struct import Struct
from sys import byteorder

from .link_topology import LinkTopologyPolicy
from .route_netlink import (
    LinkIdentity, RouteNetlinkError, _attributes, _bridge_member_payloads, _dump, _link_identity, _read_link,
)


# Linux UAPI if_link.h, if_bridge.h, rtnetlink.h, and socket address families.
_LINK_HEADER_BYTES = 16
_AF_BRIDGE = 7
_RTM_NEWVLAN, _RTM_GETVLAN = 112, 114
_IFLA_LINKINFO, _IFLA_INFO_DATA = 18, 2
_IFLA_INFO_SLAVE_KIND, _IFLA_INFO_SLAVE_DATA = 4, 5
_BR_STP_STATE, _BR_VLAN_FILTERING, _BR_GROUP_FWD_MASK = 5, 7, 9
_BR_MCAST_QUERIER, _BR_VLAN_DEFAULT_PVID = 25, 39
_BRPORT_MODE, _BRPORT_PROXYARP, _BRPORT_PROXYARP_WIFI = 4, 10, 12
_BRPORT_VLAN_TUNNEL, _BRPORT_GROUP_FWD_MASK, _BRPORT_NEIGH_SUPPRESS = 29, 31, 32
_BRPORT_ISOLATED, _BRPORT_BACKUP_PORT = 33, 34
_BRPORT_NEIGH_VLAN_SUPPRESS, _BRPORT_BACKUP_NHID = 43, 44
_BR_VLAN_MSG = Struct("=BBHI")


@dataclass(frozen=True, slots=True)
class BridgePortState:
    """One enrolled TAP identity and reported bridge port options."""

    link: LinkIdentity
    hairpin: bool
    isolated: bool
    vlan_tunnel: bool
    backup_ifindex: int | None
    group_forward_mask: int


@dataclass(frozen=True, slots=True)
class BridgeLinkState:
    """Bridge and exact TAPs with empty VLAN databases and no observed XDP."""

    bridge: LinkIdentity
    analysis: BridgePortState
    simulator: BridgePortState
    stp_enabled: bool
    vlan_filtering: bool
    vlan_default_pvid: int
    group_forward_mask: int


def _value(fields: dict[int, memoryview], key: int, width: int, *, omitted_zero: bool = False) -> int:
    raw = fields.get(key)
    if raw is None and omitted_zero:
        return 0
    if raw is None or len(raw) != width:
        raise RouteNetlinkError("Linux omitted or malformed a required bridge option")
    return int.from_bytes(raw, byteorder)


def _boolean(fields: dict[int, memoryview], key: int) -> bool:
    value = _value(fields, key, 1)
    if value not in (0, 1):
        raise RouteNetlinkError("Linux supplied an invalid bridge port flag")
    return bool(value)


def _linkinfo(payload: bytes) -> dict[int, memoryview]:
    outer = _attributes(memoryview(payload)[_LINK_HEADER_BYTES:], scalars=(), nests=(_IFLA_LINKINFO,))
    info = outer.get(_IFLA_LINKINFO)
    if info is None:
        raise RouteNetlinkError("Linux omitted the enrolled bridge link metadata")
    return _attributes(info, scalars=(_IFLA_INFO_SLAVE_KIND,), nests=(_IFLA_INFO_DATA, _IFLA_INFO_SLAVE_DATA))


def _port(link: LinkIdentity, payload: bytes, bridge: int) -> BridgePortState:
    if (link.kind != "tun" or link.tun_mode != "tap" or link.persistent is not True
        or link.master_ifindex != bridge):
        raise RouteNetlinkError("An enrolled bridge member is not the expected persistent TAP")
    if link.xdp_attached is not False:
        raise RouteNetlinkError("Linux did not explicitly establish XDP detach on an enrolled TAP")
    info = _linkinfo(payload)
    slave = info.get(_IFLA_INFO_SLAVE_DATA)
    if info.get(_IFLA_INFO_SLAVE_KIND) != b"bridge\x00" or slave is None:
        raise RouteNetlinkError("Linux omitted the enrolled TAP's bridge port options")
    proxy_flags = (_BRPORT_PROXYARP, _BRPORT_PROXYARP_WIFI, _BRPORT_NEIGH_SUPPRESS, _BRPORT_NEIGH_VLAN_SUPPRESS)
    fields = _attributes(slave, scalars=(_BRPORT_MODE, _BRPORT_ISOLATED, _BRPORT_VLAN_TUNNEL,
                                         _BRPORT_BACKUP_PORT, _BRPORT_GROUP_FWD_MASK, _BRPORT_BACKUP_NHID,
                                         *proxy_flags))
    if any(_boolean(fields, key) for key in proxy_flags):
        raise RouteNetlinkError("A dedicated bridge port has proxying or neighbor suppression enabled")
    if _value(fields, _BRPORT_BACKUP_NHID, 4, omitted_zero=True):
        raise RouteNetlinkError("A dedicated bridge port has a backup nexthop")
    backup = _value(fields, _BRPORT_BACKUP_PORT, 4, omitted_zero=True)
    if backup > 2**31 - 1 or (_BRPORT_BACKUP_PORT in fields and backup == 0):
        raise RouteNetlinkError("Linux supplied an invalid bridge backup interface")
    return BridgePortState(link, _boolean(fields, _BRPORT_MODE), _boolean(fields, _BRPORT_ISOLATED),
                           _boolean(fields, _BRPORT_VLAN_TUNNEL), backup or None,
                           _value(fields, _BRPORT_GROUP_FWD_MASK, 2))


def _require_empty_vlan_database(ifindex: int) -> None:
    # Linux emits an interface header with no attributes when its VLAN group is empty.
    request = _BR_VLAN_MSG.pack(_AF_BRIDGE, 0, 0, ifindex)
    rows = _dump(_RTM_GETVLAN, request, _RTM_NEWVLAN)
    if rows != (request,):
        raise RouteNetlinkError("The enrolled interface's empty VLAN database was not established")


def read_bridge_link_state(policy: LinkTopologyPolicy) -> BridgeLinkState:
    """Read bridge membership, port settings, VLAN scope and XDP state in the current namespace."""
    if type(policy) is not LinkTopologyPolicy:
        raise RouteNetlinkError("An enrolled bridge and TAP pair are required")
    enrolled = policy.link.bridge
    raw_bridge = _read_link(enrolled.ifindex)
    bridge = _link_identity(raw_bridge, ifindex=enrolled.ifindex, expected_name=enrolled.name)
    if bridge.kind != "bridge" or bridge.master_ifindex is not None:
        raise RouteNetlinkError("The enrolled Linux bridge is absent or has an upper master")
    if bridge.xdp_attached is not False:
        raise RouteNetlinkError("Linux did not explicitly establish XDP detach on the enrolled bridge")

    data = _linkinfo(raw_bridge).get(_IFLA_INFO_DATA)
    if data is None:
        raise RouteNetlinkError("Linux omitted the enrolled bridge settings")
    fields = _attributes(data, scalars=(_BR_STP_STATE, _BR_VLAN_FILTERING, _BR_VLAN_DEFAULT_PVID,
                                        _BR_GROUP_FWD_MASK, _BR_MCAST_QUERIER))
    if _boolean(fields, _BR_MCAST_QUERIER):
        raise RouteNetlinkError("The dedicated bridge has a multicast querier enabled")
    expected = {policy.analysis_ifindex: policy.link.analysis.tap_name,
                policy.simulator_ifindex: policy.link.simulator.tap_name}
    ports: dict[int, BridgePortState] = {}
    for row in _bridge_member_payloads(enrolled.ifindex):
        link = _link_identity(row, paired=True)
        if expected.get(link.ifindex) != link.name or link.ifindex in ports:
            raise RouteNetlinkError("Linux bridge membership differs from the enrolled TAP pair")
        ports[link.ifindex] = _port(link, row, enrolled.ifindex)
    if ports.keys() != expected.keys():
        raise RouteNetlinkError("Linux bridge membership omits an enrolled TAP")
    for index in (enrolled.ifindex, policy.analysis_ifindex, policy.simulator_ifindex):
        _require_empty_vlan_database(index)
    return BridgeLinkState(bridge, ports[policy.analysis_ifindex], ports[policy.simulator_ifindex],
                           bool(_value(fields, _BR_STP_STATE, 4)), _boolean(fields, _BR_VLAN_FILTERING),
                           _value(fields, _BR_VLAN_DEFAULT_PVID, 2), _value(fields, _BR_GROUP_FWD_MASK, 2))
