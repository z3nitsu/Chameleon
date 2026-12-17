# SPDX-License-Identifier: GPL-3.0-or-later
"""Count enrolled links' host addresses, routes, and proxy neighbors on Linux."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from socket import AF_INET, AF_INET6, AF_UNSPEC
from struct import Struct

from .route_netlink import RouteNetlinkError, _attributes, _dump


# Linux UAPI if_addr.h, neighbour.h, rtnetlink.h, and nexthop.h.
_RTM_NEWADDR, _RTM_GETADDR = 20, 22
_RTM_NEWROUTE, _RTM_GETROUTE = 24, 26
_RTM_NEWNEIGH, _RTM_GETNEIGH = 28, 30
_RTM_NEWNEXTHOP, _RTM_GETNEXTHOP = 104, 106
_RTNL_FAMILY_IPMR, _RTNL_FAMILY_IP6MR = 128, 129
_NTF_PROXY = 8
_NDA_DST = 1
_IFA_ADDRESS, _IFA_LOCAL = 1, 2
_RTA_IIF, _RTA_OIF, _RTA_MULTIPATH = 3, 4, 9
_RTA_ENCAP_TYPE, _RTA_ENCAP, _RTA_NH_ID = 21, 22, 30
_NHA_ID, _NHA_GROUP, _NHA_BLACKHOLE, _NHA_OIF = 1, 2, 4, 5
_NHA_ENCAP_TYPE, _NHA_ENCAP, _NHA_FDB = 7, 8, 11
_IFADDR = Struct("=BBBBI")
_NDMSG = Struct("=BBHiHBB")
_RTMSG = Struct("=BBBBBBBBI")
_RTNEXTHOP = Struct("=HBBi")
_NHMSG = Struct("=BBBBI")
_GROUP_MEMBER = Struct("=IBBH")
_U32 = Struct("=I")
_MAX_IFINDEX = 2**31 - 1
_MAX_GROUP_MEMBERS = 256
_MAX_TRACKED_LINKS = 3
_FIB_FAMILIES = (AF_INET, AF_INET6, _RTNL_FAMILY_IPMR, _RTNL_FAMILY_IP6MR)


@dataclass(frozen=True, slots=True)
class LinkNetworkCounts:
    """Record counts for one requested ifindex in the calling namespace."""

    ipv4_addresses: int
    ipv6_addresses: int
    routes: int
    proxy_neighbors: int


def _positive_u32(value: memoryview, *, maximum: int = 2**32 - 1) -> int:
    if len(value) == _U32.size:
        number = _U32.unpack(value)[0]
        if 0 < number <= maximum:
            return number
    raise RouteNetlinkError("A Linux network identifier has an invalid value or width")


def _address_index(payload: bytes, family: int) -> int:
    if len(payload) < _IFADDR.size:
        raise RouteNetlinkError("Linux returned a truncated interface address record")
    observed, prefix, _, _, index = _IFADDR.unpack_from(payload)
    width = 4 if family == AF_INET else 16
    if observed != family or prefix > 8 * width or not 0 < index <= _MAX_IFINDEX:
        raise RouteNetlinkError("Linux returned an invalid interface address header")
    attrs = _attributes(memoryview(payload)[_IFADDR.size:], scalars=(_IFA_ADDRESS, _IFA_LOCAL))
    if not attrs or any(len(value) != width for value in attrs.values()):
        raise RouteNetlinkError("Linux returned an interface address with invalid address bytes")
    return index


def _proxy_index(payload: bytes, family: int) -> int:
    if len(payload) < _NDMSG.size:
        raise RouteNetlinkError("Linux returned a truncated proxy neighbor record")
    observed, pad1, pad2, index, _, flags, _ = _NDMSG.unpack_from(payload)
    if observed != family or pad1 or pad2 or not 0 <= index <= _MAX_IFINDEX or not flags & _NTF_PROXY:
        raise RouteNetlinkError("Linux returned an invalid proxy neighbor header")
    attrs = _attributes(memoryview(payload)[_NDMSG.size:], scalars=(_NDA_DST,))
    if len(attrs.get(_NDA_DST, b"")) != (4 if family == AF_INET else 16):
        raise RouteNetlinkError("Linux returned a proxy neighbor with no valid destination")
    return index


def _check_no_encapsulation(attrs: dict[int, memoryview]) -> None:
    if attrs.keys() & {_RTA_ENCAP_TYPE, _RTA_ENCAP}:
        raise RouteNetlinkError("The namespace has a route with unsupported encapsulation")


def _multipath(data: memoryview) -> set[int]:
    indices: set[int] = set()
    offset = 0
    if not data:
        raise RouteNetlinkError("Linux returned an empty multipath route")
    while offset < len(data):
        if len(data) - offset < _RTNEXTHOP.size:
            raise RouteNetlinkError("Linux returned a truncated multipath nexthop")
        length, _, _, index = _RTNEXTHOP.unpack_from(data, offset)
        next_offset = offset + ((length + 3) & ~3)
        if length < _RTNEXTHOP.size or next_offset > len(data) or not 0 < index <= _MAX_IFINDEX:
            raise RouteNetlinkError("Linux returned an invalid multipath nexthop")
        attrs = _attributes(data[offset + _RTNEXTHOP.size:offset + length],
                            scalars=(_RTA_ENCAP_TYPE, _RTA_NH_ID), nests=(_RTA_ENCAP,))
        _check_no_encapsulation(attrs)
        if _RTA_NH_ID in attrs:
            raise RouteNetlinkError("Linux returned an unsupported multipath nexthop reference")
        indices.add(index)
        offset = next_offset
    return indices


def _route_references(payload: bytes, family: int) -> tuple[set[int], int | None]:
    if len(payload) < _RTMSG.size or payload[0] != family:
        raise RouteNetlinkError("Linux returned an invalid route record")
    attrs = _attributes(memoryview(payload)[_RTMSG.size:],
                        scalars=(_RTA_IIF, _RTA_OIF, _RTA_ENCAP_TYPE, _RTA_NH_ID),
                        nests=(_RTA_MULTIPATH, _RTA_ENCAP))
    _check_no_encapsulation(attrs)
    indices = {_positive_u32(attrs[key], maximum=_MAX_IFINDEX) for key in (_RTA_IIF, _RTA_OIF) if key in attrs}
    if _RTA_MULTIPATH in attrs:
        indices.update(_multipath(attrs[_RTA_MULTIPATH]))
    identifier = _positive_u32(attrs[_RTA_NH_ID]) if _RTA_NH_ID in attrs else None
    return indices, identifier


class _Nexthops:
    def __init__(self, *, deadline: float | None = None) -> None:
        self._records: dict[int, dict[int, memoryview]] = {}
        self._resolved: dict[int, frozenset[int]] = {}
        request = _NHMSG.pack(AF_UNSPEC, 0, 0, 0, 0)
        for payload in _dump(_RTM_GETNEXTHOP, request, _RTM_NEWNEXTHOP, deadline=deadline):
            if len(payload) < _NHMSG.size or payload[0] not in (AF_INET, AF_INET6, AF_UNSPEC):
                raise RouteNetlinkError("Linux returned an invalid nexthop object")
            attrs = _attributes(memoryview(payload)[_NHMSG.size:],
                                scalars=(_NHA_ID, _NHA_BLACKHOLE, _NHA_OIF, _NHA_ENCAP_TYPE, _NHA_FDB),
                                nests=(_NHA_GROUP, _NHA_ENCAP))
            identifier = _positive_u32(attrs.get(_NHA_ID, memoryview(b"")))
            if identifier in self._records:
                raise RouteNetlinkError("Linux returned a duplicate nexthop object")
            self._records[identifier] = attrs

    def _entry(self, identifier: int) -> dict[int, memoryview]:
        attrs = self._records.get(identifier)
        if attrs is None or attrs.keys() & {_NHA_ENCAP, _NHA_ENCAP_TYPE, _NHA_FDB}:
            raise RouteNetlinkError("A route references a missing or unsupported nexthop object")
        return attrs

    def _single(self, attrs: dict[int, memoryview]) -> tuple[int, ...]:
        if _NHA_GROUP in attrs:
            raise RouteNetlinkError("A route references an unsupported nested nexthop group")
        if _NHA_BLACKHOLE in attrs:
            if attrs[_NHA_BLACKHOLE] or _NHA_OIF in attrs:
                raise RouteNetlinkError("Linux returned a malformed blackhole nexthop")
            return ()
        if _NHA_OIF not in attrs:
            raise RouteNetlinkError("A route's nexthop has no observed output interface")
        return (_positive_u32(attrs[_NHA_OIF], maximum=_MAX_IFINDEX),)

    def interfaces(self, identifier: int) -> frozenset[int]:
        known = self._resolved.get(identifier)
        if known is not None:
            return known
        attrs = self._entry(identifier)
        group = attrs.get(_NHA_GROUP)
        if group is None:
            indices = frozenset(self._single(attrs))
        else:
            if (not 0 < len(group) <= _GROUP_MEMBER.size * _MAX_GROUP_MEMBERS
                or len(group) % _GROUP_MEMBER.size or attrs.keys() & {_NHA_OIF, _NHA_BLACKHOLE}):
                raise RouteNetlinkError("Linux returned an invalid nexthop group")
            members = [member for member, _, _, reserved in _GROUP_MEMBER.iter_unpack(group) if not reserved]
            if len(set(members)) != len(group) // _GROUP_MEMBER.size:
                raise RouteNetlinkError("Linux returned duplicate or malformed nexthop group members")
            indices = frozenset(index for member in members for index in self._single(self._entry(member)))
        self._resolved[identifier] = indices
        return indices


def read_link_network_counts(
    indices: tuple[int, ...], *, deadline: float | None = None,
) -> dict[int, LinkNetworkCounts]:
    """Read complete kernel dumps and retain counts for one to three known ifindices.

    Include both IP families, all address scopes, FIB and multicast routes,
    and configured proxy entries. A namespace-wide proxy entry applies to all
    requested interfaces. Automatic proxying and namespace drift need separate
    observations. No addresses, route contents or neighbor data leave the reader.
    An optional absolute monotonic deadline applies to every dump, including
    the nexthop lookup when a route references a shared object.
    """
    if (type(indices) is not tuple or not 1 <= len(indices) <= _MAX_TRACKED_LINKS
        or any(type(index) is not int or not 0 < index <= _MAX_IFINDEX for index in indices)
        or len(set(indices)) != len(indices)):
        raise RouteNetlinkError("Supply one to three distinct enrolled interface indices")
    tracked = set(indices)
    addresses: dict[int, Counter[int]] = {}
    proxies: Counter[int] = Counter()
    for family in (AF_INET, AF_INET6):
        request = _IFADDR.pack(family, 0, 0, 0, 0)
        addresses[family] = Counter(
            index for row in _dump(_RTM_GETADDR, request, _RTM_NEWADDR, deadline=deadline)
            if (index := _address_index(row, family)) in tracked
        )
        proxy_request = _NDMSG.pack(family, 0, 0, 0, 0, _NTF_PROXY, 0)
        proxies.update(
            index for row in _dump(_RTM_GETNEIGH, proxy_request, _RTM_NEWNEIGH, deadline=deadline)
            if (index := _proxy_index(row, family)) == 0 or index in tracked
        )

    routes: Counter[int] = Counter()
    nexthops: _Nexthops | None = None
    for family in _FIB_FAMILIES:
        request = _RTMSG.pack(family, 0, 0, 0, 0, 0, 0, 0, 0)
        for row in _dump(_RTM_GETROUTE, request, _RTM_NEWROUTE, deadline=deadline):
            devices, identifier = _route_references(row, family)
            if identifier is not None:
                if nexthops is None:
                    nexthops = _Nexthops(deadline=deadline)
                devices.update(nexthops.interfaces(identifier))
            routes.update(devices & tracked)
    return {index: LinkNetworkCounts(addresses[AF_INET][index], addresses[AF_INET6][index], routes[index],
                                     proxies[index] + proxies[0]) for index in indices}
