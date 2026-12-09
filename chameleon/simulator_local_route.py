# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe effective local routing for the fixed simulator services on Linux."""

from socket import AF_INET, IPPROTO_TCP, IPPROTO_UDP, inet_aton
from struct import Struct

from .link_topology import LinkTopologyError
from .route_netlink import (
    RouteNetlinkError,
    _ATTRIBUTE,
    _NLMSG_HEADER,
    _RTM_GETROUTE,
    _RTM_NEWROUTE,
    _U32,
    _attributes,
    _message_header,
    _receive,
    _request,
    _require_ifindex,
)
from .simulation import DNS_PORT, HTTP_PORT, SIMULATOR_ADDRESS


# Linux v7 IPv4 RTM_GETROUTE request and resolved RTM_NEWROUTE reply.
_RTMSG = Struct("=BBBBBBBBI")
_CACHEINFO = Struct("=IIiIIIII")
_PORT = Struct("!H")
_RTN_LOCAL = 2
_RT_TABLE_MAIN, _RT_TABLE_LOCAL = 254, 255
_RTM_F_CLONED, _RTM_F_LOOKUP_TABLE, _RTCF_LOCAL = 0x200, 0x1000, 0x80000000
_RTA_DST, _RTA_SRC, _RTA_OIF = 1, 2, 4
_RTA_CACHEINFO, _RTA_TABLE, _RTA_UID = 12, 15, 25
_RTA_IP_PROTO, _RTA_SPORT, _RTA_DPORT = 27, 28, 29
_ADDRESS = inet_aton(SIMULATOR_ADDRESS)
_SERVICES = {(IPPROTO_UDP, DNS_PORT), (IPPROTO_TCP, DNS_PORT), (IPPROTO_TCP, HTTP_PORT)}
_REPLY_ATTRIBUTES = (_RTA_DST, _RTA_SRC, _RTA_OIF, _RTA_CACHEINFO, _RTA_TABLE, _RTA_UID)


class SimulatorLocalRouteError(LinkTopologyError):
    """The kernel did not establish the expected effective local route."""


def _attribute(kind: int, data: bytes) -> bytes:
    length = _ATTRIBUTE.size + len(data)
    return _ATTRIBUTE.pack(length, kind) + data + bytes(-length % 4)


def _lookup_request(protocol: int, source_port: int, port: int, uid: int) -> bytes:
    return b"".join((
        _RTMSG.pack(AF_INET, 32, 32, 0, 0, 0, 0, 0, _RTM_F_LOOKUP_TABLE),
        _attribute(_RTA_DST, _ADDRESS),
        _attribute(_RTA_SRC, _ADDRESS),
        _attribute(_RTA_UID, _U32.pack(uid)),
        _attribute(_RTA_IP_PROTO, bytes((protocol,))),
        _attribute(_RTA_SPORT, _PORT.pack(source_port)),
        _attribute(_RTA_DPORT, _PORT.pack(port)),
    ))


def _verify_route(payload: bytes, loopback: int, uid: int) -> None:
    if len(payload) < _RTMSG.size:
        raise SimulatorLocalRouteError("Linux returned a truncated IPv4 route")
    family, dst_len, src_len, tos, table, protocol, scope, route_type, flags = _RTMSG.unpack_from(payload)
    # With default rules Linux can use the main trie for local entries. The
    # reply identifies the lookup table, while RTN_LOCAL and OIF identify delivery.
    if (
        (family, dst_len, src_len, tos, protocol, scope) != (AF_INET, 32, 32, 0, 0, 0)
        or table not in (_RT_TABLE_MAIN, _RT_TABLE_LOCAL)
        or route_type != _RTN_LOCAL or flags != (_RTM_F_CLONED | _RTCF_LOCAL)
    ):
        raise SimulatorLocalRouteError("The resolved IPv4 route is outside the local simulator profile")

    attrs = _attributes(memoryview(payload)[_RTMSG.size:], scalars=_REPLY_ATTRIBUTES, reject_unknown=True)
    # The allowlist excludes input links, gateways, multipath, encapsulation,
    # marks, and next-hop objects. Require the fixed source and destination.
    if (
        attrs.keys() != set(_REPLY_ATTRIBUTES)
        or attrs[_RTA_DST] != _ADDRESS or attrs[_RTA_SRC] != _ADDRESS
        or attrs[_RTA_OIF] != _U32.pack(loopback) or attrs[_RTA_TABLE] != _U32.pack(table)
        or attrs[_RTA_UID] != _U32.pack(uid)
    ):
        raise SimulatorLocalRouteError("The resolved IPv4 route does not match the enrolled simulator socket")
    cache = attrs[_RTA_CACHEINFO]
    if len(cache) != _CACHEINFO.size or _CACHEINFO.unpack(cache)[2:4] != (0, 0):
        raise SimulatorLocalRouteError("The resolved IPv4 route reports invalid or expiring cache information")


def require_simulator_local_route(*, loopback: int, protocol: int, source_port: int, port: int, uid: int) -> None:
    """Require an unforced local result for one bound, unmarked simulator socket.

    The caller pins the namespace, verifies the loopback identity, and supplies
    the socket inode UID and bound source port. The kernel uses the protocol and
    ports for lookup without echoing them. This observation does not pin future
    routing or cover independent packet-processing hooks.
    """
    if (
        type(protocol) is not int or type(port) is not int or (protocol, port) not in _SERVICES
        or type(source_port) is not int or not 0 < source_port < 2**16
        or type(uid) is not int or not 0 <= uid < 2**32 - 1
    ):
        raise SimulatorLocalRouteError("An enrolled simulator protocol, port and socket UID are required")
    try:
        _require_ifindex(loopback)
        with _request(_RTM_GETROUTE, _lookup_request(protocol, source_port, port, uid)) as (client, port_id, deadline):
            reply = _receive(client, deadline)
        length, message_type, flags = _message_header(reply, 0, port_id)
        if message_type != _RTM_NEWROUTE or flags or length != len(reply):
            raise SimulatorLocalRouteError("Linux did not return one complete resolved IPv4 route")
        _verify_route(reply[_NLMSG_HEADER.size:], loopback, uid)
    except RouteNetlinkError as exc:
        raise SimulatorLocalRouteError("Could not verify the kernel's resolved simulator route") from exc
