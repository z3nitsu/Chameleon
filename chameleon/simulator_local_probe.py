# SPDX-License-Identifier: GPL-3.0-or-later
"""Collect the fixed startup replies inside an enrolled Linux simulator guest."""

from __future__ import annotations

import os
import socket
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from errno import ECONNREFUSED
from math import isfinite
from secrets import randbits
from struct import Struct
from time import monotonic

from .host_link_identity import PinnedNetworkNamespace
from .link_topology import LinkTopologyError
from .route_netlink import _IFINFO, _link_identity, _read_link
from .simulation import DNS_PORT, HTTP_PORT, SIMULATOR_ADDRESS
from .simulator_dns import DNS_REPLY_LIMIT, build_dns_readiness_query
from .simulator_http import HTTP_REPLY_LIMIT, build_http_readiness_request
from .simulator_local_route import require_simulator_local_route
from .simulator_readiness import (
    DnsReadinessReply, SimulatorReadinessError, _readiness_profile, encode_simulator_readiness,
)
from .worlds import WorldPlan


_DEADLINE_SECONDS = 6.0
_LOOPBACK = "lo"
_ARPHRD_LOOPBACK = 772
_IFF_LOOPBACK = 0x8
_TCP_DNS_SIZE = Struct("!H")


class SimulatorLocalUnready(SimulatorReadinessError):
    """An enrolled endpoint refused a probe while its provider was starting."""


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _loopback_index() -> int:
    index = socket.if_nametoindex(_LOOPBACK)
    raw = _read_link(index)
    link = _link_identity(raw, index, _LOOPBACK)
    _, _, hardware_type, _, flags, _ = _IFINFO.unpack_from(raw)
    if hardware_type != _ARPHRD_LOOPBACK or not flags & _IFF_LOOPBACK or not link.admin_up or link.master_ifindex is not None:
        raise SimulatorReadinessError("The simulator loopback interface does not match its enrolled profile")
    return index


@contextmanager
def _connected(
    pinned: PinnedNetworkNamespace, loopback: int, protocol: socket.SocketKind, port: int, deadline: float,
) -> Iterator[socket.socket]:
    pinned.recheck()
    with socket.socket(socket.AF_INET, protocol) as client:
        client.settimeout(_remaining(deadline))
        client.bind((SIMULATOR_ADDRESS, 0))
        address, source_port = client.getsockname()
        if address != SIMULATOR_ADDRESS or _loopback_index() != loopback:
            raise SimulatorReadinessError("The simulator probe socket or loopback differs from enrollment")
        ip_protocol = socket.IPPROTO_TCP if protocol == socket.SOCK_STREAM else socket.IPPROTO_UDP
        require_simulator_local_route(
            loopback=loopback, protocol=ip_protocol, source_port=source_port, port=port, uid=os.fstat(client.fileno()).st_uid,
        )
        pinned.recheck()
        endpoint = SIMULATOR_ADDRESS, port
        client.settimeout(_remaining(deadline))
        client.connect(endpoint)
        pinned.recheck()
        if client.getsockname() != (SIMULATOR_ADDRESS, source_port) or client.getpeername() != endpoint:
            raise SimulatorReadinessError("The simulator probe socket differs from its fixed local endpoints")
        yield client


def _read_exact(client: socket.socket, length: int, deadline: float) -> bytes:
    received = bytearray()
    while len(received) < length:
        client.settimeout(_remaining(deadline))
        chunk = client.recv(length - len(received))
        if not chunk:
            raise SimulatorReadinessError("The simulator closed a DNS TCP record before its declared length")
        received.extend(chunk)
    _remaining(deadline)
    return bytes(received)


def _exchange_dns(
    client: socket.socket, transaction: int, *, stream: bool, deadline: float,
) -> DnsReadinessReply:
    query = build_dns_readiness_query(transaction)
    client.settimeout(_remaining(deadline))
    if stream:
        client.sendall(_TCP_DNS_SIZE.pack(len(query)) + query)
        size, = _TCP_DNS_SIZE.unpack(_read_exact(client, _TCP_DNS_SIZE.size, deadline))
        if not 0 < size <= DNS_REPLY_LIMIT:
            raise SimulatorReadinessError("The simulator DNS TCP record length is outside its bounds")
        return DnsReadinessReply(transaction, _read_exact(client, size, deadline))

    client.sendall(query)
    client.settimeout(_remaining(deadline))
    reply = client.recv(DNS_REPLY_LIMIT + 1)
    _remaining(deadline)
    if not 0 < len(reply) <= DNS_REPLY_LIMIT:
        raise SimulatorReadinessError("The simulator DNS datagram length is outside its bounds")
    return DnsReadinessReply(transaction, reply)


def _exchange_http(client: socket.socket, deadline: float) -> bytes:
    client.settimeout(_remaining(deadline))
    client.sendall(build_http_readiness_request())
    reply = bytearray()
    while len(reply) <= HTTP_REPLY_LIMIT:
        client.settimeout(_remaining(deadline))
        chunk = client.recv(HTTP_REPLY_LIMIT + 1 - len(reply))
        if not chunk:
            _remaining(deadline)
            return bytes(reply)
        reply.extend(chunk)
    raise SimulatorReadinessError("The simulator HTTP response exceeds its byte limit")


def probe_local_simulator(
    world: WorldPlan, *, pinned: PinnedNetworkNamespace, operator_authorized: bool, deadline: float | None = None,
) -> bytes:
    """Produce a checked startup record for the enabled local DNS and HTTP services.

    Call inside the reviewed simulator guest with its frozen network profile
    and private startup stream. All probes use the fixed numeric local service
    address with a verified effective loopback route. The caller excludes changes
    to local routes, devices and services and independently enforces guest
    containment. Export this record before opening the experiment's network
    evidence window.
    """
    if operator_authorized is not True:
        raise SimulatorReadinessError("Simulator self-probes require explicit operator authorization")
    if sys.platform != "linux":
        raise SimulatorReadinessError("Simulator self-probes require Linux route verification")
    if type(pinned) is not PinnedNetworkNamespace:
        raise SimulatorReadinessError("Simulator self-probes require an open network namespace pin")
    if deadline is not None and not isfinite(deadline):
        raise SimulatorReadinessError("Simulator self-probes require a finite deadline")
    export, _ = _readiness_profile(world)
    limit = monotonic() + _DEADLINE_SECONDS
    deadline = limit if deadline is None else min(limit, deadline)
    udp = tcp = http = None
    try:
        _remaining(deadline)
        pinned.recheck()
        loopback = _loopback_index()
        if export.dns_response is not None:
            transaction = randbits(16)
            with _connected(pinned, loopback, socket.SOCK_DGRAM, DNS_PORT, deadline) as client:
                udp = _exchange_dns(client, transaction, stream=False, deadline=deadline)
            with _connected(pinned, loopback, socket.SOCK_STREAM, DNS_PORT, deadline) as client:
                tcp = _exchange_dns(client, (transaction + 1) % 65536, stream=True, deadline=deadline)
        if export.http_status_code is not None:
            with _connected(pinned, loopback, socket.SOCK_STREAM, HTTP_PORT, deadline) as client:
                http = _exchange_http(client, deadline)
        pinned.recheck()
        _remaining(deadline)
    except OSError as exc:
        if exc.errno == ECONNREFUSED:
            raise SimulatorLocalUnready("An enrolled simulator endpoint has not opened yet") from exc
        raise SimulatorReadinessError("The enrolled simulator local transport was unavailable") from exc
    except LinkTopologyError as exc:
        raise SimulatorReadinessError("The enrolled simulator local transport was unavailable") from exc
    return encode_simulator_readiness(world, dns_udp=udp, dns_tcp=tcp, http=http)
