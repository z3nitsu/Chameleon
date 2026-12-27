# SPDX-License-Identifier: GPL-3.0-or-later
"""Serve one bounded fixture exchange over a private adapter channel."""

from __future__ import annotations

import errno
import socket
from dataclasses import dataclass
from time import monotonic
from typing import Literal

from .network_policy import DnsService, HttpService, NetworkDecision, NetworkIngress, NetworkPolicy
from .network_service_wire import (
    MAX_DNS_REQUEST_BYTES, MAX_HTTP_REQUEST_BYTES, PROXY_REQUEST, dns_reply, http_reply, proxy_response_bytes,
)


_OVERSIZED_DATAGRAM = {errno.EMSGSIZE, getattr(errno, "WSAEMSGSIZE", errno.EMSGSIZE)}


@dataclass(frozen=True, slots=True)
class NetworkServiceExchange:
    """The selected source profile and the application message returned for it."""

    decision: NetworkDecision
    reply: bytes


def _respond(
    decision: NetworkDecision, payload: bytes, *, http_ordinal: int | None = None,
) -> NetworkServiceExchange | None:
    service = decision.service
    if isinstance(service, DnsService):
        reply = dns_reply(payload, response=service.response, answer_address=service.answer_address)
    elif isinstance(service, HttpService):
        status = service.status_code
        if service.outage is not None:
            if type(http_ordinal) is not int or http_ordinal < 1:
                return None
            if service.outage.covers(http_ordinal):
                status = 503
        if service.proxy:
            if type(payload) is not bytes or payload != PROXY_REQUEST:
                return None
            reply = proxy_response_bytes(status)
        else:
            reply = http_reply(payload, status_code=status, frontend_address=service.frontend_address)
    else:
        return None
    return None if reply is None else NetworkServiceExchange(decision, reply)


def respond_to_network_service(
    policy: NetworkPolicy, ingress: NetworkIngress, payload: bytes,
) -> NetworkServiceExchange | None:
    """Resolve a complete application message using its enrolled source port."""
    decision = policy.decide(ingress)
    return None if decision is None else _respond(decision, payload)


_TcpRequestStatus = Literal["more", "complete", "invalid"]


def tcp_service_request_limit(decision: NetworkDecision) -> int:
    """Return the receive bound for one already selected TCP fixture request."""
    return 2 + MAX_DNS_REQUEST_BYTES if isinstance(decision.service, DnsService) else MAX_HTTP_REQUEST_BYTES


def classify_tcp_service_request(
    decision: NetworkDecision, wire: bytes, *, http_ordinal: int | None = None,
) -> tuple[_TcpRequestStatus, bytes | None]:
    """Classify accumulated TCP bytes and render one complete local request."""
    service = decision.service
    if type(wire) is not bytes or len(wire) > tcp_service_request_limit(decision):
        return "invalid", None
    if isinstance(service, DnsService):
        if len(wire) < 2:
            return "more", None
        if int.from_bytes(wire[:2], "big") != MAX_DNS_REQUEST_BYTES:
            return "invalid", None
        if len(wire) < 2 + MAX_DNS_REQUEST_BYTES:
            return "more", None
        request = wire[2:]
    elif isinstance(service, HttpService):
        if service.outage is not None and http_ordinal is None:
            return "invalid", None
        if b"\r\n\r\n" not in wire:
            return ("more", None) if len(wire) < MAX_HTTP_REQUEST_BYTES else ("invalid", None)
        request = wire
    else:
        return "invalid", None
    exchange = _respond(decision, request, http_ordinal=http_ordinal)
    if exchange is None:
        return "invalid", None
    if isinstance(service, DnsService):
        return "complete", len(exchange.reply).to_bytes(2, "big") + exchange.reply
    return "complete", exchange.reply


def _prepare_channel(channel: socket.socket, kind: socket.SocketKind) -> None:
    if not isinstance(channel, socket.socket) or channel.type != kind:
        raise ValueError("The simulated service requires a connected adapter socket of the expected type")
    peer = channel.getpeername()
    if channel.family == getattr(socket, "AF_UNIX", None):
        return
    if channel.family == socket.AF_INET and peer[0] == channel.getsockname()[0] == "127.0.0.1":
        return
    raise ValueError("The simulated service requires a private Unix or IPv4 loopback channel")


def _set_deadline(channel: socket.socket, deadline: float) -> None:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("The simulated service exchange exceeded its deadline")
    channel.settimeout(remaining)


def _read_exact(channel: socket.socket, length: int, deadline: float) -> bytes | None:
    data = bytearray()
    while len(data) < length:
        _set_deadline(channel, deadline)
        part = channel.recv(length - len(data))
        if not part:
            return None
        data.extend(part)
    return bytes(data)


def _read_http(channel: socket.socket, deadline: float) -> bytes | None:
    data = bytearray()
    while len(data) < MAX_HTTP_REQUEST_BYTES:
        _set_deadline(channel, deadline)
        part = channel.recv(MAX_HTTP_REQUEST_BYTES - len(data))
        if not part:
            return None
        data.extend(part)
        if b"\r\n\r\n" in data:
            return bytes(data)
    return None


def _read_dns_stream(channel: socket.socket, deadline: float) -> bytes | None:
    header = _read_exact(channel, 2, deadline)
    if header is None:
        return None
    length = int.from_bytes(header, "big")
    if not 0 < length <= MAX_DNS_REQUEST_BYTES:
        return None
    return _read_exact(channel, length, deadline)


def _read_dns_datagram(channel: socket.socket, deadline: float) -> bytes | None:
    _set_deadline(channel, deadline)
    try:
        return channel.recv(MAX_DNS_REQUEST_BYTES + 1)
    except OSError as exc:
        if exc.errno not in _OVERSIZED_DATAGRAM:
            raise
        return None


def serve_network_service(
    policy: NetworkPolicy, ingress: NetworkIngress, channel: socket.socket, *, timeout_seconds: float = 2.0,
) -> NetworkServiceExchange | None:
    """Read and reply once on a connected channel owned by the trusted adapter.

    The adapter supplies the observed ingress before any guest payload is read.
    It retires the channel after this call and revokes active channels before
    changing their attachment generations. The caller handles transport errors
    and applies the enrolled traffic impairment on the data path.
    """
    if type(timeout_seconds) not in (float, int) or not 0 < timeout_seconds <= 5:
        raise ValueError("The simulated service timeout must be positive and at most five seconds")
    decision = policy.decide(ingress)
    if decision is None or decision.service is None:
        return None
    if isinstance(decision.service, HttpService) and decision.service.outage is not None:
        return None  # A stateless adapter cannot supply a verified per-attachment ordinal.
    packet = ingress.protocol == "udp"
    _prepare_channel(channel, socket.SOCK_DGRAM if packet else socket.SOCK_STREAM)
    previous_timeout = channel.gettimeout()
    deadline = monotonic() + timeout_seconds
    dns_stream = isinstance(decision.service, DnsService) and not packet
    try:
        if packet:
            payload = _read_dns_datagram(channel, deadline)
        elif dns_stream:
            payload = _read_dns_stream(channel, deadline)
        else:
            payload = _read_http(channel, deadline)
        if payload is None:
            return None
        exchange = _respond(decision, payload)
        if exchange is None:
            return None
        response = exchange.reply
        if dns_stream:
            response = len(response).to_bytes(2, "big") + response
        _set_deadline(channel, deadline)
        if packet:
            if channel.send(response) != len(response):
                raise OSError("The simulated DNS datagram write was incomplete")
        else:
            channel.sendall(response)
        return exchange
    finally:
        channel.settimeout(previous_timeout)
