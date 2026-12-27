# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind a fixed TCP fixture service to one enrolled Ethernet ingress."""

from collections.abc import Callable
from dataclasses import dataclass
from math import inf
from secrets import randbits
from threading import Lock
from time import monotonic
from typing import Literal

from .network_ethernet import EthernetPort
from .network_ethernet_shaping import EthernetShapingTimeout, SimulatedPacketLoss
from .network_frames import (
    ArpRequest, TCP_ACK, TCP_SYN, TcpFrame, decode_network_frame, decode_tcp_frame, encode_arp_reply, encode_tcp_reply,
)
from .network_policy import DnsService, HttpService, NetworkDecision, NetworkPolicy
from .network_service_dispatch import classify_tcp_service_request, tcp_service_request_limit
from .network_tcp_service_state import TcpServiceSession, advance_service_tcp, start_service_tcp
from .simulation import DNS_PORT, HTTP_PORT, HTTP_PROXY_PORT
from .worlds import MAX_TIMEOUT_SECONDS


_MAX_CONNECTIONS = 32
_CONNECTION_SECONDS = 15
_FINAL_ACK_GRACE_SECONDS = 2
_FlowKey = tuple[str, int, str, int]
_Writer = Callable[[EthernetPort, bytes, float], None]


@dataclass(frozen=True, slots=True)
class TcpServiceEthernetReply:
    """A completed same-port broker write with the selected source policy."""

    decision: NetworkDecision
    kind: Literal["arp", "tcp-service"]
    frame: bytes


def _service_decision(
    policy: NetworkPolicy, port: EthernetPort, source: str, destination: str, number: int, *, apply_shaping: bool,
) -> NetworkDecision | None:
    decision = policy.decide(port.ingress(source, destination, protocol="tcp", destination_port=number))
    if (
        decision is None or not isinstance(decision.service, (DnsService, HttpService))
        or (not apply_shaping and decision.shaping.active)
    ):
        return None
    return decision


def respond_to_tcp_service_neighbor(
    policy: NetworkPolicy, port: EthernetPort, request: ArpRequest, *, apply_shaping: bool,
) -> TcpServiceEthernetReply | None:
    """Select the stateless neighbor reply for an enrolled TCP service address."""
    if request.source_mac != port.guest_mac or not port.accepts_arp_target(request):
        return None
    for number in (DNS_PORT, HTTP_PORT, HTTP_PROXY_PORT):
        decision = _service_decision(
            policy, port, request.source_address, request.target_address, number, apply_shaping=apply_shaping,
        )
        if decision is not None:
            return TcpServiceEthernetReply(decision, "arp", encode_arp_reply(request, frontend_mac=port.frontend_mac))
    return None


@dataclass(frozen=True, slots=True)
class _Connection:
    session: TcpServiceSession
    expires: float


class TcpServicePort:
    """Serve DNS and HTTP on this enrolled link, with no listening host socket."""

    def __init__(
        self, policy: NetworkPolicy, port: EthernetPort, *,
        max_connections: int = _MAX_CONNECTIONS, apply_shaping: bool = False,
    ) -> None:
        if (
            type(policy) is not NetworkPolicy or type(port) is not EthernetPort
            or not policy.has_attachment(port.instance_id, port.attachment)
            or type(max_connections) is not int or not 1 <= max_connections <= _MAX_CONNECTIONS
            or type(apply_shaping) is not bool
        ):
            raise ValueError("TCP service requires an enrolled port and bounded connection capacity")
        self._policy = policy
        self._port = port
        self._max_connections = max_connections
        self._apply_shaping = apply_shaping
        self._connections: dict[_FlowKey, _Connection] = {}
        self._active = Lock()
        self._next_http = 1

    def arp_reply(self, request: ArpRequest) -> TcpServiceEthernetReply | None:
        """Select the stateless neighbor reply for an enrolled TCP service address."""
        return respond_to_tcp_service_neighbor(self._policy, self._port, request, apply_shaping=self._apply_shaping)

    def forward(self, frame: bytes, *, deadline: float, write: _Writer) -> TcpServiceEthernetReply | None:
        """Process one frame, with planned loss reported by the opted-in writer."""
        now = monotonic()
        if type(deadline) not in (int, float) or not -inf < deadline <= now + MAX_TIMEOUT_SECONDS:
            raise ValueError("TCP service forwarding requires a bounded monotonic deadline")
        if deadline <= now:
            raise TimeoutError("TCP service frame deadline elapsed")
        observed = decode_network_frame(frame)
        if isinstance(observed, ArpRequest):
            reply = self.arp_reply(observed)
            if reply is not None:
                write(self._port, reply.frame, deadline)
            return reply
        segment = decode_tcp_frame(frame)
        if segment is None or (segment.source_mac, segment.destination_mac) != (self._port.guest_mac, self._port.frontend_mac):
            return None
        decision = _service_decision(
            self._policy, self._port, segment.source_address, segment.destination_address, segment.destination_port,
            apply_shaping=self._apply_shaping,
        )
        if decision is None:
            return None
        now = monotonic()
        if deadline <= now or not self._active.acquire(timeout=deadline - now):
            raise TimeoutError("TCP service frame deadline expired waiting for its data path")
        try:
            return self._serve(segment, decision, deadline, write)
        finally:
            self._active.release()

    def _serve(
        self, segment: TcpFrame, decision: NetworkDecision, deadline: float, write: _Writer,
    ) -> TcpServiceEthernetReply | None:
        key = (segment.source_address, segment.source_port, segment.destination_address, segment.destination_port)
        now = monotonic()
        for expired in tuple(item for item, current in self._connections.items() if current.expires <= now):
            del self._connections[expired]
        active = self._connections.get(key)
        if active is None:
            if (segment.flags & (TCP_ACK | TCP_SYN)) != TCP_SYN or len(self._connections) >= self._max_connections:
                return None
            transition = start_service_tcp(segment, server_isn=randbits(32))
            expires = now + _CONNECTION_SECONDS
        else:
            transition = advance_service_tcp(
                active.session, segment,
                classify_request=lambda request: classify_tcp_service_request(decision, request, http_ordinal=self._next_http),
                request_limit=tcp_service_request_limit(decision),
            )
            expires = active.expires
        if transition is None:
            return None
        reply = None
        planned_loss = None
        effect_deadline = min(deadline, expires)
        if monotonic() >= effect_deadline:
            self._connections.pop(key, None)
            return None
        if transition.reply is not None:
            outgoing = transition.reply
            try:
                reply = encode_tcp_reply(
                    segment, frontend_mac=self._port.frontend_mac, sequence=outgoing.sequence,
                    acknowledgment=outgoing.acknowledgment, flags=outgoing.flags, payload=outgoing.payload,
                )
                write(self._port, reply, effect_deadline)
            except BaseException as error:
                if (
                    self._apply_shaping and isinstance(error, EthernetShapingTimeout) and effect_deadline < deadline
                    and monotonic() < deadline
                ):
                    # Only this connection expired, before shaping called the transport writer.
                    self._connections.pop(key, None)
                    return None
                if not (
                    self._apply_shaping and decision.shaping.packet_loss_percent > 0
                    and isinstance(error, SimulatedPacketLoss)
                ):
                    self._connections.pop(key, None)
                    raise
                # The service's reply was selected but lost, so a retry must use the cached state.
                planned_loss = error
        if isinstance(decision.service, HttpService) and transition.starts_response(active.session if active else None):
            # Commit after a write or planned loss. Retries replay the selected bytes.
            self._next_http += 1
        if transition.session is None:
            self._connections.pop(key, None)
        else:
            if transition.session.closed and (active is None or not active.session.closed):
                grace = _FINAL_ACK_GRACE_SECONDS + 2 * decision.shaping.delay_ms / 1000
                expires = min(expires, monotonic() + grace)
            self._connections[key] = _Connection(transition.session, expires)
        if planned_loss is not None:
            raise planned_loss
        return None if reply is None else TcpServiceEthernetReply(decision, "tcp-service", reply)
