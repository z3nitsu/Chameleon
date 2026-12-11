# SPDX-License-Identifier: GPL-3.0-or-later
"""Stateful TCP forwarding between enrolled ports of one offline environment."""

from _thread import LockType
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from math import inf
from threading import Lock
from time import monotonic

from .network_attribution import NetworkAttachment
from .network_environment import MAX_MACHINES
from .network_ethernet import EthernetPort
from .network_ethernet_shaping import EthernetShapingTimeout, SimulatedPacketLoss
from .network_frames import decode_tcp_frame, route_tcp_frame
from .network_peer_port import PeerEthernetDelivery
from .network_policy import NetworkIngress, NetworkPolicy
from .network_tcp_flow import TcpPeerFlow, advance_tcp_flow, start_tcp_flow
from .worlds import MAX_TIMEOUT_SECONDS


_MAX_FLOWS = 256
_HANDSHAKE_SECONDS = 15
_ACTIVE_SECONDS = 120
_CLOSE_GRACE_SECONDS = 10
_Endpoint = tuple[str, int]
_FlowKey = tuple[_Endpoint, _Endpoint]


@dataclass(slots=True)
class _FlowGate:
    lock: LockType = field(default_factory=Lock)
    users: int = 0


@dataclass(frozen=True, slots=True)
class _Flow:
    origin: _Endpoint
    initiation: NetworkIngress
    state: TcpPeerFlow
    expires: float


class TcpPeerRouter:
    """Route only authorized TCP setup and the matching live flow in both directions."""

    def __init__(
        self, policy: NetworkPolicy, ports: tuple[EthernetPort, ...], *,
        max_flows: int = _MAX_FLOWS, apply_shaping: bool = False,
    ) -> None:
        if (
            type(policy) is not NetworkPolicy or type(ports) is not tuple or not 1 <= len(ports) <= MAX_MACHINES
            or any(type(port) is not EthernetPort for port in ports)
            or len({port.attachment for port in ports}) != len(ports)
            or any(port.instance_id != ports[0].instance_id
                   or not policy.has_attachment(port.instance_id, port.attachment) for port in ports)
            or type(max_flows) is not int or not 1 <= max_flows <= _MAX_FLOWS
            or type(apply_shaping) is not bool
        ):
            raise ValueError("TCP peer routing requires enrolled ports in one environment and a bounded flow table")
        self._policy = policy
        self._ports: dict[NetworkAttachment, EthernetPort] = {port.attachment: port for port in ports}
        self._max_flows = max_flows
        self._apply_shaping = apply_shaping
        self._guard = Lock()
        self._gates: dict[_FlowKey, _FlowGate] = {}
        self._flows: dict[_FlowKey, _Flow] = {}

    @contextmanager
    def _gate(self, key: _FlowKey, deadline: float) -> Iterator[bool]:
        with self._guard:
            gate = self._gates.get(key)
            if gate is None and len(self._gates) < MAX_MACHINES:
                gate = self._gates[key] = _FlowGate()
            if gate is not None:
                gate.users += 1
        if gate is None:
            yield False
            return
        try:
            remaining = deadline - monotonic()
            if remaining <= 0 or not gate.lock.acquire(timeout=remaining):
                raise TimeoutError("TCP peer flow deadline expired while waiting for its data path")
            try:
                yield True
            finally:
                gate.lock.release()
        finally:
            with self._guard:
                gate.users -= 1
                if gate.users == 0:
                    del self._gates[key]

    def _session(self, key: _FlowKey, now: float) -> _Flow | None:
        with self._guard:
            active = self._flows.get(key)
            if active is not None and now >= active.expires:
                del self._flows[key]
                return None
            return active

    def _reserve(self, key: _FlowKey, session: _Flow, now: float) -> bool:
        with self._guard:
            for expired in tuple(item for item, flow in self._flows.items() if flow.expires <= now and item not in self._gates):
                del self._flows[expired]
            if len(self._flows) >= self._max_flows:
                return False
            self._flows[key] = session
            return True

    def forward(
        self, ingress: EthernetPort, frame: bytes, *, deadline: float, write: Callable[[EthernetPort, bytes, float], None],
    ) -> PeerEthernetDelivery | None:
        """Commit a forwarded segment after write; shaping is owned by the opted-in writer."""
        if type(ingress) is not EthernetPort or self._ports.get(ingress.attachment) != ingress:
            return None
        segment = decode_tcp_frame(frame)
        if segment is None or (segment.source_mac, segment.destination_mac) != (ingress.guest_mac, ingress.frontend_mac):
            return None
        if type(deadline) not in (int, float) or not -inf < deadline <= monotonic() + MAX_TIMEOUT_SECONDS:
            raise ValueError("TCP peer forwarding requires a bounded monotonic deadline")
        source = segment.source_address, segment.source_port
        destination = segment.destination_address, segment.destination_port
        packet = ingress.ingress(source[0], destination[0], protocol="tcp", destination_port=destination[1])
        if not self._policy.has_ingress_source(packet):
            return None
        key = (source, destination) if source < destination else (destination, source)
        with self._gate(key, deadline) as held:
            if not held:
                return None
            now = monotonic()
            active = self._session(key, now)
            if active is None:
                next_state = start_tcp_flow(segment)
                if next_state is None:
                    return None
                decision = self._policy.decide(packet)
                origin, initiation = source, packet
            else:
                reverse = source != active.origin
                change = advance_tcp_flow(active.state, segment, reverse=reverse)
                if change is None:
                    return None
                next_state = change.flow
                origin, initiation = active.origin, active.initiation
                decision = self._policy.decide_tcp_peer_reply(packet, initiation) if reverse else self._policy.decide(packet)
            if (
                decision is None or decision.destination is None
                or (not self._apply_shaping and (decision.shaping.delay_ms or decision.shaping.packet_loss_percent))
                or (egress := self._ports.get(decision.destination)) is None
            ):
                return None
            routed = route_tcp_frame(frame, router_mac=egress.frontend_mac, guest_mac=egress.guest_mac)
            if routed is None:
                return None
            if active is None:
                assert next_state is not None
                if not self._reserve(key, _Flow(origin, initiation, next_state, now + _HANDSHAKE_SECONDS), now):
                    return None
            write_deadline = deadline if active is None else min(deadline, active.expires)
            if monotonic() >= write_deadline:
                with self._guard:
                    self._flows.pop(key, None)
                return None
            try:
                write(egress, routed, write_deadline)
            except BaseException as error:
                if (
                    self._apply_shaping and isinstance(error, EthernetShapingTimeout) and write_deadline < deadline
                    and monotonic() < deadline
                ):
                    # Only this flow expired, before shaping called the transport writer.
                    with self._guard:
                        self._flows.pop(key, None)
                    return None
                planned_loss = (
                    self._apply_shaping and decision.shaping.packet_loss_percent > 0
                    and isinstance(error, SimulatedPacketLoss)
                )
                # A lost segment cannot teach the receiving peer anything about the flow.
                if active is None or not planned_loss:
                    with self._guard:
                        self._flows.pop(key, None)
                raise
            with self._guard:
                if next_state is None:
                    self._flows.pop(key, None)
                elif active is None or not active.state.closed:
                    # Only the initial close transition sets a deadline for its retries.
                    lifetime = _CLOSE_GRACE_SECONDS if next_state.closed else (
                        _ACTIVE_SECONDS if next_state.established else _HANDSHAKE_SECONDS
                    )
                    self._flows[key] = _Flow(origin, initiation, next_state, monotonic() + lifetime)
            return PeerEthernetDelivery(decision, egress, "tcp", routed)
