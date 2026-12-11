# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify a DNS frontend on one pre-enrolled Ethernet port."""

from __future__ import annotations

from _thread import LockType
from dataclasses import dataclass, field
from threading import Lock
from typing import Literal

from .ethernet_stream import EthernetFrameStream, EthernetFrameStreamError
from .network_ethernet import EthernetPort as DnsEthernetPort
from .network_frames import ArpRequest, decode_network_frame, encode_arp_reply, encode_udp_reply
from .network_policy import DnsService, NetworkDecision, NetworkPolicy
from .network_service_wire import dns_reply
from .simulation import DNS_PORT


@dataclass(frozen=True, slots=True)
class DnsEthernetReply:
    decision: NetworkDecision
    kind: Literal["arp", "dns"]
    frame: bytes


def respond_to_dns_frame(
    policy: NetworkPolicy, port: DnsEthernetPort, frame: bytes, *, apply_shaping: bool = False,
) -> DnsEthernetReply | None:
    """Answer approved neighbor discovery and fixture DNS on the unshaped port."""
    observed = decode_network_frame(frame)
    if observed is None or observed.source_mac != port.guest_mac:
        return None
    if isinstance(observed, ArpRequest):
        if not port.accepts_arp_target(observed):
            return None
        destination = observed.target_address
    else:
        if observed.destination_mac != port.frontend_mac or observed.destination_port != DNS_PORT:
            return None
        destination = observed.destination_address
    attachment = port.attachment
    ingress = port.ingress(observed.source_address, destination, protocol="udp", destination_port=DNS_PORT)
    decision = policy.decide(ingress)
    if decision is None or not isinstance(decision.service, DnsService):
        return None
    if (decision.source.machine_id, decision.source.network_id) != (attachment.machine_id, attachment.network_id):
        return None
    if (decision.shaping.delay_ms or decision.shaping.packet_loss_percent) and apply_shaping is not True:
        return None
    if isinstance(observed, ArpRequest):
        return DnsEthernetReply(decision, "arp", encode_arp_reply(observed, frontend_mac=port.frontend_mac))
    payload = dns_reply(
        observed.payload, response=decision.service.response, answer_address=decision.service.answer_address,
    )
    if payload is None:
        return None
    return DnsEthernetReply(decision, "dns", encode_udp_reply(observed, payload, frontend_mac=port.frontend_mac))


@dataclass(frozen=True, slots=True)
class DnsEthernetSession:
    """Serve DNS qualification frames on one private, already identified stream."""

    policy: NetworkPolicy
    port: DnsEthernetPort
    stream: EthernetFrameStream
    _serving: LockType = field(default_factory=Lock, init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.policy) is not NetworkPolicy or type(self.port) is not DnsEthernetPort
            or type(self.stream) is not EthernetFrameStream
        ):
            raise ValueError("DNS Ethernet qualification requires a policy, enrolled port, and private frame stream")

    def serve_frame(self, *, deadline: float) -> DnsEthernetReply | None:
        """Inspect one frame and return any response over the same stream."""
        if not self._serving.acquire(blocking=False):
            raise EthernetFrameStreamError("The DNS Ethernet session already has an active exchange")
        try:
            request = self.stream.read_frame(deadline=deadline)
            if request is None:
                return None
            reply = respond_to_dns_frame(self.policy, self.port, request)
            if reply is not None:
                self.stream.write_frame(reply.frame, deadline=deadline)
            return reply
        finally:
            self._serving.release()
