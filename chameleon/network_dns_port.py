# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify a DNS frontend on one pre-enrolled Ethernet port."""

from __future__ import annotations

from _thread import LockType
from dataclasses import dataclass, field
from threading import Lock
from typing import Literal

from .network_attribution import NetworkAttachment, _LOGICAL_ID, _identifier
from .network_frames import ArpRequest, decode_network_frame, encode_arp_reply, encode_udp_reply, valid_unicast_mac
from .network_policy import DnsService, NetworkDecision, NetworkIngress, NetworkPolicy
from .network_service_wire import dns_reply
from .qemu_stream_network import QemuFrameStream, QemuFrameStreamError
from .simulation import DNS_PORT


_BROADCAST_MAC = b"\xff" * 6
_EMPTY_MAC = b"\x00" * 6


@dataclass(frozen=True, slots=True)
class DnsEthernetPort:
    """The trusted adapter attachment and its approved Ethernet endpoints."""

    instance_id: str
    attachment: NetworkAttachment
    guest_mac: bytes
    frontend_mac: bytes

    def __post_init__(self) -> None:
        _identifier(self.instance_id, "environment instance ID", _LOGICAL_ID)
        if type(self.attachment) is not NetworkAttachment:
            raise ValueError("DNS Ethernet qualification requires an enrolled attachment")
        if (
            not valid_unicast_mac(self.guest_mac) or not valid_unicast_mac(self.frontend_mac)
            or self.guest_mac == self.frontend_mac
        ):
            raise ValueError("DNS Ethernet qualification requires distinct unicast MAC addresses")


@dataclass(frozen=True, slots=True)
class DnsEthernetReply:
    decision: NetworkDecision
    kind: Literal["arp", "dns"]
    frame: bytes


def respond_to_dns_frame(policy: NetworkPolicy, port: DnsEthernetPort, frame: bytes) -> DnsEthernetReply | None:
    """Answer approved neighbor discovery and fixture DNS on the unshaped port."""
    observed = decode_network_frame(frame)
    if observed is None or observed.source_mac != port.guest_mac:
        return None
    if isinstance(observed, ArpRequest):
        if (
            observed.destination_mac not in (_BROADCAST_MAC, port.frontend_mac)
            or observed.target_mac not in (_EMPTY_MAC, port.frontend_mac)
        ):
            return None
        destination = observed.target_address
    else:
        if observed.destination_mac != port.frontend_mac or observed.destination_port != DNS_PORT:
            return None
        destination = observed.destination_address
    attachment = port.attachment
    ingress = NetworkIngress(
        port.instance_id, attachment.adapter_id, attachment.segment_id, attachment.port_id, attachment.generation,
        observed.source_address, destination, "udp", DNS_PORT,
    )
    decision = policy.decide(ingress)
    if decision is None or not isinstance(decision.service, DnsService):
        return None
    if (decision.source.machine_id, decision.source.network_id) != (attachment.machine_id, attachment.network_id):
        return None
    if decision.shaping.delay_ms or decision.shaping.packet_loss_percent:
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
    stream: QemuFrameStream
    _serving: LockType = field(default_factory=Lock, init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.policy) is not NetworkPolicy or type(self.port) is not DnsEthernetPort
            or type(self.stream) is not QemuFrameStream
        ):
            raise ValueError("DNS Ethernet qualification requires a policy, enrolled port, and private QEMU frame stream")

    def serve_frame(self, *, deadline: float) -> DnsEthernetReply | None:
        """Inspect one frame and return any response over the same stream."""
        if not self._serving.acquire(blocking=False):
            raise QemuFrameStreamError("The DNS Ethernet session already has an active exchange")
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
