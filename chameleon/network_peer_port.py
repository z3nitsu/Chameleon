# SPDX-License-Identifier: GPL-3.0-or-later
"""Route reviewed peer datagrams between enrolled ports of one environment."""

from dataclasses import dataclass
from typing import Literal

from .network_attribution import NetworkEnvironmentBindings
from .network_ethernet import EthernetPort
from .network_frames import ArpRequest, decode_network_frame, encode_arp_reply, route_udp_frame
from .network_policy import NetworkDecision, NetworkPolicy


@dataclass(frozen=True, slots=True)
class PeerEthernetDelivery:
    """Frame and attribution for one eligible private egress port."""

    decision: NetworkDecision
    egress: EthernetPort
    kind: Literal["arp", "udp", "tcp"]
    frame: bytes


def peer_neighbor_decision(
    policy: NetworkPolicy, port: EthernetPort, request: ArpRequest, *, tcp_peers: bool,
) -> NetworkDecision | None:
    """Select an enrolled proxy neighbor before the transport port is known."""
    if request.source_mac != port.guest_mac or not port.accepts_arp_target(request):
        return None
    packet = port.ingress(request.source_address, request.target_address, protocol="udp", destination_port=0)
    decision = policy.decide_udp_peer_neighbor(packet)
    if decision is None and tcp_peers:
        packet = port.ingress(request.source_address, request.target_address, protocol="tcp", destination_port=0)
        decision = policy.decide_tcp_peer_neighbor(packet)
    return decision


class EthernetPeerRouter:
    """A default-deny UDP router over the immutable port inventory of one environment."""

    def __init__(
        self, environment: NetworkEnvironmentBindings, ports: tuple[EthernetPort, ...], *,
        tcp_peers: bool = False, apply_shaping: bool = False,
    ) -> None:
        if (
            type(environment) is not NetworkEnvironmentBindings or type(ports) is not tuple
            or not ports or len(ports) != len(environment.attachments)
            or any(type(port) is not EthernetPort or port.instance_id != environment.instance_id for port in ports)
            or {port.attachment for port in ports} != set(environment.attachments)
            or type(apply_shaping) is not bool
        ):
            raise ValueError("Peer routing requires the full Ethernet inventory of one environment")
        self._policy = NetworkPolicy((environment,))
        self._ports = {port.attachment: port for port in ports}
        self._tcp_peers = tcp_peers
        self._apply_shaping = apply_shaping

    def route(self, ingress: EthernetPort, frame: bytes) -> PeerEthernetDelivery | None:
        """Observe one frame on its trusted port and select at most one egress."""
        if type(ingress) is not EthernetPort or self._ports.get(ingress.attachment) != ingress:
            return None
        observed = decode_network_frame(frame)
        if observed is None:
            return None
        if isinstance(observed, ArpRequest):
            decision = peer_neighbor_decision(self._policy, ingress, observed, tcp_peers=self._tcp_peers)
        else:
            if (observed.source_mac, observed.destination_mac) != (ingress.guest_mac, ingress.frontend_mac):
                return None
            packet = ingress.ingress(
                observed.source_address, observed.destination_address, protocol="udp",
                destination_port=observed.destination_port,
            )
            decision = self._policy.decide(packet)
        if (
            decision is None or decision.destination is None
            or ((decision.shaping.delay_ms or decision.shaping.packet_loss_percent) and not self._apply_shaping)
        ):
            return None
        if isinstance(observed, ArpRequest):
            reply = encode_arp_reply(observed, frontend_mac=ingress.frontend_mac)
            return PeerEthernetDelivery(decision, ingress, "arp", reply)
        egress = self._ports[decision.destination]
        routed = route_udp_frame(frame, router_mac=egress.frontend_mac, guest_mac=egress.guest_mac)
        if routed is None:
            return None
        return PeerEthernetDelivery(decision, egress, "udp", routed)
