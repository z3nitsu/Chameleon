# SPDX-License-Identifier: GPL-3.0-or-later
"""Project the fixed UDP qualification exchange from a complete broker capture."""

from .network_attribution import NetworkEnvironmentBindings
from .network_ethernet import MAX_FRAMES_PER_PORT, EthernetPort
from .network_frames import UdpFrame, decode_network_frame
from .ethernet_broker_runtime import EthernetDelivery, EthernetExchange
from .ethernet_broker_service import EthernetPortCapture, EthernetServiceResult
from .udp_peer_probe_trace import UdpPeerProbeTraceError, UdpProbeTraceRecord, encode_udp_peer_probe_trace


def _observed_udp(capture: EthernetPortCapture, peer: EthernetPort) -> tuple[UdpProbeTraceRecord, ...]:
    if (
        capture.eof is not True or type(capture.exchanges) is not tuple
        or len(capture.exchanges) > MAX_FRAMES_PER_PORT
    ):
        raise UdpPeerProbeTraceError("The UDP probe requires a complete bounded port capture")

    records = []
    for exchange in capture.exchanges:
        if type(exchange) is not EthernetExchange or exchange.ingress != capture.port:
            raise UdpPeerProbeTraceError("The UDP probe capture has a different ingress port")
        if not isinstance(decode_network_frame(exchange.ingress_frame), UdpFrame):
            continue
        delivery = exchange.delivery
        if exchange.impairment is not None or (delivery is not None and (
            type(delivery) is not EthernetDelivery or delivery.kind != "udp"
            or delivery.ingress != capture.port or delivery.egress != peer
        )):
            raise UdpPeerProbeTraceError("The probe observed a shaped or foreign UDP delivery")
        records.append(UdpProbeTraceRecord(
            capture.port, exchange.ingress_frame, None if delivery is None else delivery.egress,
            None if delivery is None else delivery.frame,
        ))
    return tuple(records)


def project_udp_peer_probe_trace(
    result: EthernetServiceResult, *, environment: NetworkEnvironmentBindings, sender: EthernetPort, receiver: EthernetPort,
) -> bytes:
    """Retain UDP frames in protocol order for the stopped-console verifier.

    The sender's single probe precedes the receiver's two responses in the
    fixed protocol. The receiver's own ingress order is preserved. The two
    workers can record completion out of order after socket writes, so their
    timestamps stay on the original capture. Keep that capture separately.
    """
    if (
        type(result) is not EthernetServiceResult or type(environment) is not NetworkEnvironmentBindings
        or type(sender) is not EthernetPort or type(receiver) is not EthernetPort or sender == receiver
        or (sender.instance_id, receiver.instance_id) != (environment.instance_id,) * 2
        or set(environment.attachments) != {sender.attachment, receiver.attachment}
        or (result.instance_id, result.environment_sha256) != (environment.instance_id, environment.plan.sha256)
        or result.reason != "ports-closed" or result.cleanup_failed is not False or result.trigger_port is not None
        or type(result.captures) is not tuple or len(result.captures) != 2
        or any(type(capture) is not EthernetPortCapture for capture in result.captures)
        or {capture.port for capture in result.captures} != {sender, receiver}
    ):
        raise UdpPeerProbeTraceError("The UDP probe requires a complete broker capture for exactly its enrolled pair")

    captures = {capture.port: capture for capture in result.captures}
    sent = _observed_udp(captures[sender], receiver)
    received = _observed_udp(captures[receiver], sender)
    if len(sent) != 1 or len(received) != 2:
        raise UdpPeerProbeTraceError("The enrolled probe requires one sender datagram and two receiver datagrams")
    return encode_udp_peer_probe_trace(sent + received)
