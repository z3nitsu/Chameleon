# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the Ethernet broker's normalized observations against sealed raw rows."""

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO

from .config import ConfigurationError, decode_json_object
from .ethernet_broker_format import (
    CLOCK_DOMAIN, ETHERNET_BROKER_COLLECTOR, EXCHANGE_ID_PREFIX, FRAMES_PREFIX, INVENTORY_ID, ROW_HEADER, ROW_MAGIC,
)
from .events import ClockBasis, EthernetBrokerExchange, Event, EventType
from .evidence import EvidenceBundle
from .evidence_manifest import MAX_EVENT_BYTES, ArtifactRecord, EvidenceError, canonical_json
from .network_dns_port import respond_to_dns_frame
from .network_ethernet import EthernetPort
from .network_frames import (
    ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, ArpRequest, TcpFrame,
    UdpFrame, decode_network_frame, decode_tcp_frame, encode_arp_reply, encode_tcp_reply, route_tcp_frame, route_udp_frame,
)
from .network_peer_port import peer_neighbor_decision
from .network_policy import HttpService, NetworkDecision, NetworkPolicy
from .network_service_dispatch import classify_tcp_service_request, tcp_service_request_limit
from .network_tcp_service import _service_decision, respond_to_tcp_service_neighbor
from .network_tcp_service_state import (
    MAX_TCP_SERVICE_REPLY_BYTES, TcpServiceReply, TcpServiceSession, advance_service_tcp, start_service_tcp,
)


_COLLECTOR_ID = ETHERNET_BROKER_COLLECTOR.id


@dataclass(frozen=True, slots=True)
class _PortRow:
    sequence: int
    completed_ns: int
    network: str


def _frame_artifacts(bundle: EvidenceBundle) -> dict[str, ArtifactRecord]:
    records = {}
    for artifact in bundle.manifest.artifacts:
        name = artifact.artifact_id
        if artifact.collector_id == _COLLECTOR_ID:
            if name == INVENTORY_ID:
                continue
            if not name.startswith(FRAMES_PREFIX):
                raise EvidenceError("Unexpected Ethernet broker artifact")
            records[name] = artifact
        elif name == INVENTORY_ID or name.startswith(FRAMES_PREFIX):
            raise EvidenceError("Ethernet broker artifact has a different collector")
    expected = {f"{FRAMES_PREFIX}{number}" for number in range(1, len(records) + 1)}
    if records.keys() != expected:
        raise EvidenceError("Ethernet broker frame artifact numbering is not contiguous")
    return records


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    raw = stream.read(size)
    if len(raw) != size:
        raise EvidenceError("Truncated Ethernet broker row")
    return raw


def _read_row(stream: BinaryIO, event: Event, *, offset: int, port_sequence: int) -> tuple[bytes, bytes, bytes]:
    ref = event.raw_ref
    if ref.offset != offset or not ROW_HEADER.size < ref.length <= MAX_EVENT_BYTES:
        raise EvidenceError("Ethernet broker locator does not identify the next complete row")
    header = _read_exact(stream, ROW_HEADER.size)
    magic, metadata_size, ingress_size, egress_size = ROW_HEADER.unpack(header)
    if (
        magic != ROW_MAGIC or not metadata_size
        or not ETHERNET_HEADER_BYTES <= ingress_size <= MAX_ETHERNET_FRAME_BYTES
        or (egress_size != 0 and not ETHERNET_HEADER_BYTES <= egress_size <= MAX_ETHERNET_FRAME_BYTES)
        or ROW_HEADER.size + metadata_size + ingress_size + egress_size != ref.length
    ):
        raise EvidenceError("Invalid Ethernet broker row framing")
    assert isinstance(event.payload, EthernetBrokerExchange)
    if (egress_size != 0) != (event.payload.disposition != "no-output"):
        raise EvidenceError("Ethernet broker frame extents contradict the event disposition")
    raw_metadata = _read_exact(stream, metadata_size)
    try:
        decode_json_object(raw_metadata)
    except ConfigurationError as exc:
        raise EvidenceError("Invalid Ethernet broker row metadata JSON") from exc
    metadata = canonical_json({
        "completed_ns": event.observed_at.timestamp, "payload": event.to_dict()["payload"],
        "port_sequence": port_sequence,
    })
    if raw_metadata != metadata:
        raise EvidenceError("Ethernet broker row metadata does not match its sealed event and port sequence")
    frames = _read_exact(stream, ingress_size + egress_size)
    return header + raw_metadata + frames, frames[:ingress_size], frames[ingress_size:]


def _verify_peer_delivery(
    ingress: EthernetPort, egress: EthernetPort, kind: str, ingress_frame: bytes, egress_frame: bytes, policy: NetworkPolicy,
) -> None:
    """Check static peer eligibility and the exact Ethernet/IP rewrite, with no TCP flow replay."""
    if (
        type(ingress) is not EthernetPort or type(egress) is not EthernetPort or type(policy) is not NetworkPolicy
        or ingress.instance_id != egress.instance_id or ingress.attachment == egress.attachment
        or not policy.has_attachment(ingress.instance_id, ingress.attachment)
        or not policy.has_attachment(egress.instance_id, egress.attachment)
    ):
        raise EvidenceError("Ethernet broker peer write requires distinct enrolled ports in one environment")
    if kind == "udp":
        segment = decode_network_frame(ingress_frame)
        if not isinstance(segment, UdpFrame):
            raise EvidenceError("Ethernet broker UDP ingress frame is invalid")
        route = route_udp_frame
    elif kind == "tcp":
        segment = decode_tcp_frame(ingress_frame)
        if segment is None:
            raise EvidenceError("Ethernet broker TCP ingress frame is invalid")
        route = route_tcp_frame
    else:
        raise EvidenceError("Ethernet broker peer write requires UDP or TCP")
    if (segment.source_mac, segment.destination_mac) != (ingress.guest_mac, ingress.frontend_mac):
        raise EvidenceError("Ethernet broker peer ingress MACs differ from the enrolled port")

    packet = ingress.ingress(
        segment.source_address, segment.destination_address, protocol=kind, destination_port=segment.destination_port,
    )
    decision = policy.decide(packet)
    if (decision is None or decision.destination != egress.attachment) and isinstance(segment, TcpFrame):
        if segment.flags & (TCP_ACK | TCP_RST):
            initiation = egress.ingress(
                segment.destination_address, segment.source_address, protocol="tcp", destination_port=segment.source_port,
            )
            decision = policy.decide_tcp_peer_reply(packet, initiation)
    if decision is None or decision.destination != egress.attachment:
        raise EvidenceError("Ethernet broker peer write lacks an enrolled directed grant for its original frame")
    expected = route(ingress_frame, router_mac=egress.frontend_mac, guest_mac=egress.guest_mac)
    if type(egress_frame) is not bytes or expected is None or expected != egress_frame:
        raise EvidenceError("Ethernet broker peer egress differs from the exact routed frame")


def _verify_arp_reply(ingress: EthernetPort, frame: bytes, reply: bytes, policy: NetworkPolicy) -> None:
    request = decode_network_frame(frame)
    if not isinstance(request, ArpRequest) or reply != encode_arp_reply(request, frontend_mac=ingress.frontend_mac):
        raise EvidenceError("Ethernet broker ARP egress differs from the exact proxy reply")
    # The inventory records the policy, while TCP peer and service runtime opt-ins are adapter details.
    if (
        peer_neighbor_decision(policy, ingress, request, tcp_peers=True) is None
        and respond_to_dns_frame(policy, ingress, frame, apply_shaping=True) is None
        and respond_to_tcp_service_neighbor(policy, ingress, request, apply_shaping=True) is None
    ):
        raise EvidenceError("Ethernet broker ARP reply lacks an enrolled peer or service target")


class _HttpReplay:
    """Replay proxy and scheduled HTTP responses in port order, bounded by the capture size."""

    def __init__(self) -> None:
        self._flows: dict[tuple[EthernetPort, str, int, str, int], tuple[TcpServiceSession, NetworkDecision]] = {}
        self._next_http: dict[EthernetPort, int] = {}

    def silent(self, port: EthernetPort, frame: bytes) -> None:
        # A partial ACK can advance the retransmission offset without generating a reply.
        if self._flows:
            request = decode_tcp_frame(frame)
            if request and (request.source_mac, request.destination_mac) == (port.guest_mac, port.frontend_mac):
                self.advance(port, request, None)

    def advance(
        self, port: EthernetPort, request: TcpFrame, response: TcpFrame | None, decision: NetworkDecision | None = None,
    ) -> None:
        key = (port, request.source_address, request.source_port, request.destination_address, request.destination_port)
        ordinal = self._next_http.get(port, 1)
        session = None
        if response is not None and response.flags == (TCP_SYN | TCP_ACK):
            # The runtime may have expired an earlier connection using the same tuple.
            transition = start_service_tcp(request, server_isn=response.sequence)
        else:
            active = self._flows.get(key)
            if active is None:
                if response is None:
                    return
                raise EvidenceError("Ethernet broker HTTP or proxy response lacks its handshake")
            session, enrolled = active
            decision = enrolled
            transition = advance_service_tcp(
                session, request, classify_request=lambda wire: classify_tcp_service_request(enrolled, wire, http_ordinal=ordinal),
                request_limit=tcp_service_request_limit(enrolled),
            )

        if response is None:
            if transition is None or transition.reply is not None:
                # No observed write or selected loss establishes a new response.
                return
        elif transition is None or transition.reply != TcpServiceReply(
            response.sequence, response.acknowledgment, response.flags, response.payload,
        ):
            raise EvidenceError("Ethernet broker HTTP or proxy response differs from its retained exchange")

        if transition.starts_response(session):
            self._next_http[port] = ordinal + 1
        if transition.session is None:
            self._flows.pop(key, None)
        else:
            assert decision is not None
            self._flows[key] = transition.session, decision


def _verify_tcp_service_reply(
    ingress: EthernetPort, frame: bytes, reply: bytes, policy: NetworkPolicy, http_replay: _HttpReplay,
) -> None:
    request, response = decode_tcp_frame(frame), decode_tcp_frame(reply)
    if request is None or response is None:
        raise EvidenceError("Ethernet broker TCP service requires valid TCP ingress and egress")
    if (request.source_mac, request.destination_mac) != (ingress.guest_mac, ingress.frontend_mac):
        raise EvidenceError("Ethernet broker TCP service ingress MACs differ from the enrolled port")
    decision = _service_decision(policy, ingress, request.source_address, request.destination_address,
                                 request.destination_port, apply_shaping=True)
    if decision is None:
        raise EvidenceError("Ethernet broker TCP service write lacks an enrolled source and frontend")
    service = decision.service
    if isinstance(service, HttpService) and (service.proxy or service.outage):
        http_replay.advance(ingress, request, response, decision)
    elif response.flags == (TCP_SYN | TCP_ACK):
        started = start_service_tcp(request, server_isn=response.sequence)
        if (
            started is None or started.reply is None or response.acknowledgment != started.reply.acknowledgment
            or response.payload
        ):
            raise EvidenceError("Ethernet broker TCP service SYN acknowledgment differs from its request")
    elif (
        not request.flags & TCP_ACK or request.flags & ~(TCP_ACK | TCP_PSH | TCP_FIN)
        or response.flags not in (TCP_ACK, TCP_RST | TCP_ACK, TCP_FIN | TCP_ACK, TCP_FIN | TCP_ACK | TCP_PSH)
        or bool(response.flags & TCP_PSH) != bool(response.payload) or len(response.payload) > MAX_TCP_SERVICE_REPLY_BYTES
    ):
        raise EvidenceError("Ethernet broker TCP service reply differs from its supported wire shape")

    # Later responses may acknowledge or retransmit earlier segments of the same connection.
    expected = encode_tcp_reply(
        request, frontend_mac=ingress.frontend_mac, sequence=response.sequence, acknowledgment=response.acknowledgment,
        flags=response.flags, payload=response.payload,
    )
    if reply != expected:
        raise EvidenceError("Ethernet broker TCP service egress differs from the original frontend return tuple or encoding")


def _verify_broker_write(
    ingress: EthernetPort, egress: EthernetPort, kind: str | None, ingress_frame: bytes, egress_frame: bytes,
    policy: NetworkPolicy, http_replay: _HttpReplay,
) -> None:
    if kind in ("udp", "tcp"):
        _verify_peer_delivery(ingress, egress, kind, ingress_frame, egress_frame, policy)
        return
    if kind not in ("arp", "dns", "tcp-service") or egress != ingress:
        raise EvidenceError("Ethernet broker frontend reply has an invalid kind or a different return port")
    if kind == "arp":
        _verify_arp_reply(ingress, ingress_frame, egress_frame, policy)
    elif kind == "dns":
        reply = respond_to_dns_frame(policy, ingress, ingress_frame, apply_shaping=True)
        if reply is None or reply.kind != "dns" or reply.frame != egress_frame:
            raise EvidenceError("Ethernet broker DNS egress differs from the exact enrolled response")
    else:
        _verify_tcp_service_reply(ingress, ingress_frame, egress_frame, policy, http_replay)


def _verify_broker_loss(
    ingress: EthernetPort, egress: EthernetPort, ingress_frame: bytes, selected_egress: bytes, policy: NetworkPolicy,
    http_replay: _HttpReplay,
) -> None:
    """Verify the intended delivery that the shaper withheld before writing."""
    incoming = decode_network_frame(ingress_frame)
    if isinstance(incoming, ArpRequest):
        kind = "arp"
    elif isinstance(incoming, UdpFrame):
        kind = "dns" if egress == ingress else "udp"
    elif decode_tcp_frame(ingress_frame) is not None:
        kind = "tcp-service" if egress == ingress else "tcp"
    else:
        raise EvidenceError("Ethernet broker simulated loss lacks a supported original frame")
    _verify_broker_write(ingress, egress, kind, ingress_frame, selected_egress, policy, http_replay)


def _row_port(
    ports: dict[tuple[str, str], EthernetPort], instance: str, machine: str | None, network: str | None,
) -> EthernetPort:
    port = ports.get((instance, machine)) if machine is not None else None
    if type(port) is not EthernetPort or (port.instance_id, port.attachment.machine_id, port.attachment.network_id) != (
        instance, machine, network,
    ):
        raise EvidenceError("Ethernet broker row differs from the retained port inventory")
    return port


def verify_ethernet_broker_events(
    bundle: EvidenceBundle, events: tuple[Event, ...], *,
    enrolled_ports: dict[tuple[str, str], EthernetPort] | None = None, policy: NetworkPolicy | None = None,
) -> None:
    """Check raw row provenance and enrolled egress for writes and simulated losses.

    Proxy and scheduled HTTP responses require the corresponding TCP transitions. Neither check
    establishes collection completeness or delivery beyond the broker's recorded write.
    """
    if (enrolled_ports is not None or policy is not None) and (
        type(enrolled_ports) is not dict or type(policy) is not NetworkPolicy
    ):
        raise EvidenceError("Ethernet broker write verification requires both an enrolled inventory and policy")
    version = dict(bundle.manifest.run.collectors).get(_COLLECTOR_ID)
    artifacts = _frame_artifacts(bundle)
    if version is not None and version != ETHERNET_BROKER_COLLECTOR.version:
        raise EvidenceError("Unsupported Ethernet broker collector version")

    rows: dict[str, list[tuple[Event, int]]] = {}
    ports: dict[tuple[str, str], _PortRow] = {}
    ordinal = 0
    for event in events:
        if event.collector.id != _COLLECTOR_ID and event.event_type is not EventType.ETHERNET_EXCHANGE:
            continue
        ordinal += 1
        observed = event.observed_at
        payload = event.payload
        if (
            version is None or event.collector != ETHERNET_BROKER_COLLECTOR
            or event.event_type is not EventType.ETHERNET_EXCHANGE or not isinstance(payload, EthernetBrokerExchange)
            or event.experiment_id != bundle.manifest.run.experiment_id
            or event.source_sequence != ordinal or event.event_id != f"{EXCHANGE_ID_PREFIX}{ordinal}"
            or observed.basis is not ClockBasis.MONOTONIC or observed.clock_domain != CLOCK_DOMAIN
            or type(observed.timestamp) is not int
        ):
            raise EvidenceError("Ethernet broker event identity or completion clock does not match its source")
        key = (payload.environment_id, payload.ingress_machine)
        previous = ports.get(key)
        if previous is not None and (
            observed.timestamp < previous.completed_ns or payload.ingress_network != previous.network
        ):
            raise EvidenceError("Ethernet broker port changed identity or moved backward in time")
        sequence = previous.sequence + 1 if previous is not None else 1
        ports[key] = _PortRow(sequence, observed.timestamp, payload.ingress_network)
        name = event.raw_ref.artifact_id
        if name in rows and name != next(reversed(rows)):
            raise EvidenceError("Ethernet broker frame artifacts interleave the recorded exchanges")
        rows.setdefault(name, []).append((event, sequence))
    if rows.keys() != artifacts.keys():
        raise EvidenceError("Ethernet broker events do not account for exactly the retained frame artifacts")

    http_replay = _HttpReplay()
    for name, recorded in rows.items():
        offset = 0
        digest = sha256()
        with bundle.open_artifact(name) as stream:
            for event, port_sequence in recorded:
                raw, ingress_frame, egress_frame = _read_row(stream, event, offset=offset, port_sequence=port_sequence)
                digest.update(raw)
                offset += len(raw)
                payload = event.payload
                assert isinstance(payload, EthernetBrokerExchange)
                if enrolled_ports is not None and policy is not None:
                    ingress = _row_port(enrolled_ports, payload.environment_id, payload.ingress_machine, payload.ingress_network)
                    if payload.disposition == "no-output":
                        http_replay.silent(ingress, ingress_frame)
                        continue
                    egress = _row_port(enrolled_ports, payload.environment_id, payload.egress_machine, payload.egress_network)
                    if payload.disposition == "simulated-loss":
                        _verify_broker_loss(ingress, egress, ingress_frame, egress_frame, policy, http_replay)
                    else:
                        _verify_broker_write(ingress, egress, payload.delivery_kind, ingress_frame, egress_frame, policy, http_replay)
                        profile = policy.impairment_at_attachment(ingress.instance_id, ingress.attachment)
                        if profile is None or (profile.rate_bps is not None and (
                            payload.wait_ns is None or payload.wait_ns < profile.minimum_wait_ns(len(egress_frame))
                        )):
                            raise EvidenceError("Ethernet write contradicts the enrolled link rate")
            if stream.read(1) or offset != artifacts[name].size_bytes:
                raise EvidenceError("Ethernet broker frame artifact contains unreferenced bytes")
        if digest.hexdigest() != artifacts[name].sha256:
            raise EvidenceError("Ethernet broker frame bytes changed during row verification")
