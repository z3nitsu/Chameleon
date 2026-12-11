# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the complete guest and broker evidence for one enrolled UDP exchange."""

from dataclasses import asdict, dataclass
from hashlib import sha256
from typing import Literal

from .guest_route_enrollment import GuestRouteEnrollmentError, compile_scoped_guest_routes
from .network_attribution import NetworkEnvironmentBindings
from .network_ethernet import EthernetPort
from .network_frames import UdpFrame, decode_network_frame, route_udp_frame
from .network_peer_port import EthernetPeerRouter
from .udp_peer_probe_console import UdpPeerProbeConsoleError, UdpPeerProbeObservation, verify_udp_peer_probe_console
from .udp_peer_probe_enrollment import (
    CONTROL_PAYLOAD, CONTROL_PORT, DENIED_PAYLOAD, PROBE_PAYLOAD, RECEIVER_PORT, SENDER_PORT, UdpPeerProbeEnrollment,
    UdpPeerProbeEnrollmentError, compile_udp_peer_probe, enrolled_udp_payload,
)
from .udp_peer_probe_trace import UdpPeerProbeTraceError, UdpProbeTraceRecord, decode_udp_peer_probe_trace


_Outcome = Literal["probe-forwarded", "reply-denied", "control-forwarded"]


class UdpPeerProbeEvidenceError(ValueError):
    """The captured material could not establish the enrolled UDP exchange."""


@dataclass(frozen=True, slots=True)
class UdpBrokerExchangeEvidence:
    """Verified disposition and its original broker trace locator."""

    outcome: _Outcome
    offset: int
    length: int
    ingress_sha256: str
    egress_sha256: str | None


@dataclass(frozen=True, slots=True)
class UdpPeerBrokerTraceEvidence:
    """Replayed broker bytes and locators for the fixed UDP exchange."""

    broker_sha256: str
    exchanges: tuple[UdpBrokerExchangeEvidence, ...]
    traffic_tag_sha256: str | None
    records: tuple[UdpProbeTraceRecord, ...]


@dataclass(frozen=True, slots=True)
class UdpPeerProbeEvidence:
    """The guest claims and broker observations for one exact environment."""

    environment_sha256: str
    instance_id: str
    sender: UdpPeerProbeObservation
    receiver: UdpPeerProbeObservation
    broker_sha256: str
    exchanges: tuple[UdpBrokerExchangeEvidence, ...]
    traffic_tag_sha256: str | None = None

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        if self.traffic_tag_sha256 is None:
            del data["traffic_tag_sha256"]
        return data


@dataclass(frozen=True, slots=True)
class _Expectation:
    outcome: _Outcome
    ingress: EthernetPort
    peer: EthernetPort
    probe: UdpPeerProbeEnrollment
    source_port: int
    destination_port: int
    payload: bytes


def _verify_exchange(router: EthernetPeerRouter, record: UdpProbeTraceRecord, expected: _Expectation) -> None:
    frame = decode_network_frame(record.ingress_frame)
    if (
        record.ingress != expected.ingress or not isinstance(frame, UdpFrame)
        or (frame.source_mac, frame.destination_mac) != (expected.ingress.guest_mac, expected.ingress.frontend_mac)
        or (frame.source_address, frame.destination_address) != (expected.probe.local_address, expected.probe.peer_address)
        or (frame.source_port, frame.destination_port, frame.payload) != (
            expected.source_port, expected.destination_port, expected.payload,
        )
    ):
        raise UdpPeerProbeEvidenceError("The broker recorded a different ingress, endpoint, or UDP fixture datagram")
    replay = router.route(record.ingress, record.ingress_frame)
    if expected.outcome == "reply-denied":
        if (
            replay is not None or record.egress is not None or record.egress_frame is not None
            or route_udp_frame(
                record.ingress_frame, router_mac=expected.peer.frontend_mac, guest_mac=expected.peer.guest_mac,
            ) is None
        ):
            raise UdpPeerProbeEvidenceError("The denied reply must be a routable datagram refused by the enrolled policy")
    elif (
        replay is None or replay.kind != "udp" or replay.egress != expected.peer
        or (record.egress, record.egress_frame) != (replay.egress, replay.frame)
    ):
        raise UdpPeerProbeEvidenceError("The forwarded datagram differs from the enrolled policy egress")


def _broker_enrollment(
    environment: NetworkEnvironmentBindings, sender: EthernetPort, receiver: EthernetPort, tagged: bool,
) -> tuple[EthernetPeerRouter, UdpPeerProbeEnrollment, UdpPeerProbeEnrollment]:
    if type(tagged) is not bool:
        raise UdpPeerProbeEvidenceError("UDP evidence requires an explicit traffic tagging mode")
    try:
        router = EthernetPeerRouter(environment, (sender, receiver))
        sender_probe, receiver_probe = compile_udp_peer_probe(
            environment.plan, sender=sender.attachment.machine_id, receiver=receiver.attachment.machine_id,
            sender_mac=sender.guest_mac.hex(":"), receiver_mac=receiver.guest_mac.hex(":"),
            instance_id=environment.instance_id if tagged else None,
        )
    except (GuestRouteEnrollmentError, UdpPeerProbeEnrollmentError) as exc:
        raise UdpPeerProbeEvidenceError(str(exc)) from exc
    except ValueError as exc:
        raise UdpPeerProbeEvidenceError("The UDP probe requires its complete enrolled Ethernet inventory") from exc
    return router, sender_probe, receiver_probe


def _verify_broker(
    router: EthernetPeerRouter, sender: EthernetPort, receiver: EthernetPort,
    sender_probe: UdpPeerProbeEnrollment, receiver_probe: UdpPeerProbeEnrollment, broker_trace: bytes,
) -> UdpPeerBrokerTraceEvidence:
    try:
        records = decode_udp_peer_probe_trace(broker_trace)
    except UdpPeerProbeTraceError as exc:
        raise UdpPeerProbeEvidenceError(str(exc)) from exc
    expected = (
        _Expectation("probe-forwarded", sender, receiver, sender_probe, SENDER_PORT, RECEIVER_PORT,
                     enrolled_udp_payload(PROBE_PAYLOAD, sender_probe)),
        _Expectation("reply-denied", receiver, sender, receiver_probe, RECEIVER_PORT, SENDER_PORT,
                     enrolled_udp_payload(DENIED_PAYLOAD, receiver_probe)),
        _Expectation("control-forwarded", receiver, sender, receiver_probe, RECEIVER_PORT, CONTROL_PORT,
                     enrolled_udp_payload(CONTROL_PAYLOAD, receiver_probe)),
    )
    exchanges = []
    offset = 0
    for record, case, line in zip(records, expected, broker_trace.splitlines(keepends=True), strict=True):
        _verify_exchange(router, record, case)
        exchanges.append(UdpBrokerExchangeEvidence(
            case.outcome, offset, len(line), sha256(record.ingress_frame).hexdigest(),
            sha256(record.egress_frame).hexdigest() if record.egress_frame is not None else None,
        ))
        offset += len(line)
    return UdpPeerBrokerTraceEvidence(sha256(broker_trace).hexdigest(), tuple(exchanges), sender_probe.traffic_tag_sha256, records)


def verify_udp_peer_broker_trace(
    environment: NetworkEnvironmentBindings, *, sender: EthernetPort, receiver: EthernetPort,
    broker_trace: bytes, tagged: bool = False,
) -> UdpPeerBrokerTraceEvidence:
    """Replay the three projected broker rows against their enrolled policy."""
    router, sender_probe, receiver_probe = _broker_enrollment(environment, sender, receiver, tagged)
    return _verify_broker(router, sender, receiver, sender_probe, receiver_probe, broker_trace)


def verify_udp_peer_probe_evidence(
    environment: NetworkEnvironmentBindings, *, sender: EthernetPort, receiver: EthernetPort,
    sender_console: bytes, receiver_console: bytes, broker_trace: bytes, tagged: bool = False,
) -> UdpPeerProbeEvidence:
    """Tie both guest consoles to the recorded, policy-replayed data path.

    The caller verifies the admitted ports, capture origin and guest shutdown.
    Independent enrollment selects traffic tagging before verification.
    """
    router, sender_probe, receiver_probe = _broker_enrollment(environment, sender, receiver, tagged)
    try:
        sender_routes = compile_scoped_guest_routes(environment.plan, sender.attachment.machine_id, sender.guest_mac.hex(":"))
        receiver_routes = compile_scoped_guest_routes(environment.plan, receiver.attachment.machine_id, receiver.guest_mac.hex(":"))
        sent = verify_udp_peer_probe_console(sender_console, routes=sender_routes, probe=sender_probe)
        received = verify_udp_peer_probe_console(receiver_console, routes=receiver_routes, probe=receiver_probe)
    except (GuestRouteEnrollmentError, UdpPeerProbeConsoleError) as exc:
        raise UdpPeerProbeEvidenceError(str(exc)) from exc
    except ValueError as exc:
        raise UdpPeerProbeEvidenceError("The UDP probe requires its complete enrolled Ethernet inventory") from exc
    broker = _verify_broker(router, sender, receiver, sender_probe, receiver_probe, broker_trace)
    return UdpPeerProbeEvidence(environment.plan.sha256, environment.instance_id, sent, received,
                                broker.broker_sha256, broker.exchanges, broker.traffic_tag_sha256)
