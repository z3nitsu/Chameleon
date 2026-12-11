# SPDX-License-Identifier: GPL-3.0-or-later
"""Replay the bounded, enrolled UDP DNS frontend observation from two sources."""

from dataclasses import dataclass
from hashlib import sha256
from typing import Literal, cast

from .dns_frontend_probe_console import DnsFrontendProbeObservation, verify_dns_frontend_console
from .dns_frontend_probe_enrollment import DnsFrontendProbeEnrollment, compile_dns_frontend_probe
from .ethernet_broker_evidence import _collect_rows
from .guest_route_enrollment import compile_scoped_guest_routes
from .network_attribution import NetworkEnvironmentBindings
from .network_dns_port import respond_to_dns_frame
from .network_environment import MAX_MACHINES
from .network_ethernet import EthernetPort
from .network_frames import ArpRequest, UdpFrame, decode_network_frame
from .network_policy import NetworkPolicy
from .qemu_ethernet_environment import EthernetDelivery
from .qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from .simulation import DNS_PORT


# Permit bounded neighbor discovery retransmissions before the one fixture query.
_MAX_NEIGHBOR_EXCHANGES = 8
MAX_DNS_FRONTEND_BROKER_BYTES = 1024 * 1024


class DnsFrontendProbeEvidenceError(ValueError):
    """The supplied observations do not establish an enrolled DNS exchange."""


@dataclass(frozen=True, slots=True)
class DnsFrontendProbeExchangeEvidence:
    """The stopped-console observation and its matched original broker row."""

    machine_id: str
    port: EthernetPort
    response: Literal["address", "nxdomain"]
    console: DnsFrontendProbeObservation
    ingress_sha256: str
    egress_sha256: str
    offset: int
    length: int
    completed_ns: int


@dataclass(frozen=True, slots=True)
class DnsFrontendProbeCaptureEvidence:
    """A replayed environment and its binary Ethernet broker trace."""

    instance_id: str
    environment_sha256: str
    window_start_ns: int
    window_end_ns: int
    broker_trace: bytes
    exchanges: tuple[DnsFrontendProbeExchangeEvidence, ...]

    @property
    def broker_sha256(self) -> str:
        return sha256(self.broker_trace).hexdigest()


def _replay_port(
    capture: EthernetPortCapture, policy: NetworkPolicy, probe: DnsFrontendProbeEnrollment,
    console: DnsFrontendProbeObservation,
) -> None:
    port = capture.port
    dns_seen = False
    for exchange in capture.exchanges:
        request = decode_network_frame(exchange.ingress_frame)
        if dns_seen:
            raise DnsFrontendProbeEvidenceError("An unexpected broker frame followed the fixture DNS query")
        if isinstance(request, ArpRequest):
            if (request.source_address, request.target_address) != (probe.local_address, probe.frontend_address):
                raise DnsFrontendProbeEvidenceError("Neighbor discovery differs from the enrolled DNS endpoints")
            kind = "arp"
        elif isinstance(request, UdpFrame):
            endpoints = request.source_address, request.destination_address, request.source_port, request.destination_port
            if (
                endpoints != (probe.local_address, probe.frontend_address, probe.source_port, DNS_PORT)
                or request.payload != probe.query or request.payload != console.query
            ):
                raise DnsFrontendProbeEvidenceError("The broker query differs from the enrolled DNS console exchange")
            kind = "dns"
        else:
            raise DnsFrontendProbeEvidenceError("The broker observed traffic outside the fixture ARP and UDP DNS scope")

        replay = respond_to_dns_frame(policy, port, exchange.ingress_frame)
        if (
            replay is None or replay.kind != kind or exchange.impairment is not None
            or exchange.delivery != EthernetDelivery(port, port, replay.decision, replay.kind, replay.frame)
        ):
            raise DnsFrontendProbeEvidenceError("The broker write differs from the enrolled same-port reply")
        if kind == "dns":
            response = decode_network_frame(replay.frame)
            if (
                not isinstance(response, UdpFrame)
                or response.payload != probe.expected_reply or response.payload != console.reply
            ):
                raise DnsFrontendProbeEvidenceError("The broker DNS reply differs from the independently recorded console reply")
            dns_seen = True
    if not dns_seen:
        raise DnsFrontendProbeEvidenceError("An enrolled port is missing its completed DNS exchange")


def verify_dns_frontend_probe_capture(
    environment: NetworkEnvironmentBindings, *, ports: tuple[EthernetPort, ...],
    consoles: dict[EthernetPort, bytes], capture: EthernetServiceResult,
) -> DnsFrontendProbeCaptureEvidence:
    """Join each stopped guest's receipt to exactly one completed broker write.

    The caller establishes independent enrollment, capture origin, the console
    writer and shutdown. The returned window and row times are host monotonic.
    Validation does not confer admission, cleanup or whole-network coverage.
    """
    if (
        type(environment) is not NetworkEnvironmentBindings or type(ports) is not tuple
        or not 1 <= len(ports) <= MAX_MACHINES or any(type(port) is not EthernetPort for port in ports)
        or len(set(ports)) != len(ports) or len(ports) != len(environment.attachments)
        or any(port.instance_id != environment.instance_id for port in ports)
        or {port.attachment for port in ports} != set(environment.attachments)
        or type(consoles) is not dict or len(consoles) != len(ports) or consoles.keys() != set(ports)
        or any(type(port) is not EthernetPort for port in consoles)
        or type(capture) is not EthernetServiceResult or type(capture.reason) is not str
        or capture.reason != "ports-closed" or capture.cleanup_failed is not False
        or type(capture.captures) is not tuple or len(capture.captures) != len(ports)
        or any(
            type(result) is not EthernetPortCapture or type(result.port) is not EthernetPort or result.eof is not True
            or type(result.exchanges) is not tuple or not 1 <= len(result.exchanges) <= _MAX_NEIGHBOR_EXCHANGES + 1
            for result in capture.captures
        )
        or {result.port for result in capture.captures} != set(ports)
    ):
        raise DnsFrontendProbeEvidenceError("DNS evidence requires the complete enrolled roster and clean broker EOF")

    observations: dict[str, tuple[EthernetPort, DnsFrontendProbeEnrollment, DnsFrontendProbeObservation]] = {}
    try:
        window, rows, _ = _collect_rows((environment,), (capture,))
        policy = NetworkPolicy((environment,))
        for result in capture.captures:
            port = result.port
            machine_id, mac = port.attachment.machine_id, port.guest_mac.hex(":")
            profile = policy.impairment_at_attachment(environment.instance_id, port.attachment)
            if profile is None or profile.delay_ms or profile.packet_loss_percent:
                raise DnsFrontendProbeEvidenceError("DNS frontend evidence requires an unshaped enrolled attachment")
            routes = compile_scoped_guest_routes(environment.plan, machine_id, mac)
            probe = compile_dns_frontend_probe(environment.plan, machine_id, mac, instance_id=environment.instance_id)
            console = verify_dns_frontend_console(consoles[port], routes=routes, probe=probe)
            _replay_port(result, policy, probe, console)
            observations[machine_id] = port, probe, console
    except DnsFrontendProbeEvidenceError:
        raise
    except ValueError as exc:
        raise DnsFrontendProbeEvidenceError(str(exc)) from exc

    trace = bytearray()
    exchanges = []
    for row in rows:
        raw = row.encode()
        offset = len(trace)
        if offset + len(raw) > MAX_DNS_FRONTEND_BROKER_BYTES:
            raise DnsFrontendProbeEvidenceError("The DNS frontend broker trace exceeds its byte limit")
        trace.extend(raw)
        if row.payload["delivery_kind"] == "dns":
            machine_id = cast(str, row.payload["ingress_machine"])
            port, probe, console = observations[machine_id]
            exchanges.append(DnsFrontendProbeExchangeEvidence(
                machine_id, port, probe.response, console, sha256(row.ingress).hexdigest(),
                sha256(row.selected_egress).hexdigest(), offset, len(raw), row.completed_ns,
            ))
    return DnsFrontendProbeCaptureEvidence(environment.instance_id, environment.plan.sha256, *window,
                                           bytes(trace), tuple(exchanges))
