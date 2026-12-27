# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the fixed enterprise network demonstration over private Linux streams."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import sys
from time import monotonic

from .config import ConfigurationError, read_json_object
from .controller import Budget, RunCancelled
from .enterprise_demo_evidence import verify_enterprise_demo
from .enterprise_demo_fixture import (
    ENTERPRISE_SCOPE, ENTERPRISE_STAGE_SECONDS, EnterpriseDemoGroup, compile_enterprise_demo,
)
from .ethernet_broker_evidence import _collect_rows
from .ethernet_broker_service import EthernetServiceResult
from .local_ethernet import _LocalPeers, open_local_ethernet_environments, serve_local_ethernet_environments
from .network_environment import NetworkEnvironmentPlan, validate_network_environment
from .network_ethernet import EthernetPort
from .network_frames import TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, decode_tcp_frame
from .run_cancellation import cancellation_signals


_MAX_FRAMES_PER_PORT = 8


def _exercise(
    fixtures: tuple[EnterpriseDemoGroup, ...], peers: _LocalPeers, deadline: float,
) -> dict[EthernetPort, list[str]]:
    clients = tuple(client for fixture in fixtures for client in fixture.clients)
    received: dict[EthernetPort, list[str]] = {port: [] for port in peers}

    def receive(port: EthernetPort) -> bytes:
        frame = peers[port][0].read_frame(deadline=deadline)
        if frame is None:
            raise ConfigurationError("An enterprise demo peer closed before receiving its expected frame")
        received[port].append(frame.hex())
        return frame

    for client in clients:
        peers[client.port][0].write_frame(client.dns_query(), deadline=deadline)
    for client in clients:
        receive(client.port)

    for client in clients:
        peers[client.port][0].write_frame(client.http_syn(), deadline=deadline)
    isns = {}
    for client in clients:
        reply = decode_tcp_frame(receive(client.port))
        if reply is None or reply.flags != (TCP_SYN | TCP_ACK) or reply.payload:
            raise ConfigurationError("The enterprise demo expected an HTTP SYN acknowledgment")
        isns[client.port] = reply.sequence

    for client in clients:
        peers[client.port][0].write_frame(client.http_request(isns[client.port]), deadline=deadline)
    response_lengths = {}
    for client in clients:
        reply = decode_tcp_frame(receive(client.port))
        if reply is None or reply.flags != (TCP_PSH | TCP_ACK | TCP_FIN) or not reply.payload:
            raise ConfigurationError("The enterprise demo expected a complete HTTP reply and FIN")
        response_lengths[client.port] = len(reply.payload)
    for client in clients:
        ack = client.http_final_ack(isns[client.port], response_lengths[client.port])
        peers[client.port][0].write_frame(ack, deadline=deadline)

    for fixture in fixtures:
        for client in fixture.clients:
            peers[client.port][0].write_frame(client.peer_syn(fixture.server_address), deadline=deadline)
    for fixture in fixtures:
        receive(fixture.server)

    for _, channel in peers.values():
        channel.shutdown(socket.SHUT_WR)
    for stream, _ in peers.values():
        if stream.read_frame(deadline=deadline) is not None:
            raise ConfigurationError("An enterprise demo peer received an unexpected extra frame")
    return received


def _packet(
    plan: NetworkEnvironmentPlan, fixtures: tuple[EnterpriseDemoGroup, ...],
    results: tuple[EthernetServiceResult, ...], received: dict[EthernetPort, list[str]],
) -> dict[str, object]:
    (start, end), _, _ = _collect_rows(tuple(fixture.environment for fixture in fixtures), results)
    instances = []
    for fixture, result in zip(fixtures, results, strict=True):
        if (
            result.instance_id != fixture.environment.instance_id or result.reason != "ports-closed"
            or result.cleanup_failed or tuple(capture.port for capture in result.captures) != fixture.ports
        ):
            raise ConfigurationError("The enterprise demo requires the complete enrolled broker capture")
        ports = []
        for capture in result.captures:
            exchanges = []
            for exchange, when in zip(capture.exchanges, capture.completed_ns, strict=True):
                if exchange.impairment is not None:
                    raise ConfigurationError("The enterprise demo requires unshaped workstation traffic")
                delivery = exchange.delivery
                exchanges.append({
                    "completed_ns": when, "ingress": exchange.ingress_frame.hex(),
                    "egress_machine": None if delivery is None else delivery.egress.attachment.machine_id,
                    "egress": None if delivery is None else delivery.frame.hex(),
                })
            ports.append({"machine_id": capture.port.attachment.machine_id, "exchanges": exchanges,
                          "received": received[capture.port]})
        instances.append({"instance_id": result.instance_id, "ports": ports})
    return {
        "version": fixtures[0].packet_version, "scope": ENTERPRISE_SCOPE, "topology": plan.settings(), "instance_count": len(fixtures),
        "window_start_ns": start, "window_end_ns": end, "instances": instances,
    }


def run_enterprise_demo(topology_path: Path, *, instances: int = 2) -> dict[str, object]:
    """Exercise the configured fixture and retain independent endpoint reads through EOF."""
    if sys.platform != "linux":
        raise ConfigurationError("The local enterprise network demonstration requires Linux Unix sockets")

    try:
        plan = validate_network_environment(read_json_object(topology_path))
        fixtures = compile_enterprise_demo(plan, instances=instances)
        groups = tuple((fixture.environment, fixture.ports) for fixture in fixtures)
        with cancellation_signals() as cancellation, open_local_ethernet_environments(groups, complete=True) as (runtimes, peers):
            budget = Budget(ENTERPRISE_SCOPE, monotonic() + ENTERPRISE_STAGE_SECONDS, cancellation)
            with ThreadPoolExecutor(max_workers=1) as worker:
                service = worker.submit(
                    serve_local_ethernet_environments, runtimes, budget=budget,
                    max_ports=len(peers), max_frames_per_port=_MAX_FRAMES_PER_PORT,
                )
                try:
                    received = _exercise(fixtures, peers, budget.deadline)
                    results = service.result(timeout=max(0, budget.deadline - monotonic()))
                finally:
                    cancellation.set()
        packet = _packet(plan, fixtures, results, received)
        verify_enterprise_demo(packet)
        return packet
    except TimeoutError as exc:
        raise ConfigurationError("The local enterprise network demonstration reached its stage deadline") from exc
    except (OSError, RunCancelled, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
