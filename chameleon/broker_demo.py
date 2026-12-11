# SPDX-License-Identifier: GPL-3.0-or-later
"""Run and verify concurrent UDP demonstrations on private local socketpairs."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
import socket
import sys
from time import monotonic
from typing import cast

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object, read_json_object
from .controller import Budget, RunCancelled
from .ethernet_broker_service import EthernetServiceResult
from .ethernet_stream import EthernetFrameStream
from .events import MAX_COUNTER
from .evidence_manifest import _fields, canonical_json
from .network_attribution import NetworkAttachment, NetworkEnvironmentBindings, _MAX_ENVIRONMENTS
from .network_environment import MAX_MACHINES, NetworkEnvironmentPlan, validate_network_environment
from .network_ethernet import EthernetPort
from .network_frames import MAX_ETHERNET_FRAME_BYTES, UdpFrame, _encode_udp_frame
from .run_cancellation import cancellation_signals
from .udp_peer_probe_capture import project_udp_peer_probe_trace
from .udp_peer_probe_enrollment import (
    CONTROL_PAYLOAD, CONTROL_PORT, DENIED_PAYLOAD, PROBE_PAYLOAD, RECEIVER_PORT, SENDER_PORT,
    UdpPeerProbeEnrollment, compile_udp_peer_probe, enrolled_udp_payload,
)
from .udp_peer_probe_evidence import verify_udp_peer_broker_trace
from .udp_peer_probe_files import _read_file
from .udp_peer_probe_trace import MAX_UDP_PEER_TRACE_BYTES


DEMO_INSTANCES = ("alpha", "beta")
DEMO_OUTCOMES = ("probe-forwarded", "reply-denied", "control-forwarded")
MAX_DEMO_INSTANCES = min(_MAX_ENVIRONMENTS, MAX_MACHINES // 2)
_INSTANCE_IDS = (*DEMO_INSTANCES, *(f"instance-{index:02d}" for index in range(3, MAX_DEMO_INSTANCES + 1)))
_SCOPE = "local-udp-broker-demo"
_STAGE_SECONDS = 10
_MAX_V1_PACKET_BYTES = MAX_CONFIG_BYTES + 4 * MAX_UDP_PEER_TRACE_BYTES
# JSON escapes the ASCII trace. Each pair also retains two hex-encoded received frames.
_MAX_PAIR_BYTES = 2 * MAX_UDP_PEER_TRACE_BYTES + 4 * MAX_ETHERNET_FRAME_BYTES + 1024
_MAX_PACKET_BYTES = MAX_CONFIG_BYTES + MAX_DEMO_INSTANCES * _MAX_PAIR_BYTES
_PACKET_FIELDS = {"version", "scope", "topology", "window_start_ns", "window_end_ns", "pairs"}
_PAIR_FIELDS = {"instance_id", "broker_jsonl", "completed_ns", "received"}
_ROLES = ("sender", "receiver")


@dataclass(frozen=True, slots=True)
class _DemoPair:
    environment: NetworkEnvironmentBindings
    sender: EthernetPort
    receiver: EthernetPort
    forward: bytes
    denied: bytes
    control: bytes


def _fixture_frame(port: EthernetPort, probe: UdpPeerProbeEnrollment, source: int, destination: int, payload: bytes) -> bytes:
    return _encode_udp_frame(UdpFrame(
        port.guest_mac, port.frontend_mac, probe.local_address, probe.peer_address,
        source, destination, enrolled_udp_payload(payload, probe),
    ))


def _require_instance_count(value: object, *, minimum: int = 2) -> int:
    if type(value) is not int or not minimum <= value <= MAX_DEMO_INSTANCES:
        raise ConfigurationError(f"The local broker demonstration requires {minimum} through {MAX_DEMO_INSTANCES} instances")
    return value


def _demo_pairs(plan: NetworkEnvironmentPlan, *, instances: int = 2) -> tuple[_DemoPair, ...]:
    instance_ids = _INSTANCE_IDS[:_require_instance_count(instances)]
    machines = cast(list[dict[str, object]], plan.settings()["machines"])
    networks = {machine["id"]: machine["network"] for machine in machines}
    if networks.keys() != set(_ROLES) or any(network is None for network in networks.values()):
        raise ConfigurationError("The local broker demo requires exactly two connected machines named sender and receiver")
    pairs = []
    for instance in instance_ids:
        attachments = tuple(NetworkAttachment(
            role, cast(str, networks[role]), "local-stream", f"{instance}-{role}", role, "demo-v1",
        ) for role in _ROLES)
        sender, receiver = (EthernetPort(
            instance, attachment, bytes((2, 0, 0, 0, 0, index)), bytes((2, 0, 0, 0, 1, index)),
        ) for index, attachment in enumerate(attachments, 1))
        send_probe, receive_probe = compile_udp_peer_probe(
            plan, sender="sender", receiver="receiver", sender_mac=sender.guest_mac.hex(":"),
            receiver_mac=receiver.guest_mac.hex(":"), instance_id=instance,
        )
        pairs.append(_DemoPair(
            NetworkEnvironmentBindings(instance, plan, attachments), sender, receiver,
            _fixture_frame(sender, send_probe, SENDER_PORT, RECEIVER_PORT, PROBE_PAYLOAD),
            _fixture_frame(receiver, receive_probe, RECEIVER_PORT, SENDER_PORT, DENIED_PAYLOAD),
            _fixture_frame(receiver, receive_probe, RECEIVER_PORT, CONTROL_PORT, CONTROL_PAYLOAD),
        ))
    return tuple(pairs)


def _received(stream: EthernetFrameStream, deadline: float) -> str:
    frame = stream.read_frame(deadline=deadline)
    if frame is None:
        raise ConfigurationError("A demonstration peer closed without its expected UDP frame")
    return frame.hex()


def _exercise_peers(
    pairs: tuple[_DemoPair, ...], peers: dict[EthernetPort, tuple[EthernetFrameStream, socket.socket]], deadline: float,
) -> tuple[list[str], ...]:
    for pair in pairs:
        peers[pair.sender][0].write_frame(pair.forward, deadline=deadline)
    forwarded = [_received(peers[pair.receiver][0], deadline) for pair in pairs]
    for pair in pairs:
        receiver = peers[pair.receiver][0]
        receiver.write_frame(pair.denied, deadline=deadline)
        receiver.write_frame(pair.control, deadline=deadline)
    controls = [_received(peers[pair.sender][0], deadline) for pair in pairs]
    for _, channel in peers.values():
        channel.shutdown(socket.SHUT_WR)
    for stream, _ in peers.values():
        if stream.read_frame(deadline=deadline) is not None:
            raise ConfigurationError("A demonstration peer received an unexpected extra frame")
    return tuple([forward, control] for forward, control in zip(forwarded, controls, strict=True))


def _pair_document(pair: _DemoPair, result: EthernetServiceResult, received: list[str]) -> dict[str, object]:
    trace = project_udp_peer_probe_trace(result, environment=pair.environment, sender=pair.sender, receiver=pair.receiver)
    completions = {capture.port: capture.completed_ns for capture in result.captures}
    return {
        "instance_id": pair.environment.instance_id, "broker_jsonl": trace.decode("ascii"),
        "completed_ns": [*completions[pair.sender], *completions[pair.receiver]], "received": received,
    }


def run_broker_demo(topology_path: Path, *, instances: int = 2) -> dict[str, object]:
    """Execute the enrolled pairs over one private broker stage and retain observed bytes."""
    _require_instance_count(instances)
    if sys.platform != "linux":
        raise ConfigurationError("The local broker demonstration requires Linux Unix sockets")
    from .local_ethernet import open_local_ethernet_environments, serve_local_ethernet_environments

    try:
        plan = validate_network_environment(read_json_object(topology_path))
        pairs = _demo_pairs(plan, instances=instances)
        groups = tuple((pair.environment, (pair.sender, pair.receiver)) for pair in pairs)
        with cancellation_signals() as cancellation, open_local_ethernet_environments(groups) as (runtimes, peers):
            budget = Budget(_SCOPE, monotonic() + _STAGE_SECONDS, cancellation)
            with ThreadPoolExecutor(max_workers=1) as worker:
                service = worker.submit(
                    serve_local_ethernet_environments, runtimes, budget=budget, max_ports=2 * instances, max_frames_per_port=8,
                )
                try:
                    received = _exercise_peers(pairs, peers, budget.deadline)
                    results = service.result(timeout=max(0, budget.deadline - monotonic()))
                finally:
                    cancellation.set()
        window_start, window_end = results[0].window_start_ns, results[0].window_end_ns
        if any((result.window_start_ns, result.window_end_ns) != (window_start, window_end) for result in results):
            raise ConfigurationError("The demonstration requires one shared broker observation window")
        packet: dict[str, object] = {
            "version": 1 if instances == 2 else 2, "scope": _SCOPE, "topology": plan.settings(),
            "window_start_ns": window_start, "window_end_ns": window_end,
        }
        if instances > 2:
            packet["instance_count"] = instances
        packet["pairs"] = [_pair_document(pair, result, frames) for pair, result, frames in zip(pairs, results, received, strict=True)]
        _verify_packet(packet, instance_id=None, outcome=None)
        return packet
    except TimeoutError as exc:
        raise ConfigurationError("The local broker demonstration reached its stage deadline") from exc
    except (OSError, RunCancelled, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc


def _verify_packet(packet: dict[str, object], *, instance_id: str | None, outcome: str | None) -> dict[str, object]:
    version = packet.get("version")
    if type(version) is not int or version not in (1, 2) or packet.get("scope") != _SCOPE:
        raise ConfigurationError("The packet is outside the local broker demonstration format")
    fields = _PACKET_FIELDS if version == 1 else _PACKET_FIELDS | {"instance_count"}
    data = _fields(packet, "broker demonstration packet", fields)
    instances = len(DEMO_INSTANCES) if version == 1 else _require_instance_count(data["instance_count"], minimum=3)
    plan = validate_network_environment(data["topology"])
    if canonical_json(data["topology"]) != plan.canonical_json:
        raise ConfigurationError("The demonstration topology differs from its canonical settings")
    start, end = data["window_start_ns"], data["window_end_ns"]
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= MAX_COUNTER:
        raise ConfigurationError("The demonstration records an invalid broker window")
    pairs = data["pairs"]
    if type(pairs) is not list or len(pairs) != instances:
        raise ConfigurationError("The demonstration packet requires its complete environment roster")

    summaries = []
    selected = None
    for value, pair in zip(pairs, _demo_pairs(plan, instances=instances), strict=True):
        row = _fields(value, "broker demonstration environment", _PAIR_FIELDS)
        instance = pair.environment.instance_id
        if row["instance_id"] != instance:
            raise ConfigurationError("The demonstration packet has a foreign or reordered environment instance")
        times, trace = row["completed_ns"], row["broker_jsonl"]
        if (
            type(times) is not list or len(times) != len(DEMO_OUTCOMES)
            or any(type(time) is not int or not start <= time < end for time in times) or times[1] > times[2]
        ):
            raise ConfigurationError("The demonstration completion times are outside the broker window or ingress order")
        if type(trace) is not str or not trace.isascii() or len(trace) > MAX_UDP_PEER_TRACE_BYTES:
            raise ConfigurationError("The demonstration requires a bounded ASCII broker trace")
        raw = trace.encode("ascii")
        summary = verify_udp_peer_broker_trace(
            pair.environment, sender=pair.sender, receiver=pair.receiver, broker_trace=raw, tagged=True,
        )
        if tuple(record.ingress_frame for record in summary.records) != (pair.forward, pair.denied, pair.control):
            raise ConfigurationError("The recorded ingress frames differ from the fixed demonstration exchange")
        if row["received"] != [record.egress_frame.hex() for record in summary.records if record.egress_frame is not None]:
            raise ConfigurationError("The recorded peer frames differ from the verified broker writes")
        exchanges = [asdict(exchange) for exchange in summary.exchanges]
        summaries.append({
            "instance_id": instance, "broker_sha256": summary.broker_sha256,
            "traffic_tag_sha256": summary.traffic_tag_sha256, "exchanges": exchanges,
        })
        if instance == instance_id:
            exchange = next(exchange for exchange in summary.exchanges if exchange.outcome == outcome)
            selected = {"instance_id": instance, "broker_sha256": summary.broker_sha256, **asdict(exchange),
                        "text": raw[exchange.offset:exchange.offset + exchange.length].decode("ascii")}

    report: dict[str, object] = {
        "ok": True, "version": version, "scope": _SCOPE, "topology_sha256": plan.sha256,
        "window_start_ns": start, "window_end_ns": end,
    }
    if version == 2:
        report["instance_count"] = instances
    report["pairs"] = summaries
    if selected is not None:
        report["raw"] = selected
    elif instance_id is not None:
        raise ConfigurationError("The selected instance is absent from the demonstration packet")
    return report


def verify_broker_demo_packet(path: Path, *, instance_id: str | None = None, outcome: str | None = None) -> dict[str, object]:
    """Verify the portable demonstration packet and optionally return one original row."""
    if (instance_id is None) != (outcome is None) or (instance_id is not None and (
        instance_id not in _INSTANCE_IDS or outcome not in DEMO_OUTCOMES
    )):
        raise ConfigurationError("Select both a reviewed demonstration instance and exchange outcome")
    try:
        raw = _read_file(path, _MAX_PACKET_BYTES, "broker demonstration packet")
        packet = decode_json_object(raw)
        if packet.get("version") == 1 and len(raw) > _MAX_V1_PACKET_BYTES:
            raise ConfigurationError("The version 1 demonstration packet exceeds its byte limit")
        report = _verify_packet(packet, instance_id=instance_id, outcome=outcome)
        return {**report, "packet_sha256": sha256(raw).hexdigest()}
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
