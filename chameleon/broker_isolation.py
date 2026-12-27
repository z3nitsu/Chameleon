# SPDX-License-Identifier: GPL-3.0-or-later
"""Run and verify fixed isolation controls on owned Linux Unix socketpairs."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import socket
import sys
from time import monotonic

from .broker_isolation_capture import verify_isolation_broker_capture
from .broker_isolation_fixture import IsolationEnvironment, isolation_fixture
from .config import ConfigurationError, decode_json_object
from .controller import Budget, RunCancelled
from .ethernet_broker_service import EthernetPortCapture, EthernetServiceResult
from .ethernet_stream import EthernetFrameStream
from .events import MAX_COUNTER
from .evidence_manifest import _SHA256, _fields, canonical_json
from .network_ethernet import EthernetPort
from .network_peer_port import EthernetPeerRouter
from .run_cancellation import cancellation_signals
from .udp_peer_probe_files import _read_file


_SCOPE = "local-udp-broker-isolation"
_STAGE_SECONDS = 10
MAX_BROKER_ISOLATION_PACKET_BYTES = 128 * 1024
_MAX_PORT_BYTES = 16 * 1024
_PACKET_FIELDS = {"version", "scope", "window_start_ns", "window_end_ns", "environments"}
_ENVIRONMENT_FIELDS = {"instance_id", "topology", "topology_sha256", "ports"}
_PORT_FIELDS = {"machine_id", "eof", "receive_eof", "broker_jsonl", "received"}
_ROW_FIELDS = {"case", "completed_ns", "ingress_frame", "write"}


def _exercise(
    fixtures: tuple[IsolationEnvironment, ...], peers: dict[EthernetPort, tuple[EthernetFrameStream, socket.socket]],
    deadline: float,
) -> dict[EthernetPort, list[str]]:
    counts = dict.fromkeys(peers, 0)
    for fixture in fixtures:
        for case in fixture.cases:
            peers[case.ingress][0].write_frame(case.frame, deadline=deadline)
            if case.egress is not None:
                counts[case.egress] += 1

    received = {}
    for port, (stream, _) in peers.items():
        frames = []
        for _ in range(counts[port]):
            frame = stream.read_frame(deadline=deadline)
            if frame is None:
                raise ConfigurationError("An isolation control peer closed before its positive controls arrived")
            frames.append(frame.hex())
        received[port] = frames

    for _, channel in peers.values():
        channel.shutdown(socket.SHUT_WR)
    for stream, _ in peers.values():
        if stream.read_frame(deadline=deadline) is not None:
            raise ConfigurationError("An isolation control peer received an unexpected extra frame")
    return received


def _capture_document(
    fixture: IsolationEnvironment, capture: EthernetPortCapture, received: list[str],
) -> dict[str, object]:
    port = capture.port
    cases = [case for case in fixture.cases if case.ingress == port]
    lines = []
    for case, exchange, completed in zip(cases, capture.exchanges, capture.completed_ns, strict=True):
        reply = exchange.delivery
        lines.append(canonical_json({
            "case": case.name, "completed_ns": completed, "ingress_frame": exchange.ingress_frame.hex(),
            "write": None if reply is None else {"machine_id": reply.egress.attachment.machine_id, "frame": reply.frame.hex()},
        }))
    return {"machine_id": port.attachment.machine_id, "eof": capture.eof, "receive_eof": True,
            "broker_jsonl": b"".join(line + b"\n" for line in lines).decode("ascii"), "received": received}


def _make_packet(
    fixtures: tuple[IsolationEnvironment, ...], results: tuple[EthernetServiceResult, ...],
    received: dict[EthernetPort, list[str]],
) -> dict[str, object]:
    groups = tuple((fixture.binding, fixture.ports) for fixture in fixtures)
    start, end = verify_isolation_broker_capture(groups, results)
    by_instance = {result.instance_id: result for result in results}
    environments = []
    for fixture in fixtures:
        binding = fixture.binding
        result = by_instance[binding.instance_id]
        captures = {capture.port: capture for capture in result.captures}
        environments.append({
            "instance_id": result.instance_id, "topology": binding.plan.settings(), "topology_sha256": result.environment_sha256,
            "ports": [_capture_document(fixture, captures[port], received[port]) for port in fixture.ports],
        })
    return {"version": 1, "scope": _SCOPE, "window_start_ns": start, "window_end_ns": end, "environments": environments}


def run_broker_isolation() -> dict[str, object]:
    """Execute the isolation matrix on private local streams and retain all observations."""
    if sys.platform != "linux":
        raise ConfigurationError("The local broker isolation demonstration requires Linux Unix sockets")
    from .local_ethernet import open_local_ethernet_environments, serve_local_ethernet_environments

    fixtures = isolation_fixture()
    groups = tuple((fixture.binding, fixture.ports) for fixture in fixtures)
    try:
        with cancellation_signals() as cancellation, open_local_ethernet_environments(groups) as (runtimes, peers):
            budget = Budget(_SCOPE, monotonic() + _STAGE_SECONDS, cancellation)
            with ThreadPoolExecutor(max_workers=1) as worker:
                service = worker.submit(serve_local_ethernet_environments, runtimes, budget=budget,
                                        max_ports=len(peers), max_frames_per_port=8)
                try:
                    received = _exercise(fixtures, peers, budget.deadline)
                    results = service.result(timeout=max(0, budget.deadline - monotonic()))
                finally:
                    cancellation.set()
        packet = _make_packet(fixtures, results, received)
        _verify_packet(packet)
        return packet
    except TimeoutError as exc:
        raise ConfigurationError("The local broker isolation demonstration reached its stage deadline") from exc
    except (OSError, RunCancelled, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc


def _verify_environment(
    fixture: IsolationEnvironment, document: object, start: int, end: int, *, include_raw_rows: bool,
) -> dict[str, object]:
    environment = _fields(document, "broker isolation environment", _ENVIRONMENT_FIELDS)
    binding = fixture.binding
    ports = environment["ports"]
    if (
        environment["instance_id"] != binding.instance_id or environment["topology_sha256"] != binding.plan.sha256
        or canonical_json(environment["topology"]) != binding.plan.canonical_json
        or type(ports) is not list or len(ports) != len(fixture.ports)
    ):
        raise ConfigurationError("The broker isolation environment differs from its fixed enrollment")

    router = EthernetPeerRouter(binding, fixture.ports)
    routed = {}
    expected_received = {port: [] for port in fixture.ports}
    for case in fixture.cases:
        reply = router.route(case.ingress, case.frame)
        egress = None if reply is None else reply.egress
        if egress != case.egress or (reply is not None and reply.kind != "udp"):
            raise ConfigurationError("The broker policy contradicts the fixed isolation control")
        if reply is None:
            routed[case.name] = None
        else:
            frame = reply.frame.hex()
            expected_received[reply.egress].append(frame)
            routed[case.name] = {"machine_id": reply.egress.attachment.machine_id, "frame": frame}

    controls = []
    for port, value in zip(fixture.ports, ports, strict=True):
        capture = _fields(value, "broker isolation port", _PORT_FIELDS)
        machine = port.attachment.machine_id
        if capture["machine_id"] != machine or capture["eof"] is not True or capture["receive_eof"] is not True:
            raise ConfigurationError("The broker isolation port roster or clean end of stream differs from the expected capture")
        if capture["received"] != expected_received[port]:
            raise ConfigurationError("The exact received frames differ from the verified isolation control writes")
        trace = capture["broker_jsonl"]
        if type(trace) is not str or len(trace) > _MAX_PORT_BYTES or not trace.isascii():
            raise ConfigurationError("The broker isolation port requires a bounded ASCII trace")
        lines = trace.encode("ascii").splitlines(keepends=True)
        cases = [case for case in fixture.cases if case.ingress == port]
        if len(lines) != len(cases):
            raise ConfigurationError("The broker isolation trace differs from the expected control count")
        offset, previous = 0, start
        for line, case in zip(lines, cases, strict=True):
            row = _fields(decode_json_object(line), "broker isolation row", _ROW_FIELDS)
            completed = row["completed_ns"]
            if canonical_json(row) + b"\n" != line or type(completed) is not int or not previous <= completed < end:
                raise ConfigurationError("A broker isolation row has invalid serialization or completion time")
            if row["case"] != case.name or row["ingress_frame"] != case.frame.hex() or row["write"] != routed[case.name]:
                raise ConfigurationError("The recorded isolation control differs from its enrolled frame or policy decision")
            control = {"case": case.name, "ingress_machine": machine,
                       "egress_machine": None if case.egress is None else case.egress.attachment.machine_id,
                       "offset": offset, "length": len(line)}
            if include_raw_rows:
                control["raw_row"] = line.decode("ascii")
            controls.append(control)
            previous = completed
            offset += len(line)
    return {"instance_id": binding.instance_id, "topology_sha256": binding.plan.sha256, "controls": controls}


def _verify_packet(packet: dict[str, object], *, include_raw_rows: bool = False) -> dict[str, object]:
    data = _fields(packet, "broker isolation packet", _PACKET_FIELDS)
    start, end, environments = data["window_start_ns"], data["window_end_ns"], data["environments"]
    fixtures = isolation_fixture()
    if (
        type(data["version"]) is not int or data["version"] != 1 or data["scope"] != _SCOPE
        or type(start) is not int or type(end) is not int or not 0 <= start < end <= MAX_COUNTER
        or type(environments) is not list or len(environments) != len(fixtures)
    ):
        raise ConfigurationError("The packet is outside the bounded local broker isolation format")
    return {"ok": True, "version": 1, "scope": _SCOPE, "window_start_ns": start, "window_end_ns": end,
            "environments": [_verify_environment(fixture, document, start, end, include_raw_rows=include_raw_rows)
                             for fixture, document in zip(fixtures, environments, strict=True)]}


def _require_packet_pin(digest: str | None) -> None:
    if digest is not None and (type(digest) is not str or _SHA256.fullmatch(digest) is None):
        raise ConfigurationError("Broker isolation packet pin must be a lowercase SHA-256 digest")


def verify_broker_isolation_bytes(
    raw: bytes, *, expected_packet_sha256: str | None = None, include_raw_rows: bool = False,
) -> dict[str, object]:
    """Check the original bytes before interpreting any isolation controls."""
    _require_packet_pin(expected_packet_sha256)
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BROKER_ISOLATION_PACKET_BYTES:
        raise ConfigurationError("The broker isolation packet is empty or exceeds its byte bound")
    digest = sha256(raw).hexdigest()
    if expected_packet_sha256 is not None and digest != expected_packet_sha256:
        raise ConfigurationError("Broker isolation packet differs from its recorded SHA-256")
    try:
        report = _verify_packet(decode_json_object(raw), include_raw_rows=include_raw_rows)
    except (ValueError, RecursionError) as exc:
        raise ConfigurationError(str(exc)) from exc
    return {**report, "packet_sha256": digest}


def verify_broker_isolation_packet(path: Path, *, expected_packet_sha256: str | None = None) -> dict[str, object]:
    """Replay an isolation packet offline and identify the original per-port row ranges."""
    _require_packet_pin(expected_packet_sha256)
    raw = _read_file(path, MAX_BROKER_ISOLATION_PACKET_BYTES, "broker isolation packet")
    return verify_broker_isolation_bytes(raw, expected_packet_sha256=expected_packet_sha256)
