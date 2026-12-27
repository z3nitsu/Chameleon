# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the original port observations of the local enterprise demonstration."""

from hashlib import sha256
from pathlib import Path

from .config import ConfigurationError, decode_json_object
from .enterprise_demo_fixture import (
    ENTERPRISE_SCOPE, ENTERPRISE_STAGE_SECONDS, EnterpriseDemoClient, EnterpriseDemoGroup, compile_enterprise_demo,
)
from .events import MAX_COUNTER
from .evidence_manifest import EvidenceError, _SHA256, _fields
from .network_environment import validate_network_environment
from .network_frames import MAX_ETHERNET_FRAME_BYTES, decode_tcp_frame, route_tcp_frame
from .udp_peer_probe_files import _read_file


_PACKET_FIELDS = {"version", "scope", "topology", "instance_count", "window_start_ns", "window_end_ns", "instances"}
_INSTANCE_FIELDS = {"instance_id", "ports"}
_PORT_FIELDS = {"machine_id", "exchanges", "received"}
_EXCHANGE_FIELDS = {"completed_ns", "ingress", "egress_machine", "egress"}
MAX_ENTERPRISE_DEMO_PACKET_BYTES = 4 * 1024 * 1024


def _stamp(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_COUNTER:
        raise ConfigurationError("Enterprise demo timestamps must be bounded monotonic counters")
    return value


def _port_capture(
    raw: object, machine_id: str, *, count: int, window: tuple[int, int],
) -> tuple[tuple[dict[str, object], ...], list[object]]:
    port = _fields(raw, "enterprise demo port", _PORT_FIELDS)
    exchanges, received = port["exchanges"], port["received"]
    if port["machine_id"] != machine_id or type(exchanges) is not list or len(exchanges) != count or type(received) is not list:
        raise ConfigurationError("Enterprise demo port differs from its original enrolled exchanges")
    rows = tuple(_fields(entry, "enterprise demo exchange", _EXCHANGE_FIELDS) for entry in exchanges)
    previous, end = window
    for row in rows:
        when = _stamp(row["completed_ns"])
        if not previous <= when < end:
            raise ConfigurationError("Enterprise demo exchange differs from its port order or broker window")
        previous = when
    return rows, received


def _server_sequence(value: object) -> int:
    if type(value) is not str or not 0 < len(value) <= 2 * MAX_ETHERNET_FRAME_BYTES:
        raise ConfigurationError("Enterprise demo HTTP handshake lacks its original bounded reply")
    try:
        frame = decode_tcp_frame(bytes.fromhex(value))
    except ValueError as exc:
        raise ConfigurationError("Enterprise demo HTTP handshake has invalid Ethernet bytes") from exc
    if frame is None:
        raise ConfigurationError("Enterprise demo HTTP handshake has an invalid TCP reply")
    return frame.sequence


def _verify_client(
    raw: object, client: EnterpriseDemoClient, group: EnterpriseDemoGroup, *,
    window: tuple[int, int], peer_delivery: bytes | None,
) -> dict[str, object]:
    machine_id = client.port.attachment.machine_id
    rows, received = _port_capture(raw, machine_id, count=5, window=window)
    isn = _server_sequence(rows[1]["egress"])
    dns = client.expected_dns_reply()
    syn_ack = client.expected_http_syn_ack(isn)
    http = client.expected_http_response(isn)
    response = decode_tcp_frame(http)
    assert response is not None
    expected = (
        (client.dns_query(), machine_id, dns),
        (client.http_syn(), machine_id, syn_ack),
        (client.http_request(isn), machine_id, http),
        (client.http_final_ack(isn, len(response.payload)), None, None),
        (client.peer_syn(group.server_address), group.server.attachment.machine_id if peer_delivery is not None else None,
         peer_delivery),
    )
    for row, (ingress, egress_machine, egress) in zip(rows, expected, strict=True):
        if (row["ingress"], row["egress_machine"], row["egress"]) != (
            ingress.hex(), egress_machine, None if egress is None else egress.hex(),
        ):
            raise ConfigurationError("Enterprise demo exchange differs from its fixture, source port, or authorized output")
    if received != [frame.hex() for frame in (dns, syn_ack, http)]:
        raise ConfigurationError("Enterprise demo workstation received missing, extra, or misattributed output")
    summary: dict[str, object] = {
        "machine_id": machine_id, "dns_response": "nxdomain" if client.dns_answer is None else "address",
        "http_status": client.http_status,
    }
    if group.packet_version == 2:
        summary.update(http_proxy=client.proxy, http_port=client.http_port)
    return summary


def verify_enterprise_demo(packet: dict[str, object], *, include_frames: bool = False) -> dict[str, object]:
    """Replay the fixed service transactions and directed peer controls from raw bytes."""
    data = _fields(packet, "enterprise demo packet", _PACKET_FIELDS)
    if type(data["version"]) is not int or data["version"] not in (1, 2) or data["scope"] != ENTERPRISE_SCOPE:
        raise ConfigurationError("Unsupported enterprise demo packet version or scope")
    topology = validate_network_environment(data["topology"])
    if topology.settings() != data["topology"]:
        raise ConfigurationError("Enterprise demo topology must use its canonical effective settings")
    groups = compile_enterprise_demo(topology, instances=data["instance_count"])
    if data["version"] != groups[0].packet_version:
        raise ConfigurationError("Enterprise demo packet version differs from its workstation HTTP settings")
    start, end = _stamp(data["window_start_ns"]), _stamp(data["window_end_ns"])
    records = data["instances"]
    if start >= end or type(records) is not list or len(records) != len(groups):
        raise ConfigurationError("Enterprise demo requires one complete roster and shared broker window")
    # The stage budget starts before the broker. Every successful port checks it
    # again at EOF, but the recorded window also includes worker teardown.
    exchange_window = (start, min(end, start + ENTERPRISE_STAGE_SECONDS * 1_000_000_000))
    summaries = []
    for raw_group, group in zip(records, groups, strict=True):
        row = _fields(raw_group, "enterprise demo instance", _INSTANCE_FIELDS)
        ports = row["ports"]
        if row["instance_id"] != group.environment.instance_id or type(ports) is not list or len(ports) != len(group.ports):
            raise ConfigurationError("Enterprise demo instance differs from its exact enrolled ports")
        allowed, denied = group.clients
        server = group.server
        peer_frame = route_tcp_frame(allowed.peer_syn(group.server_address), router_mac=server.frontend_mac,
                                     guest_mac=server.guest_mac)
        assert peer_frame is not None
        clients = [
            _verify_client(ports[0], allowed, group, window=exchange_window, peer_delivery=peer_frame),
            _verify_client(ports[1], denied, group, window=exchange_window, peer_delivery=None),
        ]
        _, received = _port_capture(ports[2], server.attachment.machine_id, count=0, window=exchange_window)
        if received != [peer_frame.hex()]:
            raise ConfigurationError("Enterprise demo application server received missing, extra, or cross-instance output")
        summary: dict[str, object] = {"instance_id": group.environment.instance_id, "clients": clients,
                                      "peer_deliveries": 1, "peer_denials": 1}
        if include_frames:
            summary["ports"] = [
                {"machine_id": port["machine_id"], "exchanges": [exchange.copy() for exchange in port["exchanges"]],
                 "received": port["received"].copy()}
                for port in ports
            ]
        summaries.append(summary)
    return {"version": data["version"], "scope": ENTERPRISE_SCOPE, "instance_count": len(groups), "window_start_ns": start,
            "window_end_ns": end, "instances": summaries}


def _require_packet_pin(digest: str | None) -> None:
    if digest is not None and (type(digest) is not str or _SHA256.fullmatch(digest) is None):
        raise ConfigurationError("Enterprise demo packet pin must be a lowercase SHA-256 digest")


def verify_enterprise_demo_bytes(
    raw: bytes, *, expected_packet_sha256: str | None = None, include_frames: bool = False,
) -> dict[str, object]:
    """Verify a bounded packet and hash the original bytes before interpreting them."""
    _require_packet_pin(expected_packet_sha256)
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_ENTERPRISE_DEMO_PACKET_BYTES:
        raise ConfigurationError("The enterprise demo packet is empty or exceeds its byte bound")
    digest = sha256(raw).hexdigest()
    if expected_packet_sha256 is not None and digest != expected_packet_sha256:
        raise ConfigurationError("Enterprise demo packet differs from its recorded SHA-256")
    try:
        report = verify_enterprise_demo(decode_json_object(raw), include_frames=include_frames)
    except EvidenceError as exc:
        raise ConfigurationError(str(exc)) from exc
    return {**report, "packet_sha256": digest}


def verify_enterprise_demo_packet(path: Path, *, expected_packet_sha256: str | None = None) -> dict[str, object]:
    """Verify a bounded packet file against an optional pin for its exact bytes."""
    _require_packet_pin(expected_packet_sha256)
    raw = _read_file(path, MAX_ENTERPRISE_DEMO_PACKET_BYTES, "enterprise demo packet")
    return verify_enterprise_demo_bytes(raw, expected_packet_sha256=expected_packet_sha256)
