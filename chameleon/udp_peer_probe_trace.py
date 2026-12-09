# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical raw broker observations for the fixed UDP peer probe."""

import re
from dataclasses import dataclass

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .network_attribution import NetworkAttachment
from .network_ethernet import EthernetPort
from .network_frames import ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES


MAX_UDP_PEER_TRACE_BYTES = 32 * 1024
_VERSION = 1
_RECORD_COUNT = 3
_ROW_FIELDS = {"version", "ingress", "ingress_frame", "egress", "egress_frame"}
_PORT_FIELDS = {"instance_id", "attachment", "guest_mac", "frontend_mac"}
_ATTACHMENT_FIELDS = {"machine_id", "network_id", "adapter_id", "segment_id", "port_id", "generation"}
_HEX = re.compile(r"[0-9a-f]+")


class UdpPeerProbeTraceError(ValueError):
    """The broker trace does not match its bounded canonical record format."""


def _require_frame(raw: object) -> None:
    if type(raw) is not bytes or not ETHERNET_HEADER_BYTES <= len(raw) <= MAX_ETHERNET_FRAME_BYTES:
        raise UdpPeerProbeTraceError("The UDP probe trace requires bounded original Ethernet frame bytes")


@dataclass(frozen=True, slots=True)
class UdpProbeTraceRecord:
    """Original frame bytes and the broker's enrolled input and optional output ports."""

    ingress: EthernetPort
    ingress_frame: bytes
    egress: EthernetPort | None
    egress_frame: bytes | None

    def __post_init__(self) -> None:
        if type(self.ingress) is not EthernetPort:
            raise UdpPeerProbeTraceError("The UDP probe trace requires a typed ingress port")
        _require_frame(self.ingress_frame)
        if (self.egress is None) != (self.egress_frame is None):
            raise UdpPeerProbeTraceError("The UDP probe trace requires paired egress port and frame fields")
        if self.egress is None:
            return
        if type(self.egress) is not EthernetPort:
            raise UdpPeerProbeTraceError("The UDP probe trace requires a typed egress port")
        source, target = self.ingress.attachment, self.egress.attachment
        if (
            self.egress.instance_id != self.ingress.instance_id or source.machine_id == target.machine_id
            or (source.adapter_id, source.segment_id, source.port_id) == (target.adapter_id, target.segment_id, target.port_id)
        ):
            raise UdpPeerProbeTraceError("The UDP probe trace requires distinct ports within one environment instance")
        _require_frame(self.egress_frame)


def udp_probe_port_document(port: EthernetPort) -> dict[str, object]:
    """Serialize one enrolled Ethernet port in the probe's wire format."""
    return {
        "instance_id": port.instance_id,
        "attachment": {key: getattr(port.attachment, key) for key in _ATTACHMENT_FIELDS},
        "guest_mac": port.guest_mac.hex(), "frontend_mac": port.frontend_mac.hex(),
    }


def _encode_line(record: UdpProbeTraceRecord) -> bytes:
    return canonical_json({
        "version": _VERSION, "ingress": udp_probe_port_document(record.ingress), "ingress_frame": record.ingress_frame.hex(),
        "egress": udp_probe_port_document(record.egress) if record.egress is not None else None,
        "egress_frame": record.egress_frame.hex() if record.egress_frame is not None else None,
    })


def encode_udp_peer_probe_trace(records: tuple[UdpProbeTraceRecord, ...]) -> bytes:
    """Write exactly three canonical JSON lines in the supplied observation order."""
    if type(records) is not tuple or len(records) != _RECORD_COUNT or any(
        type(record) is not UdpProbeTraceRecord for record in records
    ):
        raise UdpPeerProbeTraceError("The UDP probe trace requires exactly three typed records")
    raw = b"".join(_encode_line(record) + b"\n" for record in records)
    if len(raw) > MAX_UDP_PEER_TRACE_BYTES:
        raise UdpPeerProbeTraceError("The UDP probe trace exceeds its byte limit")
    return raw


def _decode_hex(value: object, minimum: int, maximum: int) -> bytes:
    if type(value) is not str or not 2 * minimum <= len(value) <= 2 * maximum or len(value) % 2 or _HEX.fullmatch(value) is None:
        raise UdpPeerProbeTraceError("UDP probe trace frame and MAC fields require bounded lowercase hexadecimal bytes")
    return bytes.fromhex(value)


def decode_udp_probe_port(value: object) -> EthernetPort:
    """Decode one exact Ethernet port document without trusting frame fields."""
    if type(value) is not dict or value.keys() != _PORT_FIELDS:
        raise UdpPeerProbeTraceError("Unknown UDP probe trace port fields")
    attachment = value["attachment"]
    if type(attachment) is not dict or attachment.keys() != _ATTACHMENT_FIELDS:
        raise UdpPeerProbeTraceError("Unknown UDP probe trace attachment fields")
    guest = _decode_hex(value["guest_mac"], 6, 6)
    frontend = _decode_hex(value["frontend_mac"], 6, 6)
    try:
        return EthernetPort(value["instance_id"], NetworkAttachment(**attachment), guest, frontend)
    except ValueError as exc:
        raise UdpPeerProbeTraceError("The UDP probe trace has an invalid port identity") from exc


def _decode_line(line: bytes) -> UdpProbeTraceRecord:
    try:
        data = decode_json_object(line)
    except ConfigurationError as exc:
        raise UdpPeerProbeTraceError("The UDP probe trace requires strict JSON on each line") from exc
    if data.keys() != _ROW_FIELDS or type(data["version"]) is not int or data["version"] != _VERSION:
        raise UdpPeerProbeTraceError("Unknown UDP probe trace record version or fields")
    egress, egress_frame = data["egress"], data["egress_frame"]
    record = UdpProbeTraceRecord(
        decode_udp_probe_port(data["ingress"]), _decode_hex(data["ingress_frame"], ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES),
        decode_udp_probe_port(egress) if egress is not None else None,
        _decode_hex(egress_frame, ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES) if egress_frame is not None else None,
    )
    if line != _encode_line(record):
        raise UdpPeerProbeTraceError("The UDP probe trace requires exact canonical line bytes")
    return record


def decode_udp_peer_probe_trace(raw: bytes) -> tuple[UdpProbeTraceRecord, ...]:
    """Decode three complete lines while retaining their original frame bytes."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_UDP_PEER_TRACE_BYTES:
        raise UdpPeerProbeTraceError("The UDP probe trace requires bounded nonempty bytes")
    lines = raw.split(b"\n", _RECORD_COUNT)
    if len(lines) != _RECORD_COUNT + 1 or lines[-1] != b"":
        raise UdpPeerProbeTraceError("The UDP probe trace requires exactly three LF-terminated records")
    return tuple(_decode_line(line) for line in lines[:-1])
