# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect verified paired TAP records in capture order, including frames without events."""

from base64 import b64encode
from hashlib import sha256
from ipaddress import IPv4Address

from .events import RawReference
from .evidence import EvidenceBundle
from .evidence_manifest import EvidenceError
from .link_topology import NetworkNamespaceIdentity
from .network_frames import ETHERNET_HEADER_BYTES, _IPV4, _IPV4_PAYLOAD_OFFSET, _TCP, _TCP_PROTOCOL, _UDP, _UDP_PROTOCOL
from .network_smoke_store import (
    PACKET_PREFIX_METADATA_ARTIFACT, PACKET_PREFIX_PCAP_ARTIFACT, _pcap_artifacts, read_paired_packet_sample,
)
from .packet_auxdata import PACKET_AUXDATA_BYTES, packet_checksum_status, validate_packet_auxdata
from .packet_capture_pcap import iter_managed_pcap
from .paired_dns_capture_evidence import PairedPacketPrefix, paired_udp_checksum_form
from .simulation import ANALYSIS_ADDRESS


_HEX_MARKER = b'"packet_auxdata_hex":"'
_HEX_WIDTH = PACKET_AUXDATA_BYTES * 2


class PacketRecordNotFound(EvidenceError):
    """A verified paired capture has no packet at the requested position."""


def _packet_fields(frame: bytes) -> dict[str, object]:
    """Extract the fixed IPv4 endpoint and protocol fields after enrolled peer verification."""
    _, _, _, _, _, _, protocol, _, source, destination = _IPV4.unpack_from(frame, ETHERNET_HEADER_BYTES)
    src = str(IPv4Address(source))
    fields: dict[str, object]
    if protocol == _UDP_PROTOCOL:
        source_port, destination_port, _, checksum = _UDP.unpack_from(frame, _IPV4_PAYLOAD_OFFSET)
        fields = {
            "protocol": "udp", "udp_checksum_form": paired_udp_checksum_form(frame) or "unverified",
            "udp_checksum_hex": f"{checksum:04x}",
        }
    elif protocol == _TCP_PROTOCOL:
        source_port, destination_port, _, _, _, flags, _, _, _ = _TCP.unpack_from(frame, _IPV4_PAYLOAD_OFFSET)
        fields = {"protocol": "tcp", "udp_checksum_form": None, "tcp_flags": flags}
    else:
        raise EvidenceError("Unsupported protocol in the paired capture")
    return {
        "direction": "analysis-to-simulator" if src == ANALYSIS_ADDRESS else "simulator-to-analysis",
        "source": {"address": src, "port": source_port},
        "destination": {"address": str(IPv4Address(destination)), "port": destination_port},
        **fields,
    }


def inspect_paired_packets(
    bundle: EvidenceBundle, *, manifest_sha256: str, record: int | None = None, include_raw: bool = False,
    expected_scope: tuple[NetworkNamespaceIdentity, int] | None = None,
) -> dict[str, object]:
    """Verify the entire capture before selecting one or all original PCAP records."""
    manifest = bundle.manifest
    if type(manifest_sha256) is not str or manifest.sha256 != manifest_sha256:
        raise EvidenceError("The paired capture manifest does not match the requested SHA-256")
    if record is not None and (type(record) is not int or record < 1):
        raise EvidenceError("A PCAP record number must be a positive integer")
    if type(include_raw) is not bool:
        raise EvidenceError("Raw packet inclusion requires a boolean")

    capture = read_paired_packet_sample(bundle, expected_scope=expected_scope)
    if record is not None and record > capture.packet_records:
        raise PacketRecordNotFound("The requested record is outside the retained paired capture")
    if isinstance(capture, PairedPacketPrefix):
        pcap_id, receipt_id = PACKET_PREFIX_PCAP_ARTIFACT, PACKET_PREFIX_METADATA_ARTIFACT
        scope, completeness = "retained-paired-packet-prefix", "incomplete"
        packets = drops = None
    else:
        pcap_id, receipt_id = _pcap_artifacts(capture.include_tcp)
        scope, completeness = "retained-paired-packets", "unknown"
        packets, drops = capture.kernel_packets, capture.kernel_drops
    auxiliary = capture.packet_auxdata
    # The decoder has already required exact canonical bytes for the sealed receipt.
    metadata = capture.metadata_bytes
    start = metadata.index(_HEX_MARKER) + len(_HEX_MARKER) if auxiliary is not None else 0
    rows = []
    for number, packet in enumerate(iter_managed_pcap(capture.pcap), start=1):
        if record is not None and number != record:
            continue
        kernel = None
        if auxiliary is not None:
            raw = auxiliary[number - 1]
            status = validate_packet_auxdata(raw, packet.frame)
            offset = start + (number - 1) * _HEX_WIDTH
            if metadata[offset:offset + _HEX_WIDTH] != raw.hex().encode("ascii"):
                raise EvidenceError("Packet auxiliary data differs from its retained range")
            kernel = {
                "status": status, "checksum_status": packet_checksum_status(status),
                "raw_ref": RawReference(receipt_id, offset, _HEX_WIDTH).to_dict(), "raw_hex": raw.hex(),
            }
        row = {
            "record": number, "timestamp_ns": str(packet.seconds * 1_000_000_000 + packet.nanoseconds),
            "raw_ref": RawReference(pcap_id, packet.offset, packet.length).to_dict(),
            "frame_sha256": sha256(packet.frame).hexdigest(), "kernel": kernel, **_packet_fields(packet.frame),
        }
        if include_raw:
            original = capture.pcap[packet.offset:packet.offset + packet.length]
            row["raw_base64"] = b64encode(original).decode("ascii")
        rows.append(row)
    return {
        "schema_version": 1, "scope": scope,
        "experiment_id": capture.run_id, "manifest_sha256": manifest_sha256, "pcap_sha256": capture.pcap_sha256,
        "clock": "host-realtime", "capture_completeness": completeness, "packet_records": capture.packet_records,
        "protocol_scope": list(capture.protocol_scope),
        "kernel_packets": packets, "kernel_drops": drops,
        "limit": capture.limit.value if capture.limit is not None else None,
        "kernel_metadata_retained": auxiliary is not None, "records": rows,
    }
