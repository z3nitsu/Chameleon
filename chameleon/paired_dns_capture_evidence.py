# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable evidence from one completed, attributed paired DNS socket sample."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
from typing import Protocol

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, canonical_json, experiment_id
from .events import MAX_COUNTER
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity
from .network_smoke_enrollment import AnalysisPeerEnrollment
from .packet_capture_pcap import (
    MAX_MANAGED_PCAP_BYTES, MAX_MANAGED_PCAP_RECORDS, PCAP_SNAPLEN, _ETHERNET_HEADER_BYTES,
    _FILE_HEADER, _NANOSECONDS_PER_SECOND, _RECORD_HEADER,
)
from .packet_socket_observation import PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity, _MAX_OBSERVATION_NS
from .paired_dns_filter import matches_enrolled_dns_frame
from .pcap import PcapError, PcapIssue, PcapResult, PcapStatus, normalize_pcap
from .simulator_peer_enrollment import SimulatorPeerEnrollment

MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES = 2048
_U32_MAX = 2**32 - 1
_LIMITS = {"pcap_bytes": MAX_MANAGED_PCAP_BYTES, "packet_records": MAX_MANAGED_PCAP_RECORDS, "frame_bytes": PCAP_SNAPLEN}
_LIMIT_REASONS = (PcapIssue.RECORD_LIMIT, PcapIssue.CAPTURE_LIMIT)
_FRAMING_ISSUES = frozenset({
    *_LIMIT_REASONS, PcapIssue.UNSUPPORTED_FORMAT, PcapIssue.INVALID_FILE_HEADER, PcapIssue.TRUNCATED_FILE,
    PcapIssue.INVALID_RECORD, PcapIssue.RECORD_TRUNCATED, PcapIssue.INVALID_TIMESTAMP,
})
_FIELDS = {
    "schema_version", "run_id", "namespace", "socket", "before", "after", "closed", "pcap_sha256", "pcap_bytes",
    "packet_records", "kernel_packets", "kernel_drops", "limit", "limits", "capture_completeness",
}


class PairedDnsCaptureEvidenceError(ValueError):
    """The completed capture envelope or its retained bytes differ from the closed profile."""


class _CaptureResult(Protocol):
    """Read-only snapshot contract shared with the live transport."""

    @property
    def run_id(self) -> str: ...

    @property
    def before(self) -> PacketSocketExclusivity: ...

    @property
    def after(self) -> PacketSocketExclusivity: ...

    @property
    def closed(self) -> PacketSocketAbsence: ...

    @property
    def pcap(self) -> bytes: ...

    @property
    def packet_records(self) -> int: ...

    @property
    def kernel_packets(self) -> int: ...

    @property
    def kernel_drops(self) -> int: ...

    @property
    def limit(self) -> PcapIssue | None: ...


def _bounded_integer(value: object, maximum: int) -> bool:
    return type(value) is int and 0 <= value <= maximum


def _require_run_id(run_id: str) -> str:
    if type(run_id) is not str:
        raise PairedDnsCaptureEvidenceError("Paired DNS capture requires a canonical experiment ID")
    try:
        return experiment_id(run_id)
    except EvidenceError as exc:
        raise PairedDnsCaptureEvidenceError("Paired DNS capture requires a canonical experiment ID") from exc


def _check_brackets(before: PacketSocketExclusivity, after: PacketSocketExclusivity, closed: PacketSocketAbsence) -> None:
    if (
        type(before) is not PacketSocketExclusivity or type(after) is not PacketSocketExclusivity
        or type(closed) is not PacketSocketAbsence or type(before.namespace) is not NetworkNamespaceIdentity
        or type(after.namespace) is not NetworkNamespaceIdentity or type(closed.namespace) is not NetworkNamespaceIdentity
        or type(before.identity) is not PacketSocketIdentity or type(after.identity) is not PacketSocketIdentity
        or before.namespace != after.namespace or before.namespace != closed.namespace or before.identity != after.identity
    ):
        raise PairedDnsCaptureEvidenceError("Paired DNS capture observations do not share one enrolled socket and namespace")
    for sample in (before, after, closed):
        if (
            not _bounded_integer(sample.before_ns, MAX_COUNTER) or not _bounded_integer(sample.after_ns, MAX_COUNTER)
            or not 0 < sample.after_ns - sample.before_ns <= _MAX_OBSERVATION_NS
        ):
            raise PairedDnsCaptureEvidenceError("Paired DNS capture has an invalid monotonic observation bracket")
    if before.after_ns > after.before_ns or after.after_ns > closed.before_ns:
        raise PairedDnsCaptureEvidenceError("Paired DNS capture observation brackets are out of order or overlap")


def _check_pcap(pcap: bytes, packet_records: int) -> None:
    if type(pcap) is not bytes or len(pcap) > MAX_MANAGED_PCAP_BYTES or not pcap.startswith(_FILE_HEADER):
        raise PairedDnsCaptureEvidenceError("Paired DNS capture requires the bounded managed Ethernet PCAP format")
    offset = len(_FILE_HEADER)
    for _ in range(packet_records):
        if len(pcap) - offset < _RECORD_HEADER.size:
            raise PairedDnsCaptureEvidenceError("The managed PCAP ended before the declared packet records")
        _, fraction, captured, wire_bytes = _RECORD_HEADER.unpack_from(pcap, offset)
        offset += _RECORD_HEADER.size
        if (
            fraction >= _NANOSECONDS_PER_SECOND or captured != wire_bytes
            or not _ETHERNET_HEADER_BYTES <= captured <= PCAP_SNAPLEN or captured > len(pcap) - offset
        ):
            raise PairedDnsCaptureEvidenceError("The managed PCAP contains a malformed or incomplete packet record")
        offset += captured
    if offset != len(pcap):
        raise PairedDnsCaptureEvidenceError("The managed PCAP extent differs from its declared packet count")


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedDnsCaptureEvidence:
    """Exact PCAP and bounded socket metadata for an already closed capture.

    Kernel statistics describe this socket sample. An empty capture or zero
    recorded drops supplies no evidence of full delivery, absence or coverage.
    """

    run_id: str
    before: PacketSocketExclusivity
    after: PacketSocketExclusivity
    closed: PacketSocketAbsence
    pcap: bytes = field(repr=False)
    packet_records: int
    kernel_packets: int
    kernel_drops: int
    limit: PcapIssue | None
    pcap_sha256: str = field(init=False)

    def __post_init__(self) -> None:
        _require_run_id(self.run_id)
        _check_brackets(self.before, self.after, self.closed)
        if (
            not _bounded_integer(self.packet_records, MAX_MANAGED_PCAP_RECORDS)
            or not _bounded_integer(self.kernel_packets, _U32_MAX) or not _bounded_integer(self.kernel_drops, _U32_MAX)
            or self.kernel_packets - self.kernel_drops < self.packet_records
        ):
            raise PairedDnsCaptureEvidenceError("Paired DNS capture counters disagree with the retained packet count")
        _check_pcap(self.pcap, self.packet_records)
        if self.limit is not None and (
            type(self.limit) is not PcapIssue or self.limit not in _LIMIT_REASONS
            or self.kernel_packets - self.kernel_drops <= self.packet_records
            or (self.limit is PcapIssue.RECORD_LIMIT and self.packet_records != MAX_MANAGED_PCAP_RECORDS)
            or (self.limit is PcapIssue.CAPTURE_LIMIT and (
                self.packet_records == MAX_MANAGED_PCAP_RECORDS
                or len(self.pcap) + _RECORD_HEADER.size + PCAP_SNAPLEN <= MAX_MANAGED_PCAP_BYTES
            ))
        ):
            raise PairedDnsCaptureEvidenceError("Paired DNS capture capacity reason disagrees with its counters or extent")
        object.__setattr__(self, "pcap_sha256", sha256(self.pcap).hexdigest())

    @classmethod
    def from_capture(cls, result: _CaptureResult) -> PairedDnsCaptureEvidence:
        """Validate a transport's completed capture without using a native backend."""
        return cls(
            run_id=result.run_id, before=result.before, after=result.after, closed=result.closed, pcap=result.pcap,
            packet_records=result.packet_records, kernel_packets=result.kernel_packets, kernel_drops=result.kernel_drops,
            limit=result.limit,
        )

    @property
    def metadata_bytes(self) -> bytes:
        """Serialize canonical version 1 metadata, excluding the separate raw PCAP."""
        brackets = {name: {"before_ns": sample.before_ns, "after_ns": sample.after_ns} for name, sample in (
            ("before", self.before), ("after", self.after), ("closed", self.closed),
        )}
        return canonical_json({
            "schema_version": 1, "run_id": self.run_id, "namespace": asdict(self.before.namespace),
            "socket": asdict(self.before.identity), **brackets, "pcap_sha256": self.pcap_sha256, "pcap_bytes": len(self.pcap),
            "packet_records": self.packet_records, "kernel_packets": self.kernel_packets, "kernel_drops": self.kernel_drops,
            "limit": None if self.limit is None else self.limit.value, "limits": _LIMITS, "capture_completeness": "unknown",
        }) + b"\n"

    def require_peer_frames(self, analysis: AnalysisPeerEnrollment, simulator: SimulatorPeerEnrollment) -> None:
        """Verify every raw frame against the enrolled paired endpoints."""
        offset = len(_FILE_HEADER)
        for _ in range(self.packet_records):
            _, _, frame_bytes, _ = _RECORD_HEADER.unpack_from(self.pcap, offset)
            start = offset + _RECORD_HEADER.size
            offset = start + frame_bytes
            try:
                accepted = matches_enrolled_dns_frame(analysis, simulator, self.pcap[start:offset])
            except LinkTopologyError as exc:
                raise PairedDnsCaptureEvidenceError("Paired DNS capture requires the original guest enrollments") from exc
            if not accepted:
                raise PairedDnsCaptureEvidenceError("A retained DNS packet is outside the enrolled guest pair")

    def normalize(self, *, artifact_id: str, source_sequence_start: int = 1) -> PcapResult:
        """Decode eligible DNS events and verify the parser saw every PCAP record."""
        try:
            result = normalize_pcap(
                self.pcap, experiment_id=self.run_id, artifact_id=artifact_id, source_sequence_start=source_sequence_start,
            )
        except PcapError as exc:
            raise PairedDnsCaptureEvidenceError("Could not normalize the retained paired DNS PCAP") from exc
        if (
            result.health.packet_records != self.packet_records or result.health.timestamp_resolution != "nanoseconds"
            or result.health.status not in (PcapStatus.PARSED, PcapStatus.PARTIAL)
            or result.health.capture_completeness != "unknown" or any(issue in _FRAMING_ISSUES for issue, _ in result.health.issues)
        ):
            raise PairedDnsCaptureEvidenceError("The DNS PCAP decoder disagrees with the managed capture envelope")
        return result


def _fields(value: object, *names: str) -> dict[str, object]:
    if type(value) is not dict or value.keys() != set(names):
        raise PairedDnsCaptureEvidenceError("Paired DNS capture metadata contains missing or unexpected fields")
    return value


def decode_paired_dns_capture_evidence(metadata: bytes, pcap: bytes, *, expected_run_id: str) -> PairedDnsCaptureEvidence:
    """Verify canonical run metadata and the exact accompanying PCAP bytes."""
    run = _require_run_id(expected_run_id)
    if type(metadata) is not bytes or not 0 < len(metadata) <= MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES:
        raise PairedDnsCaptureEvidenceError("Paired DNS capture metadata exceeds its bounded extent")
    try:
        data = _fields(decode_json_object(metadata), *_FIELDS)
        if type(data["schema_version"]) is not int or data["schema_version"] != 1 or data["run_id"] != run:
            raise PairedDnsCaptureEvidenceError("Paired DNS capture metadata belongs to another run or schema")
        if (
            type(pcap) is not bytes or len(pcap) > MAX_MANAGED_PCAP_BYTES or type(data["pcap_bytes"]) is not int
            or data["pcap_bytes"] != len(pcap) or data["pcap_sha256"] != sha256(pcap).hexdigest()
        ):
            raise PairedDnsCaptureEvidenceError("The raw paired DNS PCAP does not match its recorded digest or extent")
        namespace = NetworkNamespaceIdentity(**_fields(data["namespace"], "boot_id", "device", "inode"))
        identity = PacketSocketIdentity(**_fields(data["socket"], "ifindex", "inode", "uid"))
        before = PacketSocketExclusivity(namespace=namespace, identity=identity, **_fields(data["before"], "before_ns", "after_ns"))
        after = PacketSocketExclusivity(namespace=namespace, identity=identity, **_fields(data["after"], "before_ns", "after_ns"))
        closed = PacketSocketAbsence(namespace=namespace, **_fields(data["closed"], "before_ns", "after_ns"))
        evidence = PairedDnsCaptureEvidence(
            run_id=run, before=before, after=after, closed=closed, pcap=pcap, packet_records=data["packet_records"],
            kernel_packets=data["kernel_packets"], kernel_drops=data["kernel_drops"],
            limit=None if data["limit"] is None else PcapIssue(data["limit"]),
        )
    except PairedDnsCaptureEvidenceError:
        raise
    except (ConfigurationError, TypeError, ValueError) as exc:
        raise PairedDnsCaptureEvidenceError("The paired DNS capture metadata is invalid") from exc
    if metadata != evidence.metadata_bytes:
        raise PairedDnsCaptureEvidenceError("The paired DNS capture metadata is not in its canonical profile")
    return evidence
