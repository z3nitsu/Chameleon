# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable evidence from one completed, attributed paired packet socket sample."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
from typing import Literal, Protocol

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, canonical_json, experiment_id
from .events import MAX_COUNTER, Event
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity
from .network_frames import (
    _ETHERNET, _IPV4_PAYLOAD_OFFSET, _IPV4_PSEUDO, _IPV4_TYPE, _UDP, _UDP_PROTOCOL, _checksum, _ipv4_transport,
)
from .network_smoke_enrollment import AnalysisPeerEnrollment
from .packet_capture_pcap import (
    MAX_MANAGED_PCAP_BYTES, MAX_MANAGED_PCAP_RECORDS, PCAP_SNAPLEN, PacketCapturePcapError, _RECORD_HEADER,
    iter_managed_pcap,
)
from .packet_socket_observation import PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity, _MAX_OBSERVATION_NS
from .paired_dns_filter import matches_enrolled_dns_frame
from .pcap import PcapError, PcapIssue, PcapResult, PcapStatus, normalize_pcap
from .simulator_peer_enrollment import SimulatorPeerEnrollment
from .tcp_control_observation import TCP_CONTROL_COLLECTOR as PAIRED_TRANSPORT_PCAP_COLLECTOR
from .tcp_control_observation import normalize_tcp_control_pcap

MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES = 2048
_COMBINED_PROTOCOL_SCOPE = ("udp-dns", "tcp-http-control")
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


def paired_udp_checksum_form(frame: bytes) -> Literal["full", "partial", "omitted"] | None:
    """Classify a TAP observation after peer filtering, without changing the original frame."""
    if type(frame) is not bytes or not _ETHERNET.size <= len(frame) <= PCAP_SNAPLEN:
        return None
    if _ETHERNET.unpack_from(frame)[2] != _IPV4_TYPE:
        return None
    transport = _ipv4_transport(frame, _UDP_PROTOCOL, _UDP.size)
    if transport is None:
        return None
    source, destination, end = transport
    source_port, destination_port, length, stored = _UDP.unpack_from(frame, _IPV4_PAYLOAD_OFFSET)
    if not source_port or not destination_port or length != end - _IPV4_PAYLOAD_OFFSET:
        return None
    if stored == 0:
        return "omitted"
    pseudo = _IPV4_PSEUDO.pack(source, destination, 0, _UDP_PROTOCOL, length)
    if _checksum(pseudo + frame[_IPV4_PAYLOAD_OFFSET:end]) == 0:
        return "full"
    # A packet captured before checksum completion can retain only the
    # folded pseudo-header sum. This form does not cover the UDP payload.
    return "partial" if stored == (_checksum(pseudo) ^ 0xFFFF) else None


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
    try:
        actual = sum(1 for _ in iter_managed_pcap(pcap))
    except PacketCapturePcapError as exc:
        raise PairedDnsCaptureEvidenceError(str(exc)) from exc
    if actual != packet_records:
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
    include_tcp: bool = False
    pcap_sha256: str = field(init=False)

    def __post_init__(self) -> None:
        _require_run_id(self.run_id)
        if type(self.include_tcp) is not bool:
            raise PairedDnsCaptureEvidenceError("Paired TCP control capture requires an explicit Boolean selection")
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
    def from_capture(cls, result: _CaptureResult, *, include_tcp: bool = False) -> PairedDnsCaptureEvidence:
        """Validate a transport's completed capture without using a native backend."""
        return cls(
            run_id=result.run_id, before=result.before, after=result.after, closed=result.closed, pcap=result.pcap,
            packet_records=result.packet_records, kernel_packets=result.kernel_packets, kernel_drops=result.kernel_drops,
            limit=result.limit, include_tcp=include_tcp,
        )

    @property
    def metadata_bytes(self) -> bytes:
        """Serialize canonical metadata, excluding the separate raw PCAP."""
        brackets = {name: {"before_ns": sample.before_ns, "after_ns": sample.after_ns} for name, sample in (
            ("before", self.before), ("after", self.after), ("closed", self.closed),
        )}
        metadata = {
            "schema_version": 1, "run_id": self.run_id, "namespace": asdict(self.before.namespace),
            "socket": asdict(self.before.identity), **brackets, "pcap_sha256": self.pcap_sha256, "pcap_bytes": len(self.pcap),
            "packet_records": self.packet_records, "kernel_packets": self.kernel_packets, "kernel_drops": self.kernel_drops,
            "limit": None if self.limit is None else self.limit.value, "limits": _LIMITS, "capture_completeness": "unknown",
        }
        if self.include_tcp:
            metadata.update(schema_version=2, protocol_scope=list(_COMBINED_PROTOCOL_SCOPE))
        return canonical_json(metadata) + b"\n"

    def require_peer_frames(self, analysis: AnalysisPeerEnrollment, simulator: SimulatorPeerEnrollment) -> None:
        """Verify every raw frame against the enrolled paired endpoints."""
        if self.include_tcp and (
            type(analysis) is not AnalysisPeerEnrollment or type(simulator) is not SimulatorPeerEnrollment
            or analysis.link_policy_sha256 != simulator.link_policy_sha256 or analysis.analysis_mac == simulator.simulator_mac
        ):
            raise PairedDnsCaptureEvidenceError("Paired transport capture requires the original guest enrollments")
        options = {"include_tcp": True} if self.include_tcp else {}
        try:
            for record in iter_managed_pcap(self.pcap):
                if not matches_enrolled_dns_frame(analysis, simulator, record.frame, **options):
                    if self.include_tcp:
                        raise PairedDnsCaptureEvidenceError("A retained packet is outside the enrolled guest pair or protocol scope")
                    raise PairedDnsCaptureEvidenceError("A retained DNS packet is outside the enrolled guest pair")
        except LinkTopologyError as exc:
            profile = "Paired transport capture" if self.include_tcp else "Paired DNS capture"
            raise PairedDnsCaptureEvidenceError(f"{profile} requires the original guest enrollments") from exc
        except PacketCapturePcapError as exc:
            raise PairedDnsCaptureEvidenceError(str(exc)) from exc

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

    def transport_events(self, *, artifact_id: str) -> tuple[Event, ...]:
        """Return positive packet events, using one captured-order sequence for v2."""
        dns_events = self.normalize(artifact_id=artifact_id).events
        if not self.include_tcp:
            return dns_events

        try:
            tcp = normalize_tcp_control_pcap(self.pcap, experiment_id=self.run_id, artifact_id=artifact_id)
        except PcapError as exc:
            raise PairedDnsCaptureEvidenceError("Could not normalize the retained paired TCP control packets") from exc
        if (
            tcp.health.packet_records != self.packet_records or tcp.health.timestamp_resolution != "nanoseconds"
            or tcp.health.capture_completeness != "unknown"
        ):
            raise PairedDnsCaptureEvidenceError("The TCP control decoder disagrees with the managed capture envelope")

        records = {record.offset: (record.length, ordinal) for ordinal, record in enumerate(iter_managed_pcap(self.pcap), start=1)}
        ordered = sorted((*dns_events, *tcp.events), key=lambda event: event.raw_ref.offset)
        if (
            len({event.event_id for event in ordered}) != len(ordered)
            or len({event.raw_ref.offset for event in ordered}) != len(ordered)
            or any(
                event.experiment_id != self.run_id or event.raw_ref.artifact_id != artifact_id
                or records.get(event.raw_ref.offset) != (event.raw_ref.length, event.source_sequence)
                for event in ordered
            )
        ):
            raise PairedDnsCaptureEvidenceError("Combined transport events lack distinct and exact managed PCAP records")
        collector = PAIRED_TRANSPORT_PCAP_COLLECTOR.to_dict()
        return tuple(Event.from_mapping(
            event.to_dict() | {"collector": collector, "source_sequence": sequence},
        ) for sequence, event in enumerate(ordered, start=1))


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
        data = decode_json_object(metadata)
        version = data.get("schema_version")
        if type(version) is not int or version not in (1, 2) or data.get("run_id") != run:
            raise PairedDnsCaptureEvidenceError("Paired DNS capture metadata belongs to another run or schema")
        include_tcp = version == 2
        _fields(data, *(_FIELDS | {"protocol_scope"} if include_tcp else _FIELDS))
        if include_tcp and data["protocol_scope"] != list(_COMBINED_PROTOCOL_SCOPE):
            raise PairedDnsCaptureEvidenceError("Paired transport capture metadata has an unsupported protocol scope")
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
            include_tcp=include_tcp,
        )
    except PairedDnsCaptureEvidenceError:
        raise
    except (ConfigurationError, TypeError, ValueError) as exc:
        raise PairedDnsCaptureEvidenceError("The paired DNS capture metadata is invalid") from exc
    if metadata != evidence.metadata_bytes:
        raise PairedDnsCaptureEvidenceError("The paired DNS capture metadata is not in its canonical profile")
    return evidence
