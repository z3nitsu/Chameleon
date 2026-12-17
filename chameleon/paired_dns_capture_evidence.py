# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable evidence from a closed paired packet socket or its last verified prefix."""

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
from .packet_auxdata import PACKET_AUXDATA_BYTES, validate_packet_auxdata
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

_LEGACY_METADATA_BYTES = 2048
_AUXDATA_HEX_BYTES = 2 * PACKET_AUXDATA_BYTES
MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES = _LEGACY_METADATA_BYTES + MAX_MANAGED_PCAP_RECORDS * _AUXDATA_HEX_BYTES
_DNS_PROTOCOL_SCOPE = ("udp-dns",)
_COMBINED_PROTOCOL_SCOPE = ("udp-dns", "tcp-http-control")
_U32_MAX = 2**32 - 1
_LIMITS = {"pcap_bytes": MAX_MANAGED_PCAP_BYTES, "packet_records": MAX_MANAGED_PCAP_RECORDS, "frame_bytes": PCAP_SNAPLEN}
_LIMIT_REASONS = (PcapIssue.RECORD_LIMIT, PcapIssue.CAPTURE_LIMIT)
_FRAMING_ISSUES = frozenset({
    *_LIMIT_REASONS, PcapIssue.UNSUPPORTED_FORMAT, PcapIssue.INVALID_FILE_HEADER, PcapIssue.TRUNCATED_FILE,
    PcapIssue.INVALID_RECORD, PcapIssue.RECORD_TRUNCATED, PcapIssue.INVALID_TIMESTAMP,
})
_SAMPLE_FIELDS = {
    "schema_version", "run_id", "namespace", "socket", "before", "after", "pcap_sha256", "pcap_bytes",
    "packet_records", "limit", "limits", "capture_completeness",
}
_CLOSED_FIELDS = _SAMPLE_FIELDS | {"closed", "kernel_packets", "kernel_drops"}


class PairedDnsCaptureEvidenceError(ValueError):
    """The capture envelope or its retained bytes differ from the selected profile."""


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


class _CaptureCheckpoint(Protocol):
    """Read-only snapshot contract shared with the live transport."""

    @property
    def run_id(self) -> str: ...

    @property
    def before(self) -> PacketSocketExclusivity: ...

    @property
    def after(self) -> PacketSocketExclusivity: ...

    @property
    def pcap(self) -> bytes: ...

    @property
    def packet_records(self) -> int: ...

    @property
    def packet_auxdata(self) -> tuple[bytes, ...]: ...

    @property
    def limit(self) -> PcapIssue | None: ...


class _CaptureResult(_CaptureCheckpoint, Protocol):
    @property
    def closed(self) -> PacketSocketAbsence: ...

    @property
    def kernel_packets(self) -> int: ...

    @property
    def kernel_drops(self) -> int: ...


def _bounded_integer(value: object, maximum: int) -> bool:
    return type(value) is int and 0 <= value <= maximum


def _require_run_id(run_id: str) -> str:
    if type(run_id) is not str:
        raise PairedDnsCaptureEvidenceError("Paired DNS capture requires a canonical experiment ID")
    try:
        return experiment_id(run_id)
    except EvidenceError as exc:
        raise PairedDnsCaptureEvidenceError("Paired DNS capture requires a canonical experiment ID") from exc


def _check_brackets(
    before: PacketSocketExclusivity, after: PacketSocketExclusivity, closed: PacketSocketAbsence | None,
) -> None:
    if (
        type(before) is not PacketSocketExclusivity or type(after) is not PacketSocketExclusivity
        or type(before.namespace) is not NetworkNamespaceIdentity or type(after.namespace) is not NetworkNamespaceIdentity
        or type(before.identity) is not PacketSocketIdentity or type(after.identity) is not PacketSocketIdentity
        or before.namespace != after.namespace or before.identity != after.identity
        or (closed is not None and (
            type(closed.namespace) is not NetworkNamespaceIdentity or before.namespace != closed.namespace
        ))
    ):
        raise PairedDnsCaptureEvidenceError("Paired DNS capture observations do not share one enrolled socket and namespace")
    observations = (before, after) if closed is None else (before, after, closed)
    for sample in observations:
        if (
            not _bounded_integer(sample.before_ns, MAX_COUNTER) or not _bounded_integer(sample.after_ns, MAX_COUNTER)
            or not 0 < sample.after_ns - sample.before_ns <= _MAX_OBSERVATION_NS
        ):
            raise PairedDnsCaptureEvidenceError("Paired DNS capture has an invalid monotonic observation bracket")
    if before.after_ns > after.before_ns or (closed is not None and after.after_ns > closed.before_ns):
        raise PairedDnsCaptureEvidenceError("Paired DNS capture observation brackets are out of order or overlap")


def _check_pcap(pcap: bytes, packet_records: int, packet_auxdata: tuple[bytes, ...] | None) -> None:
    if packet_auxdata is not None and (type(packet_auxdata) is not tuple or len(packet_auxdata) != packet_records):
        raise PairedDnsCaptureEvidenceError("Packet auxiliary records differ from the declared packet count")
    actual = 0
    try:
        for actual, record in enumerate(iter_managed_pcap(pcap), start=1):
            if packet_auxdata is not None and actual <= packet_records:
                validate_packet_auxdata(packet_auxdata[actual - 1], record.frame)
    except PacketCapturePcapError as exc:
        raise PairedDnsCaptureEvidenceError(str(exc)) from exc
    except ValueError as exc:
        raise PairedDnsCaptureEvidenceError("Invalid auxiliary record for the retained PCAP frame") from exc
    if actual != packet_records:
        raise PairedDnsCaptureEvidenceError("The managed PCAP extent differs from its declared packet count")


@dataclass(frozen=True, slots=True, kw_only=True)
class _PairedPacketSample:
    """Shared framing, socket identity and endpoint checks for retained packets."""

    run_id: str
    before: PacketSocketExclusivity
    after: PacketSocketExclusivity
    pcap: bytes = field(repr=False)
    packet_records: int
    limit: PcapIssue | None
    include_tcp: bool
    packet_auxdata: tuple[bytes, ...] | None = field(repr=False)
    pcap_sha256: str = field(init=False)

    def latest_execution_end_ns(self, timeout_seconds: int) -> int:
        """Bound execution from the first socket check, which follows the actual budget start."""
        if type(timeout_seconds) is not int or timeout_seconds <= 0:
            raise PairedDnsCaptureEvidenceError("Expected a positive integer execution timeout")
        return min(MAX_COUNTER, self.before.before_ns + timeout_seconds * 1_000_000_000)

    def _validate_sample(self, closed: PacketSocketAbsence | None) -> None:
        _require_run_id(self.run_id)
        if type(self.include_tcp) is not bool:
            raise PairedDnsCaptureEvidenceError("Paired TCP control capture requires an explicit Boolean selection")
        _check_brackets(self.before, self.after, closed)
        if not _bounded_integer(self.packet_records, MAX_MANAGED_PCAP_RECORDS):
            raise PairedDnsCaptureEvidenceError("Paired DNS packet count lies outside its capture bound")
        _check_pcap(self.pcap, self.packet_records, self.packet_auxdata)
        if self.limit is not None and (
            type(self.limit) is not PcapIssue or self.limit not in _LIMIT_REASONS
            or (self.limit is PcapIssue.RECORD_LIMIT and self.packet_records != MAX_MANAGED_PCAP_RECORDS)
            or (self.limit is PcapIssue.CAPTURE_LIMIT and (
                self.packet_records == MAX_MANAGED_PCAP_RECORDS
                or len(self.pcap) + _RECORD_HEADER.size + PCAP_SNAPLEN <= MAX_MANAGED_PCAP_BYTES
            ))
        ):
            raise PairedDnsCaptureEvidenceError("Paired DNS capture capacity reason disagrees with its extent")
        object.__setattr__(self, "pcap_sha256", sha256(self.pcap).hexdigest())

    @property
    def protocol_scope(self) -> tuple[str, ...]:
        return _COMBINED_PROTOCOL_SCOPE if self.include_tcp else _DNS_PROTOCOL_SCOPE

    def _sample_metadata(self) -> dict[str, object]:
        metadata = {
            "run_id": self.run_id, "namespace": asdict(self.before.namespace), "socket": asdict(self.before.identity),
            "before": {"before_ns": self.before.before_ns, "after_ns": self.before.after_ns},
            "after": {"before_ns": self.after.before_ns, "after_ns": self.after.after_ns},
            "pcap_sha256": self.pcap_sha256, "pcap_bytes": len(self.pcap), "packet_records": self.packet_records,
            "limit": None if self.limit is None else self.limit.value, "limits": _LIMITS,
        }
        if self.include_tcp or self.packet_auxdata is not None:
            metadata["protocol_scope"] = list(self.protocol_scope)
        if self.packet_auxdata is not None:
            metadata["packet_auxdata_hex"] = b"".join(self.packet_auxdata).hex()
        return metadata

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


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedPacketPrefix(_PairedPacketSample):
    """A nonempty, bracketed diagnostic prefix without closure or final statistics."""

    packet_auxdata: tuple[bytes, ...] = field(repr=False)

    def __post_init__(self) -> None:
        if self.packet_auxdata is None:
            raise PairedDnsCaptureEvidenceError("A paired packet prefix requires kernel auxiliary records")
        self._validate_sample(None)
        if self.packet_records == 0:
            raise PairedDnsCaptureEvidenceError("A paired packet prefix requires at least one retained record")

    @classmethod
    def from_checkpoint(cls, checkpoint: _CaptureCheckpoint, *, include_tcp: bool) -> PairedPacketPrefix:
        """Validate the last bracketed batch of an interrupted transport."""
        try:
            return cls(
                run_id=checkpoint.run_id, before=checkpoint.before, after=checkpoint.after, pcap=checkpoint.pcap,
                packet_records=checkpoint.packet_records, limit=checkpoint.limit, include_tcp=include_tcp,
                packet_auxdata=checkpoint.packet_auxdata,
            )
        except AttributeError as exc:
            raise PairedDnsCaptureEvidenceError("The paired packet checkpoint is missing required fields") from exc

    @property
    def metadata_bytes(self) -> bytes:
        """Mark the retained packet sequence as incomplete, even at a capacity limit."""
        return canonical_json(self._sample_metadata() | {
            "schema_version": 4, "capture_completeness": "incomplete",
        }) + b"\n"


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedDnsCaptureEvidence(_PairedPacketSample):
    """Exact PCAP and bounded socket metadata for an already closed capture.

    Kernel statistics describe this socket sample. An empty capture or zero
    recorded drops supplies no evidence of full delivery, absence or coverage.
    """

    closed: PacketSocketAbsence
    kernel_packets: int
    kernel_drops: int
    include_tcp: bool = False
    packet_auxdata: tuple[bytes, ...] | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if type(self.closed) is not PacketSocketAbsence:
            raise PairedDnsCaptureEvidenceError("Paired DNS capture requires a socket absence observation")
        self._validate_sample(self.closed)
        if (
            not _bounded_integer(self.kernel_packets, _U32_MAX) or not _bounded_integer(self.kernel_drops, _U32_MAX)
            or self.kernel_packets - self.kernel_drops < self.packet_records
        ):
            raise PairedDnsCaptureEvidenceError("Paired DNS capture counters disagree with the retained packet count")
        if self.limit is not None and self.kernel_packets - self.kernel_drops == self.packet_records:
            raise PairedDnsCaptureEvidenceError("Paired DNS capture capacity reason disagrees with its counters")

    @classmethod
    def from_capture(cls, result: _CaptureResult, *, include_tcp: bool = False) -> PairedDnsCaptureEvidence:
        """Validate a transport's completed capture without using a native backend."""
        auxiliary = getattr(result, "packet_auxdata", None)
        if auxiliary is None:
            raise PairedDnsCaptureEvidenceError("A new paired capture requires kernel auxiliary records")
        return cls(
            run_id=result.run_id, before=result.before, after=result.after, closed=result.closed, pcap=result.pcap,
            packet_records=result.packet_records, kernel_packets=result.kernel_packets, kernel_drops=result.kernel_drops,
            limit=result.limit, include_tcp=include_tcp, packet_auxdata=auxiliary,
        )

    @property
    def metadata_bytes(self) -> bytes:
        """Serialize canonical metadata, excluding the separate raw PCAP."""
        version = 3 if self.packet_auxdata is not None else 2 if self.include_tcp else 1
        return canonical_json(self._sample_metadata() | {
            "schema_version": version, "capture_completeness": "unknown",
            "closed": {"before_ns": self.closed.before_ns, "after_ns": self.closed.after_ns},
            "kernel_packets": self.kernel_packets, "kernel_drops": self.kernel_drops,
        }) + b"\n"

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


def _auxiliary_records(value: object, count: object) -> tuple[bytes, ...]:
    if (
        type(value) is not str or type(count) is not int or not 0 <= count <= MAX_MANAGED_PCAP_RECORDS
        or len(value) != count * _AUXDATA_HEX_BYTES
    ):
        raise PairedDnsCaptureEvidenceError("Packet auxiliary metadata has an invalid extent")
    raw = bytes.fromhex(value)
    if raw.hex() != value:
        raise PairedDnsCaptureEvidenceError("Packet auxiliary metadata requires canonical lowercase hex")
    return tuple(raw[i:i + PACKET_AUXDATA_BYTES] for i in range(0, len(raw), PACKET_AUXDATA_BYTES))


def decode_paired_packet_sample(
    metadata: bytes, pcap: bytes, *, expected_run_id: str,
) -> PairedDnsCaptureEvidence | PairedPacketPrefix:
    """Verify an exact closed capture or incomplete packet prefix for one run."""
    run = _require_run_id(expected_run_id)
    if type(metadata) is not bytes or not 0 < len(metadata) <= MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES:
        raise PairedDnsCaptureEvidenceError("Paired DNS capture metadata exceeds its bounded extent")
    try:
        data = decode_json_object(metadata)
        version = data.get("schema_version")
        if type(version) is not int or version not in (1, 2, 3, 4) or data.get("run_id") != run:
            raise PairedDnsCaptureEvidenceError("Paired DNS capture metadata belongs to another run or schema")
        auxiliary = None
        if version in (3, 4):
            fields = _CLOSED_FIELDS if version == 3 else _SAMPLE_FIELDS
            _fields(data, *fields, "protocol_scope", "packet_auxdata_hex")
            if data["protocol_scope"] not in (list(_DNS_PROTOCOL_SCOPE), list(_COMBINED_PROTOCOL_SCOPE)):
                raise PairedDnsCaptureEvidenceError("Paired capture metadata has an unsupported protocol scope")
            include_tcp = data["protocol_scope"] == list(_COMBINED_PROTOCOL_SCOPE)
            auxiliary = _auxiliary_records(data["packet_auxdata_hex"], data["packet_records"])
        else:
            if len(metadata) > _LEGACY_METADATA_BYTES:
                raise PairedDnsCaptureEvidenceError("Legacy paired capture metadata exceeds its bounded extent")
            include_tcp = version == 2
            _fields(data, *(_CLOSED_FIELDS | {"protocol_scope"} if include_tcp else _CLOSED_FIELDS))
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
        limit = None if data["limit"] is None else PcapIssue(data["limit"])
        if version == 4:
            evidence = PairedPacketPrefix(
                run_id=run, before=before, after=after, pcap=pcap, packet_records=data["packet_records"],
                limit=limit, include_tcp=include_tcp, packet_auxdata=auxiliary,
            )
        else:
            closed = PacketSocketAbsence(namespace=namespace, **_fields(data["closed"], "before_ns", "after_ns"))
            evidence = PairedDnsCaptureEvidence(
                run_id=run, before=before, after=after, closed=closed, pcap=pcap, packet_records=data["packet_records"],
                kernel_packets=data["kernel_packets"], kernel_drops=data["kernel_drops"],
                limit=limit, include_tcp=include_tcp, packet_auxdata=auxiliary,
            )
    except PairedDnsCaptureEvidenceError:
        raise
    except (ConfigurationError, TypeError, ValueError) as exc:
        raise PairedDnsCaptureEvidenceError("The paired DNS capture metadata is invalid") from exc
    if metadata != evidence.metadata_bytes:
        raise PairedDnsCaptureEvidenceError("The paired DNS capture metadata is not in its canonical profile")
    return evidence


def decode_paired_dns_capture_evidence(metadata: bytes, pcap: bytes, *, expected_run_id: str) -> PairedDnsCaptureEvidence:
    """Require a closed capture before decoding observations into events."""
    evidence = decode_paired_packet_sample(metadata, pcap, expected_run_id=expected_run_id)
    if not isinstance(evidence, PairedDnsCaptureEvidence):
        raise PairedDnsCaptureEvidenceError("An incomplete packet prefix cannot establish a closed capture")
    return evidence
