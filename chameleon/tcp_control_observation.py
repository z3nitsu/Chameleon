# SPDX-License-Identifier: GPL-3.0-or-later
"""Correlate retained TCP control packets from the fixed lab HTTP endpoint."""

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from itertools import pairwise
from typing import Literal

from .evidence_manifest import EvidenceError, artifact_id as check_artifact_id
from .evidence_manifest import experiment_id as check_experiment_id
from .events import MAX_COUNTER, Collector, Event, EventType
from .packet_capture_pcap import ManagedPcapRecord, iter_managed_pcap
from .paired_dns_filter import TcpControlSegment, decode_tcp_control_frame
from .pcap import PCAP_CLOCK_DOMAIN, PCAP_COLLECTOR, PcapError
from .simulation import HTTP_PORT, SIMULATOR_ADDRESS


TCP_CONTROL_COLLECTOR = Collector(PCAP_COLLECTOR.id, "2")

_SYN = 0x02
_ACK = 0x10
_SYN_ACK = 0x12
_RST_ACK = 0x14
_SEQUENCE_MASK = 0xFFFFFFFF
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class TcpControlIssue(StrEnum):
    OUTSIDE_SCOPE = "outside-scope"
    UNCORRELATED_CONTROL = "uncorrelated-control"
    RETRANSMITTED_CONTROL = "retransmitted-control"
    AMBIGUOUS_TUPLE = "ambiguous-tuple"
    CLOCK_ORDER = "clock-order"


@dataclass(frozen=True, slots=True)
class TcpControlHealth:
    """Issues count retained records, except ambiguity counts peer-port tuples."""

    packet_records: int
    control_records: int
    unresolved_attempts: int
    submicrosecond_timestamps: int
    issues: tuple[tuple[TcpControlIssue, int], ...]
    timestamp_resolution: Literal["nanoseconds"] = "nanoseconds"
    capture_completeness: Literal["unknown"] = "unknown"


@dataclass(frozen=True, slots=True)
class TcpControlResult:
    events: tuple[Event, ...]
    health: TcpControlHealth


@dataclass(frozen=True, slots=True)
class _Observation:
    segment: TcpControlSegment
    record: ManagedPcapRecord
    source_sequence: int

    @property
    def timestamp(self) -> tuple[int, int]:
        return self.record.seconds, self.record.nanoseconds

    @property
    def event_id(self) -> str:
        return f"pcap-tcp-{self.source_sequence}"


def _attempt(packet: _Observation) -> bool:
    segment = packet.segment
    return not segment.response and segment.flags == _SYN and segment.acknowledgment == 0


def _correlate(
    packets: list[_Observation], issues: Counter[TcpControlIssue]
) -> tuple[list[_Observation], _Observation | None]:
    # The decoder has already fixed both endpoint IPs and the service port.
    # One peer port can carry multiple connection generations.
    unique: dict[TcpControlSegment, _Observation] = {}
    for packet in packets:
        unique.setdefault(packet.segment, packet)
    issues[TcpControlIssue.RETRANSMITTED_CONTROL] += len(packets) - len(unique)
    attempts = [packet for packet in unique.values() if _attempt(packet)]
    reversed_clocks = sum(later.timestamp < earlier.timestamp for earlier, later in pairwise(packets))
    issues[TcpControlIssue.CLOCK_ORDER] += reversed_clocks
    if not attempts:
        issues[TcpControlIssue.UNCORRELATED_CONTROL] += len(unique)
        return attempts, None
    if len(attempts) > 1 or packets[0] is not attempts[0]:
        issues[TcpControlIssue.AMBIGUOUS_TUPLE] += 1
        issues[TcpControlIssue.UNCORRELATED_CONTROL] += len(unique) - len(attempts)
        return attempts, None

    initial = attempts[0]
    client_next = (initial.segment.sequence + 1) & _SEQUENCE_MASK
    syn_ack: _Observation | None = None
    terminal: _Observation | None = None
    ambiguous = False
    for packet in unique.values():
        if packet is initial:
            continue
        segment = packet.segment
        if segment.response and segment.flags == _SYN_ACK and segment.acknowledgment == client_next:
            if syn_ack is None and terminal is None:
                syn_ack = packet
            else:
                ambiguous = True
            continue
        if (
            segment.response and segment.flags == _RST_ACK
            and segment.sequence == 0 and segment.acknowledgment == client_next
        ):
            if syn_ack is None and terminal is None:
                terminal = packet
            else:
                ambiguous = True
            continue
        if (
            not segment.response and segment.flags == _ACK and syn_ack is not None
            and segment.sequence == client_next
            and segment.acknowledgment == ((syn_ack.segment.sequence + 1) & _SEQUENCE_MASK)
        ):
            terminal = packet
            continue
        issues[TcpControlIssue.UNCORRELATED_CONTROL] += 1
        # Later unrelated ACK or reset traffic can follow a confirmed handshake.
        # A direct reset needs the whole retained tuple to remain consistent.
        if terminal is None or terminal.segment.flags == _RST_ACK:
            ambiguous = True

    issues[TcpControlIssue.AMBIGUOUS_TUPLE] += ambiguous
    return attempts, terminal if not (ambiguous or reversed_clocks) else None


def _event(
    packet: _Observation, experiment_id: str, artifact_id: str, *, attempt_event_id: str | None = None
) -> Event:
    record = packet.record
    timestamp = (_EPOCH + timedelta(seconds=record.seconds, microseconds=record.nanoseconds // 1000)).isoformat()
    if attempt_event_id is None:
        event_type = EventType.CONNECTION_ATTEMPT
        payload = {"protocol": "tcp", "destination_ip": SIMULATOR_ADDRESS, "destination_port": HTTP_PORT}
    else:
        event_type = EventType.CONNECTION_OUTCOME
        payload = {
            "attempt_event_id": attempt_event_id,
            "outcome": "connected" if packet.segment.flags == _ACK else "failed",
        }
    return Event.from_mapping({
        "schema_version": 1,
        "experiment_id": experiment_id,
        "event_id": packet.event_id,
        "event_type": event_type.value,
        "collector": TCP_CONTROL_COLLECTOR.to_dict(),
        "source_sequence": packet.source_sequence,
        "observed_at": {"clock_domain": PCAP_CLOCK_DOMAIN, "basis": "utc", "timestamp": timestamp},
        "raw_ref": {"artifact_id": artifact_id, "offset": record.offset, "length": record.length},
        "payload": payload,
    })


def normalize_tcp_control_pcap(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1
) -> TcpControlResult:
    """Read positive TCP observations from a bounded managed capture.

    The fixed IP/port decode relies on independent capture enrollment for peer
    MAC identity. File order and recorded timestamps must support correlation.
    Repeated control signatures share their first evidence locator. An outcome
    describes a retained handshake or direct reset at the observer. It assigns
    no process, guest delivery, system-call result, or collection coverage.
    """
    try:
        check_experiment_id(experiment_id)
        check_artifact_id(artifact_id)
    except EvidenceError as exc:
        raise PcapError("Invalid experiment or artifact identity") from exc
    if type(source_sequence_start) is not int or not 1 <= source_sequence_start <= MAX_COUNTER:
        raise PcapError("Invalid starting source sequence")

    issues: Counter[TcpControlIssue] = Counter()
    tuples: dict[int, list[_Observation]] = {}
    records = controls = submicrosecond = 0
    for source_sequence, record in enumerate(iter_managed_pcap(raw), source_sequence_start):
        if source_sequence > MAX_COUNTER:
            raise PcapError("The managed capture exceeds the remaining source sequence range")
        records += 1
        submicrosecond += bool(record.nanoseconds % 1000)
        segment = decode_tcp_control_frame(record.frame)
        if segment is None:
            issues[TcpControlIssue.OUTSIDE_SCOPE] += 1
            continue
        controls += 1
        tuples.setdefault(segment.peer_port, []).append(_Observation(segment, record, source_sequence))

    events: list[Event] = []
    unresolved = 0
    for packets in tuples.values():
        attempts, terminal = _correlate(packets, issues)
        events.extend(_event(packet, experiment_id, artifact_id) for packet in attempts)
        unresolved += len(attempts)
        if terminal is not None:
            events.append(_event(terminal, experiment_id, artifact_id, attempt_event_id=attempts[0].event_id))
            unresolved -= 1
    return TcpControlResult(
        tuple(sorted(events, key=lambda event: event.source_sequence)),
        TcpControlHealth(records, controls, unresolved, submicrosecond, tuple(sorted((+issues).items()))),
    )
