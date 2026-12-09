# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded offline decoding of approved IPv4 simulator DNS observations."""

from __future__ import annotations

import struct
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from ipaddress import IPv4Address
from typing import Literal

from .evidence_manifest import MAX_EVENT_BYTES, EvidenceError, artifact_id as check_artifact_id
from .evidence_manifest import experiment_id as check_experiment_id
from .events import MAX_COUNTER, Collector, Event
from .simulation import DNS_PORT, FIXTURE_ZONE, SIMULATOR_ADDRESS

MAX_CAPTURE_BYTES = 16 * 1024 * 1024
MAX_PACKET_RECORDS = 20_000
PCAP_COLLECTOR = Collector("host-pcap", "1")
PCAP_CLOCK_DOMAIN = "host-pcap"

_FILE_HEADER_BYTES = 24
_RECORD_HEADER_BYTES = 16
_ETHERNET_HEADER_BYTES = 14
_MAX_DNS_BYTES = 512
_MAX_ANSWER_RECORDS = 16
_MAX_DNS_RECORDS = 32
_SERVER = IPv4Address(SIMULATOR_ADDRESS).packed
_NAME = tuple(label.encode("ascii") for label in FIXTURE_ZONE.split("."))
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_CAPTURE_FORMATS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000, "microseconds"),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000, "microseconds"),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000, "nanoseconds"),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000, "nanoseconds"),
}


class PcapError(ValueError):
    """Invalid parser input or evidence identity supplied by the caller."""


class PcapStatus(StrEnum):
    PARSED = "parsed"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    INVALID = "invalid"


class PcapIssue(StrEnum):
    CAPTURE_LIMIT = "capture-limit"
    RECORD_LIMIT = "record-limit"
    UNSUPPORTED_FORMAT = "unsupported-format"
    INVALID_FILE_HEADER = "invalid-file-header"
    TRUNCATED_FILE = "truncated-file"
    INVALID_RECORD = "invalid-record"
    RECORD_TRUNCATED = "record-truncated"
    INVALID_TIMESTAMP = "invalid-timestamp"
    OUTSIDE_SCOPE = "outside-scope"
    UNSUPPORTED_LINK_PAYLOAD = "unsupported-link-payload"
    INVALID_ETHERNET = "invalid-ethernet"
    INVALID_IPV4 = "invalid-ipv4"
    UNSUPPORTED_IPV4 = "unsupported-ipv4"
    INVALID_UDP = "invalid-udp"
    UNSUPPORTED_DNS = "unsupported-dns"
    INVALID_DNS = "invalid-dns"
    TRUNCATED_DNS = "truncated-dns"
    UNMATCHED_RESPONSE = "unmatched-response"
    AMBIGUOUS_RESPONSE = "ambiguous-response"
    RESPONSE_CLOCK_ORDER = "response-clock-order"


@dataclass(frozen=True, slots=True)
class PcapMatch:
    query_event_id: str
    response_event_id: str


@dataclass(frozen=True, slots=True)
class PcapHealth:
    status: PcapStatus
    packet_records: int
    skipped_records: int
    unpaired_queries: int
    timestamp_resolution: str | None
    submicrosecond_timestamps: int
    issues: tuple[tuple[PcapIssue, int], ...]
    capture_completeness: Literal["unknown"] = "unknown"


@dataclass(frozen=True, slots=True)
class PcapResult:
    events: tuple[Event, ...]
    matches: tuple[PcapMatch, ...]
    health: PcapHealth


class _PacketIssue(Exception):
    def __init__(self, issue: PcapIssue) -> None:
        self.issue = issue


@dataclass(frozen=True, slots=True)
class _Datagram:
    data: bytes
    response: bool
    client_ip: bytes
    client_port: int


def _udp(frame: memoryview) -> _Datagram:
    if len(frame) < _ETHERNET_HEADER_BYTES:
        raise _PacketIssue(PcapIssue.INVALID_ETHERNET)
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    if ethertype in (0x8100, 0x88A8, 0x9100):
        raise _PacketIssue(PcapIssue.UNSUPPORTED_LINK_PAYLOAD)
    if ethertype != 0x0800:
        raise _PacketIssue(PcapIssue.OUTSIDE_SCOPE)
    ip = frame[_ETHERNET_HEADER_BYTES:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        raise _PacketIssue(PcapIssue.INVALID_IPV4)
    header_length = (ip[0] & 0x0F) * 4
    ip_length, fragment = struct.unpack_from("!H2xH", ip, 2)
    if not 20 <= header_length <= ip_length <= len(ip) or fragment & 0x8000:
        raise _PacketIssue(PcapIssue.INVALID_IPV4)
    source, destination = bytes(ip[12:16]), bytes(ip[16:20])
    if (source == _SERVER) == (destination == _SERVER) or ip[9] != 17:
        raise _PacketIssue(PcapIssue.OUTSIDE_SCOPE)
    if header_length != 20 or fragment & 0x3FFF:
        raise _PacketIssue(PcapIssue.UNSUPPORTED_IPV4)
    udp = ip[header_length:ip_length]
    if len(udp) < 8:
        raise _PacketIssue(PcapIssue.INVALID_UDP)
    source_port, destination_port, udp_length = struct.unpack_from("!HHH", udp)
    response = source == _SERVER
    service_port = source_port if response else destination_port
    client_port = destination_port if response else source_port
    if service_port != DNS_PORT or not client_port:
        raise _PacketIssue(PcapIssue.OUTSIDE_SCOPE)
    if udp_length != len(udp):
        raise _PacketIssue(PcapIssue.INVALID_UDP)
    if len(udp) - 8 > _MAX_DNS_BYTES:
        raise _PacketIssue(PcapIssue.UNSUPPORTED_DNS)
    client_ip = destination if response else source
    return _Datagram(bytes(udp[8:]), response, client_ip, client_port)


class _DnsNames:
    def __init__(self, message: bytes) -> None:
        self.message = message
        self.decoded: dict[int, tuple[bytes, ...]] = {}

    def read(self, cursor: int) -> tuple[tuple[bytes, ...], int]:
        labels = []
        positions = []
        while cursor < len(self.message):
            size = self.message[cursor]
            if size == 0:
                suffix: tuple[bytes, ...] = ()
                end = cursor + 1
                break
            if size & 0xC0 == 0xC0:
                if cursor + 1 >= len(self.message):
                    raise _PacketIssue(PcapIssue.INVALID_DNS)
                target = ((size & 0x3F) << 8) | self.message[cursor + 1]
                # Only earlier, already decoded DNS label boundaries can be targets.
                suffix = self.decoded.get(target)
                if suffix is None or target >= cursor:
                    raise _PacketIssue(PcapIssue.INVALID_DNS)
                end = cursor + 2
                break
            if size > 63 or cursor + 1 + size > len(self.message):
                raise _PacketIssue(PcapIssue.INVALID_DNS)
            positions.append(cursor)
            labels.append(self.message[cursor + 1:cursor + 1 + size])
            cursor += 1 + size
        else:
            raise _PacketIssue(PcapIssue.INVALID_DNS)
        name = (*labels, *suffix)
        if sum(len(label) + 1 for label in name) + 1 > 255:
            raise _PacketIssue(PcapIssue.INVALID_DNS)
        self.decoded[cursor] = suffix
        for index, position in enumerate(positions):
            self.decoded[position] = name[index:]
        return name, end


@dataclass(frozen=True, slots=True)
class _Dns:
    transaction: int
    name: str
    query_type: int
    response_code: int
    answers: tuple[str, ...]


def _dns(datagram: _Datagram) -> _Dns:
    message = datagram.data
    if len(message) < 12:
        raise _PacketIssue(PcapIssue.INVALID_DNS)
    transaction, flags, questions, answers, authorities, additional = struct.unpack_from("!6H", message)
    if bool(flags & 0x8000) != datagram.response:
        raise _PacketIssue(PcapIssue.INVALID_DNS)
    if flags & 0x0200:
        raise _PacketIssue(PcapIssue.TRUNCATED_DNS)
    records = answers + authorities + additional
    if flags & 0x7840 or questions != 1 or answers > _MAX_ANSWER_RECORDS or records > _MAX_DNS_RECORDS:
        raise _PacketIssue(PcapIssue.UNSUPPORTED_DNS)
    response_code = flags & 0xF
    if not datagram.response and (response_code or records):
        raise _PacketIssue(PcapIssue.UNSUPPORTED_DNS)
    names = _DnsNames(message)
    name, cursor = names.read(12)
    if cursor + 4 > len(message):
        raise _PacketIssue(PcapIssue.INVALID_DNS)
    query_type, query_class = struct.unpack_from("!HH", message, cursor)
    if tuple(label.lower() for label in name) != _NAME or (query_type, query_class) != (1, 1):
        raise _PacketIssue(PcapIssue.OUTSIDE_SCOPE)
    cursor += 4
    addresses = []
    for index in range(records):
        owner, cursor = names.read(cursor)
        if cursor + 10 > len(message):
            raise _PacketIssue(PcapIssue.INVALID_DNS)
        rr_type, rr_class, _, rdlength = struct.unpack_from("!HHIH", message, cursor)
        cursor += 10
        end = cursor + rdlength
        if end > len(message):
            raise _PacketIssue(PcapIssue.INVALID_DNS)
        if rr_type == 41:  # EDNS can change the effective response code.
            raise _PacketIssue(PcapIssue.UNSUPPORTED_DNS)
        if index < answers:
            if (rr_type, rr_class) != (1, 1) or tuple(label.lower() for label in owner) != _NAME:
                raise _PacketIssue(PcapIssue.UNSUPPORTED_DNS)
            if rdlength != 4 or response_code:
                raise _PacketIssue(PcapIssue.INVALID_DNS)
            addresses.append(str(IPv4Address(message[cursor:end])))
        cursor = end
    if cursor != len(message):
        raise _PacketIssue(PcapIssue.INVALID_DNS)
    return _Dns(transaction, ".".join(label.decode("ascii") for label in name), query_type, response_code, tuple(addresses))


def _empty(status: PcapStatus, issue: PcapIssue, resolution: str | None = None) -> PcapResult:
    return PcapResult((), (), PcapHealth(status, 0, 0, 0, resolution, 0, ((issue, 1),)))


def normalize_pcap(
    capture: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1
) -> PcapResult:
    """Decode classic Ethernet v2.4 data in file order and preserve each PCAP record locator.

    Source sequence is the one-based packet ordinal plus the supplied starting
    offset. Nonmatching responses and ambiguous reused transactions remain raw
    evidence only. Clock and endpoint bytes are capture declarations. The health
    receipt carries no collection-window, packet-loss, or containment attestation.
    """
    if not isinstance(capture, bytes):
        raise PcapError("Capture must be supplied as bytes")
    try:
        check_experiment_id(experiment_id)
        check_artifact_id(artifact_id)
    except EvidenceError as exc:
        raise PcapError("Invalid experiment or artifact identity") from exc
    if type(source_sequence_start) is not int or not 1 <= source_sequence_start <= MAX_COUNTER:
        raise PcapError("Invalid starting source sequence")
    if len(capture) > MAX_CAPTURE_BYTES:
        return _empty(PcapStatus.INVALID, PcapIssue.CAPTURE_LIMIT)
    if len(capture) < _FILE_HEADER_BYTES:
        return _empty(PcapStatus.INVALID, PcapIssue.TRUNCATED_FILE)
    capture_format = _CAPTURE_FORMATS.get(capture[:4])
    if capture_format is None:
        return _empty(PcapStatus.UNSUPPORTED, PcapIssue.UNSUPPORTED_FORMAT)
    endian, ticks_per_sec, timestamp_resolution = capture_format
    major, minor, snaplen, linktype = struct.unpack_from(f"{endian}HH8xII", capture, 4)
    if (major, minor, linktype) != (2, 4, 1):
        return _empty(PcapStatus.UNSUPPORTED, PcapIssue.UNSUPPORTED_FORMAT, timestamp_resolution)
    if not snaplen:
        return _empty(PcapStatus.INVALID, PcapIssue.INVALID_FILE_HEADER, timestamp_resolution)

    record_header = struct.Struct(f"{endian}4I")
    raw = memoryview(capture)
    sequence = source_sequence_start
    offset = _FILE_HEADER_BYTES
    records = submicrosecond = queries = 0
    scale = ticks_per_sec // 1_000_000
    issues: Counter[PcapIssue] = Counter()
    events: list[Event] = []
    matches: list[PcapMatch] = []
    transactions: dict[tuple[bytes, int, int, str, int], tuple[str, int] | None] = {}
    while offset < len(raw):
        if records >= MAX_PACKET_RECORDS or sequence > MAX_COUNTER:
            issues[PcapIssue.RECORD_LIMIT] += 1
            break
        if len(raw) - offset < _RECORD_HEADER_BYTES:
            issues[PcapIssue.TRUNCATED_FILE] += 1
            break
        seconds, fraction, captured, original = record_header.unpack_from(raw, offset)
        packet_start = offset + _RECORD_HEADER_BYTES
        end = packet_start + captured
        if not 0 < captured <= original or captured > snaplen:
            issues[PcapIssue.INVALID_RECORD] += 1
            break
        if end > len(raw):
            issues[PcapIssue.TRUNCATED_FILE] += 1
            break
        record_offset, offset = offset, end
        records += 1
        source_sequence = sequence
        sequence += 1
        if fraction >= ticks_per_sec:
            issues[PcapIssue.INVALID_TIMESTAMP] += 1
            continue
        submicrosecond += bool(fraction % scale)
        if captured != original:
            issues[PcapIssue.RECORD_TRUNCATED] += 1
            continue
        if end - record_offset > MAX_EVENT_BYTES:
            issues[PcapIssue.RECORD_LIMIT] += 1
            continue
        try:
            datagram = _udp(raw[packet_start:end])
            dns = _dns(datagram)
        except _PacketIssue as exc:
            issues[exc.issue] += 1
            continue

        key = (datagram.client_ip, datagram.client_port, dns.transaction, dns.name.lower(), dns.query_type)
        event_id = f"pcap-{source_sequence}"
        ticks = seconds * ticks_per_sec + fraction
        payload: dict[str, object] = {"name": dns.name, "query_type": dns.query_type}
        if datagram.response:
            if key not in transactions:
                issues[PcapIssue.UNMATCHED_RESPONSE] += 1
                continue
            previous = transactions[key]
            if previous is None:
                issues[PcapIssue.AMBIGUOUS_RESPONSE] += 1
                continue
            query_id, query_ticks = previous
            if ticks < query_ticks:
                issues[PcapIssue.RESPONSE_CLOCK_ORDER] += 1
                continue
            matches.append(PcapMatch(query_id, event_id))
            transactions[key] = None
            payload.update(response_code=dns.response_code, answers=list(dns.answers))
        else:
            queries += 1
            transactions[key] = None if key in transactions else (event_id, ticks)

        timestamp = (_EPOCH + timedelta(seconds=seconds, microseconds=fraction // scale)).isoformat()
        events.append(Event.from_mapping({
            "schema_version": 1,
            "experiment_id": experiment_id,
            "event_id": event_id,
            "event_type": "dns-response" if datagram.response else "dns-query",
            "collector": PCAP_COLLECTOR.to_dict(),
            "source_sequence": source_sequence,
            "observed_at": {"clock_domain": PCAP_CLOCK_DOMAIN, "basis": "utc", "timestamp": timestamp},
            "raw_ref": {"artifact_id": artifact_id, "offset": record_offset, "length": end - record_offset},
            "payload": payload,
        }))
    status = PcapStatus.PARTIAL if issues.keys() - {PcapIssue.OUTSIDE_SCOPE} else PcapStatus.PARSED
    health = PcapHealth(
        status, records, records - len(events), queries - len(matches), timestamp_resolution, submicrosecond,
        tuple(sorted(issues.items())),
    )
    return PcapResult(tuple(events), tuple(matches), health)
