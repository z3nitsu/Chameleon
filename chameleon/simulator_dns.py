# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and verify the closed DNS readiness exchange for the simulator fixture."""

from __future__ import annotations

from ipaddress import IPv4Address
from struct import Struct
from typing import Literal

from .pcap import _DnsNames, _PacketIssue
from .simulation import FIXTURE_ZONE, SIMULATOR_ADDRESS


DNS_REPLY_LIMIT = 512
_HEADER = Struct("!6H")
_QUESTION_TYPE = Struct("!HH")
_RECORD_HEADER = Struct("!HHIH")
_A, _NS, _SOA, _IN = 1, 2, 6, 1
_AUTHORITATIVE_REPLY = 0x8400  # QR and AA only, before adding the expected rcode.
_NXDOMAIN = 3
_SOA_COUNTER_BYTES = 20  # Five unsigned 32-bit fields after the two domain names.
_ZONE = tuple(label.encode("ascii") for label in FIXTURE_ZONE.split("."))
_NAMESERVER = (b"ns", *_ZONE)
_HOSTMASTER = (b"hostmaster", *_ZONE)
_QUESTION_NAME = b"".join(bytes((len(label),)) + label for label in _ZONE) + b"\0"
_QUESTION = _QUESTION_NAME + _QUESTION_TYPE.pack(_A, _IN)
_ADDRESS = IPv4Address(SIMULATOR_ADDRESS).packed


class SimulatorDnsError(ValueError):
    """The supplied fixture DNS transaction or reply is invalid."""


def _transaction(value: int) -> None:
    if type(value) is not int or not 0 <= value <= 0xFFFF:
        raise SimulatorDnsError("A DNS transaction requires an unsigned 16-bit integer")


def build_dns_readiness_query(transaction: int) -> bytes:
    """Return a fixed simulator IN A query without recursion or EDNS."""
    _transaction(transaction)
    return _HEADER.pack(transaction, 0, 1, 0, 0, 0) + _QUESTION


def _read_name(names: _DnsNames, offset: int) -> tuple[tuple[bytes, ...], int]:
    labels, end = names.read(offset)
    return tuple(label.lower() for label in labels), end


def _read_record(
    names: _DnsNames, offset: int, expected_owner: tuple[bytes, ...], expected_type: int,
) -> tuple[int, int]:
    owner, offset = _read_name(names, offset)
    start = offset + _RECORD_HEADER.size
    if start > len(names.message):
        raise SimulatorDnsError("Truncated simulator DNS record header")
    kind, record_class, _, length = _RECORD_HEADER.unpack_from(names.message, offset)
    end = start + length
    if end > len(names.message):
        raise SimulatorDnsError("Truncated simulator DNS record data")
    if owner != expected_owner or (kind, record_class) != (expected_type, _IN):
        raise SimulatorDnsError("Unexpected simulator DNS record owner, type, or class")
    return start, end


def _read_address(names: _DnsNames, offset: int, owner: tuple[bytes, ...]) -> int:
    start, end = _read_record(names, offset, owner, _A)
    if names.message[start:end] != _ADDRESS:
        raise SimulatorDnsError("A simulator DNS address differs from the enrolled endpoint")
    return end


def _read_nameserver(names: _DnsNames, offset: int) -> int:
    start, end = _read_record(names, offset, _ZONE, _NS)
    target, next_offset = _read_name(names, start)
    if target != _NAMESERVER or next_offset != end:
        raise SimulatorDnsError("Unexpected simulator DNS authority nameserver data")
    return end


def _read_soa(names: _DnsNames, offset: int) -> int:
    start, end = _read_record(names, offset, _ZONE, _SOA)
    mname, next_offset = _read_name(names, start)
    if mname != _NAMESERVER or next_offset >= end:
        raise SimulatorDnsError("Unexpected simulator DNS SOA nameserver data")
    rname, next_offset = _read_name(names, next_offset)
    if rname != _HOSTMASTER or next_offset + _SOA_COUNTER_BYTES != end:
        raise SimulatorDnsError("Unexpected simulator DNS SOA hostmaster or counter data")
    return end


def verify_dns_readiness_reply(
    raw: bytes, *, transaction: int, expected: Literal["address", "nxdomain"],
) -> None:
    """Require a bounded, authoritative reply for the same fixed question.

    Supports the reviewed zone's authority records. Transport framing and peer
    attribution belong to the caller.
    """
    _transaction(transaction)
    if type(expected) is not str or expected not in ("address", "nxdomain"):
        raise SimulatorDnsError("An approved simulator DNS response is required")
    if type(raw) is not bytes or not _HEADER.size <= len(raw) <= DNS_REPLY_LIMIT:
        raise SimulatorDnsError("The simulator DNS reply must be a bounded DNS message")
    reply_id, flags, questions, answers, authority, additional = _HEADER.unpack_from(raw)
    if reply_id != transaction or questions != 1:
        raise SimulatorDnsError("The simulator DNS reply does not match the readiness transaction")
    wants_address = expected == "address"
    expected_flags = _AUTHORITATIVE_REPLY if wants_address else _AUTHORITATIVE_REPLY | _NXDOMAIN
    if flags != expected_flags:
        raise SimulatorDnsError("Unexpected simulator DNS response flags or response code")
    if answers != int(wants_address) or authority > 1 or additional > (authority if wants_address else 0):
        raise SimulatorDnsError("Unexpected simulator DNS section counts")

    names = _DnsNames(raw)
    try:
        name, offset = _read_name(names, _HEADER.size)
        end = offset + _QUESTION_TYPE.size
        if name != _ZONE or end > len(raw) or _QUESTION_TYPE.unpack_from(raw, offset) != (_A, _IN):
            raise SimulatorDnsError("The simulator DNS reply does not echo the fixed IN A question")
        offset = end
        if wants_address:
            offset = _read_address(names, offset, _ZONE)
            if authority:
                offset = _read_nameserver(names, offset)
            if additional:
                offset = _read_address(names, offset, _NAMESERVER)
        elif authority:
            offset = _read_soa(names, offset)
    except _PacketIssue as exc:
        raise SimulatorDnsError("Invalid DNS name or compression in the simulator reply") from exc
    if offset != len(raw):
        raise SimulatorDnsError("Trailing bytes in the simulator DNS reply")
