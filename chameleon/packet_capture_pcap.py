# SPDX-License-Identifier: GPL-3.0-or-later
"""Encode a bounded prefix of complete Ethernet observations as classic PCAP."""

from collections.abc import Iterator
from dataclasses import dataclass
import struct

from .pcap import MAX_CAPTURE_BYTES, MAX_PACKET_RECORDS, PcapError, PcapIssue


PCAP_SNAPLEN = 576
MAX_MANAGED_PCAP_BYTES = min(256 * 1024, MAX_CAPTURE_BYTES)
MAX_MANAGED_PCAP_RECORDS = min(512, MAX_PACKET_RECORDS)

_ETHERNET_HEADER_BYTES = 14
_MAX_TIMESTAMP_SECONDS = 2**32 - 1
_NANOSECONDS_PER_SECOND = 1_000_000_000
_NANOSECOND_MAGIC = 0xA1B23C4D
_LINKTYPE_ETHERNET = 1
_FILE_HEADER = struct.pack("<IHH4I", _NANOSECOND_MAGIC, 2, 4, 0, 0, PCAP_SNAPLEN, _LINKTYPE_ETHERNET)
_RECORD_HEADER = struct.Struct("<4I")


class PacketCapturePcapError(PcapError):
    """The supplied bytes or timestamp do not fit the capture format."""


class PacketCapturePcapLimit(PacketCapturePcapError):
    """The next observation would exceed a fixed managed capture bound."""

    def __init__(self, reason: PcapIssue) -> None:
        self.reason = reason
        super().__init__(f"The managed PCAP reached its {reason.value} bound")


@dataclass(frozen=True, slots=True)
class ManagedPcapRecord:
    """A complete captured frame with its original timestamp and raw record range."""

    seconds: int
    nanoseconds: int
    frame: bytes
    offset: int
    length: int


def iter_managed_pcap(raw: bytes) -> Iterator[ManagedPcapRecord]:
    """Iterate the exact bounded format written by PacketCapturePcap."""
    if type(raw) is not bytes or len(raw) > MAX_MANAGED_PCAP_BYTES or not raw.startswith(_FILE_HEADER):
        raise PacketCapturePcapError("The capture differs from the bounded managed Ethernet PCAP format")
    offset = len(_FILE_HEADER)
    for _ in range(MAX_MANAGED_PCAP_RECORDS):
        if offset == len(raw):
            return
        if len(raw) - offset < _RECORD_HEADER.size:
            raise PacketCapturePcapError("The managed PCAP ends inside a packet record header")
        seconds, nanoseconds, captured, original = _RECORD_HEADER.unpack_from(raw, offset)
        start = offset + _RECORD_HEADER.size
        end = start + captured
        if (
            nanoseconds >= _NANOSECONDS_PER_SECOND or captured != original
            or not _ETHERNET_HEADER_BYTES <= captured <= PCAP_SNAPLEN or end > len(raw)
        ):
            raise PacketCapturePcapError("The managed PCAP contains a malformed or incomplete packet record")
        yield ManagedPcapRecord(seconds, nanoseconds, raw[start:end], offset, end - offset)
        offset = end
    if offset != len(raw):
        raise PacketCapturePcapError("The managed PCAP exceeds its packet record bound")


class PacketCapturePcap:
    """Keep complete records in caller observation order for one run.

    The caller supplies complete Ethernet frames and their measured Unix
    timestamps, and owns the capture scope, truncation and loss detection.
    An exceeded capacity seals the retained prefix against further appends.
    Encoding bytes alone provides no completeness or clock attestation.
    """

    __slots__ = ("_capture", "_limit", "_record_count")

    def __init__(self) -> None:
        self._capture = bytearray(_FILE_HEADER)
        self._limit: PcapIssue | None = None
        self._record_count = 0

    @property
    def record_count(self) -> int:
        return self._record_count

    @property
    def size_bytes(self) -> int:
        return len(self._capture)

    @property
    def limit(self) -> PcapIssue | None:
        """Report the first omitted observation's capacity reason, if any."""
        return self._limit

    def append(self, frame: bytes, *, seconds: int, nanoseconds: int) -> None:
        """Append one untruncated frame and its original timestamp."""
        if self._limit is not None:
            raise PacketCapturePcapLimit(self._limit)
        if type(frame) is not bytes or not _ETHERNET_HEADER_BYTES <= len(frame) <= PCAP_SNAPLEN:
            raise PacketCapturePcapError("An observation requires complete Ethernet bytes within the snap length")
        if (
            type(seconds) is not int or not 0 <= seconds <= _MAX_TIMESTAMP_SECONDS
            or type(nanoseconds) is not int or not 0 <= nanoseconds < _NANOSECONDS_PER_SECOND
        ):
            raise PacketCapturePcapError("An observation requires a representable Unix second and nanosecond fraction")
        frame_bytes = len(frame)
        if self._record_count >= MAX_MANAGED_PCAP_RECORDS:
            self._limit = PcapIssue.RECORD_LIMIT
        elif self.size_bytes + _RECORD_HEADER.size + frame_bytes > MAX_MANAGED_PCAP_BYTES:
            self._limit = PcapIssue.CAPTURE_LIMIT
        if self._limit is not None:
            raise PacketCapturePcapLimit(self._limit)
        self._capture.extend(_RECORD_HEADER.pack(seconds, nanoseconds, frame_bytes, frame_bytes) + frame)
        self._record_count += 1

    def to_bytes(self) -> bytes:
        """Return an immutable snapshot of the retained PCAP bytes."""
        return bytes(self._capture)
