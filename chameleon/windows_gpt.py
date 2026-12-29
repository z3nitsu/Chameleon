# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the mirrored GPT layout of a pinned, offline Windows raw disk."""

import os
import struct
from uuid import UUID
from zlib import crc32

from .config import ConfigurationError


SECTOR_BYTES = 512
_HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")
_SLOTS = 128
_WIDTH = 128
_TABLE_SECTORS = _SLOTS * _WIDTH // SECTOR_BYTES
_ZERO_GUID = bytes(16)
_EFI = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
_BASIC_DATA = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"


def has_windows_partitions(layout: list[dict[str, int | str]]) -> bool:
    """Apply the same minimum partition policy to cold and writable copies."""
    return {_EFI, _BASIC_DATA} <= {part["type_guid"] for part in layout}


def _require(condition: bool) -> None:
    if not condition:
        raise ConfigurationError("Windows disk has an unsupported or inconsistent GPT layout")


def _read(fd: int, lba: int, sectors: int = 1) -> bytes:
    size = sectors * SECTOR_BYTES
    data = os.pread(fd, size, lba * SECTOR_BYTES)
    _require(len(data) == size)
    return data


def _mirror(fd: int, last: int, *, backup: bool) -> tuple[bytes, int, int, bytes]:
    here, peer, array = (last, 1, last - _TABLE_SECTORS) if backup else (1, last, 2)
    block = _read(fd, here)
    (magic, revision, size, checksum, reserved, own, other, first, final,
     disk_id, start, count, width, array_crc) = _HEADER.unpack_from(block)
    _require(magic == b"EFI PART" and revision == 0x10000 and size == _HEADER.size)
    _require(reserved == 0 and not any(block[size:]) and disk_id != _ZERO_GUID)
    _require(crc32(block[:16] + bytes(4) + block[20:size]) == checksum)
    _require((own, other, start) == (here, peer, array))
    _require(2 + _TABLE_SECTORS <= first <= final < last - _TABLE_SECTORS)
    _require((count, width) == (_SLOTS, _WIDTH))
    # Read only fixed-size metadata at known positions, even for hostile headers.
    table = _read(fd, array, _TABLE_SECTORS)
    _require(crc32(table) == array_crc)
    return disk_id, first, final, table


def inspect_gpt(fd: int, disk_bytes: int) -> list[dict[str, int | str]]:
    """Check the 512-byte sector Setup profile on an already held raw disk."""
    _require(disk_bytes % SECTOR_BYTES == 0 and os.fstat(fd).st_size == disk_bytes)
    last = disk_bytes // SECTOR_BYTES - 1
    _require(2 * _TABLE_SECTORS + 3 <= last <= 0xffffffff)
    mbr = _read(fd, 0)
    _require(mbr[510:] == b"\x55\xaa" and not any(mbr[462:510]))
    active, kind, start, extent = struct.unpack_from("<B3xB3xII", mbr, 446)
    # Windows Setup can write the all-ones extent even on a small disk.
    # Only the pinned file size determines the backup header position.
    _require((active, kind, start) == (0, 0xee, 1) and extent in (last, 0xffffffff))
    primary = _mirror(fd, last, backup=False)
    _require(primary == _mirror(fd, last, backup=True))
    disk_id, first, final, table = primary
    seen = {_ZERO_GUID, disk_id}
    partitions = []
    ranges = []
    for index in range(_SLOTS):
        entry = table[index * _WIDTH:(index + 1) * _WIDTH]
        kind, identity, start, end = struct.unpack_from("<16s16sQQ", entry)
        if kind == _ZERO_GUID:
            _require(not any(entry))
            continue
        _require(identity not in seen and first <= start <= end <= final)
        seen.add(identity)
        ranges.append((start, end))
        partitions.append({
            "index": index + 1, "type_guid": str(UUID(bytes_le=kind)),
            "offset_bytes": start * SECTOR_BYTES, "length_bytes": (end - start + 1) * SECTOR_BYTES,
        })
    ranges.sort()
    _require(all(left[1] < right[0] for left, right in zip(ranges, ranges[1:])))
    return partitions
