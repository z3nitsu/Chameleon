# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, offline identity checks for reviewed x64 Windows applications."""

from hashlib import sha256
from pathlib import Path
import re
import struct

from .config import ConfigurationError
from .evidence_manifest import canonical_json
from .local_input import read_local_input


MAX_APPLICATION_BYTES = 64 * 1024**2
_COFF = struct.Struct("<4sHH12xHH")
_SECTION = struct.Struct("<8xIIII12xI")
_SUBSYSTEM = {2: "gui", 3: "console"}
_INVALID = "Expected a supported x64 Windows PE32+ application layout"


def _aligned(size: int, alignment: int) -> int:
    return (size + alignment - 1) // alignment * alignment


def _layout(raw: bytes) -> tuple[str, int, int]:
    """Check file and image ranges without mapping an image or resolving imports."""
    if len(raw) < 64 or raw[:2] != b"MZ":
        raise ConfigurationError(_INVALID)
    pe, = struct.unpack_from("<I", raw, 60)
    optional = pe + _COFF.size
    if pe < 64 or optional + 240 > len(raw):
        raise ConfigurationError(_INVALID)
    signature, machine, count, size, flags = _COFF.unpack_from(raw, pe)
    if (
        signature != b"PE\0\0" or machine != 0x8664 or not 1 <= count <= 96 or size != 240
        or not flags & 0x0002 or flags & (0x0100 | 0x1000 | 0x2000)  # 32-bit, system or DLL.
    ):
        raise ConfigurationError(_INVALID)

    magic, = struct.unpack_from("<H", raw, optional)
    entry, = struct.unpack_from("<I", raw, optional + 16)
    memory_align, file_align = struct.unpack_from("<II", raw, optional + 32)
    image, headers = struct.unpack_from("<II", raw, optional + 56)
    subsystem, = struct.unpack_from("<H", raw, optional + 68)
    directories, = struct.unpack_from("<I", raw, optional + 108)
    table = optional + size
    if (
        magic != 0x20B or directories != 16 or subsystem not in _SUBSYSTEM
        or not 512 <= file_align <= 65536 or file_align & (file_align - 1)
        or memory_align < max(4096, file_align) or memory_align & (memory_align - 1)
        or headers != _aligned(table + count * _SECTION.size, file_align) or headers > len(raw)
        or not 0 < image < 2**31
    ):
        raise ConfigurationError(_INVALID)

    next_address = _aligned(headers, memory_align)
    file_end = headers
    backed_entry = False
    for index in range(count):
        virtual, address, length, offset, attributes = _SECTION.unpack_from(raw, table + index * _SECTION.size)
        if not virtual or address != next_address:
            raise ConfigurationError(_INVALID)
        next_address = _aligned(address + max(virtual, length), memory_align)
        if not length:
            if offset:
                raise ConfigurationError(_INVALID)
            continue
        if length % file_align or offset % file_align or offset < file_end or offset + length > len(raw):
            raise ConfigurationError(_INVALID)
        file_end = offset + length
        # Exclude both on-disk padding and memory-only zero fill.
        if address <= entry < address + min(virtual, length) and attributes & 0x20000000:
            backed_entry = True
    if not backed_entry or next_address != image:
        raise ConfigurationError(_INVALID)
    return _SUBSYSTEM[subsystem], count, image


def inspect_application(path: Path, *, sha256_pin: str) -> dict[str, object]:
    """Return a path-independent descriptor. This check never authorizes execution."""
    if type(sha256_pin) is not str or not re.fullmatch("[0-9a-f]{64}", sha256_pin):
        raise ConfigurationError("Supply a lowercase Windows application SHA-256")
    raw = read_local_input(path, limit=MAX_APPLICATION_BYTES, label="Windows application")
    if sha256(raw).hexdigest() != sha256_pin:
        raise ConfigurationError("Windows application does not match the expected SHA-256")
    subsystem, count, image = _layout(raw)
    application = {
        "sha256": sha256_pin, "bytes": len(raw), "format": "pe32+", "architecture": "x86_64",
        "subsystem": subsystem, "sections": count, "image_bytes": image,
    }
    return {
        "ok": True, "guest_started": False, "execution_allowed": False,
        "application": application, "descriptor_sha256": sha256(canonical_json(application)).hexdigest(),
    }
