# SPDX-License-Identifier: GPL-3.0-or-later
"""Identify and retain bounded ELF inputs without loading or executing them."""

from hashlib import sha256
from pathlib import Path
import re
from struct import Struct
import sys

from .config import ConfigurationError
from .evidence import EvidenceError
from .linux_file_publication import private_receipt_output
from .local_input import read_local_input
from .operator_files import read_operator_file

MAX_APPLICATION_BYTES = 16 * 1024 * 1024
_FRAME = b"CHAMELEON-APPLICATION\x00\x01"
_HEADER = Struct("<16sHHIQQQIHHHHHH")
_PROGRAM = Struct("<IIQQQQQQ")
_PT_LOAD, _PT_INTERP = 1, 3


def _identify(raw: bytes, *, entryless_library: bool = False) -> dict[str, object]:
    """Check file-backed code and segment bounds without resolving dependencies."""
    if not _HEADER.size <= len(raw) <= MAX_APPLICATION_BYTES:
        raise ConfigurationError("Application size is outside the supported range")
    ident, kind, machine, version, entry, table, _, _, header, stride, count, *_ = _HEADER.unpack_from(raw)
    if (
        ident[:7] != b"\x7fELF\x02\x01\x01" or ident[7] not in (0, 3)
        or machine != 62 or kind not in (2, 3) or version != 1
        or header != _HEADER.size or stride != _PROGRAM.size or not 1 <= count <= 128
        or table < header or table + stride * count > len(raw)
    ):
        raise ConfigurationError("Expected a supported little-endian x86-64 ELF executable")
    if entryless_library and (kind != 3 or entry != 0):
        raise ConfigurationError("Expected a shared library without an entry point")
    has_code = has_interpreter = False
    for index in range(count):
        segment, flags, offset, address, _, size, memory, alignment = _PROGRAM.unpack_from(raw, table + stride * index)
        if not segment:
            continue
        if offset + size > len(raw):
            raise ConfigurationError("ELF segment extends outside the application")
        if segment == _PT_LOAD:
            if (
                size > memory or address + memory > 1 << 64
                or alignment > 1 and (alignment & (alignment - 1) or (address - offset) % alignment)
            ):
                raise ConfigurationError("Invalid ELF load segment")
            if flags & 1 and size and (entryless_library or entry and address <= entry < address + size):
                has_code = True
        elif segment == _PT_INTERP:
            if entryless_library or has_interpreter or not 3 <= size <= 4096:
                raise ConfigurationError("Invalid ELF interpreter segment")
            path = raw[offset:offset + size]
            if not path.startswith(b"/") or not path.endswith(b"\0") or b"\0" in path[:-1]:
                raise ConfigurationError("Invalid ELF interpreter reference")
            has_interpreter = True
    if not has_code:
        if entryless_library:
            raise ConfigurationError("Guest library lacks an executable file-backed segment")
        raise ConfigurationError("ELF entry must lie in an executable file-backed segment")
    return {
        "ok": True, "schema_version": 1, "execution_allowed": False,
        "application_sha256": sha256(raw).hexdigest(), "size_bytes": len(raw),
        "architecture": "x86_64", "elf_type": "ET_EXEC" if kind == 2 else "ET_DYN",
        "has_interpreter": has_interpreter,
    }


def inspect_application(source: Path) -> dict[str, object]:
    return _identify(read_local_input(source, limit=MAX_APPLICATION_BYTES, label="application"))


def _entry(store: Path, pin: str) -> Path:
    if sys.platform != "linux":
        raise ConfigurationError("Application storage requires Linux")
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise ConfigurationError("Supply a lowercase application SHA-256 digest")
    return store.absolute() / f"{pin}.cham"


def _pinned(raw: bytes, pin: str) -> dict[str, object]:
    if sha256(raw).hexdigest() != pin:
        raise ConfigurationError("Application does not match the supplied digest")
    return _identify(raw)


def import_application(source: Path, store: Path, pin: str) -> dict[str, object]:
    """Publish the checked bytes once, with a versioned non-ELF prefix."""
    destination = _entry(store, pin)
    raw = read_local_input(source, limit=MAX_APPLICATION_BYTES, label="application")
    result = _pinned(raw, pin)
    try:
        with private_receipt_output(destination) as publish:
            publish(_FRAME + raw)
    except (OSError, EvidenceError) as exc:
        raise ConfigurationError("Could not publish a new application in the private store") from exc
    return result


def _read_application(store: Path, pin: str) -> tuple[bytes, dict[str, object]]:
    framed = read_operator_file(
        _entry(store, pin), limit=MAX_APPLICATION_BYTES + len(_FRAME), label="stored application", private=True,
    )
    if not framed.startswith(_FRAME):
        raise ConfigurationError("Invalid stored application format")
    raw = framed[len(_FRAME):]
    return raw, _pinned(raw, pin)


def verify_application(store: Path, pin: str) -> dict[str, object]:
    return _read_application(store, pin)[1]
