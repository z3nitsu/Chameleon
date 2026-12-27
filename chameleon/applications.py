# SPDX-License-Identifier: GPL-3.0-or-later
"""Identify and retain bounded ELF inputs without loading or executing them."""

from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from struct import Struct
import sys

from .boot_artifacts import _state
from .config import ConfigurationError
from .evidence import EvidenceError, _read_regular
from .linux_file_publication import private_receipt_output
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


def _check_windows_path(path: Path) -> None:
    from ctypes import windll

    if (
        not re.fullmatch("[A-Za-z]:", path.drive)
        or windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 6)  # Removable, fixed or RAM disk.
        or any(
            ":" in part or part.rstrip(" .") != part
            or (os.path.isreserved(part) if hasattr(os.path, "isreserved") else Path(part).is_reserved())
            for part in path.parts[1:]
        )
    ):
        raise ConfigurationError("Choose a local application file")


def _source(path: Path) -> bytes:
    if sys.platform == "linux":
        return read_operator_file(path, limit=MAX_APPLICATION_BYTES, label="application")
    try:
        absolute = path.absolute()
        if os.name == "nt":
            _check_windows_path(absolute)
        for component in (*reversed(absolute.parents), absolute):
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ConfigurationError("Application paths cannot contain links")
        with _read_regular(absolute, MAX_APPLICATION_BYTES) as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(info, opened):
                raise ConfigurationError("Application changed before inspection")
            before = _state(opened, exact=True)
            raw = stream.read(MAX_APPLICATION_BYTES + 1)
            if (
                len(raw) != info.st_size or _state(os.fstat(stream.fileno()), exact=True) != before
                or _state(absolute.lstat(), exact=True) != _state(info, exact=True)
            ):
                raise ConfigurationError("Application changed during inspection")
            return raw
    except ConfigurationError:
        raise
    except (EvidenceError, OSError, ValueError) as exc:
        raise ConfigurationError("Could not safely read a bounded local application file") from exc


def inspect_application(source: Path) -> dict[str, object]:
    return _identify(_source(source))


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
    raw = _source(source)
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
