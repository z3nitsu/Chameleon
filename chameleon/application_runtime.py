# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a closed x86-64 glibc dependency graph using only the supplied bytes."""

from dataclasses import dataclass
from struct import Struct

from .applications import _HEADER, _PROGRAM, _PT_INTERP, _PT_LOAD, _identify
from .config import ConfigurationError

_LOADER = b"ld-linux-x86-64.so.2"
_LIBC = b"libc.so.6"
_LIBM = b"libm.so.6"
_LIBBZ2 = b"libbz2.so.1.0"
_INTERPRETER = b"/lib64/" + _LOADER + b"\0"
_PAGE_SIZE = 4096
_PT_DYNAMIC = 2
_DYNAMIC = Struct("<qQ")
_MAX_ENTRIES = 4096
_DT_NEEDED, _DT_STRTAB, _DT_STRSZ, _DT_SONAME = 1, 5, 10, 14
_DT_FLAGS, _DT_FLAGS_1 = 30, 0x6FFFFFFB
# Exclude search paths, alternate objects, audits and unreviewed extensions.
_TAGS = frozenset({
    *range(1, 15), *range(16, 22), *range(23, 29), _DT_FLAGS, *range(32, 38),
    0x6FFFFEF5, 0x6FFFFFF0, *range(0x6FFFFFF9, 0x70000000),  # GNU hash, versions and relocations
    0x70000000, 0x70000001, 0x70000003,  # x86-64 PLT metadata
})
_FLAGS = 0x2 | 0x8 | 0x10  # SYMBOLIC, BIND_NOW, STATIC_TLS
_FLAGS_1 = 0x1 | 0x8 | 0x20 | 0x40 | 0x1000 | 0x08000000  # NOW, NODELETE, INITFIRST, NOOPEN, NODUMP, PIE


@dataclass(frozen=True, slots=True)
class _Segment:
    offset: int
    address: int
    size: int
    memory: int


def _mapped_offset(loads: list[_Segment], address: int, size: int) -> int:
    """Require one unambiguous mapping, including the guest's page granularity."""
    end = address + size
    if not size or end > 1 << 64:
        raise ConfigurationError("Invalid ELF runtime address range")
    result = None
    for load in loads:
        first = load.address // _PAGE_SIZE
        last = (load.address + load.memory - 1) // _PAGE_SIZE
        if not load.memory or first > (end - 1) // _PAGE_SIZE or last < address // _PAGE_SIZE:
            continue
        if result is not None or address < load.address or end > load.address + load.size:
            raise ConfigurationError("ELF runtime metadata lacks a unique file-backed mapping")
        result = load.offset + address - load.address
    if result is None:
        raise ConfigurationError("ELF runtime metadata is outside the file-backed segments")
    return result


def _declarations(raw: bytes, segment: _Segment) -> tuple[dict[int, int], list[int]]:
    fields: dict[int, int] = {}
    dependencies = []
    end = segment.offset + segment.size
    for offset in range(segment.offset, end, _DYNAMIC.size):
        tag, value = _DYNAMIC.unpack_from(raw, offset)
        if tag == 0:
            if value or any(memoryview(raw)[offset + _DYNAMIC.size:end]):
                raise ConfigurationError("Invalid ELF dynamic table padding")
            break
        if tag == _DT_NEEDED:
            if len(dependencies) >= 2:
                raise ConfigurationError("Too many guest runtime dependencies")
            dependencies.append(value)
            continue
        if tag not in _TAGS or tag in fields:
            raise ConfigurationError("Unsupported or repeated ELF dynamic declaration")
        fields[tag] = value
    else:
        raise ConfigurationError("Unterminated ELF dynamic table")
    if fields.get(_DT_FLAGS, 0) & ~_FLAGS or fields.get(_DT_FLAGS_1, 0) & ~_FLAGS_1:
        raise ConfigurationError("Unsupported ELF dynamic flags")
    if _DT_STRTAB not in fields or _DT_STRSZ not in fields:
        raise ConfigurationError("Missing ELF dynamic string table")
    return fields, dependencies


def _check_image(raw: bytes, *, soname: bytes | None, needed: tuple[bytes, ...]) -> None:
    if type(raw) is not bytes:
        raise ConfigurationError("Expected immutable ELF runtime bytes")
    info = _identify(raw, entryless_library=soname in (_LIBM, _LIBBZ2))
    if soname is not None and info["elf_type"] != "ET_DYN":
        raise ConfigurationError("Guest runtime libraries must be shared objects")
    header = _HEADER.unpack_from(raw)
    loads: list[_Segment] = []
    dynamic = interpreter = None
    for i in range(header[10]):
        kind, _, offset, address, _, size, memory, _ = _PROGRAM.unpack_from(raw, header[5] + i * _PROGRAM.size)
        if kind == _PT_LOAD:
            if (address - offset) % _PAGE_SIZE:
                raise ConfigurationError("Misaligned guest runtime load segment")
            loads.append(_Segment(offset, address, size, memory))
        elif kind == _PT_INTERP:
            interpreter = _Segment(offset, address, size, memory)
        elif kind == _PT_DYNAMIC:
            if dynamic is not None:
                raise ConfigurationError("Multiple ELF dynamic segments")
            dynamic = _Segment(offset, address, size, memory)

    # glibc itself may carry the same interpreter as the application.
    if interpreter is None:
        if soname is None:
            raise ConfigurationError("A dynamic guest application requires an interpreter")
    elif (
        soname == _LOADER or raw[interpreter.offset:interpreter.offset + interpreter.size] != _INTERPRETER
        or _mapped_offset(loads, interpreter.address, interpreter.size) != interpreter.offset
    ):
        raise ConfigurationError("Unsupported guest runtime interpreter")
    if (
        dynamic is None or dynamic.size != dynamic.memory or dynamic.size % _DYNAMIC.size
        or not 1 <= dynamic.size // _DYNAMIC.size <= _MAX_ENTRIES
        or _mapped_offset(loads, dynamic.address, dynamic.size) != dynamic.offset
    ):
        raise ConfigurationError("Invalid ELF dynamic segment")
    fields, offsets = _declarations(raw, dynamic)
    start = _mapped_offset(loads, fields[_DT_STRTAB], fields[_DT_STRSZ])
    end = start + fields[_DT_STRSZ]
    if (start < dynamic.offset + dynamic.size and dynamic.offset < end) or raw[start] or raw[end - 1]:
        raise ConfigurationError("Invalid ELF dynamic string table")

    def name_at(offset: int) -> bytes:
        # Bound reads by the longest permitted name, even for oversized string tables.
        if offset >= end - start:
            raise ConfigurationError("Guest runtime name is outside the string table")
        stop = raw.find(b"\0", start + offset, min(end, start + offset + len(_LOADER) + 1))
        if stop < 0:
            raise ConfigurationError("Invalid guest runtime name")
        return raw[start + offset:stop]

    declared = name_at(fields[_DT_SONAME]) if _DT_SONAME in fields else None
    if declared != soname or sorted(name_at(offset) for offset in offsets) != sorted(needed):
        raise ConfigurationError("Missing or unsupported guest runtime dependency or object name")


def validate_runtime(application: bytes, loader: bytes, libc: bytes, libm: bytes | None = None,
                     *, libbz2: bytes | None = None) -> None:
    """Check declared dependencies only. Provenance and ABI compatibility require separate review."""
    if libm is not None and libbz2 is not None:
        raise ConfigurationError("Select a single guest library profile")
    needed = (_LIBC,)
    if libm is not None:
        needed += (_LIBM,)
    if libbz2 is not None:
        needed += (_LIBBZ2,)
    _check_image(application, soname=None, needed=needed)
    _check_image(loader, soname=_LOADER, needed=())
    _check_image(libc, soname=_LIBC, needed=(_LOADER,))
    if libm is not None:
        _check_image(libm, soname=_LIBM, needed=(_LIBC, _LOADER))
    if libbz2 is not None:
        _check_image(libbz2, soname=_LIBBZ2, needed=(_LIBC,))
