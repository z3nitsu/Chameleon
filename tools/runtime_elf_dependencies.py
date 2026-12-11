# SPDX-License-Identifier: GPL-3.0-or-later
"""Read dependencies from native runtime files without invoking an ELF loader."""

from dataclasses import dataclass

from . import build_blackout_probe as probe
from .build_blackout_smoke import SmokeBuildError, _COMPONENT, _SHARED_OBJECT, _validate_native


_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_STRSZ = 10
_DT_FLAGS = 30
_DT_FLAGS_1 = 0x6FFFFFFB
_DF_ORIGIN = 0x1
# NOW, NODELETE, INITFIRST, NOOPEN, NODUMP, and PIE do not change search order or paths.
_REVIEWED_FLAGS_1 = 0x1 | 0x8 | 0x20 | 0x40 | 0x1000 | 0x08000000
_UNSUPPORTED_TAGS = frozenset({
    15, 29,                                # DT_RPATH, DT_RUNPATH
    0x6FFFFEFA, 0x6FFFFEFB, 0x6FFFFEFC,     # DT_CONFIG, DT_DEPAUDIT, DT_AUDIT
    0x7FFFFFFD, 0x7FFFFFFF,                 # DT_AUXILIARY, DT_FILTER
})
_SINGLETON_TAGS = frozenset({_DT_STRTAB, _DT_STRSZ, _DT_FLAGS, _DT_FLAGS_1})
_MAX_DYNAMIC_ENTRIES = 4096
_MAX_COMPONENT_BYTES = 128


@dataclass(frozen=True, slots=True)
class _Segment:
    offset: int
    address: int
    file_bytes: int
    memory_bytes: int


def _mapped_offset(loads: list[_Segment], address: int, size: int) -> int:
    end = address + size
    if size <= 0 or end > 2**64:
        raise SmokeBuildError("An ELF dynamic range exceeds its address bounds")
    result = None
    for segment in loads:
        if not segment.memory_bytes or segment.address >= end or segment.address + segment.memory_bytes <= address:
            continue
        if result is not None or address < segment.address or end > segment.address + segment.file_bytes:
            raise SmokeBuildError("An ELF dynamic range lacks a unique file-backed load mapping")
        result = segment.offset + address - segment.address
    if result is None:
        raise SmokeBuildError("An ELF dynamic range is outside the file-backed load mappings")
    return result


def elf_dependencies(
    path: str, data: bytes, *, executables: frozenset[str], dynamic_programs: frozenset[str],
) -> tuple[str, ...]:
    """Return reviewed DT_NEEDED basenames in their original dynamic-table order."""
    if type(path) is not str or type(data) is not bytes:
        raise SmokeBuildError("Native dependency inspection requires a runtime path and ELF bytes")
    _validate_native(path, data, executables=executables, dynamic_programs=dynamic_programs)
    _, _, _, _, _, ph_offset, _, _, _, ph_size, ph_count, _, _, _ = probe._ELF_HEADER.unpack_from(data)
    loads: list[_Segment] = []
    dynamic = None
    has_interpreter = False
    for index in range(ph_count):
        kind, _, offset, address, _, file_bytes, memory_bytes, align = probe._PROGRAM_HEADER.unpack_from(
            data, ph_offset + index * ph_size,
        )
        if kind == probe._PT_LOAD:
            if align > 1 and (align & (align - 1) or (address - offset) % align):
                raise SmokeBuildError("A native runtime file has a misaligned ELF load segment")
            loads.append(_Segment(offset, address, file_bytes, memory_bytes))
        elif kind == probe._PT_INTERP:
            has_interpreter = True
        elif kind == probe._PT_DYNAMIC:
            if dynamic is not None:
                raise SmokeBuildError("A native runtime file has multiple ELF dynamic segments")
            dynamic = _Segment(offset, address, file_bytes, memory_bytes)
    if dynamic is None:
        if has_interpreter or path in dynamic_programs:
            raise SmokeBuildError("A dynamic runtime file lacks its ELF dynamic segment")
        if not any(segment.file_bytes for segment in loads):
            raise SmokeBuildError("A native runtime file has no file-backed ELF load segment")
        return ()

    size = probe._DYNAMIC_ENTRY.size
    if (
        dynamic.file_bytes % size or not 0 < dynamic.file_bytes // size <= _MAX_DYNAMIC_ENTRIES
        or dynamic.file_bytes > dynamic.memory_bytes or dynamic.address + dynamic.memory_bytes > 2**64
        or _mapped_offset(loads, dynamic.address, dynamic.file_bytes) != dynamic.offset
    ):
        raise SmokeBuildError("A native runtime file has an invalid ELF dynamic segment")
    dynamic_end = dynamic.offset + dynamic.file_bytes
    declarations: dict[int, int] = {}
    needed: list[int] = []
    for offset in range(dynamic.offset, dynamic_end, size):
        tag, value = probe._DYNAMIC_ENTRY.unpack_from(data, offset)
        if tag == _DT_NULL:
            if value or any(memoryview(data)[offset + size:dynamic_end]):
                raise SmokeBuildError("The ELF dynamic terminator or padding is not zero")
            break
        if tag in _UNSUPPORTED_TAGS:
            raise SmokeBuildError("The ELF dynamic table contains unsupported loader search or audit settings")
        if tag in _SINGLETON_TAGS:
            if tag in declarations:
                raise SmokeBuildError("The ELF dynamic table repeats a lookup declaration")
            declarations[tag] = value
        elif tag == _DT_NEEDED:
            needed.append(value)
    else:
        raise SmokeBuildError("A native runtime file has an unterminated ELF dynamic segment")

    if declarations.get(_DT_FLAGS, 0) & _DF_ORIGIN or declarations.get(_DT_FLAGS_1, 0) & ~_REVIEWED_FLAGS_1:
        raise SmokeBuildError("The ELF dynamic flags differ from the reviewed loader profile")
    if _DT_STRTAB not in declarations or _DT_STRSZ not in declarations:
        raise SmokeBuildError("The ELF dynamic table lacks its string table address or extent")
    string_bytes = declarations[_DT_STRSZ]
    strings = _mapped_offset(loads, declarations[_DT_STRTAB], string_bytes)
    strings_end = strings + string_bytes
    if (strings < dynamic_end and dynamic.offset < strings_end) or data[strings] or data[strings_end - 1]:
        raise SmokeBuildError("The ELF dynamic string table has invalid framing")

    dependencies: list[str] = []
    seen: set[str] = set()
    for index in needed:
        start = strings + index
        if index >= string_bytes:
            raise SmokeBuildError("An ELF dependency points outside the dynamic string table")
        end = data.find(b"\0", start, min(strings_end, start + _MAX_COMPONENT_BYTES + 1))
        if end <= start:
            raise SmokeBuildError("An ELF dependency is empty, unterminated or too long")
        try:
            name = data[start:end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise SmokeBuildError("An ELF dependency is outside the reviewed runtime basename layout") from exc
        if not _COMPONENT.fullmatch(name) or not _SHARED_OBJECT.fullmatch(name):
            raise SmokeBuildError("An ELF dependency is outside the reviewed runtime basename layout")
        if name in seen:
            raise SmokeBuildError("The ELF dynamic table repeats a dependency")
        seen.add(name)
        dependencies.append(name)
    return tuple(dependencies)
