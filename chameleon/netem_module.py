# SPDX-License-Identifier: GPL-3.0-or-later
"""Read Linux kernel module identity from bounded offline ELF bytes."""

import re
from dataclasses import dataclass
from struct import Struct


MAX_NETEM_MODULE_BYTES = 1024 * 1024
_MAX_SECTIONS = 512
_MAX_NAMES_BYTES = 64 * 1024
_MAX_MODINFO_BYTES = 16 * 1024
_MAX_NAME_BYTES = 128
_ELF64_HEADER = Struct("<16sHHIQQQIHHHHHH")
_ELF64_SECTION = Struct("<IIQQQQIIQQ")
_ELF64_LE_CURRENT = b"\x7fELF\x02\x01\x01"
_ET_REL, _EM_X86_64 = 1, 62
_SHT_NULL, _SHT_PROGBITS, _SHT_STRTAB, _SHT_NOBITS = 0, 1, 3, 8
_SHF_ALLOC = 2
_MODULE_SIGNATURE = Struct(">BBBBB3sI")
_SIGNATURE_MARKER = b"~Module signature appended~\n"
_PKCS7_TRAILER = (0, 0, 2, 0, 0, b"\0\0\0")
_CANONICAL_NAME = re.compile(rb"[a-z][a-z0-9_]{0,63}")
_MODINFO_VALUE = re.compile(rb"[\x20-\x7e]*")
_VERMAGIC = re.compile(rb"([0-9][A-Za-z0-9._+-]{0,127})(?: [A-Za-z0-9._+-]{1,128})* ?")
_REQUIRED_KEYS = {b"name", b"depends", b"vermagic"}


class NetemModuleError(ValueError):
    """The supplied bytes do not match the reviewed module identity profile."""


@dataclass(frozen=True, slots=True)
class KernelModuleIdentity:
    """The declared module name, vermagic release and direct dependencies."""

    name: str
    release: str
    dependencies: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Section:
    name_offset: int
    kind: int
    flags: int
    start: int
    end: int


def _elf_end(payload: bytes) -> int:
    if not payload.endswith(_SIGNATURE_MARKER):
        return len(payload)
    trailer = len(payload) - len(_SIGNATURE_MARKER) - _MODULE_SIGNATURE.size
    if trailer < _ELF64_HEADER.size:
        raise NetemModuleError("The module signature envelope is truncated")
    *fields, size = _MODULE_SIGNATURE.unpack_from(payload, trailer)
    if tuple(fields) != _PKCS7_TRAILER or not 0 < size <= trailer - _ELF64_HEADER.size:
        raise NetemModuleError("The module signature envelope is outside the reviewed profile")
    return trailer - size


def _section_index(payload: bytes, elf_end: int) -> tuple[int, int, int]:
    (
        ident, kind, machine, version, entry, program_headers, section_headers, flags,
        header_size, program_header_size, program_count, section_header_size, section_count, names_index,
    ) = _ELF64_HEADER.unpack_from(payload)
    if (
        ident[:7] != _ELF64_LE_CURRENT or ident[7] not in (0, 3) or any(ident[8:])
        or (kind, machine, version) != (_ET_REL, _EM_X86_64, 1)
        or any((entry, program_headers, flags, program_header_size, program_count))
        or (header_size, section_header_size) != (_ELF64_HEADER.size, _ELF64_SECTION.size)
    ):
        raise NetemModuleError("A native ELF64 little-endian x86-64 relocatable module is required")
    if (
        not 3 <= section_count <= _MAX_SECTIONS or not 0 < names_index < section_count
        or section_headers < header_size or section_headers % 8
        or section_headers + section_count * section_header_size > elf_end
    ):
        raise NetemModuleError("The ELF section table extends outside its supported bounds")
    return section_headers, section_count, names_index


def _sections(payload: bytes, elf_end: int, table: int, count: int) -> list[_Section]:
    table_end = table + count * _ELF64_SECTION.size
    spans = [(0, _ELF64_HEADER.size), (table, table_end)]
    if any(payload[table:table + _ELF64_SECTION.size]):
        raise NetemModuleError("The first ELF section header must be empty")
    sections: list[_Section] = []
    for index in range(1, count):
        fields = _ELF64_SECTION.unpack_from(payload, table + index * _ELF64_SECTION.size)
        name, kind, flags, _, start, size, link, _, alignment, _ = fields
        if (
            kind == _SHT_NULL or start > elf_end or size > MAX_NETEM_MODULE_BYTES or link >= count
            or alignment > MAX_NETEM_MODULE_BYTES or alignment & (alignment - 1)
        ):
            raise NetemModuleError("An ELF section header is outside the reviewed module profile")
        end = start if kind == _SHT_NOBITS else start + size
        if end > elf_end:
            raise NetemModuleError("An ELF section extends outside the module bytes")
        if start < end:
            spans.append((start, end))
        sections.append(_Section(name, kind, flags, start, end))

    spans.sort()
    if any(first[1] > second[0] for first, second in zip(spans, spans[1:])):
        raise NetemModuleError("The ELF section file extents overlap")
    last = spans[-1][1]
    if elf_end - last >= _ELF64_SECTION.size or any(payload[last:elf_end]):
        raise NetemModuleError("The ELF module has unsupported trailing bytes")
    return sections


def _modinfo(payload: bytes, elf_end: int) -> bytes:
    table, count, names_index = _section_index(payload, elf_end)
    sections = _sections(payload, elf_end, table, count)
    names = sections[names_index - 1]
    if names.kind != _SHT_STRTAB or names.flags or not 2 <= names.end - names.start <= _MAX_NAMES_BYTES:
        raise NetemModuleError("The ELF section-name string table is unsupported")
    strings = payload[names.start:names.end]
    if strings[0] != 0 or strings[-1] != 0:
        raise NetemModuleError("The ELF section-name string table is not NUL-terminated")
    found = []
    for section in sections:
        offset = section.name_offset
        end = strings.find(b"\0", offset, offset + _MAX_NAME_BYTES + 1)
        if end < 0:
            raise NetemModuleError("An ELF section name exceeds its string-table bounds")
        name = strings[offset:end]
        if (section is names) != (name == b".shstrtab"):
            raise NetemModuleError("The ELF section-name table has an unexpected or duplicate name")
        if name == b".modinfo":
            found.append(section)
    if len(found) != 1:
        raise NetemModuleError("The netem module requires exactly one ELF .modinfo section")
    info = found[0]
    if (
        info.kind != _SHT_PROGBITS or info.flags & ~_SHF_ALLOC
        or not 0 < info.end - info.start <= _MAX_MODINFO_BYTES
    ):
        raise NetemModuleError("The ELF .modinfo section is outside the reviewed byte profile")
    return payload[info.start:info.end]


def _identity_fields(payload: bytes) -> dict[bytes, bytes]:
    if type(payload) is not bytes or not _ELF64_HEADER.size <= len(payload) <= MAX_NETEM_MODULE_BYTES:
        raise NetemModuleError("Netem module bytes are missing or exceed their bound")
    info = _modinfo(payload, _elf_end(payload))
    if not info.endswith(b"\0"):
        raise NetemModuleError("The ELF .modinfo records are not NUL-terminated")
    fields: dict[bytes, bytes] = {}
    for record in info.split(b"\0"):
        if not record:
            continue
        key, separator, value = record.partition(b"=")
        if not separator or not _CANONICAL_NAME.fullmatch(key) or not _MODINFO_VALUE.fullmatch(value):
            raise NetemModuleError("The ELF .modinfo section contains a malformed record")
        if key in _REQUIRED_KEYS:
            if key in fields:
                raise NetemModuleError("The ELF .modinfo section contains an ambiguous identity field")
            fields[key] = value
    return fields


def _module_release(vermagic: bytes, *, label: str = "kernel") -> str:
    match = _VERMAGIC.fullmatch(vermagic)
    if match is None:
        raise NetemModuleError(f"The {label} module has an unsupported vermagic release")
    return match[1].decode("ascii")


def read_kernel_module_identity(payload: bytes) -> KernelModuleIdentity:
    """Read exact declared identity fields from a reviewed native ELF layout.

    The declared fields do not authenticate a module or establish that it will
    load. Callers pin the original bytes and check the expected dependency set.
    """
    fields = _identity_fields(payload)
    if fields.keys() != _REQUIRED_KEYS:
        raise NetemModuleError("The ELF module lacks its required identity fields")
    name = fields[b"name"]
    if _CANONICAL_NAME.fullmatch(name) is None:
        raise NetemModuleError("The ELF module name is not canonical")
    raw_dependencies = fields[b"depends"]
    dependencies = raw_dependencies.split(b",") if raw_dependencies else []
    if (
        name in dependencies or len(set(dependencies)) != len(dependencies)
        or any(_CANONICAL_NAME.fullmatch(dependency) is None for dependency in dependencies)
    ):
        raise NetemModuleError("The ELF module dependencies are malformed, duplicated, or self-referential")
    return KernelModuleIdentity(
        name.decode("ascii"), _module_release(fields[b"vermagic"]),
        tuple(dependency.decode("ascii") for dependency in dependencies),
    )


def validate_netem_module(payload: bytes) -> str:
    """Return the dependency-free sch_netem module's canonical vermagic release.

    An appended PKCS#7 envelope may be present. The caller separately pins
    the exact bytes and the running kernel enforces its module loading policy.
    """
    fields = _identity_fields(payload)
    if fields.keys() != _REQUIRED_KEYS or fields[b"name"] != b"sch_netem" or fields[b"depends"] != b"":
        raise NetemModuleError("The ELF module is not the dependency-free sch_netem profile")
    return _module_release(fields[b"vermagic"], label="netem")
