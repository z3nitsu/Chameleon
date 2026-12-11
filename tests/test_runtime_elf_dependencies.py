# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise ELF dependency extraction using inert synthetic program headers."""

from struct import Struct, pack
import unittest

from tools.build_blackout_smoke import SmokeBuildError
from tools.runtime_elf_dependencies import elf_dependencies
from test_blackout_smoke_build import runtime_elf


_BASE = 0x400000
_DYNAMIC = 512
_INTERPRETER = b"/lib64/ld-linux-x86-64.so.2\0"
_PHDR = Struct("<IIQQQQQQ")
_EXECUTABLES = frozenset({"usr/bin/python3.14", "usr/bin/coredns", "lib64/ld-linux-x86-64.so.2"})
_DYNAMIC_PROGRAMS = frozenset({"usr/bin/python3.14"})


def dependency_elf(
    names: tuple[bytes, ...] = (), *, interpreter: bool = True, tags: tuple[tuple[int, int], ...] = (),
    string_table: bytes | None = None, needed: tuple[int, ...] | None = None, terminate: bool = True,
) -> bytes:
    """Build an inert x86-64 ELF with one mapped dynamic segment."""
    offsets = []
    if string_table is None:
        string_table = b"\0"
        for name in names:
            offsets.append(len(string_table))
            string_table += name + b"\0"
    if needed is None:
        needed = tuple(offsets)
    terminator = ((0, 0), (0, 0)) if terminate else ()
    count = len(needed) + 2 + len(tags) + len(terminator)
    strings = _DYNAMIC + 16 * count + 16
    total = strings + len(string_table)
    program_headers = 3 + int(interpreter)
    data = bytearray(total)
    data[:64] = pack(
        "<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + bytes(9), 3, 62, 1,
        _BASE + 304, 64, 0, 0, 64, _PHDR.size, program_headers, 0, 0, 0,
    )
    _PHDR.pack_into(data, 64, 1, 5, 0, _BASE, 0, total, total, 0x1000)
    _PHDR.pack_into(data, 64 + _PHDR.size, 2, 4, _DYNAMIC, _BASE + _DYNAMIC, 0, 16 * count, 16 * count, 8)
    if interpreter:
        _PHDR.pack_into(data, 64 + 2 * _PHDR.size, 3, 4, 320, _BASE + 320, 0, len(_INTERPRETER), len(_INTERPRETER), 1)
        data[320:320 + len(_INTERPRETER)] = _INTERPRETER
    entries = (*((1, offset) for offset in needed), (5, _BASE + strings), (10, len(string_table)), *tags, *terminator)
    for index, (tag, value) in enumerate(entries):
        offset = _DYNAMIC + index * 16
        data[offset:offset + 16] = pack("<qQ", tag, value)
    data[strings:] = string_table
    return bytes(data)


def _program(data, index, *, kind=None, offset=None, address=None, file_size=None, memory_size=None):
    output = bytearray(data)
    position = 64 + index * _PHDR.size
    fields = list(_PHDR.unpack_from(data, position))
    for slot, value in ((0, kind), (2, offset), (3, address), (5, file_size), (6, memory_size)):
        if value is not None:
            fields[slot] = value
    _PHDR.pack_into(output, position, *fields)
    return bytes(output)


def _record(data, index, tag, value):
    offset = _DYNAMIC + index * 16
    return data[:offset] + pack("<qQ", tag, value) + data[offset + 16:]


class ElfDependencyTests(unittest.TestCase):
    def dependencies(self, raw, path="usr/bin/python3.14"):
        return elf_dependencies(path, raw, executables=_EXECUTABLES, dynamic_programs=_DYNAMIC_PROGRAMS)

    def test_extracts_dependencies_in_declaration_order_from_executable_and_library(self):
        names = (b"libz.so.1", b"libc.so.6", b"ld-linux-x86-64.so.2")
        raw = dependency_elf(names, tags=((0x6FFFFFFB, 0x08000001), (30, 0x8)))
        self.assertEqual(self.dependencies(raw), tuple(name.decode("ascii") for name in names))
        shared = dependency_elf((b"libgcc_s.so.1",), interpreter=False, tags=((0x6FFFFFFB, 0x8),))
        self.assertEqual(self.dependencies(shared, "usr/lib/x86_64-linux-gnu/libexample.so.1"), ("libgcc_s.so.1",))
        loader = dependency_elf(interpreter=False)
        self.assertEqual(self.dependencies(loader, "lib64/ld-linux-x86-64.so.2"), ())

    def test_reuses_native_validation_and_requires_metadata_for_dynamic_programs(self):
        self.assertEqual(self.dependencies(runtime_elf(), "usr/bin/coredns"), ())
        for raw, path in (
            (runtime_elf(machine=183), "usr/bin/coredns"), (runtime_elf(), "usr/bin/python3.14"),
            (runtime_elf(_INTERPRETER), "usr/bin/python3.14"), (runtime_elf(_INTERPRETER), "usr/bin/coredns"),
            (dependency_elf(interpreter=False), "usr/bin/python3.14"),
            (_program(runtime_elf(), 0, kind=4), "usr/lib/x86_64-linux-gnu/libexample.so.1"),
        ):
            with self.subTest(raw=raw[:20], path=path), self.assertRaises(SmokeBuildError):
                self.dependencies(raw, path)

    def test_dynamic_and_string_ranges_require_unique_file_backed_mappings(self):
        raw = dependency_elf((b"libc.so.6",))
        dynamic_bytes = _PHDR.unpack_from(raw, 64 + _PHDR.size)[5]
        for changed in (
            _program(raw, 1, address=_BASE + _DYNAMIC + 1),
            _program(raw, 1, file_size=dynamic_bytes - 1),
            _program(raw, 1, memory_size=dynamic_bytes - 1),
            _program(raw, 1, file_size=len(raw)),
            _program(raw, 3, kind=2),
            _program(raw, 0, file_size=len(raw) - 1),
            _program(raw, 3, kind=1, offset=0, address=_BASE + _DYNAMIC, file_size=1, memory_size=1),
            _record(raw, 1, 5, 1), _record(raw, 1, 5, 2**64 - 5),
            _record(raw, 2, 10, len(raw)), _record(raw, 2, 10, 0),
        ):
            with self.subTest(header=changed[64:76].hex()), self.assertRaises(SmokeBuildError):
                self.dependencies(changed)

    def test_duplicate_lookup_fields_nonzero_padding_and_truncated_tables_refuse(self):
        raw = dependency_elf((b"libc.so.6",))
        for changed in (
            dependency_elf(terminate=False), dependency_elf(tags=((7, 0),) * 4096),
            dependency_elf(tags=((5, 1),)), dependency_elf(tags=((10, 1),)),
            _record(raw, 1, 7, 0), _record(raw, 2, 7, 0),
            _record(raw, 3, 0, 1), _record(raw, 4, 1, 1),
        ):
            with self.subTest(size=len(changed)), self.assertRaises(SmokeBuildError):
                self.dependencies(changed)

    def test_dependencies_must_be_bounded_distinct_runtime_basenames(self):
        for name in (b"", b"../libc.so.6", b"/libc.so.6", b"lib/x.so.1", b"libx.so.nonversion", b"lib\xff.so", b"lib" + b"x" * 124 + b".so"):
            with self.subTest(name=name), self.assertRaises(SmokeBuildError):
                self.dependencies(dependency_elf((name,)))
        for raw in (
            dependency_elf((b"libc.so.6", b"libc.so.6")),
            dependency_elf(string_table=b"\0libc.so.6", needed=(1,)),
            dependency_elf(string_table=b"\0libc.so.6\0", needed=(128,)),
        ):
            with self.assertRaises(SmokeBuildError):
                self.dependencies(raw)
        # ELF allows a string-table reference to a suffix of another string.
        suffix = dependency_elf(string_table=b"\0prefixlibc.so.6\0", needed=(7,))
        self.assertEqual(self.dependencies(suffix), ("libc.so.6",))

    def test_loader_search_path_audit_and_alternate_load_directives_refuse(self):
        for tag in (15, 29, 0x6FFFFEFA, 0x6FFFFEFB, 0x6FFFFEFC, 0x7FFFFFFD, 0x7FFFFFFF):
            with self.subTest(tag=tag), self.assertRaisesRegex(SmokeBuildError, "unsupported loader"):
                self.dependencies(dependency_elf(tags=((tag, 0),)))
        for tag, flags in ((30, 1), (0x6FFFFFFB, 0x800), (0x6FFFFFFB, 0x01000000), (0x6FFFFFFB, 1 << 63)):
            with self.subTest(tag=tag, flags=flags), self.assertRaisesRegex(SmokeBuildError, "dynamic flags"):
                self.dependencies(dependency_elf(tags=((tag, flags),)))
