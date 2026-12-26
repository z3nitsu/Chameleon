# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the fixed guest runtime contract without running any input."""

import os
from pathlib import Path
import sys
import unittest

from chameleon.application_runtime import validate_runtime
from chameleon.applications import MAX_APPLICATION_BYTES
from chameleon.config import ConfigurationError
from test_runtime_elf_dependencies import _BASE, _DYNAMIC, _program, _record, dependency_elf

_LIBC = b"libc.so.6"
_LOADER = b"ld-linux-x86-64.so.2"


def _loader(*, interpreter=False, tags=()):
    return dependency_elf(
        interpreter=interpreter, string_table=b"\0" + _LOADER + b"\0", tags=((14, 1), *tags),
    )


def _libc(*, interpreter=True, tags=()):
    return dependency_elf(
        interpreter=interpreter, string_table=b"\0" + _LIBC + b"\0" + _LOADER + b"\0",
        tags=((14, 1), *tags), needed=(len(_LIBC) + 2,),
    )


def runtime_images() -> tuple[bytes, bytes, bytes]:
    """Return inert application, loader and libc images in validation order."""
    return dependency_elf((_LIBC,)), _loader(), _libc()


def _executable(raw):
    return raw[:16] + b"\x02\x00" + raw[18:]


class ApplicationRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.app, self.loader, self.libc = runtime_images()

    def test_pie_and_fixed_address_with_optional_libc_interpreter(self):
        pie = dependency_elf((_LIBC,), tags=((30, 8), (0x6FFFFFFB, 0x08000001), (0x6FFFFEF5, 0)))
        validate_runtime(pie, self.loader, _libc(tags=((30, 0x10), (35, 24), (36, 128), (37, 8))))
        validate_runtime(_executable(self.app), self.loader, _libc(interpreter=False))

    def test_every_image_requires_the_reviewed_role_and_structure(self):
        for role, raw in enumerate(runtime_images()):
            for invalid in (b"", raw[:-1], bytearray(raw), *[other for other in runtime_images() if other != raw]):
                images = list(runtime_images())
                images[role] = invalid
                with self.subTest(role=role, size=len(invalid)), self.assertRaises(ConfigurationError):
                    validate_runtime(*images)
        for loader, libc in (
            (_executable(self.loader), self.libc), (self.loader, _executable(self.libc)),
            (_loader(interpreter=True), self.libc), (self.loader, self.libc.replace(b"/lib64/", b"/other/")),
            (self.loader.replace(_LOADER, _LOADER.upper()), self.libc),
            (self.loader, self.libc.replace(_LIBC, _LIBC.upper())),
            (_loader(tags=((1, 1),)), self.libc), (self.loader, _record(self.libc, 0, 1, 1)),
            (self.loader, _record(self.libc, 0, 7, 0)), (_record(self.loader, 2, 14, 1 << 63), self.libc),
        ):
            with self.assertRaises(ConfigurationError):
                validate_runtime(self.app, loader, libc)

    def test_only_exact_interpreter_and_libc_dependency(self):
        for app in (
            dependency_elf((_LIBC,), interpreter=False), self.app.replace(b"/lib64/", b"/other/"),
            dependency_elf(), dependency_elf((_LIBC, _LIBC)), dependency_elf((_LIBC, b"libm.so.6")),
            dependency_elf((b"../" + _LIBC,)), dependency_elf((_LIBC + b".1",)),
            dependency_elf((_LIBC,), tags=((14, 1),)), _program(self.app, 2, address=_BASE + 321),
        ):
            with self.subTest(size=len(app)), self.assertRaises(ConfigurationError):
                validate_runtime(app, self.loader, self.libc)

    def test_search_audit_filter_flags_and_unknown_tags_forbidden_on_all_images(self):
        for tag in (15, 29, 0x6FFFFEFA, 0x6FFFFEFB, 0x6FFFFEFC, 0x7FFFFFFD, 0x7FFFFFFF, -1, 30, 0x6FFFFFFB):
            tags = ((tag, 0x800 if tag == 0x6FFFFFFB else 1),)
            variants = (dependency_elf((_LIBC,), tags=tags), _loader(tags=tags), _libc(tags=tags))
            for role, changed in enumerate(variants):
                images = list(runtime_images())
                images[role] = changed
                with self.subTest(role=role, tag=tag), self.assertRaises(ConfigurationError):
                    validate_runtime(*images)

    def test_nonzero_file_offset_maps_to_a_distinct_load_address(self):
        raw = self.app
        # Map the dynamic contents separately and relocate the string-table pointer.
        address = _BASE + 4096 + _DYNAMIC
        raw = _program(raw, 0, file_size=_DYNAMIC, memory_size=_DYNAMIC)
        raw = _program(raw, 1, address=address)
        raw = _program(raw, 3, kind=1, offset=_DYNAMIC, address=address,
                       file_size=len(raw) - _DYNAMIC, memory_size=len(raw) - _DYNAMIC)
        raw = _record(raw, 1, 5, _BASE + 4096 + len(raw) - len(_LIBC) - 2)
        validate_runtime(raw, self.loader, self.libc)

    def test_ambiguous_unbacked_and_overflowing_metadata_is_rejected(self):
        raw = self.app
        for app in (
            _program(raw, 1, kind=0), _program(raw, 3, kind=2),
            _program(raw, 1, address=_BASE + _DYNAMIC + 1), _program(raw, 1, file_size=79),
            _program(raw, 1, memory_size=81), _program(raw, 0, file_size=len(raw) - 1),
            _program(raw, 3, kind=1, offset=_DYNAMIC, address=_BASE + _DYNAMIC, file_size=1, memory_size=1),
            _program(raw, 3, kind=1, offset=64, address=_BASE + 64, file_size=1, memory_size=1),
            _record(raw, 1, 5, 2**64 - 1), _record(raw, 1, 5, _BASE + _DYNAMIC),
            _record(raw, 2, 10, 0), _record(raw, 2, 10, 2**64 - 1),
        ):
            with self.assertRaises(ConfigurationError):
                validate_runtime(app, self.loader, self.libc)

    def test_bounded_tables_termination_and_name_ranges(self):
        raw = self.app
        for app in (
            dependency_elf((_LIBC,), terminate=False), dependency_elf((_LIBC,), tags=((7, 0),) * 4096),
            dependency_elf((_LIBC,), tags=((5, 0),)), dependency_elf((_LIBC,), tags=((10, 0),)),
            _record(raw, 1, 7, 0), _record(raw, 2, 7, 0),
            _record(raw, 3, 0, 1), _record(raw, 4, 1, 1),
            _record(raw, 0, 1, 0), _record(raw, 0, 1, 2**64 - 1),
            dependency_elf(string_table=b"x" + _LIBC + b"\0", needed=(1,)),
            dependency_elf(string_table=b"\0" + _LIBC, needed=(1,)),
            _record(raw, 2, 10, 1),
        ):
            with self.assertRaises(ConfigurationError):
                validate_runtime(app, self.loader, self.libc)

    @unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 glibc")
    def test_system_glibc_as_data(self):
        loader = Path("/lib64") / _LOADER.decode()
        candidates = (Path("/lib/x86_64-linux-gnu/libc.so.6"), Path("/lib64/libc.so.6"))
        libc = next((path for path in candidates if path.is_file()), None)
        if libc is None or not loader.is_file():
            self.skipTest("No system glibc pair in the supported locations")
        with loader.open("rb") as linker, libc.open("rb") as library:
            validate_runtime(self.app, linker.read(MAX_APPLICATION_BYTES + 1), library.read(MAX_APPLICATION_BYTES + 1))
