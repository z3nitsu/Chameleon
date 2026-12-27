# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the fixed guest runtime contract without running any input."""

import os
from pathlib import Path
from struct import pack_into
import sys
import unittest

from chameleon.application_runtime import validate_runtime
from chameleon.applications import MAX_APPLICATION_BYTES
from chameleon.config import ConfigurationError
from test_runtime_elf_dependencies import _BASE, _DYNAMIC, _program, _record, dependency_elf

_LIBBZ2 = b"libbz2.so.1.0"
_LIBC = b"libc.so.6"
_LIBM = b"libm.so.6"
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


def _zero_entry(raw):
    return raw[:24] + bytes(8) + raw[32:]


def _entryless_library(soname, names, *, interpreter=False, tags=()):
    table = b"\0" + soname + b"\0"
    offsets = []
    for name in names:
        offsets.append(len(table))
        table += name + b"\0"
    return _zero_entry(dependency_elf(
        interpreter=interpreter, string_table=table, tags=((14, 1), *tags), needed=tuple(offsets),
    ))


def _libm(names=(_LIBC, _LOADER), *, interpreter=False, tags=()):
    return _entryless_library(_LIBM, names, interpreter=interpreter, tags=tags)


def runtime_math_images() -> tuple[bytes, bytes, bytes, bytes]:
    """Return inert application, loader, libc and libm images in validation order."""
    return dependency_elf((_LIBM, _LIBC)), _loader(), _libc(), _libm()


def runtime_bzip2_images() -> tuple[bytes, bytes, bytes, bytes]:
    """Return inert application, loader, libc and libbz2 images in validation order."""
    return dependency_elf((_LIBBZ2, _LIBC)), _loader(), _libc(), _entryless_library(_LIBBZ2, (_LIBC,))


def _executable(raw):
    return raw[:16] + b"\x02\x00" + raw[18:]


class ApplicationRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.app, self.loader, self.libc = runtime_images()

    def test_pie_and_fixed_address_with_optional_libc_interpreter(self):
        pie = dependency_elf((_LIBC,), tags=((30, 8), (0x6FFFFFFB, 0x08000001), (0x6FFFFEF5, 0)))
        validate_runtime(pie, self.loader, _libc(tags=((30, 0x10), (35, 24), (36, 128), (37, 8))))
        validate_runtime(_executable(self.app), self.loader, _libc(interpreter=False))

    def test_math_runtime_accepts_both_dependency_orders_only_with_libm(self):
        _, loader, libc, libm = runtime_math_images()
        for names in ((_LIBM, _LIBC), (_LIBC, _LIBM)):
            app = dependency_elf(names)
            validate_runtime(app, loader, libc, libm)
            validate_runtime(_executable(app), loader, libc, libm)
            with self.assertRaises(ConfigurationError):
                validate_runtime(app, loader, libc)
        for names in ((), (_LIBC,), (_LIBM,), (_LIBM, _LIBM), (_LIBC, _LIBM, _LIBC),
                      (_LIBC, b"../libm.so.6"), (_LIBC, _LIBM, b"other.so")):
            with self.subTest(names=names), self.assertRaises(ConfigurationError):
                validate_runtime(dependency_elf(names), loader, libc, libm)

    def test_bzip2_requires_exact_application_dependencies_and_one_library_profile(self):
        app, loader, libc, libbz2 = runtime_bzip2_images()
        validate_runtime(app, loader, libc, libbz2=libbz2)
        validate_runtime(_executable(dependency_elf((_LIBC, _LIBBZ2))), loader, libc, libbz2=libbz2)
        for names in ((_LIBC,), (_LIBBZ2,), (_LIBBZ2, _LIBBZ2), (_LIBC, _LIBM), (_LIBC, _LIBBZ2, _LIBM)):
            with self.subTest(names=names), self.assertRaises(ConfigurationError):
                validate_runtime(dependency_elf(names), loader, libc, libbz2=libbz2)
        for options in ({}, {"libm": libbz2}, {"libbz2": _libm()}, {"libm": _libm(), "libbz2": libbz2}):
            with self.subTest(libraries=tuple(options)), self.assertRaises(ConfigurationError):
                validate_runtime(app, loader, libc, **options)
        with self.assertRaises(ConfigurationError):
            validate_runtime(*runtime_math_images(), libbz2=libbz2)
        with self.assertRaises(ConfigurationError):
            validate_runtime(app, loader, libbz2, libbz2=libc)

    def test_bzip2_requires_exact_shared_object_role_and_libc_only(self):
        app, loader, libc, libbz2 = runtime_bzip2_images()
        for names in ((), (_LOADER,), (_LIBC, _LIBC), (_LIBC, _LOADER)):
            with self.subTest(names=names), self.assertRaises(ConfigurationError):
                validate_runtime(app, loader, libc, libbz2=_entryless_library(_LIBBZ2, names))
        for reason, invalid in (
            ("missing", b""), ("ET_EXEC", _executable(libbz2)),
            ("entry", libbz2[:24] + app[24:32] + libbz2[32:]),
            ("interpreter", _entryless_library(_LIBBZ2, (_LIBC,), interpreter=True)),
            ("wrong SONAME", _entryless_library(b"libbz2.so.1", (_LIBC,))),
            ("missing SONAME", _record(libbz2, 3, 7, 0)), ("invalid SONAME offset", _record(libbz2, 3, 14, 2**64 - 1)),
        ):
            with self.subTest(reason=reason), self.assertRaises(ConfigurationError):
                validate_runtime(app, loader, libc, libbz2=invalid)

    def test_libm_requires_exact_shared_object_role_and_dependencies(self):
        app, loader, libc, libm = runtime_math_images()
        for names in ((), (_LIBC,), (_LOADER,), (_LIBC, _LIBC), (_LIBC, _LIBM),
                      (_LIBC, _LOADER, _LOADER), (_LIBC, _LOADER, b"other.so")):
            with self.subTest(names=names), self.assertRaises(ConfigurationError):
                validate_runtime(app, loader, libc, _libm(names))
        for reason, invalid in (
            ("missing", b""), ("mutable", bytearray(libm)), ("ET_EXEC", _executable(libm)),
            ("entry", libm[:24] + app[24:32] + libm[32:]), ("interpreter", _libm(interpreter=True)),
            ("wrong SONAME", libm.replace(_LIBM, _LIBC)), ("missing SONAME", _record(libm, 4, 7, 0)),
            ("repeated SONAME", _libm(tags=((14, 1),))), ("runpath", _libm(tags=((29, 1),))),
            ("invalid second offset", _record(libm, 1, 1, 2**64 - 1)),
        ):
            with self.subTest(reason=reason), self.assertRaises(ConfigurationError):
                validate_runtime(app, loader, libc, invalid)

    def test_math_runtime_keeps_entry_and_executable_segment_checks_role_specific(self):
        images = runtime_math_images()
        for index, raw in enumerate(images):
            no_code = bytearray(raw)
            pack_into("<I", no_code, 64 + 4, 4)  # Clear PF_X on the only PT_LOAD.
            invalid = [bytes(no_code), *[other for other in images if other != raw]]
            if index != 3:
                invalid.append(_zero_entry(raw))
            else:
                # An executable segment backed entirely by zero-fill supplies no code.
                pack_into("<IIQQQQQQ", no_code, 64 + 2 * 56, 1, 5, 0, _BASE + 4096, 0, 0, 1, 4096)
                invalid.append(bytes(no_code))
            for case, changed in enumerate(invalid):
                with self.subTest(role=index, case=case), self.assertRaises(ConfigurationError):
                    validate_runtime(*images[:index], changed, *images[index + 1:])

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
