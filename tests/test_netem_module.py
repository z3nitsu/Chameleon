# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from struct import Struct

from chameleon.netem_module import (
    MAX_NETEM_MODULE_BYTES, KernelModuleIdentity, NetemModuleError, read_kernel_module_identity, validate_netem_module,
)


HEADER = Struct("<16sHHIQQQIHHHHHH")
SECTION = Struct("<IIQQQQIIQQ")
FOOTER = Struct(">BBBBB3sI")
MARKER = b"~Module signature appended~\n"
VERMAGIC = b"7.0.0-44-generic SMP preempt mod_unload modversions "
INFO = b"description=Network Emulator scheduler\0name=sch_netem\0depends=\0vermagic=" + VERMAGIC + b"\0"
NAMES = b"\0.shstrtab\0.modinfo\0.text\0.bss\0"


def module(info: bytes = INFO, *, names: bytes = NAMES, ident: bytes = b"\x7fELF\x02\x01\x01" + bytes(9)) -> bytes:
    names_offset = HEADER.size
    info_offset = names_offset + len(names)
    text_offset = info_offset + len(info)
    table = (text_offset + 7) // 8 * 8
    return b"".join((
        HEADER.pack(ident, 1, 62, 1, 0, 0, table, 0, HEADER.size, 0, 0, SECTION.size, 5, 1),
        names, info, bytes(table - text_offset), bytes(SECTION.size),
        SECTION.pack(1, 3, 0, 0, names_offset, len(names), 0, 0, 1, 0),
        SECTION.pack(11, 1, 2, 0, info_offset, len(info), 0, 0, 1, 0),
        SECTION.pack(20, 1, 6, 0, text_offset, 0, 0, 0, 1, 0),
        SECTION.pack(26, 8, 3, 0, table, 16, 0, 0, 8, 0),
    ))


def header_field(raw: bytes, index: int, value: int) -> bytes:
    fields = list(HEADER.unpack_from(raw))
    fields[index] = value
    return HEADER.pack(*fields) + raw[HEADER.size:]


def section_field(raw: bytes, section: int, index: int, value: int) -> bytes:
    table = HEADER.unpack_from(raw)[6]
    start = table + section * SECTION.size
    fields = list(SECTION.unpack_from(raw, start))
    fields[index] = value
    return raw[:start] + SECTION.pack(*fields) + raw[start + SECTION.size:]


def signed(
    raw: bytes, *, signature: bytes = b"\x30\x03\x02\x01\x00", kind: int = 2, length: int | None = None,
) -> bytes:
    footer = FOOTER.pack(0, 0, kind, 0, 0, bytes(3), len(signature) if length is None else length)
    return raw + signature + footer + MARKER


class NetemModuleTests(unittest.TestCase):
    def test_reads_exact_stock_release_with_and_without_linux_signature_envelope(self) -> None:
        self.assertEqual(validate_netem_module(module()), "7.0.0-44-generic")
        self.assertEqual(validate_netem_module(signed(module())), "7.0.0-44-generic")
        self.assertEqual(validate_netem_module(module(INFO + b"alias=one\0\0alias=two\0")), "7.0.0-44-generic")

    def test_accepts_bounded_elf_names_shared_as_suffixes(self) -> None:
        strings = b"\0.shstrtab\0.rela.modinfo\0.text\0.bss\0"
        raw = module(names=strings)
        for section, label in ((2, b".modinfo"), (3, b".text"), (4, b".bss")):
            raw = section_field(raw, section, 0, strings.index(label))
        self.assertEqual(validate_netem_module(raw), "7.0.0-44-generic")

    def test_rejects_non_bytes_truncated_and_oversized_inputs(self) -> None:
        for raw in (None, bytearray(module()), b"", b"\0" * (HEADER.size - 1), b"\0" * (MAX_NETEM_MODULE_BYTES + 1)):
            with self.subTest(input_type=type(raw)), self.assertRaises(NetemModuleError):
                validate_netem_module(raw)

    def test_rejects_alternate_elf_class_encoding_machine_type_and_program_headers(self) -> None:
        raw = module()
        for offset, value in ((0, b"?"), (4, b"\x01"), (5, b"\x02"), (6, b"\x00"), (10, b"\x01")):
            with self.subTest(offset=offset), self.assertRaises(NetemModuleError):
                validate_netem_module(raw[:offset] + value + raw[offset + 1:])
        for index, value in ((1, 2), (1, 3), (2, 183), (3, 0), (4, 128), (5, 64), (8, 32), (9, 56), (10, 1)):
            with self.subTest(index=index, value=value), self.assertRaises(NetemModuleError):
                validate_netem_module(header_field(raw, index, value))

    def test_rejects_truncated_extended_overlapping_or_unbounded_section_tables(self) -> None:
        raw = module()
        table = HEADER.unpack_from(raw)[6]
        for changed in (
            raw[:-1], header_field(raw, 6, 65), header_field(raw, 6, (1 << 64) - 8),
            header_field(raw, 11, 32), header_field(raw, 12, 0), header_field(raw, 12, 513),
            header_field(raw, 13, 0), header_field(raw, 13, 0xFFFF),
            section_field(raw, 0, 1, 1), section_field(raw, 2, 4, 64),
            section_field(raw, 2, 4, table), section_field(raw, 2, 5, (1 << 64) - 1),
            section_field(raw, 2, 6, 5), section_field(raw, 4, 5, MAX_NETEM_MODULE_BYTES + 1),
            section_field(raw, 2, 8, 3), section_field(raw, 2, 8, 1 << 63),
        ):
            with self.subTest(case=changed[:64]), self.assertRaises(NetemModuleError):
                validate_netem_module(changed)

    def test_requires_bounded_unambiguous_named_string_table_and_modinfo(self) -> None:
        raw = module()
        for changed in (
            module(names=NAMES[:-1] + b"x"), section_field(raw, 1, 1, 1), section_field(raw, 1, 2, 2),
            section_field(raw, 2, 0, len(NAMES)), section_field(raw, 2, 0, 0),
            section_field(raw, 3, 0, 11), section_field(raw, 3, 0, 1),
            section_field(raw, 2, 1, 8), section_field(raw, 2, 2, 4),
            module(b"description=" + b"a" * (16 * 1024) + b"\0" + INFO),
        ):
            with self.subTest(case=changed[:96]), self.assertRaises(NetemModuleError):
                validate_netem_module(changed)

    def test_declines_unbound_truncated_or_malformed_module_signature_extent(self) -> None:
        raw = module()
        for changed in (
            raw + b"unrecognized trailer", raw + MARKER, signed(raw, kind=1), signed(raw, length=0),
            signed(raw, length=2**32 - 1), signed(raw, length=128), signed(raw)[:-1],
        ):
            with self.subTest(trailer=changed[-44:]), self.assertRaises(NetemModuleError):
                validate_netem_module(changed)

    def test_declines_missing_duplicate_or_alternate_required_module_fields(self) -> None:
        for info in (
            INFO.replace(b"name=sch_netem\0", b""), INFO.replace(b"depends=\0", b""),
            INFO.replace(b"vermagic=" + VERMAGIC + b"\0", b""),
            INFO.replace(b"sch_netem", b"sch_tbf"), INFO.replace(b"name=sch_netem", b"name=sch_netem "),
            INFO.replace(b"depends=", b"depends=sch_ingress"), INFO + b"name=sch_netem\0",
            INFO + b"depends=\0", INFO + b"vermagic=" + VERMAGIC + b"\0",
            INFO[:-1], INFO + b"bad-record\0", INFO + b"x=two\nlines\0",
        ):
            with self.subTest(info=info), self.assertRaises(NetemModuleError):
                validate_netem_module(module(info))

    def test_declines_noncanonical_vermagic_releases(self) -> None:
        for release in (b"", b"generic", b"../7.0.0", b"7.0.0/generic", b"7.0.0\tSMP", b"7.0.0  SMP", b"7" * 129):
            with self.subTest(release=release), self.assertRaises(NetemModuleError):
                validate_netem_module(module(INFO.replace(VERMAGIC, release)))

    def test_netem_only_policy_preserves_legacy_error_order(self) -> None:
        valid_name_bad_release = INFO.replace(VERMAGIC, b"bad-release")
        with self.assertRaisesRegex(NetemModuleError, "The netem module has an unsupported vermagic release"):
            validate_netem_module(module(valid_name_bad_release))
        with self.assertRaisesRegex(NetemModuleError, "The ELF module is not the dependency-free sch_netem profile"):
            validate_netem_module(module(valid_name_bad_release.replace(b"sch_netem", b"bridge")))


class KernelModuleIdentityTests(unittest.TestCase):
    def test_reads_declared_identity_and_keeps_the_dependency_order(self) -> None:
        bridge = INFO.replace(b"name=sch_netem", b"name=bridge").replace(b"depends=", b"depends=stp,llc")
        self.assertEqual(read_kernel_module_identity(signed(module(bridge))),
                         KernelModuleIdentity("bridge", "7.0.0-44-generic", ("stp", "llc")))
        self.assertEqual(read_kernel_module_identity(module()), KernelModuleIdentity("sch_netem", "7.0.0-44-generic", ()))
        with self.assertRaisesRegex(NetemModuleError, "dependency-free sch_netem"):
            validate_netem_module(module(bridge))

    def test_refuses_noncanonical_names_and_dependencies_without_normalizing_any(self) -> None:
        for name in (b"", b"Tun", b"net-em", b"../bridge", b"tun ", b"a" * 65, b"tun\xff"):
            with self.subTest(name=name), self.assertRaises(NetemModuleError):
                read_kernel_module_identity(module(INFO.replace(b"name=sch_netem", b"name=" + name)))
        for dependencies in (b"sch_netem", b"stp,sch_netem", b"llc,llc", b"llc,", b",llc", b"llc,,stp", b"llc, stp",
                             b"module/path", b"module-1", b"A", b"b" * 65):
            with self.subTest(dependencies=dependencies), self.assertRaises(NetemModuleError):
                read_kernel_module_identity(module(INFO.replace(b"depends=", b"depends=" + dependencies)))

    def test_refuses_incomplete_or_ambiguous_identity_fields(self) -> None:
        for info in (INFO.replace(b"depends=\0", b""), INFO + b"depends=bridge\0", INFO + b"name=bridge\0",
                     INFO + b"vermagic=7.1.0\0"):
            with self.subTest(info=info), self.assertRaises(NetemModuleError):
                read_kernel_module_identity(module(info))
