# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline PE identity checks using inert headers and placeholder data."""

from hashlib import sha256
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest

from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_application import inspect_application


PE = 0x80
OPTIONAL = PE + 24
SECTION = OPTIONAL + 240


def pe_image(subsystem=3) -> bytes:
    """One section marked executable, containing only a single data marker and padding."""
    data = bytearray(1024)
    data[:2] = b"MZ"
    pack_into("<I", data, 60, PE)
    pack_into("<4sHH12xHH", data, PE, b"PE", 0x8664, 1, 240, 0x22)
    pack_into("<H", data, OPTIONAL, 0x20B)
    pack_into("<IIQII", data, OPTIONAL + 16, 4096, 4096, 0x140000000, 4096, 512)
    pack_into("<II4xH", data, OPTIONAL + 56, 8192, 512, subsystem)
    pack_into("<I", data, OPTIONAL + 108, 16)
    pack_into("<8sIIII12xI", data, SECTION, b".text", 1, 4096, 512, 512, 0x60000020)
    data[512] = ord("?")
    return bytes(data)


class WindowsApplicationTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())).resolve() / "private-input.bin"

    def assert_refused(self, pin):
        with self.assertRaises(ConfigurationError) as error:
            inspect_application(self.path, sha256_pin=pin)
        self.assertNotIn(self.path.name, str(error.exception))
        self.assertNotIn(str(self.path.parent), str(error.exception))

    def refuse_image(self, data):
        self.path.write_bytes(data)
        self.assert_refused(sha256(data).hexdigest())

    def test_pinned_descriptor_is_private_and_grants_no_execution(self):
        for subsystem, label in ((2, "gui"), (3, "console")):
            data = pe_image(subsystem)
            self.path.write_bytes(data)
            pin = sha256(data).hexdigest()
            result = inspect_application(self.path, sha256_pin=pin)
            expected = {
                "sha256": pin, "bytes": len(data), "architecture": "x86_64",
                "format": "pe32+", "subsystem": label, "sections": 1, "image_bytes": 8192,
            }
            self.assertEqual(result["application"], expected)
            self.assertEqual(result["descriptor_sha256"], sha256(canonical_json(expected)).hexdigest())
            self.assertIs(result["ok"], True)
            self.assertIs(result["guest_started"], False)
            self.assertIs(result["execution_allowed"], False)
            self.assertNotIn(self.path.name, str(result))
            self.assertNotIn(str(self.path.parent), str(result))

    def test_missing_directory_multiple_links_and_wrong_pins(self):
        data = pe_image()
        pin = sha256(data).hexdigest()
        self.assert_refused(pin)
        self.path.mkdir()
        self.assert_refused(pin)
        self.path.rmdir()
        self.path.write_bytes(data)
        for bad in ("", "z" * 64, pin[:-1], pin + "0", "0" * 64):
            self.assert_refused(bad)
        self.path.with_suffix(".alias").hardlink_to(self.path)
        self.assert_refused(pin)

    def test_over_limit_with_matching_pin(self):
        data = pe_image()
        digest = sha256(data)
        block = bytes(1024 * 1024)
        with self.path.open("wb") as stream:
            stream.write(data)
            for _ in range(64):
                stream.write(block)
                digest.update(block)
        self.assert_refused(digest.hexdigest())

    def test_truncated_headers_and_raw_section(self):
        for length in (0, 1, 63, PE + 3, OPTIONAL - 1, SECTION - 1, SECTION + 39, 512, 1023):
            with self.subTest(length=length):
                self.refuse_image(pe_image()[:length])

    def test_invalid_headers_and_section_bounds(self):
        for offset, fmt, values in (
            (0, "H", (0,)), (60, "I", (32, 0xFFFFFFFF)), (PE, "I", (0,)),
            (PE + 4, "H", (0x14C, 0xAA64)), (PE + 6, "H", (0, 97)),
            (PE + 20, "H", (224, 241)), (PE + 22, "H", (0x20, 0x1022, 0x2022)),
            (OPTIONAL, "H", (0x10B,)), (OPTIONAL + 16, "I", (0, 512, 4097, 8192)),
            (OPTIONAL + 32, "I", (0, 2048, 6144)), (OPTIONAL + 36, "I", (256, 768, 8192)),
            (OPTIONAL + 56, "I", (0, 4096, 8193)), (OPTIONAL + 60, "I", (0, 511, 1024)),
            (OPTIONAL + 68, "H", (1, 10)), (OPTIONAL + 108, "I", (15, 17)),
            (SECTION + 8, "I", (4097,)), (SECTION + 12, "I", (0, 4095)),
            (SECTION + 16, "I", (0, 511, 1024)), (SECTION + 20, "I", (0, 511, 0xFFFFFE00)),
            (SECTION + 36, "I", (0x40000040,)),
        ):
            for value in values:
                with self.subTest(offset=offset, value=value):
                    data = bytearray(pe_image())
                    pack_into("<" + fmt, data, offset, value)
                    self.refuse_image(data)

    def test_entry_in_virtual_tail(self):
        data = bytearray(pe_image())
        pack_into("<I", data, SECTION + 8, 513)
        pack_into("<I", data, OPTIONAL + 16, 4096 + 512)
        self.refuse_image(data)

    def test_second_section_must_be_disjoint_on_disk_and_in_memory(self):
        data = bytearray(pe_image()) + bytes(512)
        pack_into("<H", data, PE + 6, 2)
        pack_into("<I", data, OPTIONAL + 56, 12288)
        pack_into("<8sIIII12xI", data, SECTION + 40, b".data", 1, 8192, 512, 1024, 0x40000040)
        self.path.write_bytes(data)
        result = inspect_application(self.path, sha256_pin=sha256(data).hexdigest())
        self.assertEqual(result["application"]["sections"], 2)
        for rva, raw in ((8192, 512), (4096, 1024)):
            pack_into("<III", data, SECTION + 40 + 12, rva, 512, raw)
            self.refuse_image(data)
