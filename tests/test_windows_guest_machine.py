# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic SMBIOS tables and a non-identifying Windows firmware read."""

import ctypes as c
from struct import pack
import sys
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from chameleon import windows_guest_machine as machine
from chameleon.evidence_manifest import EvidenceError


_ID = "00112233-4455-6677-8899-aabbccddeeff"
_WIRE = bytes.fromhex("33 22 11 00 55 44 77 66 88 99 aa bb cc dd ee ff")
_END = b"\x7f\x04\x00\x7f\0\0"
_PREFIX = b"Chameleon-v1:"


def system(value=_WIRE, handle=1):
    return pack("<BBH", 1, 27, handle) + b"\x01\x02\0\0" + value + b"\x06\0\0Vendor\0Model\0\0"


def oem(value=_PREFIX + b"abc", *, count=1, handle=11):
    return pack("<BBHB", 11, 5, handle, count) + value + b"\0\0"


def table(records, version=(3, 2)):
    return pack("<BBBBI", 0, *version, 0, len(records)) + records


class GuestMachineTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(machine, "sys", platform="win32"))
        self.api = Mock(spec_set=("GetCurrentProcess", "IsWow64Process2", "GetSystemFirmwareTable"))
        self.load = self.enterContext(patch.object(machine, "_kernel32", return_value=self.api))
        self.api.GetCurrentProcess.return_value = -1
        self.api.IsWow64Process2.side_effect = self.architecture
        self.api.GetSystemFirmwareTable.side_effect = self.read
        self.data = table(system() + _END)
        self.process, self.native = 0, 0x8664

    def architecture(self, handle, process, native):
        self.assertEqual(handle, -1)
        process._obj.value, native._obj.value = self.process, self.native
        return 1

    def read(self, provider, index, buffer, size):
        self.assertEqual((provider, index), (0x52534D42, 0))
        if buffer is None:
            self.assertEqual(size, 0)
        else:
            self.assertEqual(size, len(self.data))
            c.memmove(buffer, self.data, size)
        return len(self.data)

    def reject(self, expected=_ID):
        with self.assertRaises(EvidenceError) as error:
            machine.require_guest_machine(expected)
        self.assertEqual(str(error.exception), machine._ERROR)

    def test_one_system_record_with_binary_fields_and_strings(self):
        prefix = b"\x80\x06\x03\0\0\0opaque\0\0"
        for version in ((2, 6), (2, 8), (3, 0), (3, 8)):
            with self.subTest(version=version):
                self.data = table(prefix + system() + _END, version)
                self.assertIsNone(machine.require_guest_machine(_ID))

    def test_invalid_enrollment_or_non_windows_cannot_query_firmware(self):
        for supplied in (None, True, _ID.upper(), _ID.replace("-", ""), "z" * 36,
                         str(UUID(int=0)), str(UUID(int=(1 << 128) - 1))):
            self.reject(supplied)
        machine.sys.platform = "linux"
        self.reject()
        self.load.assert_not_called()

    def test_unsupported_machine_and_failed_architecture_query_block_the_read(self):
        for self.process, self.native in ((0x014C, 0x8664), (0, 0xAA64), (0x8664, 0xAA64)):
            self.reject()
        self.api.IsWow64Process2.side_effect = None
        self.api.IsWow64Process2.return_value = 0
        self.reject()
        self.api.GetSystemFirmwareTable.assert_not_called()

    def test_failed_oversized_or_unstable_native_reads_are_redacted(self):
        length = len(self.data)
        for replies in ([0], [machine._MAX_BYTES + 1], [length, 0], [length, length - 1],
                        [length, length + 1], [OSError("private firmware details")]):
            self.api.GetSystemFirmwareTable.side_effect = replies
            self.reject()

    def test_wrong_byte_order_absent_duplicate_or_malformed_records(self):
        record = system()
        invalid = (
            _END, system(UUID(_ID).bytes) + _END, system(bytes(16)) + _END, system(b"\xff" * 16) + _END,
            record + system(handle=2) + _END, record + system(bytes(range(16)), 2) + _END,
            record + b"\x80\x04\x01\0\0\0" + _END, record + b"\x80\x03\x04\0\0\0" + _END,
            record + b"\x80\xff\x04\0\0\0" + _END, record[:1] + b"\x18" + record[2:] + _END,
            record[:4] + b"\x03" + record[5:] + _END, record + _END + b"extra",
            record + _END + system(handle=2), record + _END[:-2] + b"extra\0\0",
        )
        for index, records in enumerate(invalid):
            with self.subTest(index=index):
                self.data = table(records)
                self.reject()
        self.data = table(record + _END)
        self.reject("10112233-4455-6677-8899-aabbccddeeff")

    def test_unsupported_version_inconsistent_length_and_every_truncation(self):
        records = system() + _END
        for version in ((2, 5), (1, 0), (3, 255), (4, 0)):
            self.data = table(records, version)
            self.reject()
        self.data = table(records) + b"\0"
        self.reject()
        for end in range(len(records)):
            with self.subTest(end=end):
                self.data = table(records[:end])
                self.reject()

    def test_excess_record_count_is_refused_even_with_matching_uuid(self):
        extra = b"".join(pack("<BBHxx", 128, 4, i + 2) for i in range(machine._MAX_RECORDS))
        self.data = table(system() + extra + _END)
        self.reject()

    def test_assignment_and_uuid_come_from_one_sample_in_either_record_order(self):
        for body in (b"A", b"azAZ09_-", b"Z" * 8192):
            value = _PREFIX + body
            for records in (system() + oem(value), oem(value) + system()):
                self.api.GetSystemFirmwareTable.reset_mock()
                self.data = table(records + _END)
                self.assertEqual(machine.read_guest_assignment(_ID), value)
                self.assertEqual(self.api.GetSystemFirmwareTable.call_count, 2)

    def test_no_missing_duplicate_or_unrelated_oem_strings_for_assignment(self):
        other = oem(b"vendor", handle=12)
        invalid = (
            b"", other, oem() + oem(handle=12), other + oem(), oem() + other,
            oem(count=0), oem(count=2), oem(_PREFIX + b"abc\0other"), oem(_PREFIX + b"abc\0other", count=2),
            oem(b""), oem(_PREFIX), oem(_PREFIX + b"Z" * 8193), oem(b"chameleon-v1:abc"),
            pack("<BBH", 11, 4, 11) + _PREFIX + b"a\0\0",
            pack("<BBHBB", 11, 6, 11, 1, 1) + _PREFIX + b"a\0\0",
            *(oem(_PREFIX + b"abc" + bytes([ch])) for ch in b"+/= \n\xff"),
        )
        for index, extra in enumerate(invalid):
            with self.subTest(index=index):
                self.data = table(system() + extra + _END)
                with self.assertRaises(EvidenceError) as error:
                    machine.read_guest_assignment(_ID)
                self.assertEqual(str(error.exception), machine._ERROR)
        self.data = table(system() + other + _END)
        self.assertIsNone(machine.require_guest_machine(_ID))

    def test_older_tables_can_verify_the_machine_but_not_carry_an_assignment(self):
        self.data = table(system() + oem() + _END, version=(2, 6))
        machine.require_guest_machine(_ID)
        with self.assertRaises(EvidenceError):
            machine.read_guest_assignment(_ID)
        self.data = table(system() + oem() + _END, version=(2, 7))
        self.assertEqual(machine.read_guest_assignment(_ID), _PREFIX + b"abc")

    def test_assignment_requires_complete_table_and_matching_identity(self):
        for records in (
            oem() + _END, system(UUID(_ID).bytes) + oem() + _END, system() + oem(),
            system() + oem() + system(handle=2) + _END, system() + oem(handle=1) + _END,
            system() + oem() + _END + b"extra",
        ):
            self.data = table(records)
            with self.assertRaises(EvidenceError) as error:
                machine.read_guest_assignment(_ID)
            self.assertEqual(str(error.exception), machine._ERROR)


@unittest.skipUnless(sys.platform == "win32" and c.sizeof(c.c_void_p) == 8, "Requires 64-bit Windows")
class NativeGuestMachineTests(unittest.TestCase):
    def test_local_firmware_read_without_reporting_identifiers(self):
        try:
            observed, _ = machine._parse_firmware(machine._firmware())
        except (EvidenceError, OSError, AttributeError):
            self.skipTest("No supported local SMBIOS system UUID")
        # This only tests stable native reads. The expected trial UUID must come from the deployment.
        machine.require_guest_machine(str(observed))
