# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only inspection of small, entirely synthetic mirrored GPT disks."""

import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID
from zlib import crc32

from chameleon.config import ConfigurationError
from chameleon.windows_gpt import inspect_gpt


SECTOR = 512
LAST = 255
FIRST_USABLE = 34
LAST_USABLE = LAST - 33
DISK_ID = UUID("ccf24365-bf17-4b5c-8f77-079372b877ba")
EFI = UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
BASIC = UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7")
PART_A = UUID("55cd52a0-62ac-42b8-8a92-da9e26bad772")
PART_B = UUID("94c5557f-961e-427e-b37a-87bdd4e856cb")


def entries(first=(FIRST_USABLE, 47), second=(100, LAST_USABLE), second_id=PART_B):
    table = bytearray(128 * 128)
    for slot, kind, identity, bounds in ((1, EFI, PART_A, first), (128, BASIC, second_id, second)):
        struct.pack_into("<16s16sQQ", table, (slot - 1) * 128, kind.bytes_le, identity.bytes_le, *bounds)
    return table


def disk(table=None, *, backup_table=None, primary=None, backup=None):
    """Recompute CRCs after field overrides so structural faults are independently tested."""
    raw = bytearray((LAST + 1) * SECTOR)
    struct.pack_into("<B3sB3sII", raw, 446, 0, b"\x00\x02\x00", 0xee, b"\xff\xff\xff", 1, LAST)
    raw[510:512] = b"\x55\xaa"
    table = entries() if table is None else table
    for lba, peer, array_lba, data, overrides in (
        (1, LAST, 2, table, primary),
        (LAST, 1, LAST - 32, table if backup_table is None else backup_table, backup),
    ):
        raw[array_lba * SECTOR:array_lba * SECTOR + len(data)] = data
        header = bytearray(struct.pack(
            "<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, lba, peer,
            FIRST_USABLE, LAST_USABLE, DISK_ID.bytes_le, array_lba, 128, 128, crc32(data),
        ))
        for offset, value in (overrides or {}).items():
            header[offset:offset + len(value)] = value
        struct.pack_into("<I", header, 16, crc32(header))
        raw[lba * SECTOR:lba * SECTOR + len(header)] = header
    return raw


@unittest.skipUnless(hasattr(os, "pread"), "Requires positional file reads")
class WindowsGPTTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "synthetic.raw"

    def inspect(self, raw, size=None):
        self.path.write_bytes(raw)
        with self.path.open("rb", buffering=0) as stream:
            stream.seek(73)
            try:
                return inspect_gpt(stream.fileno(), len(raw) if size is None else size)
            finally:
                self.assertEqual(stream.tell(), 73)

    def reject(self, raw, size=None):
        with self.assertRaises(ConfigurationError):
            self.inspect(raw, size)

    def test_slot_gaps_guid_byte_order_and_inclusive_usable_bounds(self):
        raw = disk()
        self.assertEqual(self.inspect(raw), [
            {"index": 1, "type_guid": str(EFI), "offset_bytes": 34 * SECTOR, "length_bytes": 14 * SECTOR},
            {"index": 128, "type_guid": str(BASIC), "offset_bytes": 100 * SECTOR, "length_bytes": 123 * SECTOR},
        ])
        self.assertEqual(self.path.read_bytes(), raw)

    def test_protective_mbr_signature_type_start_extent_and_no_hybrid_entry(self):
        for offset, value in (
            (510, b"\0"), (450, b"\x07"), (454, struct.pack("<I", 2)),
            (458, struct.pack("<I", LAST - 1)), (466, b"\x07"),
        ):
            with self.subTest(offset=offset):
                raw = disk()
                raw[offset:offset + len(value)] = value
                self.reject(raw)

    def test_setup_protective_mbr_sentinel_never_sets_the_disk_boundary(self):
        raw = disk()
        expected = self.inspect(raw)
        struct.pack_into("<I", raw, 458, 0xffffffff)
        self.assertEqual(self.inspect(raw), expected)
        raw[LAST * SECTOR + 16] ^= 1
        self.reject(raw)
        for value in (0, LAST + 1, 0xfffffffe):
            raw = disk()
            struct.pack_into("<I", raw, 458, value)
            self.reject(raw)

    def test_each_header_and_array_checksum_is_required(self):
        for offset in (SECTOR + 16, LAST * SECTOR + 16, 2 * SECTOR + 56, (LAST - 32) * SECTOR + 56):
            with self.subTest(offset=offset):
                raw = disk()
                raw[offset] ^= 1
                self.reject(raw)

    def test_valid_checksums_do_not_excuse_disagreeing_mirrors_or_wrong_locations(self):
        self.reject(disk(backup_table=entries(second=(101, LAST_USABLE))))
        self.reject(disk(backup={56: PART_B.bytes_le}))
        self.reject(disk(primary={24: struct.pack("<Q", LAST)}))
        self.reject(disk(backup={32: struct.pack("<Q", 2)}))
        self.reject(disk(backup={72: struct.pack("<Q", 2)}))

    def test_reject_nonstandard_revision_array_geometry_and_metadata_overlap(self):
        for offset, value in (
            (0, b"BAD PART"), (8, struct.pack("<I", 0x20000)), (56, bytes(16)),
            (40, struct.pack("<Q", 33)), (48, struct.pack("<Q", LAST_USABLE + 1)),
            (80, struct.pack("<I", 0)), (80, struct.pack("<I", 0xffffffff)),
            (80, struct.pack("<II", 64, 256)), (84, struct.pack("<I", 64)),
        ):
            with self.subTest(offset=offset, value=value):
                self.reject(disk(primary={offset: value}, backup={offset: value}))

    def test_partitions_must_have_unique_ids_and_disjoint_in_range_extents(self):
        for changes in (
            {"second_id": PART_A}, {"second_id": UUID(int=0)}, {"first": (33, 47)},
            {"second": (100, LAST_USABLE + 1)}, {"second": (101, 100)}, {"second": (47, 100)},
            {"second": (35, 40)}, {"second": (100, 2**64 - 1)},
        ):
            with self.subTest(changes=changes):
                self.reject(disk(entries(**changes)))

    def test_unused_slots_cannot_hide_stale_partition_data(self):
        table = entries()
        table[128 + 16:256] = table[16:128]
        self.reject(disk(table))

    def test_short_reads_and_invalid_logical_sizes(self):
        raw = disk()
        for size in (0, SECTOR, len(raw) - 1, len(raw) - SECTOR, len(raw) + SECTOR):
            with self.subTest(size=size):
                self.reject(raw, size)
        self.reject(raw[:LAST * SECTOR + 12], len(raw))
