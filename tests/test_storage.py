# SPDX-License-Identifier: GPL-3.0-or-later

import io
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from chameleon.storage import StorageError, StoragePolicy, inspect_qcow2, inspect_storage
from chameleon.virtualization import LabBinding

CLUSTER = 4096
VIRTUAL = 64 * 1024
BASELINE = "test-baseline"
QEMU_IMG = shutil.which("qemu-img") if sys.platform == "linux" else None


def snapshot(name: str, *, snapshot_id: str = "1", vm_state: int = 0) -> bytes:
    identifier = snapshot_id.encode("ascii")
    encoded = name.encode("ascii")
    data = struct.pack(">QIHHIIQII", CLUSTER * 5, 1, len(identifier), len(encoded), 0, 0, 0, 0, 24)
    data += struct.pack(">QQQ", vm_state, VIRTUAL, 0) + identifier + encoded
    return data + bytes(-len(data) % 8)


def image(*entries: bytes) -> bytearray:
    data = bytearray(CLUSTER * 6)
    header = struct.pack(
        ">4sIQIIQIIQQIIQQQQII", b"QFI\xfb", 3, 0, 0, 12, VIRTUAL, 0, 1, CLUSTER * 3,
        CLUSTER, 1, len(entries), CLUSTER * 4, 0, 0, 0, 4, 112
    )
    data[:len(header)] = header
    data[CLUSTER * 4:CLUSTER * 4 + sum(map(len, entries))] = b"".join(entries)
    return data


def inspect(data: bytearray, *, maximum: int = VIRTUAL):
    return inspect_qcow2(io.BytesIO(data), file_size=len(data), snapshot_name=BASELINE, max_virtual_bytes=maximum)


class Qcow2MetadataTests(unittest.TestCase):
    def test_only_the_bound_named_snapshot_is_reported(self) -> None:
        disk = image(snapshot("previous"), snapshot(BASELINE, snapshot_id="2"))
        metadata = inspect(disk)
        self.assertEqual((VIRTUAL, CLUSTER, 2, "2"), (
            metadata.virtual_bytes, metadata.cluster_bytes, metadata.snapshot_count, metadata.snapshot_id
        ))

    def test_backing_files_dirty_disks_encryption_and_external_data_are_refused(self) -> None:
        for offset, code, value in [(8, ">Q", 136), (32, ">I", 1), (72, ">Q", 1), (72, ">Q", 4)]:
            with self.subTest(offset=offset, value=value), self.assertRaisesRegex(StorageError, "unsupported feature|backing"):
                disk = image(snapshot(BASELINE))
                struct.pack_into(code, disk, offset, value)
                inspect(disk)

    def test_extensions_and_cluster_geometry_are_bounded(self) -> None:
        disk = image(snapshot(BASELINE))
        struct.pack_into(">II", disk, 112, 0x44415441, 4)
        with self.assertRaisesRegex(StorageError, "unsupported header extension"):
            inspect(disk)
        disk = image(snapshot(BASELINE))
        struct.pack_into(">II", disk, 112, 0x6803F857, 48)
        self.assertEqual(inspect(disk).snapshot_count, 1)
        struct.pack_into(">I", disk, 116, 48 * 1000)
        with self.assertRaisesRegex(StorageError, "bounded terminator"):
            inspect(disk)
        disk = image(snapshot(BASELINE))
        struct.pack_into(">Q", disk, 40, len(disk) + CLUSTER)
        with self.assertRaisesRegex(StorageError, "invalid range"):
            inspect(disk)

    def test_snapshot_selector_requires_unique_offline_record_with_no_vm_state(self) -> None:
        for data in (
            image(snapshot("wrong")),
            image(snapshot(BASELINE, vm_state=1)),
            image(snapshot(BASELINE), snapshot(BASELINE, snapshot_id="2")),
            image(snapshot("wrong", snapshot_id=BASELINE), snapshot(BASELINE, snapshot_id="2")),
        ):
            with self.subTest(data=data[:8]), self.assertRaisesRegex(StorageError, "snapshot"):
                inspect(data)

    def test_invalid_limits_and_truncated_metadata_fail_closed(self) -> None:
        disk = image(snapshot(BASELINE))
        with self.assertRaisesRegex(StorageError, "outside policy"):
            inspect(disk, maximum=VIRTUAL - 512)
        with self.assertRaisesRegex(StorageError, "outside the bound image"):
            inspect(disk[:50])
        struct.pack_into(">I", disk, CLUSTER * 4 + 36, 4_000_000)
        with self.assertRaisesRegex(StorageError, "snapshot metadata exceeds"):
            inspect(disk)

    def test_storage_policy_refuses_wrong_type_and_foreign_binding(self) -> None:
        binding = LabBinding("3fac41cb-a1ed-4524-a04a-ad7e09c842a4", BASELINE, "/lab/disk.qcow2", "0" * 64, "1" * 64)
        document = {
            "lab_binding_sha256": "c" * 64, "filesystem_device": 1, "inode": 1,
            "owner_uid": 0, "max_file_bytes": 512, "max_virtual_bytes": 512,
        }
        with self.assertRaisesRegex(StorageError, "different lab binding"):
            inspect_storage(binding, StoragePolicy.from_mapping(document))
        with self.assertRaisesRegex(StorageError, "integer identity"):
            StoragePolicy.from_mapping({**document, "owner_uid": True})


@unittest.skipUnless(QEMU_IMG, "requires Linux and installed qemu-img")
class NativeQemuStorageTests(unittest.TestCase):
    def test_inspects_real_qemu_img_snapshot_without_writing_the_disk(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            disk = Path(temporary) / "test.qcow2"
            subprocess.run([QEMU_IMG, "create", "-q", "-f", "qcow2", str(disk), "8M"], check=True, timeout=10)
            subprocess.run([QEMU_IMG, "snapshot", "-c", BASELINE, str(disk)], check=True, timeout=10)
            initial = disk.stat()
            binding = LabBinding(
                "3fac41cb-a1ed-4524-a04a-ad7e09c842a4", BASELINE, str(disk), "0" * 64, "1" * 64
            )
            policy = StoragePolicy(binding.sha256, initial.st_dev, initial.st_ino, initial.st_uid, 32 << 20, 16 << 20)
            receipt = inspect_storage(binding, policy)
            self.assertEqual(receipt.qcow2.virtual_bytes, 8 << 20)
            self.assertEqual(receipt.qcow2.snapshot_id, "1")
            self.assertFalse(receipt.live_containment_verified)
            self.assertEqual(disk.stat().st_mtime_ns, initial.st_mtime_ns)
            with self.assertRaisesRegex(StorageError, "Disk identity differs"):
                inspect_storage(binding, replace(policy, inode=initial.st_ino + 1))
            os.link(disk, disk.with_name("hardlink.qcow2"))
            with self.assertRaisesRegex(StorageError, "linked"):
                inspect_storage(binding, policy)

    def test_parent_links_and_writable_dedicated_directories_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            disk_dir = root / "data"
            disk_dir.mkdir(mode=0o700)
            disk = disk_dir / "image.qcow2"
            disk.write_bytes(bytes(image(snapshot(BASELINE))))
            alias = root / "alias"
            alias.symlink_to(disk_dir, target_is_directory=True)
            info = disk.stat()
            binding = LabBinding(
                "3fac41cb-a1ed-4524-a04a-ad7e09c842a4", BASELINE, str(alias / disk.name), "0" * 64, "1" * 64
            )
            policy = StoragePolicy(binding.sha256, info.st_dev, info.st_ino, info.st_uid, CLUSTER * 8, VIRTUAL)
            with self.assertRaisesRegex(StorageError, "safely opened"):
                inspect_storage(binding, policy)
            binding = replace(binding, disk_path=str(disk))
            disk_dir.chmod(0o777)
            with self.assertRaisesRegex(StorageError, "writable or untrusted ancestor"):
                inspect_storage(binding, replace(policy, lab_binding_sha256=binding.sha256))
