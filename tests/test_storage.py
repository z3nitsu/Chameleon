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
from types import SimpleNamespace
from unittest.mock import patch

from chameleon.storage import StorageError, StoragePolicy, inspect_qcow2, inspect_storage, observe_storage_policy
from chameleon.virtualization import LabBinding

CLUSTER = 4096
VIRTUAL = 64 * 1024
BASELINE = "test-baseline"
QEMU_IMG = shutil.which("qemu-img") if sys.platform == "linux" else None
_BINDING = LabBinding("3fac41cb-a1ed-4524-a04a-ad7e09c842a4", BASELINE, "/lab/disk.qcow2", "0" * 64, "1" * 64)


def snapshot(name: str, *, snapshot_id: str = "1", vm_state: int = 0) -> bytes:
    identifier = snapshot_id.encode("ascii")
    encoded = name.encode("ascii")
    data = struct.pack(">QIHHIIQII", CLUSTER * 5, 1, len(identifier), len(encoded), 0, 0, 0, 0, 24)
    data += struct.pack(">QQQ", vm_state, VIRTUAL, 0) + identifier + encoded
    return data + bytes(-len(data) % 8)


def image(*entries: bytes) -> bytearray:
    data = bytearray(CLUSTER * (5 + len(entries)))
    header = struct.pack(
        ">4sIQIIQIIQQIIQQQQII", b"QFI\xfb", 3, 0, 0, 12, VIRTUAL, 0, 1, CLUSTER * 3,
        CLUSTER, 1, len(entries), CLUSTER * 4, 0, 0, 0, 4, 112
    )
    data[:len(header)] = header
    cursor = 4 * CLUSTER
    for index, entry in enumerate(entries):
        data[cursor:cursor + len(entry)] = entry
        struct.pack_into(">Q", data, cursor, (5 + index) * CLUSTER)
        cursor += len(entry)
    return data


def inspect(data: bytearray, *, maximum: int = VIRTUAL):
    return inspect_qcow2(io.BytesIO(data), file_size=len(data), snapshot_name=BASELINE, max_virtual_bytes=maximum)


def _with_blocks(info: os.stat_result, blocks: object) -> SimpleNamespace:
    fields = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
    return SimpleNamespace(**(fields | {"st_blocks": blocks}))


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

    def test_active_and_selected_l1_tables_must_cover_the_last_sector(self):
        disk = image(snapshot(BASELINE))
        capacity = CLUSTER * (CLUSTER // 8)
        for size in (capacity, capacity + 512):
            struct.pack_into(">Q", disk, 24, size)
            struct.pack_into(">Q", disk, 4 * CLUSTER + 48, size)
            if size == capacity:
                self.assertEqual(inspect(disk, maximum=size).virtual_bytes, size)
                continue
            for active, saved in ((1, 2), (2, 1), (2, 2)):
                struct.pack_into(">I", disk, 36, active)
                struct.pack_into(">I", disk, 4 * CLUSTER + 8, saved)
                with self.subTest(active=active, saved=saved):
                    if active == saved:
                        self.assertEqual(inspect(disk, maximum=size).virtual_bytes, size)
                    else:
                        with self.assertRaisesRegex(StorageError, "L1"):
                            inspect(disk, maximum=size)

    def test_metadata_tables_may_be_adjacent_but_cannot_alias_or_overlap(self):
        disk = image(snapshot(BASELINE), snapshot("other", snapshot_id="2"))
        self.assertEqual(inspect(disk).snapshot_id, "1")
        second = 4 * CLUSTER + len(snapshot(BASELINE))
        for offset, block in ((40, 1), (40, 4), (40, 5), (48, 4), (48, 5), (4 * CLUSTER, 4), (second, 5)):
            with self.subTest(offset=offset, block=block), self.assertRaisesRegex(StorageError, "overlap"):
                changed = disk.copy()
                struct.pack_into(">Q", changed, offset, block * CLUSTER)
                inspect(changed)
        # Separate starting clusters are insufficient when a table extends into another.
        for offset, size in ((56, 3), (36, CLUSTER // 8 + 1), (4 * CLUSTER + 8, CLUSTER // 8 + 1)):
            with self.subTest(offset=offset, size=size), self.assertRaisesRegex(StorageError, "overlap"):
                changed = disk.copy()
                struct.pack_into(">I", changed, offset, size)
                inspect(changed)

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


class StoragePolicyObservationTests(unittest.TestCase):
    def test_rejects_untyped_binding_and_invalid_limits_before_opening(self) -> None:
        limits = {"owner_uid": 0, "max_file_bytes": CLUSTER * 8, "max_virtual_bytes": VIRTUAL}
        with patch("chameleon.storage._open_disk") as open_disk:
            with self.assertRaisesRegex(StorageError, "exact lab binding"):
                observe_storage_policy(object(), **limits)
            policy = StoragePolicy(_BINDING.sha256, 1, 1, **limits)
            for binding, storage in ((object(), policy), (_BINDING, object())):
                with self.assertRaisesRegex(StorageError, "exact lab binding"):
                    inspect_storage(binding, storage)
            for invalid in ({"owner_uid": True}, {"owner_uid": -1}, {"max_file_bytes": 0}, {"max_virtual_bytes": 1 << 63}):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(StorageError, "Invalid storage"):
                    observe_storage_policy(_BINDING, **(limits | invalid))
            open_disk.assert_not_called()

    def test_captures_original_identity_and_applies_expected_metadata_limits(self) -> None:
        original = bytes(image(snapshot(BASELINE)))
        with tempfile.TemporaryDirectory() as temporary:
            disk = Path(temporary) / "disk.qcow2"
            disk.write_bytes(original)
            disk.chmod(0o444)
            info = disk.stat()
            limits = {"owner_uid": info.st_uid, "max_file_bytes": CLUSTER * 8, "max_virtual_bytes": VIRTUAL}

            def open_fixture(_path, _owner):
                return os.open(disk, os.O_RDONLY | getattr(os, "O_BINARY", 0))

            def fixture_stat(fd):
                current = os.fstat(fd)
                return current if hasattr(current, "st_blocks") else _with_blocks(current, 48)

            with (
                patch("chameleon.storage.sys", SimpleNamespace(platform="linux")),
                patch("chameleon.storage._open_disk", side_effect=open_fixture) as open_disk,
                patch("chameleon.storage.os", wraps=os) as storage_os,
            ):
                storage_os.fstat.side_effect = fixture_stat
                policy = observe_storage_policy(_BINDING, **limits)
                self.assertEqual(open_disk.call_count, 2)
                self.assertEqual(policy, StoragePolicy(_BINDING.sha256, info.st_dev, info.st_ino, **limits))
                with self.assertRaisesRegex(StorageError, "Disk identity differs"):
                    observe_storage_policy(_BINDING, **(limits | {"owner_uid": info.st_uid + 1}))
                with self.assertRaisesRegex(StorageError, "oversized"):
                    observe_storage_policy(_BINDING, **(limits | {"max_file_bytes": len(original) - 1}))
                with self.assertRaisesRegex(StorageError, "virtual size"):
                    observe_storage_policy(_BINDING, **(limits | {"max_virtual_bytes": VIRTUAL - 512}))
                with self.assertRaisesRegex(StorageError, "exactly one matching offline snapshot"):
                    observe_storage_policy(replace(_BINDING, snapshot_name="different"), **limits)
            self.assertEqual(disk.read_bytes(), original)
            self.assertEqual(disk.stat().st_mtime_ns, info.st_mtime_ns)

    def test_allocation_must_be_valid_and_stable_across_the_guarded_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            disk = Path(temporary) / "disk.qcow2"
            disk.write_bytes(image(snapshot(BASELINE)))
            disk.chmod(0o444)
            info = disk.stat()
            limits = {"owner_uid": info.st_uid, "max_file_bytes": CLUSTER * 8, "max_virtual_bytes": VIRTUAL}
            policy = StoragePolicy(_BINDING.sha256, info.st_dev, info.st_ino, **limits)

            def open_fixture(_path, _owner):
                return os.open(disk, os.O_RDONLY | getattr(os, "O_BINARY", 0))

            def fixture_stat(fd):
                blocks = initial if open_disk.call_count == 1 else reopened
                return _with_blocks(os.fstat(fd), blocks)

            with (
                patch("chameleon.storage.sys", SimpleNamespace(platform="linux")),
                patch("chameleon.storage._open_disk", side_effect=open_fixture) as open_disk,
                patch("chameleon.storage.os", wraps=os) as storage_os,
            ):
                storage_os.fstat.side_effect = fixture_stat
                initial = reopened = 48
                receipt = inspect_storage(_BINDING, policy)
                self.assertEqual(receipt.allocated_bytes, 48 * 512)
                self.assertEqual(receipt.revision.modified_ns, info.st_mtime_ns)
                self.assertEqual(receipt.revision.mode, info.st_mode)
                self.assertEqual(receipt.revision.group_gid, info.st_gid)
                self.assertNotIn("revision", receipt.to_dict())
                open_disk.reset_mock()
                self.assertEqual(observe_storage_policy(_BINDING, **limits), policy)
                for initial, reopened in ((48, 49), (-1, -1), (True, True), (48.0, 48.0), (None, None)):
                    open_disk.reset_mock()
                    with self.subTest(operation="inspect", initial=initial, reopened=reopened), self.assertRaises(StorageError):
                        inspect_storage(_BINDING, policy)
                    open_disk.reset_mock()
                    with self.subTest(operation="observe", initial=initial, reopened=reopened), self.assertRaises(StorageError):
                        observe_storage_policy(_BINDING, **limits)

    @unittest.skipUnless(sys.platform == "linux", "requires the Linux descriptor-relative disk opener")
    def test_guarded_reopen_refuses_a_replaced_parent_with_original_descriptor_held(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "original"
            replacement = root / "replacement"
            original.mkdir(mode=0o700)
            replacement.mkdir(mode=0o700)
            disk = original / "disk.qcow2"
            disk.write_bytes(image(snapshot(BASELINE)))
            (replacement / disk.name).write_bytes(image(snapshot(BASELINE, snapshot_id="2")))
            limits = {"owner_uid": disk.stat().st_uid, "max_file_bytes": CLUSTER * 8, "max_virtual_bytes": VIRTUAL}
            binding = replace(_BINDING, disk_path=str(disk))
            policy = observe_storage_policy(binding, **limits)
            self.assertEqual(policy.inode, disk.stat().st_ino)
            self.assertEqual(inspect_storage(binding, policy).qcow2.snapshot_id, "1")

            def replace_parent_after_inspection(stream, **settings):
                result = inspect_qcow2(stream, **settings)
                original.rename(root / "retained")
                replacement.rename(original)
                return result

            with (
                patch("chameleon.storage.inspect_qcow2", side_effect=replace_parent_after_inspection),
                self.assertRaisesRegex(StorageError, "path or identity changed"),
            ):
                observe_storage_policy(binding, **limits)

    @unittest.skipUnless(sys.platform == "linux", "requires the Linux descriptor-relative disk opener")
    def test_inspection_rechecks_the_enrolled_path_while_holding_the_original_disk(self) -> None:
        for change in ("identical copy", "symlink to original", "missing parent", "writable parent"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                parent = root / "enrolled"
                parent.mkdir(mode=0o700)
                disk = parent / "disk.qcow2"
                original = bytes(image(snapshot(BASELINE)))
                disk.write_bytes(original)
                binding = replace(_BINDING, disk_path=str(disk))
                policy = observe_storage_policy(
                    binding, owner_uid=disk.stat().st_uid, max_file_bytes=CLUSTER * 8, max_virtual_bytes=VIRTUAL,
                )
                receipt = inspect_storage(binding, policy)
                self.assertEqual(receipt.inode, policy.inode)
                self.assertEqual(receipt.allocated_bytes, disk.stat().st_blocks * 512)

                def change_path_after_read(stream, **settings):
                    metadata = inspect_qcow2(stream, **settings)
                    if change == "writable parent":
                        parent.chmod(0o777)
                    else:
                        retained = parent.rename(root / "retained")
                        if change == "identical copy":
                            parent.mkdir(mode=0o700)
                            disk.write_bytes(original)
                            self.assertNotEqual(disk.stat().st_ino, policy.inode)
                        elif change == "symlink to original":
                            parent.symlink_to(retained, target_is_directory=True)
                            self.assertEqual(disk.stat().st_ino, policy.inode)
                    self.assertEqual(os.fstat(stream.fileno()).st_ino, policy.inode)
                    return metadata

                with (
                    patch("chameleon.storage.inspect_qcow2", side_effect=change_path_after_read) as read,
                    self.assertRaises(StorageError),
                ):
                    inspect_storage(binding, policy)
                read.assert_called_once()


@unittest.skipUnless(QEMU_IMG, "requires Linux and installed qemu-img")
class NativeQemuStorageTests(unittest.TestCase):
    def test_real_small_cluster_snapshot_with_multiple_l1_clusters(self):
        with tempfile.TemporaryDirectory() as temporary:
            disk = Path(temporary) / "small-clusters.qcow2"
            subprocess.run([
                QEMU_IMG, "create", "-q", "-f", "qcow2", "-o", "cluster_size=512", str(disk), "2G",
            ], check=True, timeout=10)
            subprocess.run([QEMU_IMG, "snapshot", "-c", BASELINE, str(disk)], check=True, timeout=10)
            subprocess.run([QEMU_IMG, "snapshot", "-c", "other", str(disk)], check=True, timeout=10)
            with disk.open("rb") as stream:
                metadata = inspect_qcow2(
                    stream, file_size=disk.stat().st_size, snapshot_name=BASELINE, max_virtual_bytes=2**31,
                )
            self.assertEqual((metadata.cluster_bytes, metadata.virtual_bytes, metadata.snapshot_count), (512, 2**31, 2))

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
