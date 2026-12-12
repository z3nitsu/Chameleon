# SPDX-License-Identifier: GPL-3.0-or-later
"""Check allocation of the files verified during powered-off guest inspection."""

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import boot_artifacts as boot
from chameleon.idle_storage import observe_idle_storage
from chameleon.storage import inspect_storage, observe_storage_policy
from chameleon.virtualization import PreflightError
import test_boot_artifacts as files
from test_libvirt_control import STORAGE
import test_storage as qcow


class IdleAllocationTests(unittest.TestCase):
    def setUp(self):
        self.fs = files._Filesystem()
        self.fs.states[20].st_blocks = 8
        self.fs.states[21].st_blocks = 16
        self.enterContext(patch.object(boot, "os", self.fs))
        self.enterContext(patch.object(boot, "_linux_flags", return_value=(1, 2)))
        self.pins = self.enterContext(boot._open_boot_artifacts(files.policy(), None))
        self.enterContext(patch.object(os, "fstat", side_effect=self.fs.fstat))
        self.roles = {"analysis": (STORAGE, self.pins)}

    def test_reports_filesystem_allocation_separately_from_virtual_capacity(self):
        observed = observe_idle_storage(self.roles)
        report = observed.to_dict()
        self.assertEqual(
            (report["scope"], report["schema_version"], report["stat_block_bytes"]), ("idle-guest-storage", 1, 512),
        )
        self.assertEqual(set(report["roles"]), {"analysis"})
        role = report["roles"]["analysis"]
        self.assertEqual(role["disk_checked_at_utc"], STORAGE.checked_at_utc)
        self.assertEqual(role["lab_binding_sha256"], STORAGE.lab_binding_sha256)
        self.assertEqual(role["disk_virtual_bytes"], STORAGE.qcow2.virtual_bytes)
        self.assertEqual(role["disk"]["logical_bytes"], STORAGE.file_bytes)
        self.assertEqual(role["disk"]["allocated_bytes"], STORAGE.allocated_bytes)
        self.assertEqual(role["kernel"]["logical_bytes"], len(files.KERNEL))
        self.assertEqual(role["initrd"]["logical_bytes"], len(files.INITRD))
        self.assertEqual(role["kernel"]["allocated_bytes"], 8 * 512)
        self.assertEqual(role["initrd"]["allocated_bytes"], 16 * 512)
        total = STORAGE.allocated_bytes + 24 * 512
        self.assertEqual((report["total_allocated_bytes"], role["total_allocated_bytes"]), (total, total))
        raw = json.dumps(report)
        for private in (STORAGE.disk_path, files.BASE, "owner_uid", "group_gid", "filesystem_device", "inode", "path"):
            self.assertNotIn(private, raw)
        role["disk"]["allocated_bytes"] = 0
        self.assertEqual(observed.to_dict()["roles"]["analysis"]["disk"]["allocated_bytes"], STORAGE.allocated_bytes)

    def test_rejects_empty_inventory_and_repeated_file_identities(self):
        other = replace(STORAGE, lab_binding_sha256="b" * 64, disk_path="/lab/other.qcow2", inode=99)
        boot_file = self.pins.receipt.kernel
        alias = replace(STORAGE, filesystem_device=boot_file.filesystem_device, inode=boot_file.inode)
        for roles in ({}, {"analysis": (alias, self.pins)}, {**self.roles, "simulator": (other, self.pins)}):
            with self.subTest(roles=tuple(roles)), self.assertRaises(PreflightError):
                observe_idle_storage(roles)
        independent = replace(alias, filesystem_device=boot_file.filesystem_device + 1)
        self.assertEqual(observe_idle_storage({"analysis": (independent, self.pins)}), observe_idle_storage(self.roles))

    def test_disk_allocation_requires_whole_blocks_and_preserves_measured_zero(self):
        for bad in (-512, 513, 512.0, True, None):
            with self.subTest(allocated=bad), self.assertRaises(PreflightError):
                observe_idle_storage({"analysis": (replace(STORAGE, allocated_bytes=bad), self.pins)})
        disk = replace(STORAGE, allocated_bytes=0)
        observed = observe_idle_storage({"analysis": (disk, self.pins)}).to_dict()
        self.assertEqual(observed["roles"]["analysis"]["disk"]["allocated_bytes"], 0)
        self.assertEqual(observed["total_allocated_bytes"], 24 * 512)

    def test_rejects_bad_boot_allocation_counters_and_descriptor_identity(self):
        for fd in (self.pins.kernel_fd, self.pins.initrd_fd):
            info = self.fs.states[fd]
            for bad in (-1, 1.0, True, None):
                with self.subTest(fd=fd, blocks=bad), patch.object(info, "st_blocks", bad), self.assertRaises(PreflightError):
                    observe_idle_storage(self.roles)
            with patch.object(info, "st_ino", info.st_ino + 100), self.assertRaises(PreflightError):
                observe_idle_storage(self.roles)

    def test_missing_descriptor_cannot_be_reported_as_zero_allocation(self):
        with patch.object(os, "fstat", side_effect=OSError("descriptor unavailable")), self.assertRaises(PreflightError):
            observe_idle_storage(self.roles)


@unittest.skipUnless(sys.platform == "linux", "Requires Linux descriptor and block observations")
class LinuxIdleAllocationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def guest(self, index, *, native=False):
        directory = self.root / f"guest-{index}"
        directory.mkdir(mode=0o700)
        for name, data in (("kernel", files.KERNEL), ("initrd", files.INITRD)):
            path = directory / name
            path.write_bytes(data)
            path.chmod(0o444)
        disk = directory / "offline.qcow2"
        if native:
            subprocess.run([qcow.QEMU_IMG, "create", "-q", "-f", "qcow2", str(disk), "8M"], check=True, timeout=10)
            subprocess.run([qcow.QEMU_IMG, "snapshot", "-c", qcow.BASELINE, str(disk)], check=True, timeout=10)
        else:
            disk.write_bytes(qcow.image(qcow.snapshot(qcow.BASELINE)))
        binding = replace(qcow._BINDING, disk_path=disk.as_posix(), domain_uuid=f"00000000-0000-4000-8000-{index:012d}")
        policy = observe_storage_policy(binding, owner_uid=os.geteuid(), max_file_bytes=32 << 20, max_virtual_bytes=16 << 20)
        pins = self.enterContext(boot._open_boot_artifacts(files.policy(directory.as_posix(), os.geteuid()), None))
        return inspect_storage(binding, policy), pins

    def test_real_boot_descriptors_must_belong_to_the_recorded_guest(self):
        first, pins = self.guest(1)
        second, other = self.guest(2)
        observe_idle_storage({"analysis": (first, pins), "simulator": (second, other)})
        # Both guests have identical boot file contents and lengths.
        for field in ("kernel_fd", "initrd_fd"):
            changed = replace(pins, **{field: getattr(other, field)})
            with self.subTest(field=field), self.assertRaises(PreflightError):
                observe_idle_storage({"analysis": (first, changed)})
        duplicate = replace(second, inode=first.inode, filesystem_device=first.filesystem_device)
        with self.assertRaises(PreflightError):
            observe_idle_storage({"analysis": (first, pins), "simulator": (duplicate, other)})

    @unittest.skipUnless(qcow.QEMU_IMG, "Requires qemu-img")
    def test_real_snapshot_and_boot_file_totals_match_linux_for_both_roles(self):
        roles = {"analysis": self.guest(1, native=True), "simulator": self.guest(2, native=True)}
        report = observe_idle_storage(roles).to_dict()
        self.assertNotIn(str(self.root), json.dumps(report))
        self.assertEqual(set(report["roles"]), set(roles))
        total = 0
        for role, (disk, pins) in roles.items():
            row = report["roles"][role]
            self.assertEqual(row["lab_binding_sha256"], disk.lab_binding_sha256)
            self.assertEqual(row["disk_virtual_bytes"], 8 << 20)
            allocated = 0
            for name, path in (
                ("disk", disk.disk_path), ("kernel", pins.receipt.kernel.path), ("initrd", pins.receipt.initrd.path),
            ):
                state = os.stat(path)
                self.assertEqual(row[name]["logical_bytes"], state.st_size)
                self.assertEqual(row[name]["allocated_bytes"], state.st_blocks * 512)
                allocated += state.st_blocks * 512
            self.assertEqual(row["total_allocated_bytes"], allocated)
            pins.recheck()
            total += allocated
        self.assertEqual(report["total_allocated_bytes"], total)
