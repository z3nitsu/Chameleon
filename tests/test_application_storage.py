# SPDX-License-Identifier: GPL-3.0-or-later
"""Admission checks against operator-available journal bytes and inodes."""

import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import application_storage as storage
from chameleon.config import ConfigurationError

_MIB = 1024**2


def _sample(mib=100, inodes=4096):
    return SimpleNamespace(f_flag=0, f_frsize=4096, f_bavail=mib * 256, f_blocks=100 * 256,
                           f_favail=inodes, f_files=4096)


def _leaf(device, inode, mode=0o700):
    return SimpleNamespace(fd=inode, initial=SimpleNamespace(st_dev=device, st_ino=inode, st_mode=mode))


class RecoveryStorageTests(unittest.TestCase):
    def setUp(self):
        self.os = self.enterContext(patch.object(storage, "os"))
        self.os.ST_RDONLY = 1
        self.os.fstat.side_effect = lambda fd: SimpleNamespace(st_dev=fd // 10)

    def test_simultaneous_shortages_do_not_cancel_out_across_devices(self):
        samples = {10: _sample(0, 100), 20: _sample(100, 0), 30: _sample()}
        self.os.fstatvfs.side_effect = samples.__getitem__
        members = [("alpha", 10, 500), ("beta", 20, 500), ("gamma", 30, 500)]
        for order in (members, members[::-1]):
            with self.assertRaisesRegex(ConfigurationError, "free blocks for alpha and free inodes for beta"):
                storage.check_recovery_storage(order)
        samples[10] = _sample()
        with self.assertRaisesRegex(ConfigurationError, "free inodes for beta"):
            storage.check_recovery_storage(members)
        samples[20] = _sample()
        storage.check_recovery_storage(members)

    def test_round_per_receipt_and_use_smallest_sample_on_a_shared_device(self):
        small = _sample()
        small.f_bavail = 2
        self.os.fstatvfs.side_effect = [_sample(), small]
        members = [("alpha", 10, 4097), ("beta", 11, 1)]
        with self.assertRaisesRegex(ConfigurationError, "free blocks for alpha, beta"):
            storage.check_recovery_storage(members)
        small.f_bavail = 3
        self.os.fstatvfs.side_effect = [small, _sample()]
        storage.check_recovery_storage(members)

    def test_existing_receipt_needs_writable_mount_but_no_new_inode(self):
        empty = _sample(0, 0)
        self.os.fstatvfs.return_value = empty
        storage.check_recovery_storage([("alpha", 10, 0)])
        empty.f_flag = 1
        with self.assertRaises(ConfigurationError):
            storage.check_recovery_storage([("alpha", 10, 0)])


class JournalCapacityTests(unittest.TestCase):
    def setUp(self):
        self.roots = [Path("/one"), Path("/two"), Path("/three")]
        self.os = self.enterContext(patch.object(storage, "os"))
        self.os.ST_RDONLY = 1
        self.os.geteuid.return_value = 1234
        self.os.fstatvfs.return_value = _sample()
        self.enterContext(patch.object(storage.boot_artifacts, "_linux_flags", return_value=(4, 5)))
        self.pin = self.enterContext(patch.object(storage.boot_artifacts, "_directory_chain"))
        self.pin.return_value = [_leaf(9, 21)]
        self.check = self.enterContext(patch.object(storage.boot_artifacts, "_check_chain"))
        self.healthy = self.enterContext(patch.object(storage, "require_healthy"))

    def test_shared_device_minima_and_separate_device_reservations(self):
        self.pin.side_effect = [[_leaf(9, 21)], [_leaf(4, 22)], [_leaf(9, 23)]]
        self.os.fstatvfs.side_effect = [_sample(14), _sample(12), _sample(inodes=320)]
        self.assertEqual(storage.journal_capacity(self.roots, 1), {
            "fits": True, "estimated_max_guests": 1,
            "filesystems": [
                {"guests": 2, "reserved_guests": 1, "free_bytes": 14 * _MIB, "free_inodes": 320,
                 "required_bytes": 14 * _MIB, "required_inodes": 320},
                {"guests": 1, "reserved_guests": 1, "free_bytes": 12 * _MIB, "free_inodes": 4096,
                 "required_bytes": 12 * _MIB, "required_inodes": 256},
            ],
        })
        self.assertEqual([call.args for call in self.os.fstatvfs.call_args_list], [(21,), (22,), (23,)])
        self.assertEqual([c.args for c in self.healthy.call_args_list], list(zip(self.roots, (21, 22, 23))))
        self.assertEqual(self.check.call_count, 3)

    def test_exhaustion_and_limit(self):
        for sample in (_sample(9), _sample(inodes=191), _sample(0, 0)):
            self.os.fstatvfs.return_value = sample
            result = storage.journal_capacity(self.roots[:1])
            self.assertFalse(result["fits"])
            self.assertEqual(result["estimated_max_guests"], 0)
        self.os.fstatvfs.return_value = _sample()
        self.assertEqual(storage.journal_capacity(self.roots[:1])["estimated_max_guests"], 16)

    def test_invalid_arguments(self):
        for roots in ([], self.roots * 6, [Path("relative")], [Path("/a/../b")], ["/one"]):
            with self.assertRaises(ConfigurationError):
                storage.journal_capacity(roots)
        for count in (-1, True, 1.5, 17):
            with self.assertRaises(ConfigurationError):
                storage.journal_capacity(self.roots, count)
        self.pin.assert_not_called()

    def test_invalid_filesystem(self):
        for field, value in (("f_flag", 1), ("f_bavail", -1), ("f_frsize", 0),
                             ("f_favail", 4097), ("f_favail", True), ("f_blocks", 1)):
            sample = _sample()
            setattr(sample, field, value)
            self.os.fstatvfs.return_value = sample
            with self.assertRaises(ConfigurationError):
                storage.journal_capacity(self.roots[:1])
        self.os.fstatvfs.side_effect = OSError()
        with self.assertRaises(ConfigurationError):
            storage.journal_capacity(self.roots[:1])

    def test_read_only_requires_valid_counters_and_still_blocks_admission(self):
        sample = _sample()
        sample.f_flag = self.os.ST_RDONLY
        self.os.fstatvfs.return_value = sample
        with self.assertRaises(storage.ReadOnlyJournal):
            storage.journal_capacity(self.roots[:1])
        sample.f_bavail = -1
        with self.assertRaises(ConfigurationError) as failure:
            storage.journal_capacity(self.roots[:1])
        self.assertNotIsInstance(failure.exception, storage.ReadOnlyJournal)

    def test_alias_nested_mode_and_recheck(self):
        with self.assertRaises(ConfigurationError):
            storage.journal_capacity(self.roots[:2])
        self.pin.side_effect = [[_leaf(9, 21), _leaf(9, 22)], [_leaf(9, 21)]]
        with self.assertRaises(ConfigurationError):
            storage.journal_capacity(self.roots[:2])
        self.pin.side_effect = None
        self.pin.return_value = [_leaf(9, 21, 0o750)]
        with self.assertRaises(ConfigurationError):
            storage.journal_capacity(self.roots[:1])
        self.pin.return_value = [_leaf(9, 21)]
        self.check.side_effect = storage.boot_artifacts.BootArtifactError("changed")
        with self.assertRaises(ConfigurationError):
            storage.journal_capacity(self.roots[:1])


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux operator required")
class LinuxJournalTests(unittest.TestCase):
    def test_real_roots(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            link = root / "link"
            link.symlink_to(root)
            self.assertEqual(storage.journal_capacity([root])["filesystems"][0]["guests"], 1)
            for invalid in (link, root / "missing"):
                with self.assertRaises(ConfigurationError):
                    storage.journal_capacity([invalid])
            self.assertEqual(list(root.iterdir()), [link])
