# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in ENOSPC checks on dedicated small filesystems inside a disposable VM."""

import errno
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from chameleon.application_roster import recover_shared, verify_shared
from chameleon.application_run import _run_prepared, recover_application, verify_run
from chameleon.config import ConfigurationError
import test_application_roster as roster
from test_application_run import image
from test_application_shared_recovery import SESSION, pending

_MOUNT = Path("/mnt/chameleon-pressure")
_LIMIT = 32 * 1024**2


def _inventory(directory):
    return {p.name: sha256(p.read_bytes()).digest() for p in directory.iterdir()}


class _PressureCase(unittest.TestCase):
    def private_volume(self, mount):
        self.assertNotEqual(os.geteuid(), 0)
        self.assertEqual(mount.resolve(strict=True), mount)
        self.assertTrue(mount.is_mount())
        info = mount.stat()
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        self.assertNotEqual(info.st_dev, mount.parent.stat().st_dev)
        self.assertNotEqual(info.st_dev, Path("/").stat().st_dev)
        # Require a dedicated mount, not an alias or subdirectory of another mount.
        device = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
        entries = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
        entry, = [fields for fields in entries if fields[2] == device]
        self.assertEqual(entry[3:5], ["/", str(mount)])
        index = entry.index("-")
        kind, source = entry[index + 1:index + 3]
        self.assertTrue(kind == "tmpfs" or (kind == "ext4" and re.fullmatch(r"/dev/loop[0-9]+", source)))
        self.assertLessEqual({p.name for p in mount.iterdir()}, {"lost+found"} if kind == "ext4" else set())
        space = os.statvfs(mount)
        self.assertTrue(2 * 1024**2 <= space.f_blocks * space.f_frsize <= _LIMIT)
        self.assertTrue(64 <= space.f_files <= 512)
        self.assertEqual(space.f_frsize, 4096)
        private = Path(self.enterContext(TemporaryDirectory(dir=mount)))
        self.assertEqual(private.stat().st_dev, info.st_dev)
        return private

    def fill_blocks(self, directory):
        with (directory / "blocks").open("xb", buffering=0) as stream:
            with self.assertRaises(OSError) as failure:
                for _ in range(_LIMIT // 4096):
                    self.assertEqual(stream.write(bytes(4096)), 4096)
            self.assertEqual(failure.exception.errno, errno.ENOSPC)
        space = os.statvfs(directory)
        self.assertEqual(space.f_bavail, 0)
        self.assertGreater(space.f_favail, 0)

    def fill_inodes(self, directory):
        with self.assertRaises(OSError) as failure:
            for index in range(512):
                (directory / str(index)).touch(exist_ok=False)
        self.assertEqual(failure.exception.errno, errno.ENOSPC)
        space = os.statvfs(directory)
        self.assertEqual(space.f_favail, 0)
        self.assertGreater(space.f_bavail, 0)


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("CHAMELEON_STORAGE_PRESSURE_TEST") == "1",
                     "requires a dedicated disposable Linux test filesystem")
class NativeStorageTests(_PressureCase):
    def setUp(self):
        private = self.private_volume(_MOUNT)
        self.runs = private / "runs"
        store = private / "store"
        self.fill = private / "fill"
        for path in (self.runs, store, self.fill):
            path.mkdir(mode=0o700)
        # The filesystem and recovery path are real. No provider is dispatched.
        with patch("chameleon.application_run.provision", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            _run_prepared(image(self.runs), store, Event())
        self.active = self.runs / "active"
        self.before = _inventory(self.active)

    def retry(self):
        for attempt in range(36):
            with self.subTest(attempt=attempt):
                with self.assertRaises(ConfigurationError) as failure:
                    recover_application(self.runs)
                self.assertIsInstance(failure.exception.__cause__, OSError)
                self.assertEqual(failure.exception.__cause__.errno, errno.ENOSPC)
                self.assertEqual(_inventory(self.active), self.before)
        for item in self.fill.iterdir():
            item.unlink()
        receipt = recover_application(self.runs)["recovered"]
        directory = self.runs / receipt["run_id"]
        result = verify_run(directory, receipt["receipt_sha256"])
        self.assertTrue(result["ok"])
        self.assertFalse(result["run_ok"])
        self.assertEqual(result["outcome"], "interrupted")
        self.assertEqual(result["cleanup"], "not-started")
        self.assertIsNone(recover_application(self.runs)["recovered"])

    def test_no_free_blocks(self):
        self.fill_blocks(self.fill)
        self.retry()

    def test_no_free_inodes(self):
        self.fill_inodes(self.fill)
        self.retry()


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("CHAMELEON_SHARED_PRESSURE_TEST") == "1",
                     "requires two dedicated disposable Linux test filesystems")
class SharedStorageTests(_PressureCase):
    def test_independent_block_and_inode_exhaustion(self):
        blocks = self.private_volume(Path("/mnt/chameleon-blocks"))
        inodes = self.private_volume(Path("/mnt/chameleon-inodes"))
        self.assertNotEqual(blocks.stat().st_dev, inodes.stat().st_dev)
        fixture = roster.RosterTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        members = [pending(fixture.alpha, blocks), pending(fixture.member(), inodes)]
        block_pad, inode_pad = blocks / "padding", inodes / "padding"
        block_pad.mkdir(mode=0o700)
        inode_pad.mkdir(mode=0o700)
        original = [_inventory(root / "active") for root, _ in members]
        self.fill_blocks(block_pad)
        self.fill_inodes(inode_pad)

        def refused(reason):
            for order in (members, members[::-1]):
                with self.assertRaisesRegex(ConfigurationError, reason):
                    recover_shared(fixture.path, fixture.pin, SESSION, order)
                self.assertEqual([_inventory(root / "active") for root, _ in members], original)

        refused("free blocks for alpha and free inodes for beta")
        (block_pad / "blocks").unlink()
        refused("free inodes for beta")
        for item in inode_pad.iterdir():
            item.unlink()
        report = recover_shared(fixture.path, fixture.pin, SESSION, members)
        self.assertCountEqual(report.pop("recovered"), [run for _, run in members])
        pins = [(root / run, report["machines"][name]["receipt_sha256"])
                for name, (root, run) in zip(("alpha", "beta"), members, strict=True)]
        self.assertEqual(verify_shared(fixture.path, fixture.pin, pins), report)
        self.assertFalse(report["group_ok"])
        self.assertEqual(recover_shared(fixture.path, fixture.pin, SESSION, members)["recovered"], [])
