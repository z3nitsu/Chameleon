# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in ENOSPC checks on a dedicated small filesystem inside a disposable VM."""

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

from chameleon.application_run import _run_prepared, recover_application, verify_run
from chameleon.config import ConfigurationError
from test_application_run import image

_MOUNT = Path("/mnt/chameleon-pressure")
_LIMIT = 32 * 1024**2


def _inventory(directory):
    return {p.name: sha256(p.read_bytes()).digest() for p in directory.iterdir()}


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("CHAMELEON_STORAGE_PRESSURE_TEST") == "1",
                     "requires a dedicated disposable Linux test filesystem")
class NativeStorageTests(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.geteuid(), 0)
        self.assertEqual(_MOUNT.resolve(strict=True), _MOUNT)
        self.assertTrue(_MOUNT.is_mount())
        info = _MOUNT.stat()
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        self.assertNotEqual(info.st_dev, _MOUNT.parent.stat().st_dev)
        self.assertNotEqual(info.st_dev, Path("/").stat().st_dev)
        # Require a dedicated mount, not an alias or subdirectory of another mount.
        device = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
        entries = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
        entry, = [fields for fields in entries if fields[2] == device]
        self.assertEqual(entry[3:5], ["/", str(_MOUNT)])
        index = entry.index("-")
        kind, source = entry[index + 1:index + 3]
        self.assertTrue(kind == "tmpfs" or (kind == "ext4" and re.fullmatch(r"/dev/loop[0-9]+", source)))
        self.assertLessEqual({p.name for p in _MOUNT.iterdir()}, {"lost+found"} if kind == "ext4" else set())
        space = os.statvfs(_MOUNT)
        self.assertTrue(2 * 1024**2 <= space.f_blocks * space.f_frsize <= _LIMIT)
        self.assertTrue(64 <= space.f_files <= 512)
        self.assertEqual(space.f_frsize, 4096)
        private = Path(self.enterContext(TemporaryDirectory(dir=_MOUNT)))
        self.assertEqual(private.stat().st_dev, info.st_dev)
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
        with (self.fill / "blocks").open("xb", buffering=0) as stream:
            with self.assertRaises(OSError) as failure:
                for _ in range(_LIMIT // 4096):
                    self.assertEqual(stream.write(bytes(4096)), 4096)
            self.assertEqual(failure.exception.errno, errno.ENOSPC)
        space = os.statvfs(self.fill)
        self.assertEqual(space.f_bavail, 0)
        self.assertGreater(space.f_favail, 0)
        self.retry()

    def test_no_free_inodes(self):
        with self.assertRaises(OSError) as failure:
            for index in range(512):
                (self.fill / str(index)).touch(exist_ok=False)
        self.assertEqual(failure.exception.errno, errno.ENOSPC)
        space = os.statvfs(self.fill)
        self.assertEqual(space.f_favail, 0)
        self.assertGreater(space.f_bavail, 0)
        self.retry()
