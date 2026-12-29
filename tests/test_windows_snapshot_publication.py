# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise cold state publication against private files and competing processes."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import windows_snapshot as cold
from chameleon.config import ConfigurationError
from test_windows_snapshot import FILES


_DEPLOYMENT = "c" * 64
_ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class SnapshotPublicationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.root / "source"
        self.source.mkdir(mode=0o700)
        self.dest = self.root / "cold"
        for name, raw in FILES.items():
            path = self.source / name
            path.write_bytes(raw)
            path.chmod(0o600)

    def capture(self):
        return cold.windows_snapshot("capture-snapshot", str(self.source), destination=str(self.dest),
                                     deployment_sha256=_DEPLOYMENT)

    def test_independent_pin_short_writes_and_sparse_tail(self):
        data = FILES["disk.raw"] + bytes(2 * 1024**2)
        (self.source / "disk.raw").write_bytes(data)
        write = os.write
        with patch.object(os, "write", side_effect=lambda fd, buf: write(fd, buf[:65535])):
            receipt = self.capture()
        self.assertEqual((self.dest / "disk.raw").read_bytes(), data)
        expected = {
            "schema_version": 1, "kind": "windows-cold-snapshot", "deployment_sha256": _DEPLOYMENT,
            "files": {name: {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
                      for name, raw in (FILES | {"disk.raw": data}).items()},
        }
        pin = sha256(json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(receipt["snapshot_sha256"], pin)
        result = cold.windows_snapshot("verify-snapshot", str(self.source), deployment_sha256=_DEPLOYMENT,
                                       snapshot_sha256=pin, restored=True)
        self.assertEqual((result["action"], result["layout"]), ("verify-snapshot", "writable"))
        self.assertNotIn("restored", result)

    def test_capacity_failure_and_unsafe_destination_leave_no_staging(self):
        for sample in ((0, 500, 4096), (2**30, 3, 4096)):
            with patch.object(cold, "_available", return_value=sample), self.assertRaises(ConfigurationError):
                self.capture()
        for target in (self.source / "child", self.source, self.root / ".chameleon-cold-unfinished"):
            self.dest = target
            with self.assertRaises(ConfigurationError):
                self.capture()
        self.assertEqual(list(self.root.iterdir()), [self.source])
        self.assertEqual({p.name for p in self.source.iterdir()}, FILES.keys())

    def test_replacement_and_changed_output_are_detected_before_rename(self):
        original = cold._copy

        def replace(source, fd, budget):
            original(source, fd, budget)
            if source.info.st_size == 512:
                if fault == "readback":
                    os.pwrite(fd, b"!", 0)
                else:
                    path = self.source / "disk.raw"
                    path.rename(self.root / "other")
                    path.write_bytes(FILES["disk.raw"])
                    path.chmod(0o600)

        for fault in ("readback", "source"):
            with self.subTest(fault=fault), patch.object(cold, "_copy", replace):
                with self.assertRaises(ConfigurationError):
                    self.capture()
                self.assertFalse(self.dest.exists())

    def test_competing_creation_never_replaces_the_winner(self):
        rename = cold.rename_noreplace

        def compete(parent, staged, target):
            self.dest.mkdir(mode=0o700)
            (self.dest / "winner").write_bytes(b"occupied")
            rename(parent, staged, target)

        with patch.object(cold, "rename_noreplace", compete), self.assertRaises(ConfigurationError):
            self.capture()
        self.assertEqual((self.dest / "winner").read_bytes(), b"occupied")

    def test_failed_writeback_keeps_unpublished_files_and_permits_a_fresh_attempt(self):
        with patch.object(os, "fsync", side_effect=OSError()), self.assertRaises(ConfigurationError):
            self.capture()
        self.assertFalse(self.dest.exists())
        staged, = self.root.glob(".chameleon-cold-*")
        self.assertEqual((staged / "disk.raw").read_bytes(), FILES["disk.raw"])
        self.assertTrue(self.capture()["ok"])
        self.assertTrue(staged.exists())

    def test_no_reader_can_confirm_an_inflight_publication(self):
        sync = os.fsync
        pin = self.capture()["snapshot_sha256"]
        self.dest = self.root / "other"

        def fail_parent(fd):
            if os.path.samestat(os.fstat(fd), self.root.stat()):
                with self.assertRaises(ConfigurationError):
                    cold.windows_snapshot("verify-snapshot", str(self.dest), deployment_sha256=_DEPLOYMENT,
                                          snapshot_sha256=pin)
                raise OSError()
            sync(fd)

        with patch.object(os, "fsync", fail_parent), self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
            self.capture()
        self.assertTrue(self.dest.is_dir())
        self.assertTrue(cold.windows_snapshot("verify-snapshot", str(self.dest), deployment_sha256=_DEPLOYMENT,
                                              snapshot_sha256=pin)["ok"])

    def test_interrupted_restore_keeps_the_original_and_private_partial_copy(self):
        pin = self.capture()["snapshot_sha256"]
        target = self.root / "restored"
        worker = """
import os, sys
from chameleon import windows_snapshot as cold
copy = cold._copy
def stop(source, fd, budget):
    copy(source, fd, budget)
    os._exit(71)
cold._copy = stop
cold.windows_snapshot('restore-snapshot', sys.argv[1], destination=sys.argv[2],
                      deployment_sha256=sys.argv[3], snapshot_sha256=sys.argv[4])
"""
        result = subprocess.run([sys.executable, "-B", "-c", worker, self.dest, target, _DEPLOYMENT, pin],
                                cwd=_ROOT, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 71)
        self.assertFalse(target.exists())
        partial, = self.root.glob(".chameleon-cold-*")
        self.assertEqual((partial / "disk.raw").read_bytes(), FILES["disk.raw"])
        retry = cold.windows_snapshot("restore-snapshot", str(self.dest), destination=str(target),
                                      deployment_sha256=_DEPLOYMENT, snapshot_sha256=pin)
        self.assertEqual(retry["snapshot_sha256"], pin)
        self.assertTrue(partial.exists())
        for name, raw in FILES.items():
            self.assertEqual((self.dest / name).read_bytes(), raw)
            self.assertEqual((target / name).read_bytes(), raw)

    def test_refuse_contended_tpm_lock_or_exclusive_disk_writer_in_another_process(self):
        import fcntl

        lock = self.source / ".lock"
        lock.touch(mode=0o600)
        for path, acquire, mode in (
            (lock, fcntl.flock, fcntl.LOCK_SH),
            (lock, fcntl.lockf, fcntl.LOCK_SH),
            (lock, fcntl.lockf, fcntl.LOCK_EX),
            (self.source / "disk.raw", fcntl.lockf, fcntl.LOCK_EX),
        ):
            with self.subTest(file=path.name, acquire=acquire, mode=mode), path.open("r+b") as holder:
                acquire(holder, mode | fcntl.LOCK_NB)
                process = subprocess.run(
                    [sys.executable, "-B", "-m", "chameleon", "windows", "capture-snapshot",
                     self.source, self.dest, "--deployment-sha256", _DEPLOYMENT],
                    cwd=_ROOT, capture_output=True, timeout=15,
                )
                self.assertEqual((process.returncode, process.stdout), (1, b""))
                self.assertFalse(json.loads(process.stderr)["ok"])
                self.assertFalse(self.dest.exists())
