# SPDX-License-Identifier: GPL-3.0-or-later
"""Disk pressure while publishing interrupted application receipts."""

import errno
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import application_recovery as recovery
from chameleon.application_run import _run_prepared, recover_application, verify_run
from chameleon.config import ConfigurationError
from test_application_run import image


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux journals")
class PublicationFailureTests(unittest.TestCase):
    def setUp(self):
        private = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.runs = private / "runs"
        self.store = private / "store"
        self.runs.mkdir(mode=0o700)
        self.store.mkdir(mode=0o700)
        with patch("chameleon.application_run.provision", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            _run_prepared(image(self.runs), self.store, Event())
        self.active = self.runs / "active"
        self.original = {p.name: p.read_bytes() for p in self.active.iterdir()}

    def check_retry(self):
        for name, saved in self.original.items():
            self.assertEqual((self.active / name).read_bytes(), saved)
        record = recover_application(self.runs)["recovered"]
        self.assertFalse(self.active.exists())
        directory = self.runs / record["run_id"]
        verified = verify_run(directory, record["receipt_sha256"])
        self.assertTrue(verified["ok"])
        self.assertFalse(verified["run_ok"])
        self.assertEqual(verified["outcome"], "interrupted")
        self.assertEqual(verified["cleanup"], "not-started")
        self.assertIsNone(recover_application(self.runs)["recovered"])

    def test_repeated_failures_leave_recovery_possible(self):
        # Retry beyond the bounded recovery inventory. Temporary attempts
        # must not consume the space needed for the terminal journal.
        with patch.object(recovery, "rename_noreplace", side_effect=OSError(errno.ENOSPC, "no space")):
            for _ in range(34):
                with self.assertRaises(ConfigurationError):
                    recover_application(self.runs)
                self.assertFalse((self.active / "receipt.json").exists())
        self.check_retry()

    def test_failed_receipt_creation_preserves_active_journal(self):
        for code, message in ((errno.ENOSPC, "storage is full"), (errno.EDQUOT, "quota exhausted")):
            failure = OSError(code, "private diagnostic", str(self.active))
            with patch.object(recovery, "write_private_file", side_effect=failure):
                with self.assertRaisesRegex(ConfigurationError, message) as caught:
                    recover_application(self.runs)
            self.assertIs(caught.exception.__cause__, failure)
            self.assertNotIn(str(self.active), str(caught.exception))
        self.check_retry()

    def test_descriptor_exhaustion_does_not_consume_journal_inventory(self):
        with patch("os.dup", side_effect=OSError(errno.EMFILE, "no free descriptor")) as duplicate:
            for _ in range(34):
                with self.assertRaises(ConfigurationError) as caught:
                    recover_application(self.runs)
                self.assertEqual(caught.exception.__cause__.errno, errno.EMFILE)
                self.assertEqual({p.name for p in self.active.iterdir()}, self.original.keys())
            self.assertEqual(duplicate.call_count, 34)
        self.check_retry()

    def test_read_only_root_blocks_active_and_idle_recovery_but_allows_verification(self):
        readonly = SimpleNamespace(f_flag=os.ST_RDONLY)
        with patch("os.fstatvfs", return_value=readonly), self.assertRaisesRegex(ConfigurationError, "read-only"):
            recover_application(self.runs)
        self.assertEqual(self.original, {p.name: p.read_bytes() for p in self.active.iterdir()})
        record = recover_application(self.runs)["recovered"]
        with patch("os.fstatvfs", return_value=readonly):
            with self.assertRaisesRegex(ConfigurationError, "read-only"):
                recover_application(self.runs)
            self.assertTrue(verify_run(self.runs / record["run_id"], record["receipt_sha256"])["ok"])
        self.assertIsNone(recover_application(self.runs)["recovered"])

    def test_writeback_failure_survives_read_only_cleanup_error(self):
        sync = os.fsync
        failure = OSError(errno.EIO, "writeback failed")

        def fail_file(fd):
            if any(os.path.samestat(p.stat(), os.fstat(fd)) for p in self.active.glob(".writing-*")):
                self.assertGreater(os.fstat(fd).st_size, 0)
                raise failure
            sync(fd)

        with patch("os.fsync", side_effect=fail_file), patch("os.unlink", side_effect=OSError(errno.EROFS, "ro")):
            with self.assertRaisesRegex(ConfigurationError, "I/O failed") as caught:
                recover_application(self.runs)
        self.assertIs(caught.exception.__cause__, failure)
        self.assertIn(f"errno {errno.EROFS}", failure.__notes__[0])
        leftover, = self.active.glob(".writing-*")
        saved = leftover.read_bytes()
        self.assertFalse((self.active / "receipt.json").exists())
        self.check_retry()
        self.assertEqual(next(self.runs.glob("*/.writing-*")).read_bytes(), saved)

    def test_partial_write_failure_preserves_old_staging_and_reclaims_own(self):
        old = self.active / (".writing-" + "a" * 32)
        old.write_bytes(b"before crash")
        write = os.write

        def partial(fd, data):
            write(fd, data[:1])
            raise OSError(errno.ENOSPC, "no blocks")

        with patch("os.write", side_effect=partial), self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        self.assertEqual(list(self.active.glob(".writing-*")), [old])
        self.assertEqual(old.read_bytes(), b"before crash")
        self.check_retry()

    def test_failed_rename_never_removes_swapped_staging(self):
        def replace(fd, name, target):
            os.rename(name, "earlier", src_dir_fd=fd, dst_dir_fd=fd)
            (self.active / name).write_bytes(b"other writer")
            raise OSError(errno.ENOSPC, "no space")

        with patch.object(recovery, "rename_noreplace", side_effect=replace), self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        replacement, = self.active.glob(".writing-*")
        self.assertEqual(replacement.read_bytes(), b"other writer")
        self.assertTrue((self.active / "earlier").is_file())

    def test_visible_receipt_requires_successful_directory_sync_before_recovery(self):
        sync = os.fsync
        receipt = self.active / "receipt.json"
        identity = self.active.stat()

        def fail_after_install(fd):
            if os.path.samestat(os.fstat(fd), identity) and receipt.exists():
                raise OSError(errno.EIO, "directory sync failed")
            sync(fd)

        with patch("os.fsync", side_effect=fail_after_install):
            with self.assertRaises(ConfigurationError):
                recover_application(self.runs)
            published = receipt.read_bytes()
            with self.assertRaises(ConfigurationError):
                recover_application(self.runs)
            self.assertEqual(receipt.read_bytes(), published)
        self.check_retry()
        self.assertEqual(next(self.runs.glob("*/receipt.json")).read_bytes(), published)

    def test_idle_retry_must_resync_the_parent_after_final_rename(self):
        sync = os.fsync
        parent = self.runs.stat()

        def fail_root(fd):
            if os.path.samestat(os.fstat(fd), parent):
                raise OSError(errno.EIO, "run root sync failed")
            sync(fd)

        with patch("os.fsync", side_effect=fail_root):
            with self.assertRaises(ConfigurationError):
                recover_application(self.runs)
            self.assertFalse(self.active.exists())
            receipt, = self.runs.glob("*/receipt.json")
            published = receipt.read_bytes()
            with self.assertRaises(ConfigurationError):
                recover_application(self.runs)
        self.assertIsNone(recover_application(self.runs)["recovered"])
        self.assertEqual(receipt.read_bytes(), published)
