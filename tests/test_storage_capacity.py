# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import closing
import errno
import sqlite3
import sys
import unittest

from chameleon.evidence import EvidenceError
from chameleon.storage_capacity import _MAX_CAUSE_DEPTH, is_storage_capacity_error


class StorageCapacityTests(unittest.TestCase):
    def test_filesystem_space_and_disk_quota_codes(self):
        codes = (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC))
        for code in codes:
            with self.subTest(code=code):
                self.assertTrue(is_storage_capacity_error(OSError(code, "localized message")))
        for code in (errno.EFBIG, errno.ENOMEM, errno.EIO, errno.EACCES):
            with self.subTest(code=code):
                self.assertFalse(is_storage_capacity_error(OSError(code, "storage is full")))
        self.assertFalse(is_storage_capacity_error(OSError([], "invalid errno field")))

    def test_explicit_windows_disk_codes_on_all_platforms(self):
        error = OSError(errno.EINVAL, "localized message")
        for code in (39, 112, 1295):
            with self.subTest(code=code):
                error.winerror = code
                self.assertTrue(is_storage_capacity_error(error))
        for code in (1816, 8, 0, "112", []):
            with self.subTest(code=code):
                error.winerror = code
                self.assertFalse(is_storage_capacity_error(error))

    @unittest.skipUnless(sys.platform == "win32", "requires native Win32 error translation")
    def test_windows_runtime_reports_disk_capacity_and_excludes_generic_quota(self):
        from ctypes import WinError

        for code in (39, 112, 1295):
            with self.subTest(code=code):
                self.assertTrue(is_storage_capacity_error(WinError(code)))
        self.assertFalse(is_storage_capacity_error(WinError(1816)))

    def test_actual_sqlite_page_limit_returns_a_capacity_error(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE retained (payload BLOB)")
            pages, = db.execute("PRAGMA page_count").fetchone()
            db.execute(f"PRAGMA max_page_count = {pages}")
            with self.assertRaises(sqlite3.OperationalError) as caught:
                db.execute("INSERT INTO retained VALUES (zeroblob(65536))")
        self.assertTrue(is_storage_capacity_error(caught.exception))

    def test_sqlite_primary_codes_are_typed_and_extended_codes_are_masked(self):
        error = sqlite3.OperationalError("localized message")
        self.assertFalse(is_storage_capacity_error(error))
        for code in (sqlite3.SQLITE_FULL, sqlite3.SQLITE_FULL | (3 << 8)):
            with self.subTest(code=code):
                error.sqlite_errorcode = code
                self.assertTrue(is_storage_capacity_error(error))
        for code in (sqlite3.SQLITE_IOERR | (3 << 8), sqlite3.SQLITE_BUSY, -243, "13", []):
            with self.subTest(code=code):
                error.sqlite_errorcode = code
                self.assertFalse(is_storage_capacity_error(error))
        unrelated = RuntimeError("SQLITE_FULL")
        unrelated.sqlite_errorcode = sqlite3.SQLITE_FULL
        self.assertFalse(is_storage_capacity_error(unrelated))

    def test_follows_explicit_repository_wrappers_and_ignores_implicit_context(self):
        try:
            try:
                raise OSError(errno.ENOSPC, "disk full")
            except OSError as cause:
                raise EvidenceError("Could not write evidence") from cause
        except EvidenceError as error:
            self.assertTrue(error.__suppress_context__)
            self.assertTrue(is_storage_capacity_error(error))
            self.assertFalse(is_storage_capacity_error(RuntimeError("disk full")))
            ignored = RuntimeError("suppressed capacity")
            ignored.__context__ = error
            for suppress in (True, False):
                with self.subTest(suppress=suppress):
                    ignored.__suppress_context__ = suppress
                    self.assertFalse(is_storage_capacity_error(ignored))

    def test_cause_cycles_and_excessive_depth_stop(self):
        first, second = RuntimeError(), RuntimeError()
        first.__cause__, second.__cause__ = second, first
        self.assertFalse(is_storage_capacity_error(first))
        cause = OSError(errno.ENOSPC, "bounded cause")
        for _ in range(_MAX_CAUSE_DEPTH - 1):
            wrapper = EvidenceError("wrapped error")
            wrapper.__cause__ = cause
            cause = wrapper
        self.assertTrue(is_storage_capacity_error(cause))
        outside = RuntimeError()
        outside.__cause__ = cause
        self.assertFalse(is_storage_capacity_error(outside))
