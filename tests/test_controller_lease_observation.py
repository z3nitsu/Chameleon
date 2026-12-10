# SPDX-License-Identifier: GPL-3.0-or-later

import ctypes
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from chameleon import controller_lease_observation as lease


_KEY = (8, 1, 7864448)
_MATCH = b"1: POSIX  ADVISORY  WRITE 5433 08:01:7864448 1073741825 1073741825\n"


class ProcLockParsingTests(unittest.TestCase):
    def test_matches_inclusive_reservation_and_ignores_other_rows_and_waiters(self):
        others = (
            b"1: POSIX  ADVISORY  READ 5433 08:01:7864448 1073741826 1073742335\n"
            b"2: POSIX  ADVISORY  WRITE 699 08:02:7864448 0 EOF\n"
            b"3: POSIX  ADVISORY  WRITE 699 08:01:7864449 0 EOF\n"
            b"4: OFDLCK ADVISORY  WRITE -1 08:01:7864448 0 EOF\n"
            b"5: FLOCK  ADVISORY  WRITE 2001 08:01:7864448 0 EOF\n"
            b"6:   -> POSIX  ADVISORY  WRITE 8765 08:01:7864448 0 EOF\n"
            b"7: LEASE  BREAKER   READ 8765 <none>:0 0 EOF\n"
        )
        self.assertIsNone(lease._matching_pid(b"", _KEY))
        self.assertIsNone(lease._matching_pid(others, _KEY))
        for end in (b"1073741825", b"1073742335", b"EOF"):
            with self.subTest(end=end):
                self.assertEqual(lease._matching_pid(others + _MATCH.replace(b"1073741825\n", end + b"\n"), _KEY), 5433)

    def test_rejects_malformed_truncated_oversized_and_ambiguous_input(self):
        for data in (
            _MATCH[:-1], _MATCH + b"invalid\n", _MATCH * 2,
            _MATCH.replace(b"POSIX", b"UNKNOWN"), _MATCH.replace(b"5433", b"0"),
            _MATCH.replace(b"1825\n", b"1824\n"), _MATCH.replace(b"08:01", b"08:zz"), b"x" * (lease._MAX_LOCK_BYTES + 1),
        ):
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                lease._matching_pid(data, _KEY)


class ControllerLeaseObservationTests(unittest.TestCase):
    def sample(self, *, before_after=None, read_error=None, same_thread=True, mounted_lease=False):
        metadata = (72, _KEY[2], 0o100600, 1000, 1000, 0, 1, 1)
        proc = SimpleNamespace(st_dev=20, st_ino=1)
        table = SimpleNamespace(st_dev=72, st_ino=_KEY[2], st_mode=0o100600) if mounted_lease else SimpleNamespace(
            st_dev=20, st_ino=2, st_mode=0o100444,
        )
        thread_id = lease.get_native_id()
        observed_thread = f"{os.getpid()}/task/{thread_id if same_thread else thread_id + 1}"
        with (
            patch.object(lease.sys, "platform", "linux"),
            patch.object(lease, "_lease_metadata", side_effect=before_after or (metadata, metadata)),
            patch.object(lease.os, "major", return_value=_KEY[0], create=True),
            patch.object(lease.os, "minor", return_value=_KEY[1], create=True),
            patch.object(lease.os, "open", side_effect=AssertionError("opened a lease descriptor")),
            patch.object(lease.os, "readlink", return_value=observed_thread),
            patch.object(lease.os, "stat", side_effect=lambda name, **_: table if name == "locks" else proc),
            patch.object(lease.os, "fstat", return_value=proc),
            patch.object(lease, "_open_directory", return_value=42) as open_proc,
            patch.object(lease, "_require_procfs") as require_procfs,
            patch.object(lease, "_read_entry", return_value=_MATCH, side_effect=read_error) as read,
        ):
            result = lease.observe_controller_lease(Path("state") / "controller.sqlite3.lease")
        self.assertEqual(open_proc.call_args.args[1], "/proc")
        require_procfs.assert_called_once_with(42)
        if same_thread and not mounted_lease:
            read.assert_called_once_with(42, "locks", lease._MAX_LOCK_BYTES)
        else:
            read.assert_not_called()
        return result

    def test_uses_only_fixed_proc_read_and_stable_identity(self):
        self.assertEqual(self.sample(), ("observed", (20, 1, 72, _KEY[2], 5433)))
        self.assertEqual(self.sample(read_error=PermissionError), ("unavailable", None))
        self.assertEqual(self.sample(same_thread=False), ("unavailable", None))
        self.assertEqual(self.sample(mounted_lease=True), ("unavailable", None))
        first = (72, _KEY[2], 0o100600, 1000, 1000, 0, 1, 1)
        second = (72, _KEY[2] + 1, 0o100600, 1000, 1000, 0, 1, 1)
        self.assertEqual(self.sample(before_after=(first, second)), ("unavailable", None))

    def test_other_platform_or_name_is_unavailable_without_access(self):
        with patch.object(lease, "_lease_metadata", side_effect=AssertionError("touched a lease")):
            with patch.object(lease.sys, "platform", "win32"):
                self.assertEqual(lease.observe_controller_lease(Path("controller.sqlite3.lease")), ("unavailable", None))
            with patch.object(lease.sys, "platform", "linux"):
                self.assertEqual(lease.observe_controller_lease(Path("controller.sqlite3")), ("unavailable", None))

    @unittest.skipUnless(sys.platform == "linux" and ctypes.sizeof(ctypes.c_long) == 8, "requires native 64-bit Linux procfs")
    def test_own_sqlite_lease_still_held_after_repeated_proc_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "controller.sqlite3.lease"
            with closing(sqlite3.connect(path, timeout=0)) as lock:
                lock.execute("BEGIN IMMEDIATE")
                status, token = lease.observe_controller_lease(path)
                self.assertEqual(status, "observed")
                self.assertEqual(token[-1], os.getpid())
                self.assertEqual(lease.observe_controller_lease(path), (status, token))
                lock.rollback()
                self.assertEqual(lease.observe_controller_lease(path), ("not-observed", None))


if __name__ == "__main__":
    unittest.main()
