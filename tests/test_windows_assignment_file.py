# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a private assignment handoff entirely within the test process."""

import errno
import os
import stat
import sys
import unittest
from unittest.mock import patch

from chameleon import windows_assignment_file as assignment
from chameleon.controller import ContainmentRejected
from chameleon.qemu_console_attachment import _FDINFO


_PREFIX = b"Chameleon-v1:"
_DATA = _PREFIX + b"aZ09_-"
_LINUX = sys.platform == "linux" and os.geteuid() != 0


class AssignmentInputTests(unittest.TestCase):
    def test_mount_zero_is_specific_to_the_unconsumed_assignment(self):
        raw = b"pos:\t0\nflags:\t02100000\nmnt_id:\t0\nino:\t123\n"
        self.assertIsNone(_FDINFO.match(raw))
        self.assertIsNotNone(assignment.ASSIGNMENT_FDINFO.match(raw))
        self.assertIsNotNone(assignment.ASSIGNMENT_FDINFO.match(raw.replace(b"id:\t0", b"id:\t52")))
        for bad in (raw.replace(b"pos:\t0", b"pos:\t1"), raw.replace(b"id:\t0", b"id:\t00"),
                    raw.replace(b"123", b"0"), raw[:-1], raw + b"extra"):
            self.assertIsNone(assignment.ASSIGNMENT_FDINFO.match(bad))

    def test_invalid_input_never_allocates_a_file(self):
        with patch.object(assignment.os, "memfd_create", create=True) as create:
            for data in (None, _DATA.decode(), bytearray(_DATA), b"", _PREFIX, _PREFIX + b"A" * 8193,
                         b"Chameleon-v2:A", b"other", _DATA + b"=", _DATA + b"\n", _DATA + b"\0",
                         _DATA + b"+", _DATA + b"/", _DATA + b" command", _DATA + b"\xff"):
                with self.subTest(kind=type(data)), self.assertRaises(ContainmentRejected):
                    with assignment.hold_assignment(data):
                        self.fail("invalid input admitted")
            create.assert_not_called()

    def test_other_platform_is_rejected(self):
        with patch.object(assignment, "sys") as system:
            system.platform = "win32"
            with self.assertRaises(ContainmentRejected), assignment.hold_assignment(_DATA):
                self.fail("unsupported platform admitted")


@unittest.skipUnless(_LINUX, "Requires unprivileged Linux")
class AssignmentSetupTests(unittest.TestCase):
    def test_short_write_and_unsupported_query_close_all_setup_handles(self):
        import fcntl

        real = fcntl.fcntl
        query = getattr(fcntl, "F_DUPFD_QUERY", 1027)

        def unsupported(fd, cmd, arg=0):
            if cmd == query:
                raise OSError(errno.EINVAL, "unsupported")
            return real(fd, cmd, arg)

        for fault in (patch.object(assignment.os, "write", return_value=1),
                      patch.object(fcntl, "fcntl", side_effect=unsupported)):
            before = set(os.listdir("/proc/self/fd"))
            with fault, self.assertRaises(ContainmentRejected), assignment.hold_assignment(_DATA):
                self.fail("unverified assignment admitted")
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)


@unittest.skipUnless(_LINUX and tuple(map(int, os.uname().release.split(".")[:2])) >= (6, 10),
                     "Requires unprivileged Linux 6.10 or later")
class AssignmentFileTests(unittest.TestCase):
    def test_read_only_exact_bytes_and_seals_without_a_remaining_writer(self):
        import fcntl

        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        for data in (_PREFIX + b"A", _DATA, _PREFIX + b"_" * 8192):
            with self.subTest(size=len(data)), assignment.hold_assignment(data) as fd:
                self.assertGreaterEqual(fd, 3)
                self.assertFalse(os.get_inheritable(fd))
                info = os.fstat(fd)
                self.assertEqual((info.st_mode, info.st_uid, info.st_nlink), (stat.S_IFREG | 0o400, os.geteuid(), 0))
                self.assertEqual(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals, seals)
                for slot in map(int, os.listdir("/proc/self/fd")):
                    try:
                        opened = os.fstat(slot)
                    except OSError as exc:
                        self.assertEqual(exc.errno, errno.EBADF)
                        continue
                    if os.path.samestat(info, opened):
                        self.assertEqual(fcntl.fcntl(slot, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
                        self.assertFalse(os.get_inheritable(slot))
                with self.assertRaises(OSError):
                    os.write(fd, b"x")
                with open(f"/proc/self/fd/{fd}", "rb") as other:
                    self.assertEqual(other.read(), data)
                self.assertEqual(os.pread(fd, len(data) + 1, 0), data)
                self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_offset_mode_and_inheritance_drift_fail_and_release_the_slot(self):
        for change in (lambda fd: os.read(fd, 1), lambda fd: os.fchmod(fd, 0o600),
                       lambda fd: os.set_inheritable(fd, True)):
            with self.assertRaises(ContainmentRejected):
                with assignment.hold_assignment(_DATA) as fd:
                    change(fd)
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_foreign_open_description_survives_even_for_the_same_inode(self):
        for same_inode in (False, True):
            with self.subTest(same_inode=same_inode):
                with self.assertRaises(ContainmentRejected):
                    with assignment.hold_assignment(_DATA) as fd:
                        path = f"/proc/self/fd/{fd}" if same_inode else os.devnull
                        with open(path, "rb") as replacement:
                            os.dup2(replacement.fileno(), fd, inheritable=False)
                with os.fdopen(fd, "rb") as foreign:
                    self.assertEqual(foreign.read(), _DATA if same_inode else b"")

    def test_caller_exception_is_preserved_and_handles_close(self):
        before = set(os.listdir("/proc/self/fd"))
        with self.assertRaisesRegex(RuntimeError, "cancelled"), assignment.hold_assignment(_DATA):
            raise RuntimeError("cancelled")
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)
