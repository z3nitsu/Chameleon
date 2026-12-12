# SPDX-License-Identifier: GPL-3.0-or-later

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chameleon import console_capture
from chameleon.console_capture import (
    ActiveConsolePrefix, CaptureEnd, ConsoleCaptureError, LogIdentity, read_active_console_prefix, read_console_log,
    verify_empty_console,
)


class ConsoleLogTests(unittest.TestCase):
    """Use real local files while keeping native no-follow checks platform specific."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "console.log"
        self.payload = b"synthetic\x00console\r\n"
        self.path.write_bytes(self.payload)
        info = self.path.lstat()
        self.identity = LogIdentity(info.st_dev, info.st_ino)
        if sys.platform != "linux":
            self.enterContext(
                patch("chameleon.console_capture._open_flags", return_value=os.O_RDONLY | getattr(os, "O_BINARY", 0))
            )

    def test_reads_exact_binary_bytes_at_and_below_limit(self) -> None:
        for limit in (len(self.payload), len(self.payload) + 1):
            with self.subTest(limit=limit):
                result = read_console_log(self.path, expected_identity=self.identity, max_bytes=limit)
                self.assertEqual(result.data, self.payload)
                self.assertEqual(result.end, CaptureEnd.EOF)
                self.assertEqual(result.identity, self.identity)
                self.assertEqual(result.size_bytes, len(self.payload))
        self.assertEqual(self.path.read_bytes(), self.payload)

    def test_overflow_reads_only_the_bounded_prefix(self) -> None:
        with patch("chameleon.console_capture.os.read", wraps=os.read) as read:
            result = read_console_log(self.path, expected_identity=self.identity, max_bytes=5)
        self.assertEqual(result.data, self.payload[:5])
        self.assertEqual(result.end, CaptureEnd.OVERFLOW)
        self.assertEqual(result.size_bytes, len(self.payload))
        self.assertEqual([entry.args[1] for entry in read.call_args_list], [5])

    def test_empty_log_is_a_stable_zero_byte_extent(self) -> None:
        self.path.write_bytes(b"")
        result = read_console_log(self.path, expected_identity=self.identity)
        self.assertEqual((result.data, result.end, result.size_bytes), (b"", CaptureEnd.EOF, 0))

    def test_nonregular_and_incorrect_identity_reject_before_open(self) -> None:
        with patch("chameleon.console_capture.os.open") as open_fd:
            with self.assertRaisesRegex(ConsoleCaptureError, "regular file"):
                read_console_log(self.path.parent, expected_identity=self.identity)
            other = LogIdentity(self.identity.device, self.identity.inode + 1)
            with self.assertRaisesRegex(ConsoleCaptureError, "enrolled identity"):
                read_console_log(self.path, expected_identity=other)
            open_fd.assert_not_called()

    def test_replacement_between_inspection_and_open_is_rejected(self) -> None:
        replacement = self.path.with_name("replacement.log")
        replacement.write_bytes(self.payload)
        open_file = os.open

        def open_replacement(path: Path, flags: int) -> int:
            replacement.replace(path)
            return open_file(path, flags)

        with patch("chameleon.console_capture.os.open", side_effect=open_replacement):
            with patch("chameleon.console_capture.os.read") as read:
                with self.assertRaisesRegex(ConsoleCaptureError, "changed while being opened"):
                    read_console_log(self.path, expected_identity=self.identity)
                read.assert_not_called()

    def test_growth_while_reading_is_rejected_even_when_prefix_is_unchanged(self) -> None:
        read_prefix = console_capture._read_prefix

        def grow_after_read(descriptor: int, length: int) -> bytes:
            result = read_prefix(descriptor, length)
            with self.path.open("ab") as stream:
                stream.write(b"more")
            return result

        with patch("chameleon.console_capture._read_prefix", side_effect=grow_after_read):
            with self.assertRaisesRegex(ConsoleCaptureError, "changed during the read"):
                read_console_log(self.path, expected_identity=self.identity, max_bytes=5)

    def test_shorter_file_during_read_is_rejected(self) -> None:
        read_prefix = console_capture._read_prefix

        def shrink_before_read(descriptor: int, length: int) -> bytes:
            self.path.write_bytes(self.payload[:2])
            return read_prefix(descriptor, length)

        with patch("chameleon.console_capture._read_prefix", side_effect=shrink_before_read):
            with self.assertRaisesRegex(ConsoleCaptureError, "shortened"):
                read_console_log(self.path, expected_identity=self.identity)

    @unittest.skipUnless(sys.platform == "linux", "Requires native Linux links and no-follow flags")
    def test_linux_open_flags_and_link_rejection(self) -> None:
        with patch("chameleon.console_capture.os.open", wraps=os.open) as open_fd:
            read_console_log(self.path, expected_identity=self.identity)
            open_fd.assert_called_once_with(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        symbolic = self.path.with_name("symbolic")
        symbolic.symlink_to(self.path)
        with self.assertRaisesRegex(ConsoleCaptureError, "regular file"):
            read_console_log(symbolic, expected_identity=self.identity)
        hard = self.path.with_name("hard")
        os.link(self.path, hard)
        for name in (hard, self.path):
            with self.subTest(name=name), self.assertRaisesRegex(ConsoleCaptureError, "regular file"):
                read_console_log(name, expected_identity=self.identity)


class ConsoleLogAdmissionTests(unittest.TestCase):
    def test_nonlinux_open_fails_before_path_inspection_and_open(self) -> None:
        with (
            patch("chameleon.console_capture.sys.platform", "win32"),
            patch.object(Path, "lstat") as inspect,
            patch("chameleon.console_capture.os.open") as open_fd,
        ):
            with self.assertRaisesRegex(ConsoleCaptureError, "requires Linux"):
                read_console_log(Path("unopened"), expected_identity=LogIdentity(0, 1))
        inspect.assert_not_called()
        open_fd.assert_not_called()

    def test_invalid_limits_are_rejected_before_open(self) -> None:
        with patch("chameleon.console_capture.os.open") as open_fd:
            for limit in (0, True, console_capture.MAX_CONSOLE_BYTES + 1):
                with self.subTest(limit=limit), self.assertRaisesRegex(ValueError, "byte limit"):
                    read_console_log(Path("unopened"), expected_identity=LogIdentity(0, 1), max_bytes=limit)
            open_fd.assert_not_called()


class EmptyConsoleAdmissionTests(unittest.TestCase):
    qemu_uid = 64055

    def setUp(self) -> None:
        self.path = Path("/lab/console.log")
        self.by_name = {(None, "/"): 10, (10, "lab"): 11, (11, "console.log"): 12}
        self.by_fd = {
            10: self.info(10, owner=0, mode=stat.S_IFDIR | 0o755),
            11: self.info(11, mode=stat.S_IFDIR | 0o700),
            12: self.info(12, mode=stat.S_IFREG | 0o600),
        }
        self.fake_os = SimpleNamespace(
            open=Mock(side_effect=lambda name, flags, *, dir_fd: self.by_name[dir_fd, name]),
            close=Mock(), fstat=Mock(side_effect=self.by_fd.__getitem__),
            stat=Mock(side_effect=self.lookup), read=Mock(return_value=b""), lseek=Mock(), SEEK_SET=os.SEEK_SET,
        )
        self.enterContext(patch.object(console_capture, "os", self.fake_os))
        self.enterContext(patch.object(console_capture.boot_artifacts, "os", self.fake_os))
        self.enterContext(patch.object(console_capture.boot_artifacts, "_linux_flags", return_value=(111, 222)))

    @staticmethod
    def info(inode: int, *, mode: int, owner: int = 1000):
        return SimpleNamespace(
            st_dev=7, st_ino=inode, st_uid=owner, st_gid=owner, st_mode=mode,
            st_nlink=1, st_size=0, st_ctime_ns=100, st_mtime_ns=90,
        )

    def lookup(self, name, *, dir_fd, follow_symlinks):
        self.assertFalse(follow_symlinks)
        if (dir_fd, name) not in self.by_name:
            raise FileNotFoundError
        return self.by_fd[self.by_name[dir_fd, name]]

    def verify(self, **overrides) -> None:
        verify_empty_console(self.path, **({
            "expected_identity": LogIdentity(7, 12), "directory_identity": LogIdentity(7, 11), "owner_uid": 1000,
        } | overrides))

    def test_empty_log_uses_anchored_open_and_one_bounded_byte_read(self) -> None:
        self.verify()
        self.fake_os.open.assert_called_with("console.log", 222, dir_fd=11)
        self.fake_os.read.assert_called_once_with(12, 1)
        names = [entry.args[0] for entry in self.fake_os.stat.call_args_list]
        self.assertEqual(
            [name for name in names if name.startswith("console.log.")],
            ["console.log.0", "console.log.1", "console.log.2"] * 2,
        )
        self.assertEqual([entry.args[0] for entry in self.fake_os.close.call_args_list], [12, 11, 10])

    def test_verified_directory_identity_and_owner_must_still_match(self) -> None:
        with self.assertRaisesRegex(ConsoleCaptureError, "differs from the verified boot directory"):
            self.verify(directory_identity=LogIdentity(7, 99))
        self.by_fd[11].st_uid = 1001
        with self.assertRaisesRegex(ConsoleCaptureError, "enrolled owner"):
            self.verify()
        self.assertNotIn("console.log", [entry.args[0] for entry in self.fake_os.open.call_args_list])

    def test_console_owner_mode_identity_and_size_must_match(self) -> None:
        cases = (
            ("st_uid", 1001, "enrolled owner"),
            ("st_mode", stat.S_IFREG | 0o640, "0600"),
            ("st_mode", stat.S_IFLNK | 0o777, "regular file"),
            ("st_nlink", 2, "hard link"),
            ("st_ino", 20, "enrolled identity"),
            ("st_size", 1, "must be empty"),
        )
        for attribute, value, reason in cases:
            with self.subTest(attribute=attribute, value=value), self.assertRaisesRegex(ConsoleCaptureError, reason):
                self.by_fd[12] = self.info(12, mode=stat.S_IFREG | 0o600)
                setattr(self.by_fd[12], attribute, value)
                self.verify()
        self.fake_os.read.assert_not_called()

    def test_enrolled_qemu_can_own_the_same_paused_and_active_console(self) -> None:
        self.by_fd[11] = self.info(11, owner=0, mode=stat.S_IFDIR | 0o700)
        self.by_fd[12] = self.info(12, owner=0, mode=stat.S_IFREG | 0o600)
        self.verify(owner_uid=0, qemu_uid=self.qemu_uid)

        self.by_fd[12] = self.info(12, owner=self.qemu_uid, mode=stat.S_IFREG | 0o600)
        self.verify(owner_uid=0, qemu_uid=self.qemu_uid)
        self.by_fd[12].st_size = 3
        self.fake_os.read.return_value = b"abc"
        prefix = self.active(owner_uid=0, qemu_uid=self.qemu_uid)
        self.assertEqual(prefix, ActiveConsolePrefix(LogIdentity(7, 12), 3, b"abc"))

    def test_qemu_uid_does_not_relax_pinned_identity_mode_or_legacy_ownership(self) -> None:
        for operation in (self.verify, self.active):
            for attribute, value, reason in (
                ("st_uid", self.qemu_uid + 1, "enrolled owner"),
                ("st_mode", stat.S_IFREG | 0o640, "0600"),
                ("st_ino", 20, "enrolled identity"),
            ):
                with self.subTest(operation=operation.__name__, attribute=attribute):
                    self.by_fd[12] = self.info(12, owner=self.qemu_uid, mode=stat.S_IFREG | 0o600)
                    setattr(self.by_fd[12], attribute, value)
                    with self.assertRaisesRegex(ConsoleCaptureError, reason):
                        operation(qemu_uid=self.qemu_uid)
            self.by_fd[12] = self.info(12, owner=self.qemu_uid, mode=stat.S_IFREG | 0o600)
            with self.assertRaisesRegex(ConsoleCaptureError, "enrolled owner"):
                operation()
        self.fake_os.read.assert_not_called()

    def test_invalid_explicit_qemu_uid_refuses_before_console_open(self) -> None:
        for qemu_uid in (0, -1, True, 2**32 - 1, "64055"):
            with self.subTest(qemu_uid=qemu_uid), self.assertRaisesRegex(ConsoleCaptureError, "non-root QEMU UID"):
                self.verify(qemu_uid=qemu_uid)
        self.assertNotIn("console.log", [entry.args[0] for entry in self.fake_os.open.call_args_list])
        self.fake_os.read.assert_not_called()

    def test_owner_cannot_change_between_allowed_uids_during_a_sample(self) -> None:
        for operation, content in ((self.verify, b""), (self.active, b"abc")):
            for before, after in ((1000, self.qemu_uid), (self.qemu_uid, 1000)):
                with self.subTest(operation=operation.__name__, before=before):
                    info = self.info(12, owner=before, mode=stat.S_IFREG | 0o600)
                    info.st_size = len(content)
                    self.by_fd[12] = info

                    def switch_owner(_fd, _size):
                        info.st_uid = after
                        return content

                    self.fake_os.read.side_effect = switch_owner
                    with self.assertRaisesRegex(ConsoleCaptureError, "enrolled owner"):
                        operation(qemu_uid=self.qemu_uid)

    def test_any_reviewed_rollover_entry_including_symlink_is_refused(self) -> None:
        self.by_fd[13] = self.info(13, mode=stat.S_IFLNK | 0o777)
        for number in range(3):
            name = (11, f"console.log.{number}")
            self.by_name[name] = 13
            with self.subTest(number=number), self.assertRaisesRegex(ConsoleCaptureError, "prior console rollover"):
                self.verify()
            del self.by_name[name]
        self.fake_os.read.assert_not_called()
        self.by_name[(11, "console.log.3")] = 13
        self.verify()

    def test_appearing_rollover_or_replaced_inode_during_inspection_is_refused(self) -> None:
        self.by_fd[13] = self.info(13, mode=stat.S_IFREG | 0o600)

        def replace_on_read(name):
            def read(fd, size):
                self.by_name[(11, name)] = 13
                return b""
            return read

        self.fake_os.read.side_effect = replace_on_read("console.log.2")
        with self.assertRaisesRegex(ConsoleCaptureError, "prior console rollover"):
            self.verify()
        del self.by_name[(11, "console.log.2")]
        self.fake_os.read.side_effect = replace_on_read("console.log")
        with self.assertRaisesRegex(ConsoleCaptureError, "enrolled identity"):
            self.verify()

    def test_unknown_rollover_state_fails_closed(self) -> None:
        def inaccessible(name, *, dir_fd, follow_symlinks):
            if name == "console.log.0":
                raise PermissionError
            return self.lookup(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        self.fake_os.stat.side_effect = inaccessible
        with self.assertRaisesRegex(ConsoleCaptureError, "safely inspected"):
            self.verify()

    def active(self, **overrides) -> ActiveConsolePrefix:
        return read_active_console_prefix(self.path, **({
            "expected_identity": LogIdentity(7, 12), "directory_identity": LogIdentity(7, 11), "owner_uid": 1000,
        } | overrides))

    def test_active_prefix_tolerates_growth_and_checks_previous_observed_extent(self) -> None:
        info = self.by_fd[12]
        info.st_size = 3

        def append_after_read(fd, size):
            if self.fake_os.read.call_count == 1:
                info.st_size = 6
                info.st_mtime_ns += 1
            return b"abc"

        self.fake_os.read.side_effect = append_after_read
        first = self.active()
        self.assertEqual(first, ActiveConsolePrefix(LogIdentity(7, 12), 6, b"abc"))
        self.assertEqual([entry.args for entry in self.fake_os.read.call_args_list], [(12, 3), (12, 3)])
        self.fake_os.lseek.assert_called_once_with(12, 0, os.SEEK_SET)

        info.st_size = 5
        with self.assertRaisesRegex(ConsoleCaptureError, "shortened"):
            self.active(previous=first)
        self.assertEqual(self.fake_os.read.call_count, 2)

    def test_active_prefix_refuses_same_length_rewrites_and_changes_between_polls(self) -> None:
        self.by_fd[12].st_size = 3
        self.fake_os.read.side_effect = [b"abc", b"xyz"]
        with self.assertRaisesRegex(ConsoleCaptureError, "no longer preserves"):
            self.active()
        previous = ActiveConsolePrefix(LogIdentity(7, 12), 2, b"ab")
        self.fake_os.read.side_effect = [b"xyz", b"xyz"]
        with self.assertRaisesRegex(ConsoleCaptureError, "no longer preserves"):
            self.active(previous=previous)

    def test_active_prefix_refuses_rollover_or_oversize_before_reading(self) -> None:
        self.by_fd[12].st_size = 5
        with self.assertRaisesRegex(ConsoleCaptureError, "startup limit"):
            self.active(max_bytes=4)
        self.by_fd[13] = self.info(13, mode=stat.S_IFREG | 0o600)
        self.by_name[(11, "console.log.1")] = 13
        with self.assertRaisesRegex(ConsoleCaptureError, "prior console rollover"):
            self.active()
        self.fake_os.read.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "Native empty-console admission requires Linux")
class NativeEmptyConsoleAdmissionTests(unittest.TestCase):
    def test_existing_empty_file_and_real_dangling_rollover(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            path = directory / "console.log"
            path.write_bytes(b"")
            path.chmod(0o600)
            log = path.lstat()
            parent = directory.lstat()
            arguments = {
                "expected_identity": LogIdentity(log.st_dev, log.st_ino),
                "directory_identity": LogIdentity(parent.st_dev, parent.st_ino),
                "owner_uid": log.st_uid,
            }
            verify_empty_console(path, **arguments)
            self.assertEqual(path.read_bytes(), b"")
            path.with_name("console.log.0").symlink_to("missing")
            with self.assertRaisesRegex(ConsoleCaptureError, "prior console rollover"):
                verify_empty_console(path, **arguments)

    def test_native_active_prefix_is_stable_across_an_owned_file_append(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            path = directory / "startup.log"
            path.touch(mode=0o600)
            parent, log = directory.lstat(), path.lstat()
            identity = LogIdentity(log.st_dev, log.st_ino)
            arguments = {
                "expected_identity": identity, "directory_identity": LogIdentity(parent.st_dev, parent.st_ino),
                "owner_uid": log.st_uid,
            }
            verify_empty_console(path, **arguments)
            first = read_active_console_prefix(path, **arguments)
            self.assertEqual(first, ActiveConsolePrefix(identity, 0, b""))
            with path.open("ab") as stream:
                stream.write(b"startup\r\n")
            second = read_active_console_prefix(path, **arguments, previous=first)
            self.assertEqual(second, ActiveConsolePrefix(identity, 9, b"startup\r\n"))
