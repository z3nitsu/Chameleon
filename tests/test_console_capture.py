# SPDX-License-Identifier: GPL-3.0-or-later

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chameleon import console_capture
from chameleon.console_capture import CaptureEnd, ConsoleCaptureError, LogIdentity, read_console_log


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
