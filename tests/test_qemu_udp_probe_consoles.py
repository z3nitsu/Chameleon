import os
import sqlite3
import stat
import sys
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import qemu_udp_probe_consoles as native
from chameleon.console_capture import ActiveConsolePrefix, ConsoleCaptureError, LogIdentity


class NativeUdpProbeConsoleTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.enrollment = native.NativeUdpProbeConsole(
            PurePosixPath("/private/qualification/sender.log"), LogIdentity(10, 50), LogIdentity(10, 40),
        )
        self.data = b""
        self.time = 100
        self.mode = stat.S_IFREG | 0o600
        self.link_count = 1
        self.entry_inode = 50
        self.owner_uid = 1000
        self.rollover = False
        self.parent = SimpleNamespace(fd=31)
        self.reader, self.writer = 32, 33
        self.file_flags = 0x10000 | 0x20000
        self.assertFalse(self.file_flags & (os.O_WRONLY | os.O_APPEND))
        self.filesystem = stack.enter_context(patch.object(native, "os", Mock(wraps=os)))
        self.filesystem.O_ACCMODE = 3
        self.filesystem.O_RDONLY = os.O_RDONLY
        self.filesystem.O_WRONLY = os.O_WRONLY
        self.filesystem.O_APPEND = os.O_APPEND
        self.filesystem.open.side_effect = [self.reader, self.writer]
        self.filesystem.close.return_value = None
        self.filesystem.fstat.side_effect = lambda _fd: self.info(50)
        self.filesystem.pread = Mock(side_effect=self.pread)
        self.filesystem.get_inheritable.return_value = False
        self.fd_flags = stack.enter_context(patch.object(
            native, "_status_flags", side_effect=lambda fd: os.O_RDONLY if fd == self.reader else os.O_WRONLY | os.O_APPEND,
        ))
        stack.enter_context(patch.object(native.boot, "_linux_flags", return_value=(0x40000, self.file_flags)))
        stack.enter_context(patch.object(native.capture, "_console_directory", return_value=[self.parent]))
        self.chain = stack.enter_context(patch.object(native.boot, "_check_chain"))
        stack.enter_context(patch.object(native.boot, "_entry_stat", side_effect=self.entry))

    def info(self, inode):
        return SimpleNamespace(
            st_mode=self.mode, st_nlink=self.link_count, st_dev=10, st_ino=inode, st_uid=self.owner_uid,
            st_size=len(self.data), st_mtime_ns=self.time, st_ctime_ns=self.time,
        )

    def entry(self, name, fd):
        self.assertEqual(fd, self.parent.fd)
        if name == self.enrollment.path.name:
            if self.entry_inode is None:
                raise FileNotFoundError
            return self.info(self.entry_inode)
        if self.rollover and name == self.enrollment.path.name + ".0":
            return self.info(44)
        raise FileNotFoundError

    def pread(self, fd, size, offset):
        self.assertEqual(fd, self.reader)
        return self.data[offset:offset + size]

    def replace_data(self, data):
        self.data = data
        self.time += 1

    def opened(self, *, max_bytes=32):
        return native.open_native_udp_probe_console(self.enrollment, owner_uid=1000, max_bytes=max_bytes)

    def test_exact_open_flags_append_prefix_terminal_and_scope(self):
        with self.opened() as held:
            self.assertEqual(self.chain.call_args_list, [call([self.parent], exact_private=True)] * 4)
            self.assertEqual(held.writer_fd, self.writer)
            self.assertEqual(self.chain.call_args_list[-2:], [call([self.parent], exact_private=False)] * 2)
            self.assertEqual(self.filesystem.open.call_args_list, [
                call("sender.log", self.file_flags, dir_fd=self.parent.fd),
                call("sender.log", self.file_flags | os.O_WRONLY | os.O_APPEND, dir_fd=self.parent.fd),
            ])
            self.replace_data(b"start\n")
            initial = held.read_prefix()
            self.assertEqual(initial, ActiveConsolePrefix(self.enrollment.identity, 6, b"start\n"))
            self.replace_data(b"start\nend\n")
            self.assertEqual(held.read_prefix(initial).data, b"start\nend\n")
            self.assertEqual(held.read_stopped(), b"start\nend\n")
        self.assertEqual(self.filesystem.close.call_args_list, [call(self.writer), call(self.reader)])
        self.filesystem.fstat.reset_mock()
        for observe in (lambda: held.writer_fd, held.read_prefix, held.read_stopped):
            with self.assertRaisesRegex(ConsoleCaptureError, "scope has closed"):
                observe()
        self.filesystem.fstat.assert_not_called()

    def test_growth_between_active_reads_retains_only_sampled_bytes(self):
        with self.opened() as held:
            self.replace_data(b"start")

            def append_after_first_read(fd, size, offset):
                data = self.pread(fd, size, offset)
                if self.data == b"start":
                    self.replace_data(b"start-finished")
                return data

            self.filesystem.pread.side_effect = append_after_first_read
            first = held.read_prefix()
            self.assertEqual(first.data, b"start")
            self.assertEqual(first.observed_size_bytes, len(b"start-finished"))
            self.filesystem.pread.side_effect = self.pread
            self.assertEqual(held.read_prefix(first).data, b"start-finished")

    def test_rewrite_fails_even_without_explicit_previous_prefix(self):
        with self.opened() as held:
            self.replace_data(b"start")
            held.read_prefix()
            self.replace_data(b"wrong-more")
            with self.assertRaisesRegex(ConsoleCaptureError, "observed prefix"):
                held.read_prefix()

    def test_observed_console_drain_is_refused(self):
        with self.opened() as held:
            self.replace_data(b"start")
            held.read_prefix()
            self.replace_data(b"")
            with self.assertRaisesRegex(ConsoleCaptureError, "shortened"):
                held.read_stopped()

    def test_short_read_stopped_drift_foreign_prefix_and_limit_refuse(self):
        with self.opened(max_bytes=8) as held:
            self.replace_data(b"start")
            foreign = ActiveConsolePrefix(LogIdentity(10, 51), 5, b"start")
            with self.assertRaisesRegex(ConsoleCaptureError, "previous prefix"):
                held.read_prefix(foreign)
            self.filesystem.pread.side_effect = [b"sta", b""]
            with self.assertRaisesRegex(ConsoleCaptureError, "shortened"):
                held.read_prefix()
            self.filesystem.pread.side_effect = [b"start", b"wrong"]
            with self.assertRaisesRegex(ConsoleCaptureError, "observed prefix"):
                held.read_prefix()

            def grow_while_stopped(fd, size, offset):
                data = self.pread(fd, size, offset)
                self.replace_data(b"start+")
                return data

            self.filesystem.pread.side_effect = grow_while_stopped
            with self.assertRaisesRegex(ConsoleCaptureError, "stopped .* changed"):
                held.read_stopped()
            self.replace_data(b"start plus too large")
            self.filesystem.pread.reset_mock()
            with self.assertRaisesRegex(ConsoleCaptureError, "exceeded"):
                held.read_prefix()
            self.filesystem.pread.assert_not_called()

    def test_path_replacement_deletion_rollover_and_descriptor_drift_refuse(self):
        with self.opened() as held:
            self.entry_inode = 51
            with self.assertRaisesRegex(ConsoleCaptureError, "enrolled identity"):
                _ = held.writer_fd
            self.entry_inode = None
            with self.assertRaisesRegex(ConsoleCaptureError, "safely inspected"):
                held.read_stopped()
            self.entry_inode = 50
            self.rollover = True
            with self.assertRaisesRegex(ConsoleCaptureError, "rollover"):
                held.read_prefix()
            self.rollover = False
            self.link_count = 2
            with self.assertRaisesRegex(ConsoleCaptureError, "exactly one hard link"):
                held.read_prefix()
            self.link_count = 1
            self.filesystem.get_inheritable.return_value = True
            with self.assertRaisesRegex(ConsoleCaptureError, "access flags"):
                held.read_prefix()

    def test_admission_does_not_open_nonempty_or_rejected_files(self):
        for mode, links, data, owner in (
            (stat.S_IFIFO | 0o600, 1, b"", 1000),
            (stat.S_IFLNK | 0o600, 1, b"", 1000),
            (stat.S_IFREG | 0o600, 2, b"", 1000),
            (stat.S_IFREG | 0o640, 1, b"", 1000),
            (stat.S_IFREG | 0o600, 1, b"old", 1000),
            (stat.S_IFREG | 0o600, 1, b"", 1001),
        ):
            with self.subTest(mode=mode, links=links, owner=owner, data_size=len(data)):
                self.mode, self.link_count, self.data, self.owner_uid = mode, links, data, owner
                with self.assertRaises(ConsoleCaptureError), self.opened():
                    self.fail("unexpected native console admission")
        self.filesystem.open.assert_not_called()

    def test_partial_open_failure_closes_owned_descriptors(self):
        self.filesystem.open.side_effect = [self.reader, PermissionError]
        with self.assertRaisesRegex(ConsoleCaptureError, "safely opened"), self.opened():
            self.fail("unexpected native console admission")
        self.filesystem.close.assert_called_once_with(self.reader)

    def test_invalid_enrollment_values_refuse_before_open(self):
        for value in (True, 0, native.capture.MAX_CONSOLE_BYTES + 1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError), self.opened(max_bytes=value):
                    self.fail("unexpected native console admission")
        with self.assertRaises(ValueError):
            native.NativeUdpProbeConsole(
                PurePosixPath("/sender.log"), self.enrollment.identity, self.enrollment.directory_identity,
            )
        with self.assertRaises(ValueError):
            native.NativeUdpProbeConsole(self.enrollment.path, self.enrollment.identity, self.enrollment.identity)
        self.filesystem.open.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "Requires native Linux held file descriptors")
class NativeUdpConsoleFilesystemTests(unittest.TestCase):
    def test_owned_temporary_console_keeps_writer_and_reader_pinned(self):
        with tempfile.TemporaryDirectory(prefix="native-udp-console-") as temp:
            directory = Path(temp).resolve() / "state"
            directory.mkdir(mode=0o700)
            path = directory / "probe.log"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            sidecar = directory / "batch.sqlite3-journal"
            with closing(sqlite3.connect(directory / "batch.sqlite3")) as db:
                self.assertEqual(db.execute("PRAGMA journal_mode=DELETE").fetchone(), ("delete",))
                db.execute("CREATE TABLE reservation (run_id TEXT)")
                now = directory.stat()
                os.utime(directory, ns=(now.st_atime_ns, now.st_mtime_ns - 2_000_000_000))
                file_info, directory_info = path.stat(), directory.stat()
                console = native.NativeUdpProbeConsole(
                    PurePosixPath(path),
                    LogIdentity(file_info.st_dev, file_info.st_ino),
                    LogIdentity(directory_info.st_dev, directory_info.st_ino),
                )
                with native.open_native_udp_probe_console(console, owner_uid=os.getuid(), max_bytes=32) as held:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("INSERT INTO reservation VALUES ('test run')")
                    self.assertTrue(sidecar.exists())
                    self.assertNotEqual(directory.stat().st_mtime_ns, directory_info.st_mtime_ns)
                    writer = held.writer_fd
                    db.commit()
                    self.assertFalse(sidecar.exists())
                    with self.assertRaises(OSError):
                        os.read(writer, 1)
                    self.assertFalse(os.get_inheritable(writer))
                    os.write(writer, b"started\n")
                    before_exit = held.read_prefix()
                    os.write(writer, b"success\n")
                    self.assertEqual(held.read_stopped(), before_exit.data + b"success\n")

                    rollover = path.with_name(path.name + ".0")
                    rollover.write_bytes(b"other output")
                    with self.assertRaisesRegex(ConsoleCaptureError, "rollover"):
                        held.read_prefix()
                    rollover.unlink()
                    directory.chmod(0o750)
                    with self.assertRaisesRegex(ConsoleCaptureError, "safely inspected"):
                        _ = held.writer_fd
                    directory.chmod(0o700)
                    directory.rename(directory.with_name("original-state"))
                    directory.mkdir(mode=0o700)
                    with self.assertRaisesRegex(ConsoleCaptureError, "safely inspected"):
                        held.read_stopped()
                with self.assertRaises(OSError):
                    os.fstat(writer)
