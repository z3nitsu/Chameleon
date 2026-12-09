# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic parser and procfs observation regressions for Linux UNIX_DIAG."""

import gzip
import stat
import unittest
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import ANY, Mock, call, patch

from chameleon import unix_diag_proc as proc
from chameleon.unix_diag_proc import UnixDiagProcError


CONFIG = (
    b"# Linux kernel configuration\n"
    b"CONFIG_IKCONFIG=y\nCONFIG_IKCONFIG_PROC=y\nCONFIG_UNIX=y\nCONFIG_UNIX_DIAG=y\n"
    b"# CONFIG_UNIX_DIAG_DEBUG is not set\n"
)
HEADER = b"sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n"


def compressed(raw):
    return gzip.compress(raw, mtime=0)


def row(*, protocol=4, port=0, inode=0, pointer="0000000000000000", groups=0, dump=0):
    return (f"{pointer} {protocol:<3d} {port:<10d} {groups:08x} "
            f"{0:<8d} {0:<8d} {dump:<5d} {2:<8d} {0:<8d} {inode:<8d}\n").encode("ascii")


class UnixDiagBuiltInConfigTests(unittest.TestCase):
    def test_requires_all_exact_unique_builtin_config_assignments(self):
        self.assertIs(proc._require_builtin_config(compressed(CONFIG)), False)
        for symbol in (b"CONFIG_IKCONFIG", b"CONFIG_IKCONFIG_PROC", b"CONFIG_UNIX", b"CONFIG_UNIX_DIAG"):
            required = symbol + b"=y\n"
            unset = b"# " + symbol + b" is not set\n"
            for replacement in (b"", symbol + b"=m\n", unset, required + required, unset + required):
                with self.subTest(symbol=symbol, replacement=replacement), self.assertRaises(UnixDiagProcError):
                    proc._require_builtin_config(compressed(CONFIG.replace(required, replacement)))

    def test_no_module_support_requires_one_unambiguous_unset_declaration(self):
        enabled, unset = b"CONFIG_MODULES=y\n", b"# CONFIG_MODULES is not set\n"
        self.assertIs(proc._require_builtin_config(compressed(CONFIG + enabled)), False)
        self.assertIs(proc._require_builtin_config(compressed(CONFIG + unset)), True)
        for bad in (unset + unset, enabled + unset, unset + enabled):
            with self.subTest(bad=bad), self.assertRaises(UnixDiagProcError):
                proc._require_builtin_config(compressed(CONFIG + bad))

    def test_requires_one_intact_gzip_member_and_rejects_trailing_content(self):
        blob = compressed(CONFIG)
        wrong_crc = blob[:-8] + bytes([blob[-8] ^ 0x01]) + blob[-7:]
        for label, raw in (
            ("empty", b""), ("raw text", CONFIG), ("nonbytes", bytearray(blob)), ("truncated header", blob[:3]),
            ("truncated trailer", blob[:-1]), ("CRC mismatch", wrong_crc),
            ("second gzip member", blob + compressed(b"# second\n")), ("trailing NUL", blob + b"\x00"),
            ("trailing text", blob + b"text"),
        ):
            with self.subTest(label=label), self.assertRaises(UnixDiagProcError):
                proc._require_builtin_config(raw)

    def test_checks_both_compressed_and_inflated_config_extents(self):
        blob = compressed(CONFIG)
        for limit, size in (("_MAX_CONFIG_GZIP_BYTES", len(blob)), ("_MAX_CONFIG_BYTES", len(CONFIG))):
            with self.subTest(limit=limit):
                with patch.object(proc, limit, size):
                    self.assertIs(proc._require_builtin_config(blob), False)
                with patch.object(proc, limit, size - 1), self.assertRaises(UnixDiagProcError):
                    proc._require_builtin_config(blob)


class UnixDiagInitcallTests(unittest.TestCase):
    def test_accepts_only_one_ascii_kernel_command_line_with_space_or_tab(self):
        proc._require_initcalls(b'quiet\tloglevel=4 console=ttyS0 title="test kernel"\n')
        for label, raw in (
            ("empty", b""), ("nonbytes", bytearray(b"quiet\n")), ("missing LF", b"quiet"),
            ("multiple lines", b"quiet\nconsole=ttyS0\n"), ("NUL", b"quiet\x00\n"),
            ("CR", b"quiet\r\n"), ("non-ASCII", b"quiet\xff\n"), ("other control", b"quiet\v\n"),
        ):
            with self.subTest(label=label), self.assertRaises(UnixDiagProcError):
                proc._require_initcalls(raw)

    def test_refuses_blacklist_after_kernel_parameter_normalization(self):
        for option in (
            b"initcall_blacklist=unix_diag_init", b"initcall-blacklist=unix_diag_init", b"initcall_blacklist=",
            b'"initcall_blacklist=unix_diag_init"', b'initcall-blacklist="unix_diag_init,other_init"',
        ):
            with self.subTest(option=option), self.assertRaises(UnixDiagProcError):
                proc._require_initcalls(b"quiet\t" + option + b"\n")

    def test_enforces_the_exact_command_line_byte_limit(self):
        at_limit = b"x" * (proc._MAX_CMDLINE_BYTES - 1) + b"\n"
        proc._require_initcalls(at_limit)
        with self.assertRaises(UnixDiagProcError):
            proc._require_initcalls(b"x" + at_limit)


class UnixDiagNetlinkTableTests(unittest.TestCase):
    def test_selects_port_zero_for_protocol_four_and_accepts_its_zero_inode(self):
        for inode in (0, 719311, 2**64 - 1):
            with self.subTest(inode=inode):
                raw = (HEADER + row(protocol=0, port=0, inode=440)
                       + row(protocol=4, port=2**32 - 1, inode=123456, groups=2**32 - 1, dump=1)
                       + row(inode=inode) + row(protocol=15, port=2468, inode=42, pointer="ab1244e201a05634"))
                self.assertEqual(proc._sock_diag_inode(raw), inode)

    def test_deficient_or_ambiguous_matches_do_not_establish_socket_availability(self):
        for label, raw in (
            ("no rows", HEADER), ("userspace only", HEADER + row(port=91)),
            ("other protocol", HEADER + row(protocol=16)), ("duplicate exact match", HEADER + row() + row(inode=14)),
            ("kernel socket inode overflow", HEADER + row(inode=2**64)),
            ("wrong header", HEADER.replace(b"Groups", b"Groupz") + row()),
        ):
            with self.subTest(label=label), self.assertRaises(UnixDiagProcError):
                proc._sock_diag_inode(raw)

    def test_refuses_malformed_rows_even_if_another_row_looks_like_the_kernel_socket(self):
        ordinary = row(protocol=16, port=321, inode=7171, pointer="ab1244e201a05634")
        for label, malformed in (
            ("truncated row", ordinary[:-1]), ("too many columns", ordinary[:-1] + b" extra\n"),
            ("nondecimal protocol", ordinary.replace(b" 16 ", b" ?? ", 1)),
            ("nondecimal port", ordinary.replace(b"321", b"XYZ", 1)),
            ("nondecimal inode", ordinary.replace(b"7171", b"none", 1)),
            ("oversized decimal field", row(protocol=16, port=10**20)), ("non-ASCII", ordinary[:-1] + b"\xff\n"),
        ):
            with self.subTest(label=label), self.assertRaises(UnixDiagProcError):
                proc._sock_diag_inode(HEADER + row() + malformed)

    def test_enforces_the_netlink_table_extent_before_accepting_a_matching_row(self):
        table = HEADER + row(inode=70)
        with patch.object(proc, "_MAX_NETLINK_BYTES", len(table)):
            self.assertEqual(proc._sock_diag_inode(table), 70)
        with patch.object(proc, "_MAX_NETLINK_BYTES", len(table) - 1), self.assertRaises(UnixDiagProcError):
            proc._sock_diag_inode(table)


class UnixDiagProcObservationTests(unittest.TestCase):
    def setUp(self):
        self.namespace = Mock(_proc_fd=10)
        self.thread = ("284", "task", "612")
        self.mount = 108
        directories = {
            (10, *self.thread, "fdinfo"): 11,
            (10, *self.thread, "net"): 12,
            (10, "sys", "kernel"): 13,
        }
        self.files = {
            (12, "netlink"): 20,
            (10, "config.gz"): 21,
            (10, "cmdline"): 22,
            (13, "modprobe"): 23,
        }
        self.metadata = {
            fd: SimpleNamespace(st_dev=29, st_ino=1000 + fd, st_mode=mode)
            for fds, mode in ((range(10, 14), stat.S_IFDIR | 0o555), (range(20, 24), stat.S_IFREG | 0o444))
            for fd in fds
        }
        self.entry_mounts = {fd: self.mount for fd in self.metadata}
        self.netlink = HEADER + row(inode=851)
        self.config = compressed(CONFIG)
        self.cmdline = b"quiet console=ttyS0\n"
        self.chunks = {
            20: iter((self.netlink[:10], self.netlink[10:], b"")),
            21: iter((self.config, b"")),
            22: iter((self.cmdline, b"")),
            23: iter((b"\n", b"")),
        }
        self.os = SimpleNamespace(
            O_RDONLY=0, O_NOFOLLOW=0x100, O_NONBLOCK=0x200, O_CLOEXEC=0x400,
            getpid=lambda: 284,
            fstat=Mock(side_effect=self.metadata.__getitem__),
            stat=Mock(side_effect=lambda name, *, dir_fd, follow_symlinks: self.metadata[self.files[dir_fd, name]]),
            open=Mock(side_effect=lambda name, flags, *, dir_fd: self.files[dir_fd, name]),
            read=Mock(side_effect=lambda descriptor, size: next(self.chunks[descriptor])),
            close=Mock(),
        )
        self.descend = self.enterContext(patch.object(
            proc, "_descend", side_effect=lambda stack, parent, *parts: directories[parent, *parts],
        ))
        self.require_procfs = self.enterContext(patch.object(proc, "_require_procfs"))
        self.mount_id = self.enterContext(patch.object(
            proc, "_mount_id", side_effect=lambda fdinfo, fd, inode: self.entry_mounts[fd],
        ))
        self.enterContext(patch.object(proc, "get_native_id", return_value=612))
        self.enterContext(patch.object(proc, "os", self.os))

    def test_transport_uses_the_pinned_calling_threads_net_directory_and_bounded_reads(self):
        snapshot = proc.observe_sock_diag_transport(self.namespace)

        self.assertEqual(snapshot, proc.TransportSnapshot(self.mount, (29, 1020), 851))
        self.require_procfs.assert_called_once_with(10)
        self.assertEqual(self.descend.call_args_list, [call(ANY, 10, *self.thread, "fdinfo"), call(ANY, 10, *self.thread, "net")])
        self.assertEqual(self.mount_id.call_args_list, [call(11, fd, 1000 + fd) for fd in (10, 11, 12, 20)])
        self.os.open.assert_called_once_with("netlink", 0x700, dir_fd=12)
        self.assertEqual(self.os.stat.call_args_list, [call("netlink", dir_fd=12, follow_symlinks=False)] * 2)
        self.assertEqual(self.os.read.call_args_list, [call(20, 65536)] * 3)
        self.os.close.assert_called_once_with(20)
        self.assertEqual(self.namespace.recheck.call_count, 2)

    def test_transport_rejects_nonregular_or_foreign_device_entries_before_open(self):
        netlink = self.metadata[20]
        for mode, device in ((stat.S_IFLNK | 0o777, 29), (stat.S_IFDIR | 0o555, 29), (stat.S_IFREG | 0o444, 30)):
            with self.subTest(mode=mode, device=device), self.assertRaises(UnixDiagProcError):
                netlink.st_mode, netlink.st_dev = mode, device
                proc.observe_sock_diag_transport(self.namespace)

        self.os.open.assert_not_called()
        self.os.read.assert_not_called()

    def test_same_device_directory_or_file_on_another_mount_refuses_before_read(self):
        for fd in (11, 12, 20):
            with self.subTest(fd=fd), patch.dict(self.entry_mounts, {fd: 109}):
                self.os.open.reset_mock()
                self.os.close.reset_mock()
                with self.assertRaisesRegex(UnixDiagProcError, "crossed the pinned mount"):
                    proc.observe_sock_diag_transport(self.namespace)
                if fd == 20:
                    self.os.close.assert_called_once_with(fd)
                else:
                    self.os.open.assert_not_called()

        self.os.read.assert_not_called()

    def test_builtin_with_module_support_unproven_requires_the_exact_disabled_helper(self):
        snapshot = proc.observe_builtin_unix_diag(self.namespace)

        self.assertEqual(snapshot.mount_id, self.mount)
        self.assertEqual((snapshot.config.identity, snapshot.config.digest), ((29, 1021), sha256(self.config).digest()))
        self.assertEqual((snapshot.command_line.identity, snapshot.command_line.digest), ((29, 1022), sha256(self.cmdline).digest()))
        self.assertEqual((snapshot.module_helper.identity, snapshot.module_helper.digest), ((29, 1023), sha256(b"\n").digest()))
        self.assertEqual(self.descend.call_args_list, [call(ANY, 10, *self.thread, "fdinfo"), call(ANY, 10, "sys", "kernel")])
        self.assertEqual(self.os.open.call_args_list, [
            call("config.gz", 0x700, dir_fd=10), call("cmdline", 0x700, dir_fd=10), call("modprobe", 0x700, dir_fd=13),
        ])
        self.assertEqual(self.namespace.recheck.call_count, 2)

    def test_builtin_proven_without_module_support_never_reads_the_helper(self):
        self.chunks[21] = iter((compressed(CONFIG + b"# CONFIG_MODULES is not set\n"), b""))
        del self.files[13, "modprobe"]

        snapshot = proc.observe_builtin_unix_diag(self.namespace)

        self.assertIsNone(snapshot.module_helper)
        self.descend.assert_called_once_with(ANY, 10, *self.thread, "fdinfo")
        self.assertEqual([opened.args[0] for opened in self.os.open.call_args_list], ["config.gz", "cmdline"])

    def test_builtin_rejects_active_helper_and_noncanonical_empty_reads(self):
        for helper in (b"/sbin/modprobe\n", b" \n", b"\n\n", b"", b"\x00\n"):
            with self.subTest(helper=helper):
                self.chunks[21] = iter((self.config, b""))
                self.chunks[22] = iter((self.cmdline, b""))
                self.chunks[23] = iter((helper, b""))
                with self.assertRaisesRegex(UnixDiagProcError, "disabled kernel module helper"):
                    proc.observe_builtin_unix_diag(self.namespace)


if __name__ == "__main__":
    unittest.main()
