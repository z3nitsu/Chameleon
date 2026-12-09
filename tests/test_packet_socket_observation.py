# SPDX-License-Identifier: GPL-3.0-or-later

import os
import stat
import sys
import unittest
from io import BytesIO
from itertools import count
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chameleon import packet_socket_observation as packet
from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace, pin_network_namespace
from chameleon.link_topology import NetworkNamespaceIdentity


HEADER = b"sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n"
NAMESPACE = NetworkNamespaceIdentity(boot_id="aeed9892-8f86-409c-9809-6355d274f177", device=4, inode=4026531992)
IDENTITY = packet.PacketSocketIdentity(ifindex=18, inode=1234567, uid=1000)
ROW = b"0000000000000000 3      3    0003   18    1 0      1000   1234567\n"


class PacketSocketObservationTests(unittest.TestCase):
    def setUp(self):
        self.pinned = PinnedNetworkNamespace(30, 31, NAMESPACE)

    def test_only_an_exact_header_followed_by_eof_establishes_absence(self):
        with (
            patch.object(packet, "_read_table_prefix", return_value=HEADER),
            patch.object(self.pinned, "recheck") as recheck,
            patch.object(packet, "monotonic_ns", side_effect=(3, 4)),
        ):
            actual = packet.inspect_packet_socket_absence(self.pinned, expected=NAMESPACE)
        self.assertEqual(actual, packet.PacketSocketAbsence(NAMESPACE, 3, 4))
        self.assertEqual(recheck.call_count, 2)

    def test_missing_malformed_and_populated_tables_remain_unavailable(self):
        for prefix in (b"", HEADER[:-1], HEADER + b"0", HEADER + b"\n",
                       b"unknown\n", HEADER.replace(b" ", b"\t"), b" " * 80 + HEADER):
            with (
                self.subTest(prefix=prefix), patch.object(self.pinned, "recheck"),
                patch.object(packet, "_read_table_prefix", return_value=prefix),
                self.assertRaises(packet.PacketSocketObservationError),
            ):
                packet.inspect_packet_socket_absence(self.pinned, expected=NAMESPACE)
        with (
            patch.object(self.pinned, "recheck"), patch.object(packet, "_read_table_prefix", side_effect=FileNotFoundError),
            self.assertRaisesRegex(packet.PacketSocketObservationError, "could not be read"),
        ):
            packet.inspect_packet_socket_absence(self.pinned, expected=NAMESPACE)

    def test_rejects_different_enrollment_before_reading_and_refuses_namespace_drift(self):
        other = NetworkNamespaceIdentity(boot_id=NAMESPACE.boot_id, device=NAMESPACE.device, inode=NAMESPACE.inode + 1)
        with patch.object(packet, "_read_table_prefix", return_value=HEADER) as reader:
            with self.assertRaisesRegex(packet.PacketSocketObservationError, "differs from enrollment"):
                packet.inspect_packet_socket_absence(self.pinned, expected=other)
            reader.assert_not_called()
            with (
                patch.object(self.pinned, "recheck", side_effect=(None, HostLinkIdentityError("changed namespace"))),
                self.assertRaises(packet.PacketSocketObservationError),
            ):
                packet.inspect_packet_socket_absence(self.pinned, expected=NAMESPACE)

    def test_expired_observation_cannot_establish_absence(self):
        with (
            patch.object(self.pinned, "recheck"), patch.object(packet, "_read_table_prefix", return_value=HEADER),
            patch.object(packet, "monotonic_ns", side_effect=(1, 1_000_000_002)),
            self.assertRaisesRegex(packet.PacketSocketObservationError, "time bracket"),
        ):
            packet.inspect_packet_socket_absence(self.pinned, expected=NAMESPACE)

    def test_proc_reader_rejects_mount_crossing_and_only_samples_one_row_byte(self):
        def identity(fd):
            return SimpleNamespace(st_dev=4, st_ino=fd + 10, st_mode=stat.S_IFREG | 0o400)

        listing = BytesIO(HEADER + b"unpublished metadata")
        fake_os = SimpleNamespace(
            O_RDONLY=0, O_NOFOLLOW=1, O_NONBLOCK=2, O_CLOEXEC=4, getpid=os.getpid,
            fstat=identity, stat=Mock(return_value=identity(44)), open=Mock(return_value=44),
            read=Mock(side_effect=lambda _fd, limit: listing.read(limit)), close=Mock(),
        )
        with (
            patch.object(packet, "os", fake_os), patch.object(packet, "_descend", return_value=40) as descend,
            patch.object(packet, "_open_directory", side_effect=(41, 42) * 3),
            patch.object(packet, "_mount_id", side_effect=[5] * 9 + [6] + [5] * 5),
        ):
            self.assertEqual(packet._read_table_prefix(self.pinned), HEADER + b"u")
            self.assertEqual(descend.call_args.args[1:], (30, str(os.getpid()), "task", str(packet.get_native_id())))
            self.assertEqual(fake_os.open.call_args.kwargs, {"dir_fd": 42})
            self.assertEqual(fake_os.stat.call_args.kwargs, {"dir_fd": 42, "follow_symlinks": False})
            self.assertEqual(listing.tell(), len(HEADER) + 1)
            with self.assertRaisesRegex(packet.PacketSocketObservationError, "differs from the enrolled proc view"):
                packet._read_table_prefix(self.pinned)
            fake_os.read.side_effect = [bytes([byte]) for byte in HEADER] + [BlockingIOError()]
            with (
                patch.object(self.pinned, "recheck"),
                self.assertRaisesRegex(packet.PacketSocketObservationError, "could not be read"),
            ):
                packet.inspect_packet_socket_absence(self.pinned, expected=NAMESPACE)
            self.assertEqual(fake_os.close.call_count, 3)


class PacketSocketExclusivityTests(unittest.TestCase):
    def setUp(self):
        self.pinned = PinnedNetworkNamespace(30, 31, NAMESPACE)
        self.recheck = self.enterContext(patch.object(self.pinned, "recheck"))
        self.enterContext(patch.object(packet, "monotonic_ns", side_effect=count(1)))

    def observe(self):
        return packet.inspect_packet_socket_exclusive(self.pinned, expected=NAMESPACE, identity=IDENTITY)

    def test_exact_enrolled_raw_eth_p_all_row(self):
        with (
            patch.object(packet, "_read_table_prefix", return_value=HEADER + ROW) as reader,
            patch.object(packet, "monotonic_ns", side_effect=(3, 4)),
        ):
            self.assertEqual(self.observe(), packet.PacketSocketExclusivity(NAMESPACE, 3, 4, IDENTITY))
        reader.assert_called_once_with(self.pinned, through_row=True)
        self.assertEqual(self.recheck.call_count, 2)

    def test_wrong_type_protocol_interface_running_state_uid_or_inode_refused(self):
        for previous, replacement in (
            (b"3    0003", b"2    0003"), (b"0003", b"0800"), (b"0003", b"86dd"),
            (b"18    1", b"19    1"), (b"18    1", b"0     1"), (b"18    1", b"18    0"),
            (b"1000", b"1001"), (b"1234567", b"1234568"),
        ):
            with (
                self.subTest(replacement=replacement),
                patch.object(packet, "_read_table_prefix", return_value=HEADER + ROW.replace(previous, replacement)),
                self.assertRaisesRegex(packet.PacketSocketObservationError, "differs from the enrolled"),
            ):
                self.observe()

    def test_missing_partial_extra_and_out_of_profile_rows_refused(self):
        for raw in (
            HEADER, HEADER + ROW[:-1], HEADER + ROW + b"0", HEADER + ROW + ROW, HEADER + ROW + b"\n",
            HEADER + b" " * packet._MAX_PREFIX_BYTES + ROW, HEADER + ROW.replace(b"18    1", b"18\t1"),
            HEADER + ROW.replace(b"3      3", b"0      3"), HEADER + ROW.replace(b"0      1000", b"4294967296 1000"),
        ):
            with (
                self.subTest(raw=raw), patch.object(packet, "_read_table_prefix", return_value=raw),
                self.assertRaises(packet.PacketSocketObservationError),
            ):
                self.observe()

    def test_requires_typed_socket_identity_and_matches_namespace(self):
        for fields in ((True, 2, 3), (0, 2, 3), (2**31, 2, 3), (1, 0, 0), (1, 2**64, 3), (1, 2, -1), (1, 2, 2**32 - 1)):
            with self.subTest(fields=fields), self.assertRaises(packet.PacketSocketObservationError):
                packet.PacketSocketIdentity(*fields)
        other = NetworkNamespaceIdentity(boot_id=NAMESPACE.boot_id, device=NAMESPACE.device, inode=NAMESPACE.inode + 1)
        with patch.object(packet, "_read_table_prefix") as reader:
            with self.assertRaisesRegex(packet.PacketSocketObservationError, "exact socket identity"):
                packet.inspect_packet_socket_exclusive(self.pinned, expected=NAMESPACE, identity=(18, 1234567, 1000))
            with self.assertRaisesRegex(packet.PacketSocketObservationError, "namespace differs"):
                packet.inspect_packet_socket_exclusive(self.pinned, expected=other, identity=IDENTITY)
            reader.assert_not_called()

    def test_late_namespace_change_and_expired_observation_fail_closed(self):
        with patch.object(packet, "_read_table_prefix", return_value=HEADER + ROW):
            self.recheck.side_effect = (None, HostLinkIdentityError("namespace repinned"))
            with self.assertRaisesRegex(packet.PacketSocketObservationError, "could not be read"):
                self.observe()
            self.recheck.side_effect = None
            with (
                patch.object(packet, "monotonic_ns", side_effect=(1, 1_000_000_002)),
                self.assertRaisesRegex(packet.PacketSocketObservationError, "time bracket"),
            ):
                self.observe()

    def test_proc_reader_checks_real_eof_and_stops_before_second_row_contents(self):
        def identity(fd):
            return SimpleNamespace(st_dev=4, st_ino=fd + 10, st_mode=stat.S_IFREG | 0o400)

        listing = BytesIO(HEADER + ROW)
        fake_os = SimpleNamespace(
            O_RDONLY=0, O_NOFOLLOW=1, O_NONBLOCK=2, O_CLOEXEC=4, getpid=os.getpid,
            fstat=identity, stat=Mock(return_value=identity(44)), open=Mock(return_value=44),
            read=Mock(side_effect=lambda _fd, limit: listing.read(limit)), close=Mock(),
        )
        with (
            patch.object(packet, "os", fake_os), patch.object(packet, "_descend", return_value=40),
            patch.object(packet, "_open_directory", side_effect=(41, 42) * 3),
            patch.object(packet, "_mount_id", return_value=5),
        ):
            self.assertEqual(self.observe().identity, IDENTITY)
            self.assertEqual(fake_os.read.call_count, len(HEADER + ROW) + 1)
            listing = BytesIO(HEADER + ROW + ROW)
            with self.assertRaisesRegex(packet.PacketSocketObservationError, "exactly one complete"):
                self.observe()
            self.assertEqual(listing.tell(), len(HEADER + ROW) + 1)
            fake_os.read.side_effect = [bytes([byte]) for byte in HEADER + ROW] + [BlockingIOError()]
            with self.assertRaisesRegex(packet.PacketSocketObservationError, "could not be read"):
                self.observe()
            self.assertEqual(fake_os.close.call_count, 3)


@unittest.skipUnless(sys.platform == "linux", "requires native Linux procfs")
class NativePacketSocketObservationTests(unittest.TestCase):
    def test_calling_thread_proc_table_has_the_reviewed_kernel_header(self):
        with pin_network_namespace() as namespace:
            header, separator, _ = packet._read_table_prefix(namespace).partition(b"\n")
        self.assertEqual(separator, b"\n")
        self.assertEqual(tuple(header.split()), tuple(HEADER.split()))
