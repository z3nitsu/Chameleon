# SPDX-License-Identifier: GPL-3.0-or-later

import os
import stat
import sys
import unittest
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chameleon import packet_socket_observation as packet
from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace, pin_network_namespace
from chameleon.link_topology import NetworkNamespaceIdentity


HEADER = b"sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n"
NAMESPACE = NetworkNamespaceIdentity(boot_id="aeed9892-8f86-409c-9809-6355d274f177", device=4, inode=4026531992)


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


@unittest.skipUnless(sys.platform == "linux", "requires native Linux procfs")
class NativePacketSocketObservationTests(unittest.TestCase):
    def test_calling_thread_proc_table_has_the_reviewed_kernel_header(self):
        with pin_network_namespace() as namespace:
            header, separator, _ = packet._read_table_prefix(namespace).partition(b"\n")
        self.assertEqual(separator, b"\n")
        self.assertEqual(tuple(header.split()), tuple(HEADER.split()))
