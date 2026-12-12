# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the x86-64 Linux ethtool read requests and feature bit mapping."""

import ctypes
import platform
import socket
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from chameleon import paired_tap_features as tap, tap_ethtool
from chameleon.link_topology import LinkTopologyError


_NAMES = {
    0: b"tx-scatter-gather", 1: b"tx-udp-segmentation", 31: b"rx-checksum",
    32: b"rx-gro", 33: b"tx-checksum-ip-generic", 42: b"tx-checksum-ipv4",
    43: b"tx-checksum-ipv6", 62: b"tx-generic-segmentation", 64: b"tx-tcp-segmentation",
}
_COUNT = 65
_INFO = struct.pack("=IIQI", 0x37, 0, 16, _COUNT)
_STRINGS = struct.pack("=III", 0x1B, 4, _COUNT)
_FEATURES = struct.pack("=II", 0x3A, 3)


def names(overrides=None):
    table = _NAMES | (overrides or {})
    return b"".join(struct.pack("=32s", table.get(index, b"")) for index in range(_COUNT))


class TapEthtoolTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(tap, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(tap, "platform", SimpleNamespace(machine=lambda: "x86_64")))
        self.channel = MagicMock()
        self.channel.__enter__.return_value = self.channel
        self.open = Mock(return_value=self.channel)
        self.enterContext(patch.object(tap, "socket", SimpleNamespace(
            AF_UNIX=1, SOCK_DGRAM=2, SOCK_CLOEXEC=0x80000, socket=self.open,
        )))

    def test_ioctl_uses_read_commands_exact_lengths_and_bit_indices_across_blocks(self):
        # Retain the actual allocation so the simulated ioctl can write to it
        # without ever dereferencing an unchecked pointer from the request.
        buffers = []

        def allocate(*args):
            data = ctypes.create_string_buffer(*args)
            buffers.append(data)
            return data

        self.enterContext(patch.object(tap_ethtool, "ctypes", SimpleNamespace(
            create_string_buffer=allocate, addressof=ctypes.addressof,
        )))
        masks = (
            struct.pack("=IIII", 2, 2, (1 << 31) | 5, 1 << 31)
            + struct.pack("=IIII", (1 << 30) | 2, 1 << 10, 3, 1 << 11)
            + struct.pack("=IIII", 1, 0, 1, 0)
        )
        messages = [
            (struct.pack("=IIQI", 0x37, 0, 16, 0), _INFO),
            (_STRINGS + bytes(32 * _COUNT), _STRINGS + names()),
            (_FEATURES + bytes(48), _FEATURES + masks),
        ]

        def ioctl(channel, code, interface, mutate):
            self.assertIs(channel, self.channel)
            self.assertEqual(code, 0x8946)
            self.assertIs(mutate, True)
            data = buffers[-1]
            self.assertEqual(interface, struct.pack("=16sQ16x", b"tap-test0", ctypes.addressof(data)))
            request, response = messages.pop(0)
            self.assertEqual(data.raw, request)
            data.raw = response
            return 0

        with patch.dict(sys.modules, {"fcntl": SimpleNamespace(ioctl=ioctl)}):
            observed = tap._read_features("tap-test0", 31)
        self.assertEqual(messages, [])
        self.open.assert_called_once_with(1, 0x80002)
        self.channel.__exit__.assert_called_once()
        self.assertEqual(observed, tap.TapFeatures(
            ifindex=31, active=("rx-checksum", "rx-gro", "tx-checksum-ip-generic", "tx-tcp-segmentation"),
            available=(
                "tx-checksum-ip-generic", "tx-generic-segmentation", "tx-tcp-segmentation", "tx-udp-segmentation",
            ),
            requested=("tx-checksum-ipv4", "tx-udp-segmentation"), fixed=("rx-checksum", "tx-checksum-ipv6"),
        ))

    def test_nonzero_ioctl_status_aborts_and_closes_socket(self):
        ioctl = Mock(return_value=1)
        with patch.dict(sys.modules, {"fcntl": SimpleNamespace(ioctl=ioctl)}), self.assertRaises(LinkTopologyError):
            tap._read_features("tap-test0", 31)
        ioctl.assert_called_once()
        self.channel.__exit__.assert_called_once()

    def test_rejects_device_aliases_truncation_and_invalid_names_before_query(self):
        with patch.object(tap, "_query") as query:
            for name in ("", "a" * 16, "tap0:1", "tap0\0", "tap0\n", "../tap0", "é", b"tap0", None):
                with self.subTest(name=name), self.assertRaises(LinkTopologyError):
                    tap._read_features(name, 31)
            self.open.assert_not_called()
            query.assert_not_called()

    def refuse(self, *responses):
        with patch.object(tap, "_query", side_effect=responses) as query, self.assertRaises(LinkTopologyError):
            tap._read_features("tap-test0", 31)
        self.assertEqual(query.call_count, len(responses))

    def test_refuses_unbounded_incomplete_or_wrong_feature_set(self):
        for values in (
            (0x37, 0, 16, 0), (0x37, 0, 16, 257), (0x37, 0, 16, 0xFFFFFFFF),
            (0x37, 0, 0, _COUNT), (0x37, 0, 17, _COUNT), (0x37, 1, 16, _COUNT), (0, 0, 16, _COUNT),
        ):
            with self.subTest(values=values):
                self.refuse(struct.pack("=IIQI", *values))

    def test_rejects_changed_table_and_feature_block_headers(self):
        for values in ((0x1B, 4, 0), (0x1B, 4, _COUNT - 1), (0x1B, 5, _COUNT), (0, 4, _COUNT)):
            with self.subTest(strings=values):
                self.refuse(_INFO, struct.pack("=III", *values) + names())
        for values in ((0x3A, 2), (0x3A, 4), (0, 3)):
            with self.subTest(blocks=values):
                self.refuse(_INFO, _STRINGS + names(), struct.pack("=II", *values) + bytes(48))

    def test_rejects_missing_duplicate_or_malformed_feature_names(self):
        for overrides in ({33: b""}, {63: b"rx-checksum"}, {2: b"tx\0other"}, {3: b"\xff"}):
            with self.subTest(overrides=overrides):
                self.refuse(_INFO, _STRINGS + names(overrides))


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64", "requires x86-64 Linux")
class LinuxEthtoolTests(unittest.TestCase):
    def test_read_loopback_features(self):
        index = socket.if_nametoindex("lo")
        observed = tap._read_features("lo", index)
        self.assertEqual(observed.ifindex, index)
        self.assertEqual(socket.if_nametoindex("lo"), index)
        self.assertIn("rx-checksum", observed.active)
        self.assertIn("tx-checksum-ip-generic", observed.active)
        for mask in (observed.active, observed.available, observed.requested, observed.fixed):
            self.assertEqual(mask, tuple(name for name in tap.TAP_FEATURE_NAMES if name in mask))
