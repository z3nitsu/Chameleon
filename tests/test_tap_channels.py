# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
import errno
import platform
import socket
from struct import pack
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from chameleon import tap_channels as tap
from chameleon.link_topology import LinkTopologyError
from chameleon.route_netlink import LinkIdentity


LINK = LinkIdentity(7, "chana0", True, 4, "tun", "tap", True, False, 1, False)
REQUEST = pack("<I32x", 0x3C)
IDLE = pack("<I12xI12xI", 0x3C, 1, 0)
ATTACHED = pack("<I12xI12xI", 0x3C, 1, 1)


def channel_pair(policy, end, *, attached):
    reply = (ATTACHED if attached else IDLE).hex()
    return tap.TapChannelPair(
        tap.TapChannelReading(policy.analysis_ifindex, end - 1, 1, int(attached), reply),
        tap.TapChannelReading(policy.simulator_ifindex, end, 1, int(attached), reply),
    )


class TapChannelTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(tap, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(tap, "platform", SimpleNamespace(machine=lambda: "x86_64")))
        self.channel = MagicMock()
        self.channel.__enter__.return_value = self.channel
        self.open = Mock(return_value=self.channel)
        self.enterContext(patch.object(tap, "socket", SimpleNamespace(
            AF_UNIX=1, SOCK_DGRAM=2, SOCK_CLOEXEC=0x80000, socket=self.open,
        )))
        self.query = self.enterContext(patch.object(tap, "_query"))

    def test_single_get_request_checks_idle_and_attached_counts(self):
        for attached, response in ((False, IDLE), (True, ATTACHED)):
            with self.subTest(attached=attached):
                self.open.reset_mock()
                self.channel.reset_mock()
                self.query.reset_mock()
                self.query.return_value = response
                with patch.object(tap, "monotonic_ns", return_value=560):
                    reading = tap.require_tap_channels(LINK, attached=attached)
                self.assertEqual(reading, tap.TapChannelReading(LINK.ifindex, 560, 1, int(attached), response.hex()))
                self.open.assert_called_once_with(1, 0x80002)
                self.query.assert_called_once_with(self.channel, b"chana0", REQUEST)
                self.channel.__exit__.assert_called_once()

    def test_rejects_inverted_phase_unknown_fields_and_noncanonical_lengths(self):
        for attached, response, opposite in ((False, IDLE, ATTACHED), (True, ATTACHED, IDLE)):
            cases = [None, opposite, REQUEST, response[:-1], response + b"\0", response[:-4] + pack("=I", 2)]
            for position in range(8):
                offset = position * 4
                cases.append(response[:offset] + pack("=I", 2) + response[offset + 4:])
            for invalid in cases:
                with self.subTest(attached=attached, invalid=invalid), self.assertRaises(LinkTopologyError):
                    self.query.return_value = invalid
                    tap.require_tap_channels(LINK, attached=attached)

    def test_socket_or_ioctl_failure_is_fatal_without_retry(self):
        self.open.side_effect = PermissionError()
        with self.assertRaises(LinkTopologyError):
            tap.require_tap_channels(LINK, attached=False)
        self.query.assert_not_called()
        self.open.side_effect = None
        self.query.side_effect = OSError(errno.EOPNOTSUPP, "unavailable")
        with self.assertRaises(LinkTopologyError):
            tap.require_tap_channels(LINK, attached=True)
        self.query.assert_called_once()
        self.channel.__exit__.assert_called_once()

    def test_bad_expectation_or_link_prevents_any_ioctl(self):
        for value in (None, 0, 1, "yes"):
            with self.subTest(attached=value), self.assertRaises(LinkTopologyError):
                tap.require_tap_channels(LINK, attached=value)
        fields = {
            "name": ("", "lo", "vnet0", "tap:1", "tap\0", "a" * 16, "é", b"tap0"),
            "ifindex": (0, True, 2**31), "master_ifindex": (None, LINK.ifindex),
            "admin_up": (False,), "kind": ("bridge",), "tun_mode": ("tun",), "persistent": (False,),
            "xdp_attached": (None, True), "tun_packet_info": (None, True), "num_tx_queues": (None, True, 2),
        }
        for field, values in fields.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(LinkTopologyError):
                    tap.require_tap_channels(replace(LINK, **{field: value}), attached=False)
        self.open.assert_not_called()
        self.query.assert_not_called()

    def test_unsupported_platform_or_abi_prevents_any_ioctl(self):
        for system, machine, size in (("win32", "x86_64", 40), ("linux", "aarch64", 40), ("linux", "x86_64", 36)):
            with self.subTest(system=system, machine=machine, size=size):
                tap.sys.platform = system
                tap.platform.machine = Mock(return_value=machine)
                with patch.object(tap, "_IFREQ", SimpleNamespace(size=size)), self.assertRaises(LinkTopologyError):
                    tap.require_tap_channels(LINK, attached=False)
        self.open.assert_not_called()
        self.query.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64" and tap._IFREQ.size == 40,
                     "requires native x86-64 Linux")
class LinuxTapChannelTests(unittest.TestCase):
    def test_linux_loopback_rejects_channel_query(self):
        # Loopback has no get_channels callback. Query only the read-only
        # transport because an enrolled TAP name may never be loopback.
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as channel:
            with self.assertRaises(OSError) as failure:
                tap._query(channel, b"lo", tap._REQUEST)
        self.assertEqual(failure.exception.errno, errno.EOPNOTSUPP)


if __name__ == "__main__":
    unittest.main()
