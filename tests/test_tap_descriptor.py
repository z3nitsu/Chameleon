# SPDX-License-Identifier: GPL-3.0-or-later

import os
import stat
import sys
import unittest
from dataclasses import replace
from struct import pack
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import tap_descriptor as observer
from chameleon.host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.route_netlink import LinkIdentity
from chameleon.tap_descriptor import TapDescriptorError, TapDescriptorFacts, inspect_tap_descriptor


TAP_FD = 11
DUPLICATE = 12
NAMESPACE_FD = 0  # An ioctl may install the descriptor in slot zero.
NAMESPACE = NetworkNamespaceIdentity(boot_id="01234567-89ab-4cde-8f01-23456789abcd", device=3, inode=42)
LINK = LinkIdentity(7, "chana0", True, 4, "tun", "tap", True, False, 1, False)


def ifreq(name=b"chana0", flags=0x5802, reserved=b""):
    return pack("=16sH22s", name, flags, reserved)


class TapDescriptorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pin = PinnedNetworkNamespace(1, 2, NAMESPACE)
        self.raw = ifreq()
        self.namespace_metadata = SimpleNamespace(st_dev=3, st_ino=42)
        self.tap_metadata = SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=0xAC8)
        self.os = SimpleNamespace(
            dup=Mock(return_value=DUPLICATE), close=Mock(), fstat=Mock(side_effect=self._fstat),
            makedev=Mock(return_value=0xAC8), get_inheritable=Mock(return_value=False),
            O_ACCMODE=3, O_RDONLY=0, O_RDWR=2,
        )
        self.fcntl = SimpleNamespace(
            F_GETFL=3, fcntl=Mock(side_effect=self._getfl), ioctl=Mock(side_effect=self._ioctl),
        )
        self.link_reader = Mock(return_value=LINK)
        for patcher in (
            patch.object(observer, "_native_abi", return_value=True), patch.object(observer, "os", self.os),
            patch.object(observer, "inspect_link", self.link_reader), patch.object(self.pin, "recheck"),
            patch.dict(sys.modules, {"fcntl": self.fcntl}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _fstat(self, fd):
        return {DUPLICATE: self.tap_metadata, NAMESPACE_FD: self.namespace_metadata}[fd]

    def _getfl(self, fd, command):
        self.assertEqual(command, 3)
        return {DUPLICATE: 0o4002, NAMESPACE_FD: 0}[fd]

    def _ioctl(self, fd, command, argument, mutable=None):
        if command == 0x800454D2:
            self.assertEqual((fd, len(argument), mutable), (DUPLICATE, 40, True))
            argument[:] = self.raw
            return 0
        if command == 0x54E3:
            self.assertEqual((fd, argument), (DUPLICATE, 0))
            return NAMESPACE_FD
        if command == 0xB703:
            self.assertEqual((fd, argument), (NAMESPACE_FD, 0))
            return 0x40000000
        self.fail("Unexpected ioctl")

    def inspect(self, *, authorized=True, fd=TAP_FD, index=LINK.ifindex, name=LINK.name):
        return inspect_tap_descriptor(self.pin, fd, index, expected_name=name, operator_authorized=authorized)

    def test_observes_exact_identity_and_closes_only_local_descriptors(self) -> None:
        self.assertEqual(self.inspect(), TapDescriptorFacts(NAMESPACE, LINK, 0x5802))
        self.os.dup.assert_called_once_with(TAP_FD)
        self.assertEqual(self.pin.recheck.call_count, 2)
        self.assertEqual(self.link_reader.call_args_list, [call(7, expected_name="chana0", paired=True)] * 2)
        self.assertEqual(self.os.close.call_args_list, [call(0), call(0), call(DUPLICATE)])
        self.assertEqual([entry.args[1] for entry in self.fcntl.ioctl.call_args_list], [
            0x800454D2, 0x54E3, 0xB703, 0x800454D2, 0x54E3, 0xB703,
        ])

    def test_rejects_unapproved_or_unscoped_requests_before_duplicating(self) -> None:
        for args in ({"authorized": False}, {"authorized": 1}, {"fd": True}, {"fd": -1}, {"index": 0},
                     {"name": "chana0\n"}):
            with self.subTest(args=args), self.assertRaises(TapDescriptorError):
                self.inspect(**args)
        self.os.dup.assert_not_called()

    def test_refuses_other_character_devices_and_read_only_descriptors(self) -> None:
        self.tap_metadata.st_rdev = 1
        with self.assertRaisesRegex(TapDescriptorError, "character device"):
            self.inspect()
        self.tap_metadata.st_rdev = self.os.makedev.return_value
        self.fcntl.fcntl.side_effect = None
        self.fcntl.fcntl.return_value = 0
        with self.assertRaisesRegex(TapDescriptorError, "read-write"):
            self.inspect()
        self.fcntl.ioctl.assert_not_called()
        self.assertEqual(self.os.close.call_args_list, [call(DUPLICATE)] * 2)

    def test_refuses_wrong_name_and_unexpected_driver_flags(self) -> None:
        cases = (
            ifreq(name=b"chanb0"), ifreq(flags=0x5801), ifreq(flags=0x5902), ifreq(flags=0x5C02),
            ifreq(flags=0x1802), ifreq(flags=0x5002), ifreq(reserved=b"\1"),
        )
        for raw in cases:
            self.raw = raw
            with self.subTest(raw=raw), self.assertRaisesRegex(TapDescriptorError, "interface record|profile"):
                self.inspect()
        self.assertEqual(self.os.close.call_args_list, [call(DUPLICATE)] * len(cases))

    def test_refuses_ambiguous_or_drifting_link_framing(self) -> None:
        for change in ({"tun_packet_info": None}, {"tun_packet_info": True}, {"num_tx_queues": 2}):
            self.link_reader.return_value = replace(LINK, **change)
            with self.subTest(change=change), self.assertRaisesRegex(TapDescriptorError, "framing"):
                self.inspect()
        self.fcntl.ioctl.assert_not_called()
        self.link_reader.side_effect = [LINK, replace(LINK, master_ifindex=8)]
        with self.assertRaisesRegex(TapDescriptorError, "identity changed"):
            self.inspect()

    def test_refuses_changed_namespace_at_second_sample(self) -> None:
        foreign = SimpleNamespace(st_dev=3, st_ino=43)
        self.os.fstat.side_effect = [self.tap_metadata, self.namespace_metadata, foreign]
        with self.assertRaisesRegex(TapDescriptorError, "different device namespace"):
            self.inspect()
        self.assertEqual(self.os.close.call_args_list, [call(0), call(0), call(DUPLICATE)])

    def test_refuses_inheritable_or_non_network_namespace_descriptors(self) -> None:
        self.os.get_inheritable.return_value = True
        with self.assertRaisesRegex(TapDescriptorError, "different device namespace"):
            self.inspect()
        self.os.get_inheritable.return_value = False
        self.fcntl.ioctl.side_effect = lambda fd, cmd, *args: (
            0x20000 if cmd == 0xB703 else self._ioctl(fd, cmd, *args)
        )
        with self.assertRaisesRegex(TapDescriptorError, "different device namespace"):
            self.inspect()
        self.assertEqual(self.os.close.call_args_list, [call(0), call(DUPLICATE)] * 2)

    def test_denied_namespace_ioctl_fails_closed_and_releases_duplicate(self) -> None:
        def denied(fd, cmd, *args):
            if cmd == 0x54E3:
                raise PermissionError("test lacks capability")
            return self._ioctl(fd, cmd, *args)

        self.fcntl.ioctl.side_effect = denied
        with self.assertRaisesRegex(TapDescriptorError, "could not be verified"):
            self.inspect()
        self.os.close.assert_called_once_with(DUPLICATE)


@unittest.skipUnless(observer._native_abi(), "requires native x86-64 Linux")
class NativeTapDescriptorTests(unittest.TestCase):
    def test_refuses_dev_null_without_querying_any_link(self) -> None:
        caller_fd = os.open("/dev/null", os.O_RDWR | os.O_CLOEXEC)
        try:
            with pin_network_namespace() as pinned, patch.object(observer, "inspect_link") as link_reader:
                with self.assertRaisesRegex(TapDescriptorError, "character device"):
                    inspect_tap_descriptor(pinned, caller_fd, 1, expected_name="lo", operator_authorized=True)
                link_reader.assert_not_called()
            self.assertTrue(stat.S_ISCHR(os.fstat(caller_fd).st_mode))
        finally:
            os.close(caller_fd)
