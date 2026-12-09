# SPDX-License-Identifier: GPL-3.0-or-later

import socket
import sys
import unittest
from struct import Struct, pack
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from chameleon.route_netlink import LinkIdentity, RouteNetlinkError, inspect_link


# These synthetic datagrams use the Linux UAPI layout independently of the parser.
HEADER = Struct("=IHHII")
IFINFO = Struct("=BBHiII")
PORT = 2**31 + 23
INDEX = 5
NAME = "chana0"
MAX_REPLY = 64 * 1024
MSG_TRUNC = 32
MSG_CTRUNC = 8


def attribute(kind: int, data: bytes) -> bytes:
    length = 4 + len(data)
    return pack("=HH", length, kind) + data + b"\0" * (-length % 4)


def packet(
    attrs: bytes, *, message_type: int = 16, flags: int = 0, sequence: int = 1, port: int = PORT,
    index: int = INDEX, family: int = 0, link_flags: int = 1, change: int = 0,
) -> bytes:
    body = IFINFO.pack(family, 0, 1, index, link_flags, change) + attrs
    return HEADER.pack(HEADER.size + len(body), message_type, flags, sequence, port) + body


NAME_ATTRIBUTE = attribute(3, NAME.encode("ascii") + b"\0")
TUN_KIND = attribute(1, b"tun\0")
TAP_MODE = attribute(3, b"\x02")
PERSISTENT = attribute(6, b"\x01")


class SyntheticLinkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = MagicMock()
        self.client.__enter__.return_value = self.client
        self.client.getsockname.return_value = (PORT, 0)
        self.client.sendto.side_effect = lambda request, destination: len(request)
        self.socket_factory = Mock(return_value=self.client)
        fake_socket = SimpleNamespace(
            AF_NETLINK=16, SOCK_RAW=3, NETLINK_ROUTE=0, MSG_TRUNC=MSG_TRUNC,
            MSG_CTRUNC=MSG_CTRUNC, socket=self.socket_factory,
        )
        for patcher in (
            patch("chameleon.route_netlink.sys", SimpleNamespace(platform="linux")),
            patch("chameleon.route_netlink.socket", fake_socket),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def reply(self, data: bytes, *, flags: int = 0, sender=(0, 0), ancillary=()) -> None:
        self.client.recvmsg.return_value = (data, ancillary, flags, sender)

    def inspect(self) -> LinkIdentity:
        return inspect_link(INDEX, expected_name=NAME)

    def test_reads_persistent_tap_and_sends_only_one_direct_getlink(self) -> None:
        info = attribute(18 | 0x8000, TUN_KIND + attribute(2 | 0x8000, TAP_MODE + PERSISTENT))
        self.reply(packet(NAME_ATTRIBUTE + info + attribute(10, pack("=I", 41))))
        self.assertEqual(self.inspect(), LinkIdentity(INDEX, NAME, True, 41, "tun", "tap", True))
        self.socket_factory.assert_called_once_with(16, 3, 0)
        self.client.bind.assert_called_once_with((0, 0))
        self.client.sendto.assert_called_once_with(
            HEADER.pack(32, 18, 1, 1, PORT) + IFINFO.pack(0, 0, 0, INDEX, 0, 0), (0, 0),
        )
        self.client.recvmsg.assert_called_once_with(MAX_REPLY)
        self.client.__exit__.assert_called_once()

    def test_absent_values_and_explicit_nonpersistent_tun_are_distinct(self) -> None:
        self.reply(packet(NAME_ATTRIBUTE, link_flags=0x40))  # IFF_RUNNING without IFF_UP
        self.assertEqual(self.inspect(), LinkIdentity(INDEX, NAME, False, None, None, None, None))
        bridge_info = attribute(18, attribute(1, b"bridge\0") + attribute(2, attribute(17, b"\0")))
        self.reply(packet(NAME_ATTRIBUTE + bridge_info))
        self.assertEqual(self.inspect(), LinkIdentity(INDEX, NAME, True, None, "bridge", None, None))
        tun_info = attribute(18, TUN_KIND + attribute(2, attribute(3, b"\x01") + attribute(6, b"\0")))
        self.reply(packet(NAME_ATTRIBUTE + tun_info))
        self.assertEqual(self.inspect(), LinkIdentity(INDEX, NAME, True, None, "tun", "tun", False))

    def test_rejects_non_kernel_sender_truncation_or_ancillary_data(self) -> None:
        cases = (
            {"sender": (250, 0)}, {"sender": (0, 1)}, {"flags": MSG_TRUNC},
            {"flags": MSG_CTRUNC}, {"ancillary": ((1, 2, b"ignored"),)},
        )
        for case in cases:
            with self.subTest(case=case), self.assertRaises(RouteNetlinkError):
                self.reply(packet(NAME_ATTRIBUTE), **case)
                self.inspect()

    def test_rejects_unexpected_reply_envelope_and_unavailable_link(self) -> None:
        valid = packet(NAME_ATTRIBUTE)
        cases = {
            "short": valid[:15],
            "oversized": b"\x00" * (MAX_REPLY + 1),
            "trailing": valid + valid,
            "port": packet(NAME_ATTRIBUTE, port=PORT + 1),
            "sequence": packet(NAME_ATTRIBUTE, sequence=2),
            "index": packet(NAME_ATTRIBUTE, index=INDEX + 1),
            "family": packet(NAME_ATTRIBUTE, family=7),
            "change flags": packet(NAME_ATTRIBUTE, change=1),
            "different name": packet(attribute(3, b"other\0")),
            "multipart": packet(NAME_ATTRIBUTE, flags=2),
            "dump interruption": packet(NAME_ATTRIBUTE, flags=0x10),
            "done": packet(NAME_ATTRIBUTE, message_type=3),
            "kernel error": HEADER.pack(36, 2, 0, 1, PORT) + pack("=i", -19) + HEADER.pack(32, 18, 1, 1, PORT),
        }
        for label, response in cases.items():
            with self.subTest(label=label), self.assertRaises(RouteNetlinkError):
                self.reply(response)
                self.inspect()

    def test_rejects_malformed_or_duplicate_identity_attributes(self) -> None:
        data = attribute(2, TAP_MODE + PERSISTENT)
        cases = {
            "no name": attribute(10, pack("=I", 4)),
            "duplicate name": NAME_ATTRIBUTE + NAME_ATTRIBUTE,
            "name without terminator": attribute(3, NAME.encode("ascii")),
            "interior terminator": attribute(3, b"chana0\0padding\0"),
            "scalar with flags": attribute(3 | 0x4000, NAME.encode("ascii") + b"\0"),
            "short header": NAME_ATTRIBUTE + b"\x01",
            "short attr length": NAME_ATTRIBUTE + pack("=HH", 3, 20),
            "overrun": NAME_ATTRIBUTE + pack("=HH", 40, 20),
            "missing padding": NAME_ATTRIBUTE + pack("=HH", 5, 20) + b"\0",
            "master is wrong size": NAME_ATTRIBUTE + attribute(10, b"\x01"),
            "zero master": NAME_ATTRIBUTE + attribute(10, pack("=I", 0)),
            "self master": NAME_ATTRIBUTE + attribute(10, pack("=I", INDEX)),
            "duplicate kind": NAME_ATTRIBUTE + attribute(18, TUN_KIND + TUN_KIND + data),
            "duplicate kind data": NAME_ATTRIBUTE + attribute(18, TUN_KIND + data + data),
            "invalid kind": NAME_ATTRIBUTE + attribute(18, attribute(1, b"t\xffn\0") + data),
            "orphan data": NAME_ATTRIBUTE + attribute(18, data),
        }
        for label, attrs in cases.items():
            with self.subTest(label=label), self.assertRaises(RouteNetlinkError):
                self.reply(packet(attrs))
                self.inspect()

    def test_tun_requires_explicit_unambiguous_mode_and_persistence(self) -> None:
        self.reply(packet(NAME_ATTRIBUTE + attribute(18, TUN_KIND)))
        with self.assertRaises(RouteNetlinkError):
            self.inspect()
        cases = (
            b"", TAP_MODE, PERSISTENT, TAP_MODE + PERSISTENT + PERSISTENT,
            TAP_MODE + attribute(6, b"\x02"), attribute(3, b"\x03") + PERSISTENT,
            attribute(3, b"\x02\x00") + PERSISTENT,
        )
        for attrs in cases:
            with self.subTest(attrs=attrs), self.assertRaises(RouteNetlinkError):
                self.reply(packet(NAME_ATTRIBUTE + attribute(18, TUN_KIND + attribute(2, attrs))))
                self.inspect()

    def test_validates_enrolled_inputs_before_opening_socket(self) -> None:
        for index, name in ((0, NAME), (True, NAME), (-1, NAME), (2**31, NAME), (INDEX, "../tap"),
                            (INDEX, "x" * 16), (INDEX, "tap\0"), (INDEX, "tapé")):
            with self.subTest(index=index, name=name), self.assertRaises(RouteNetlinkError):
                inspect_link(index, expected_name=name)
        self.socket_factory.assert_not_called()

    def test_transport_deadline_and_error_fail_closed(self) -> None:
        with patch("chameleon.route_netlink.monotonic", side_effect=[10.0, 10.1, 11.1]):
            with self.assertRaisesRegex(RouteNetlinkError, "timed out"):
                self.inspect()
        self.client.recvmsg.assert_not_called()
        self.client.recvmsg.side_effect = OSError("private details")
        with self.assertRaisesRegex(RouteNetlinkError, "was unavailable") as error:
            self.inspect()
        self.assertNotIn("private details", str(error.exception))

    def test_transport_refuses_group_or_incomplete_send(self) -> None:
        self.client.getsockname.return_value = (PORT, 1)
        with self.assertRaises(RouteNetlinkError):
            self.inspect()
        self.client.sendto.assert_not_called()
        self.client.getsockname.return_value = (PORT, 0)
        self.client.sendto.side_effect = None
        self.client.sendto.return_value = 31
        with self.assertRaises(RouteNetlinkError):
            self.inspect()
        self.client.recvmsg.assert_not_called()


class NativeLinuxLinkTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "requires native Linux NETLINK_ROUTE")
    def test_reads_only_current_namespace_loopback_by_ifindex(self) -> None:
        index = socket.if_nametoindex("lo")
        result = inspect_link(index, expected_name="lo")
        self.assertEqual((result.ifindex, result.name), (index, "lo"))
        self.assertIs(type(result.admin_up), bool)
        self.assertIsNone(result.master_ifindex)
        self.assertIsNone(result.tun_mode)
        self.assertIsNone(result.persistent)
