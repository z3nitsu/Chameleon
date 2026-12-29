# SPDX-License-Identifier: GPL-3.0-or-later

import socket
import sys
import unittest
from dataclasses import replace
from errno import ENOBUFS
from pathlib import Path
from struct import Struct, pack
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

from chameleon.host_link_identity import pin_network_namespace
from chameleon.route_netlink import (
    LinkCounters,
    LinkIdentity,
    LoopbackInventoryMismatch,
    RouteNetlinkError,
    _attributes,
    _bridge_member_payloads,
    _dump,
    _link_counters,
    _link_identity,
    _read_link,
    dump_bridge_members,
    inspect_ethernet_counters,
    inspect_link,
    inspect_link_counters,
    require_loopback_only,
    require_paired_link_inventory,
)


# These synthetic datagrams use the Linux UAPI layout independently of the parser.
HEADER = Struct("=IHHII")
IFINFO = Struct("=BBHiII")
PORT = 2**31 + 23
INDEX = 5
NAME = "chana0"
MAX_REPLY = 64 * 1024
MSG_TRUNC = 32
MSG_CTRUNC = 8
MULTI = 2
FILTERED = 0x20
BRIDGE_INDEX = 41


def attribute(kind: int, data: bytes) -> bytes:
    length = 4 + len(data)
    return pack("=HH", length, kind) + data + b"\0" * (-length % 4)


def message(payload: bytes, *, message_type: int, flags: int = 0, sequence: int = 1, port: int = PORT) -> bytes:
    length = HEADER.size + len(payload)
    return HEADER.pack(length, message_type, flags, sequence, port) + payload + b"\0" * (-length % 4)


def packet(
    attrs: bytes, *, message_type: int = 16, flags: int = 0, sequence: int = 1, port: int = PORT,
    index: int = INDEX, family: int = 0, link_flags: int = 1, change: int = 0, hardware_type: int = 1,
) -> bytes:
    body = IFINFO.pack(family, 0, hardware_type, index, link_flags, change) + attrs
    # Keep the existing direct-query framing tests able to omit final padding.
    return HEADER.pack(HEADER.size + len(body), message_type, flags, sequence, port) + body


def done(*, status: int = 0, flags: int = MULTI, sequence: int = 1, port: int = PORT) -> bytes:
    return message(pack("=i", status), message_type=3, flags=flags, sequence=sequence, port=port)


def loopback(attrs: bytes = b"", **overrides) -> bytes:
    fields = {"flags": MULTI, "index": 1, "link_flags": 8, "hardware_type": 772} | overrides
    return packet(attribute(3, b"lo\0") + attrs, **fields)


def member(
    index: int = INDEX, name: str = NAME, *, master: int = BRIDGE_INDEX, flags: int = MULTI | FILTERED,
    paired: bool = False,
) -> bytes:
    slave = attribute(4, b"bridge\0") + attribute(5, attribute(27, b"\0"))
    settings = TAP_MODE + PERSISTENT
    if paired:
        settings += attribute(1, pack("=I", 0)) + attribute(4, b"\0") + attribute(5, b"\1") + attribute(7, b"\0")
    info = attribute(18, TUN_KIND + attribute(2, settings) + slave)
    attrs = attribute(3, name.encode("ascii") + b"\0") + attribute(10, pack("=I", master)) + info
    if paired:
        attrs += attribute(31, pack("=I", 1)) + XDP_DISABLED
    return packet(attrs, index=index, flags=flags)


NAME_ATTRIBUTE = attribute(3, NAME.encode("ascii") + b"\0")
TUN_KIND = attribute(1, b"tun\0")
TAP_MODE = attribute(3, b"\x02")
PERSISTENT = attribute(6, b"\x01")
XDP_DISABLED = attribute(43, attribute(2, b"\0"))


def paired_namespace_rows() -> tuple[tuple[LinkIdentity, ...], tuple[bytes, ...]]:
    expected = (
        LinkIdentity(BRIDGE_INDEX, "chamb0", True, None, "bridge", None, None, xdp_attached=False),
        LinkIdentity(INDEX, NAME, True, BRIDGE_INDEX, "tun", "tap", True, False, 1, False),
        LinkIdentity(6, "chans0", True, BRIDGE_INDEX, "tun", "tap", True, False, 1, False),
    )
    bridge_attrs = attribute(3, b"chamb0\0") + attribute(18, attribute(1, b"bridge\0")) + XDP_DISABLED
    rows = (loopback(XDP_DISABLED), packet(bridge_attrs, index=BRIDGE_INDEX, flags=MULTI),
            member(flags=MULTI, paired=True), member(6, "chans0", flags=MULTI, paired=True))
    return expected, rows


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

    def replies(self, *datagrams: bytes) -> None:
        self.client.recvmsg.side_effect = [(data, (), 0, (0, 0)) for data in datagrams]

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

    def test_link_counters_preserve_unsigned_64_bit_values_and_identity_from_one_reply(self) -> None:
        values = (0, 2**32 + 3, 2**63 + 1, 2**64 - 1, 4, 5, 6, 7, *range(8, 25))
        stats = b"".join(value.to_bytes(8, sys.byteorder) for value in values)
        info = attribute(18, TUN_KIND + attribute(2, TAP_MODE + PERSISTENT))
        attrs = NAME_ATTRIBUTE + info + attribute(10, pack("=I", BRIDGE_INDEX)) + XDP_DISABLED
        self.reply(packet(attrs + attribute(7, bytes(24 * 4)) + attribute(23, stats)))
        identity, counters = inspect_link_counters(INDEX, expected_name=NAME)
        expected = LinkIdentity(INDEX, NAME, True, BRIDGE_INDEX, "tun", "tap", True, xdp_attached=False)
        self.assertEqual(identity, expected)
        self.assertEqual(counters, LinkCounters(
            rx_packets=0, tx_packets=2**32 + 3, rx_bytes=2**63 + 1, tx_bytes=2**64 - 1,
            rx_errors=4, tx_errors=5, rx_dropped=6, tx_dropped=7,
        ))
        self.client.sendto.assert_called_once_with(
            HEADER.pack(32, 18, 1, 1, PORT) + IFINFO.pack(0, 0, 0, INDEX, 0, 0), (0, 0),
        )
        self.client.recvmsg.assert_called_once_with(MAX_REPLY)

    def test_link_counters_allow_appended_whole_fields(self) -> None:
        self.reply(packet(attribute(23, pack("=27Q", *range(27))) + NAME_ATTRIBUTE))
        self.assertEqual(inspect_link_counters(INDEX, expected_name=NAME)[1], LinkCounters(*range(8)))

    def test_link_counters_require_one_complete_unflagged_stats64_attribute(self) -> None:
        stats = bytes(25 * 8)
        cases = {
            "missing": b"",
            "32-bit only": attribute(7, bytes(24 * 4)),
            "empty": attribute(23, b""),
            "prefix only": attribute(23, stats[:64]),
            "short layout": attribute(23, stats[:-8]),
            "partial last field": attribute(23, stats[:-1]),
            "partial extra field": attribute(23, stats + bytes(4)),
            "duplicate": attribute(23, stats) * 2,
            "nested": attribute(23 | 0x8000, stats),
            "network order": attribute(23 | 0x4000, stats),
        }
        for label, attrs in cases.items():
            with self.subTest(label=label), self.assertRaises(RouteNetlinkError):
                self.reply(packet(NAME_ATTRIBUTE + attrs))
                inspect_link_counters(INDEX, expected_name=NAME)

    def test_link_counters_require_the_same_enrolled_interface(self) -> None:
        attrs = NAME_ATTRIBUTE + attribute(23, bytes(25 * 8))
        for index, name in ((INDEX + 1, NAME), (INDEX, "different")):
            with self.subTest(index=index, name=name), self.assertRaises(RouteNetlinkError):
                self.reply(packet(attrs, index=index))
                inspect_link_counters(INDEX, expected_name=name)

    def test_ethernet_identity_current_mac_and_unsigned_counters_come_from_one_reply(self) -> None:
        stats = (2**64 - 1, 2**33, *range(2, 26))
        attrs = NAME_ATTRIBUTE + attribute(18, TUN_KIND + attribute(2, TAP_MODE + PERSISTENT))
        attrs += attribute(1, bytes.fromhex("02abcdef0001")) + attribute(23, pack("=26Q", *stats))
        self.reply(packet(attrs + attribute(2, b"\xff" * 6) + attribute(54, bytes.fromhex("001122334455"))))
        identity, address, counters = inspect_ethernet_counters(INDEX, expected_name=NAME)
        self.assertEqual(identity, LinkIdentity(INDEX, NAME, True, None, "tun", "tap", True))
        self.assertEqual(address, "02:ab:cd:ef:00:01")
        self.assertEqual(counters, LinkCounters(*stats[:8]))
        self.client.sendto.assert_called_once_with(
            HEADER.pack(32, 18, 1, 1, PORT) + IFINFO.pack(0, 0, 0, INDEX, 0, 0), (0, 0),
        )
        self.client.recvmsg.assert_called_once_with(MAX_REPLY)

    def test_direct_paired_reads_validate_settings_before_projecting_identity(self) -> None:
        from test_link_bridge_state import TAP_FIELDS, XDP_ATTACHED, XDP_DETACHED

        def reply(fields=TAP_FIELDS, xdp=XDP_DETACHED, **header):
            attrs = NAME_ATTRIBUTE + attribute(18, TUN_KIND + attribute(2, fields)) + xdp
            attrs += attribute(10, pack("=I", BRIDGE_INDEX)) + attribute(31, pack("=I", 1))
            attrs += attribute(1, bytes.fromhex("02abcdef0001")) + attribute(23, pack("=26Q", *range(26)))
            self.reply(packet(attrs, **header))

        reply()
        expected = paired_namespace_rows()[0][1]
        self.assertEqual(inspect_link(INDEX, expected_name=NAME, paired=True), expected)
        self.assertEqual(inspect_ethernet_counters(INDEX, expected_name=NAME, paired=True),
                         (expected, "02:ab:cd:ef:00:01", LinkCounters(*range(8))))
        owner = attribute(1, bytes(4))
        for change in (
            {"fields": TAP_FIELDS.replace(owner, b"")},
            {"fields": TAP_FIELDS.replace(owner, attribute(1, pack("=I", 1000)))},
            {"fields": TAP_FIELDS + attribute(2, bytes(4))},
            {"fields": TAP_FIELDS.replace(attribute(7, b"\0"), attribute(7, b"\1"))},
            {"fields": TAP_FIELDS.replace(attribute(5, b"\1"), attribute(5, b"\0"))},
            {"xdp": b""}, {"xdp": XDP_ATTACHED}, {"hardware_type": 772}, {"link_flags": 9},
        ):
            reply(**change)
            for query in (inspect_link, inspect_ethernet_counters):
                with self.subTest(query=query, change=change), self.assertRaises(RouteNetlinkError):
                    query(INDEX, expected_name=NAME, paired=True)
        for query in (inspect_link, inspect_ethernet_counters):
            with self.assertRaisesRegex(RouteNetlinkError, "boolean"):
                query(INDEX, expected_name=NAME, paired=0)

    def test_ethernet_counters_require_one_current_unicast_mac(self) -> None:
        mac = bytes.fromhex("001122334455")
        attrs = NAME_ATTRIBUTE + attribute(23, bytes(25 * 8))
        self.reply(packet(attrs + attribute(18, attribute(1, b"bridge\0")) + attribute(1, mac)))
        identity, address, _ = inspect_ethernet_counters(INDEX, expected_name=NAME)
        self.assertEqual((identity.kind, address), ("bridge", "00:11:22:33:44:55"))
        cases = {
            "missing": b"",
            "permanent only": attribute(54, mac),
            "empty": attribute(1, b""),
            "short": attribute(1, mac[:-1]),
            "long": attribute(1, mac + b"\0"),
            "zero": attribute(1, bytes(6)),
            "multicast": attribute(1, b"\x01" + mac[1:]),
            "broadcast": attribute(1, b"\xff" * 6),
            "duplicate": attribute(1, mac) * 2,
            "nested": attribute(1 | 0x8000, mac),
            "network order": attribute(1 | 0x4000, mac),
        }
        for label, address in cases.items():
            with self.subTest(label=label), self.assertRaises(RouteNetlinkError):
                self.reply(packet(attrs + address))
                inspect_ethernet_counters(INDEX, expected_name=NAME)

    def test_ethernet_counters_reject_inconsistent_interfaces_and_statistics(self) -> None:
        address = attribute(1, bytes.fromhex("001122334455"))
        base = NAME_ATTRIBUTE + address
        stats = attribute(23, bytes(25 * 8))
        attrs = base + stats
        tun = attribute(18, TUN_KIND + attribute(2, attribute(3, b"\x01") + PERSISTENT))
        cases = {
            "wrong index": packet(attrs, index=INDEX + 1),
            "wrong name": packet(attribute(3, b"other\0") + address + stats),
            "non-Ethernet": packet(attrs, hardware_type=772),
            "loopback flag": packet(attrs, link_flags=9),
            "TUN mode": packet(attrs + tun),
            "missing statistics": packet(base),
            "short statistics": packet(base + attribute(23, bytes(24 * 8))),
            "repeated statistics": packet(attrs + stats),
            "invalid flags": packet(base + attribute(23 | 0x8000, bytes(25 * 8))),
        }
        for label, reply in cases.items():
            with self.subTest(label=label), self.assertRaises(RouteNetlinkError):
                self.reply(reply)
                inspect_ethernet_counters(INDEX, expected_name=NAME)

    def test_reads_explicit_tx_queue_count_without_inferring_a_missing_value(self) -> None:
        self.reply(packet(NAME_ATTRIBUTE))
        self.assertIsNone(self.inspect().num_tx_queues)
        for count in (1, 128):
            self.reply(packet(NAME_ATTRIBUTE + attribute(31, pack("=I", count))))
            self.assertEqual(self.inspect().num_tx_queues, count)
        for attrs in (
            attribute(31, pack("=I", 0)), attribute(31, b"\x01"), attribute(31, pack("=Q", 1)),
            attribute(31 | 0x8000, pack("=I", 1)), attribute(31, pack("=I", 1)) * 2,
        ):
            with self.subTest(attrs=attrs), self.assertRaises(RouteNetlinkError):
                self.reply(packet(NAME_ATTRIBUTE + attrs))
                self.inspect()

    def test_distinguishes_missing_and_explicit_tun_packet_info(self) -> None:
        fields = TAP_MODE + PERSISTENT
        for value, expected in ((b"", None), (attribute(4, b"\0"), False), (attribute(4, b"\1"), True)):
            self.reply(packet(NAME_ATTRIBUTE + attribute(18, TUN_KIND + attribute(2, fields + value))))
            self.assertIs(self.inspect().tun_packet_info, expected)
        for value in (attribute(4, b"\2"), attribute(4, b"\0\0"), attribute(4, b"\0") * 2):
            with self.subTest(value=value), self.assertRaisesRegex(RouteNetlinkError, "packet information|Duplicate"):
                self.reply(packet(NAME_ATTRIBUTE + attribute(18, TUN_KIND + attribute(2, fields + value))))
                self.inspect()

    def test_absent_values_and_explicit_nonpersistent_tun_are_distinct(self) -> None:
        self.reply(packet(NAME_ATTRIBUTE, link_flags=0x40))  # IFF_RUNNING without IFF_UP
        self.assertEqual(self.inspect(), LinkIdentity(INDEX, NAME, False, None, None, None, None))
        bridge_info = attribute(18, attribute(1, b"bridge\0") + attribute(2, attribute(17, b"\0")))
        self.reply(packet(NAME_ATTRIBUTE + bridge_info))
        self.assertEqual(self.inspect(), LinkIdentity(INDEX, NAME, True, None, "bridge", None, None))
        tun_info = attribute(18, TUN_KIND + attribute(2, attribute(3, b"\x01") + attribute(6, b"\0")))
        self.reply(packet(NAME_ATTRIBUTE + tun_info))
        self.assertEqual(self.inspect(), LinkIdentity(INDEX, NAME, True, None, "tun", "tun", False))

    def test_reads_explicit_xdp_state_and_all_kernel_modes(self) -> None:
        for flags in (0, 0x8000):
            self.reply(packet(NAME_ATTRIBUTE + attribute(43 | flags, attribute(2, b"\0"))))
            self.assertIs(self.inspect().xdp_attached, False)
        for mode, key in ((1, 5), (2, 6), (3, 7)):
            programs = attribute(key, pack("=I", 17)) + attribute(4, pack("=I", 17))
            self.reply(packet(NAME_ATTRIBUTE + attribute(43, programs + attribute(2, bytes([mode])))))
            with self.subTest(mode=mode):
                self.assertIs(self.inspect().xdp_attached, True)
        multiple = attribute(5, pack("=I", 17)) + attribute(6, pack("=I", 18)) + attribute(2, b"\4")
        self.reply(packet(NAME_ATTRIBUTE + attribute(43, multiple)))
        self.assertIs(self.inspect().xdp_attached, True)

    def test_rejects_malformed_or_ambiguous_xdp_observations(self) -> None:
        no_attachment = attribute(2, b"\0")
        driver = attribute(2, b"\1")
        multiple = attribute(2, b"\4")
        driver_id = attribute(5, pack("=I", 13))
        software_id = attribute(6, pack("=I", 14))
        aggregate = attribute(4, pack("=I", 13))
        cases = {
            "empty nest": b"",
            "missing mode": driver_id,
            "invalid mode": attribute(2, b"\5"),
            "wide mode": attribute(2, b"\0\0"),
            "mode flags": attribute(2 | 0x8000, b"\0"),
            "duplicate mode": no_attachment + no_attachment,
            "zero mode with aggregate": no_attachment + aggregate,
            "zero mode with per-mode ID": no_attachment + driver_id,
            "zero ID": driver + attribute(5, pack("=I", 0)) + aggregate,
            "short ID": driver + attribute(5, b"\1") + aggregate,
            "ID flags": driver + attribute(5 | 0x4000, pack("=I", 13)) + aggregate,
            "duplicate ID": driver + driver_id + driver_id + aggregate,
            "missing program IDs": driver,
            "wrong mode program": driver + software_id + aggregate,
            "wrong aggregate": driver + driver_id + attribute(4, pack("=I", 99)),
            "multiple mode with one ID": multiple + driver_id,
            "multiple mode with aggregate": multiple + driver_id + software_id + aggregate,
            "unknown child": no_attachment + attribute(99, b"\0"),
            "request-only FD": no_attachment + attribute(1, pack("=i", -1)),
            "truncated child": no_attachment + b"\1",
        }
        for case, data in cases.items():
            self.reply(packet(NAME_ATTRIBUTE + attribute(43, data)))
            with self.subTest(case=case), self.assertRaises(RouteNetlinkError):
                self.inspect()
        for outer in (attribute(43 | 0x4000, no_attachment), attribute(43, no_attachment) * 2):
            self.reply(packet(NAME_ATTRIBUTE + outer))
            with self.assertRaises(RouteNetlinkError):
                self.inspect()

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
            for query in (inspect_link, inspect_link_counters, inspect_ethernet_counters):
                with self.subTest(index=index, name=name, query=query.__name__), self.assertRaises(RouteNetlinkError):
                    query(index, expected_name=name)
        self.socket_factory.assert_not_called()

    def test_direct_and_filtered_queries_refuse_an_expired_stage_before_open(self) -> None:
        with patch("chameleon.route_netlink.monotonic", return_value=7.0):
            for query in (inspect_link, inspect_ethernet_counters):
                with self.subTest(query=query), self.assertRaisesRegex(RouteNetlinkError, "timed out"):
                    query(INDEX, expected_name=NAME, paired=True, deadline=7.0)
            with self.assertRaisesRegex(RouteNetlinkError, "timed out"):
                _bridge_member_payloads(BRIDGE_INDEX, deadline=7.0)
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

    def test_raw_direct_link_query_returns_only_the_matching_payload(self) -> None:
        datagram = packet(NAME_ATTRIBUTE + attribute(10, pack("=I", BRIDGE_INDEX)))
        self.reply(datagram)
        payload = _read_link(INDEX)
        self.assertEqual(payload, datagram[HEADER.size:])
        self.assertEqual(_link_identity(payload, INDEX, NAME).master_ifindex, BRIDGE_INDEX)
        with self.assertRaises(RouteNetlinkError):
            _link_identity(payload, INDEX, "another")

    def test_bridge_dump_keeps_only_complete_strict_filtered_members(self) -> None:
        first = member()
        second = member(6, "chans0")
        self.replies(second, first + done())
        self.assertEqual(
            dump_bridge_members(BRIDGE_INDEX),
            (LinkIdentity(INDEX, NAME, True, BRIDGE_INDEX, "tun", "tap", True),
             LinkIdentity(6, "chans0", True, BRIDGE_INDEX, "tun", "tap", True)),
        )
        expected = HEADER.pack(40, 18, 0x301, 1, PORT) + IFINFO.pack(0, 0, 0, 0, 0, 0)
        expected += attribute(10, pack("=I", BRIDGE_INDEX))
        self.client.sendto.assert_called_once_with(expected, (0, 0))
        self.client.setsockopt.assert_called_once_with(270, 12, 1)
        self.assertEqual(self.client.recvmsg.call_count, 2)
        self.replies(first, second, done())
        self.assertEqual(_bridge_member_payloads(BRIDGE_INDEX), (first[HEADER.size:], second[HEADER.size:]))

    def test_filtered_empty_dump_requires_successful_done_but_no_filter_flag_on_done(self) -> None:
        self.reply(done())
        self.assertEqual(dump_bridge_members(BRIDGE_INDEX), ())
        self.client.recvmsg.assert_called_once_with(MAX_REPLY)

    def test_bridge_dump_refuses_wrong_master_missing_filter_and_duplicate_identities(self) -> None:
        cases = {
            "unfiltered": member(flags=MULTI),
            "wrong master": member(master=BRIDGE_INDEX + 1),
            "missing master": packet(NAME_ATTRIBUTE, flags=MULTI | FILTERED),
            "repeated index": member() + member(INDEX, "different"),
            "repeated name": member() + member(INDEX + 1, NAME),
        }
        for label, rows in cases.items():
            with self.subTest(label=label), self.assertRaises(RouteNetlinkError):
                self.reply(rows + done())
                dump_bridge_members(BRIDGE_INDEX)

    def test_loopback_only_requires_complete_namespace_dump_even_when_link_admin_down(self) -> None:
        zeros = attribute(43, attribute(2, b"\0"))
        for flags in (8, 9):
            with self.subTest(link_flags=flags):
                self.replies(loopback(zeros, link_flags=flags), done())
                self.assertIsNone(require_loopback_only())
        expected = HEADER.pack(32, 18, 0x301, 1, PORT) + bytes(IFINFO.size)
        self.assertEqual(self.client.sendto.call_count, 2)
        self.client.sendto.assert_called_with(expected, (0, 0))
        self.client.setsockopt.assert_called_with(270, 12, 1)

    def test_loopback_only_refuses_expired_or_invalid_deadlines_before_open(self) -> None:
        with patch("chameleon.route_netlink.monotonic", return_value=10.0):
            for invalid in (9.0, 10.0, True, "11.0", float("nan"), float("inf"), float("-inf")):
                with self.subTest(deadline=invalid), self.assertRaises(RouteNetlinkError):
                    require_loopback_only(deadline=invalid)
        self.socket_factory.assert_not_called()

    def test_loopback_only_uses_one_shorter_caller_deadline_for_send_and_receive(self) -> None:
        zeros = attribute(43, attribute(2, b"\0"))
        self.reply(loopback(zeros) + done())
        with patch("chameleon.route_netlink.monotonic", side_effect=[10.0, 10.125, 10.25, 10.375, 10.4375]):
            self.assertIsNone(require_loopback_only(deadline=10.5))
        self.assertEqual(self.client.settimeout.call_args_list, [call(0.375), call(0.25)])

    def test_loopback_only_refuses_completion_at_the_effective_deadline(self) -> None:
        zeros = attribute(43, attribute(2, b"\0"))
        for deadline, completion, timeout in ((10.5, 10.5, 0.25), (100.0, 11.0, 0.75)):
            with self.subTest(deadline=deadline):
                self.client.reset_mock()
                self.reply(loopback(zeros) + done())
                with patch("chameleon.route_netlink.monotonic", side_effect=[10.0, 10.125, 10.25, 10.375, completion]):
                    with self.assertRaisesRegex(RouteNetlinkError, "timed out"):
                        require_loopback_only(deadline=deadline)
                self.client.settimeout.assert_called_with(timeout)
                self.client.__exit__.assert_called_once()

    def test_loopback_only_rejects_extra_links_or_untrusted_identity(self) -> None:
        zeros = attribute(43, attribute(2, b"\0"))
        attached = attribute(43, attribute(2, b"\1") + attribute(5, pack("=I", 13)) + attribute(4, pack("=I", 13)))
        correct = loopback(zeros)
        cases = {
            "empty inventory": b"",
            "extra physical link": correct + packet(attribute(3, b"eth0\0"), flags=MULTI),
            "extra TAP": correct + member(flags=MULTI),
            "duplicate loopback": correct + correct,
            "wrong hardware type": loopback(zeros, hardware_type=1),
            "missing kernel loopback flag": loopback(zeros, link_flags=1),
            "renamed loopback": packet(attribute(3, b"loop0\0") + zeros, hardware_type=772, link_flags=8, flags=MULTI),
            "unexpected master": loopback(zeros + attribute(10, pack("=I", BRIDGE_INDEX))),
            "synthetic loopback": loopback(zeros + attribute(18, attribute(1, b"dummy\0"))),
            "unknown XDP state": loopback(),
            "attached XDP": loopback(attached),
        }
        for label, raw in cases.items():
            with self.subTest(label=label), self.assertRaises(RouteNetlinkError) as caught:
                self.reply(raw + done())
                require_loopback_only()
            self.assertEqual(isinstance(caught.exception, LoopbackInventoryMismatch), label != "unknown XDP state")

    def test_loopback_only_rejects_filtered_rows_and_incomplete_dump(self) -> None:
        zeros = attribute(43, attribute(2, b"\0"))
        correct = loopback(zeros)
        for reply in (loopback(zeros, flags=MULTI | FILTERED) + done(), correct + done(flags=MULTI | FILTERED),
                      correct + done(flags=MULTI | 0x10), correct + done(status=-ENOBUFS)):
            with self.subTest(reply=reply), self.assertRaises(RouteNetlinkError):
                self.reply(reply)
                require_loopback_only()

    def test_paired_inventory_matches_exact_links_in_one_complete_unfiltered_dump(self) -> None:
        expected, (loop, bridge, analysis, simulator) = paired_namespace_rows()
        self.replies(simulator + loop, analysis + bridge + done())

        require_paired_link_inventory(expected)

        request = HEADER.pack(32, 18, 0x301, 1, PORT) + bytes(IFINFO.size)
        self.client.sendto.assert_called_once_with(request, (0, 0))
        self.client.recvmsg.assert_has_calls([call(MAX_REPLY), call(MAX_REPLY)])

    def test_paired_inventory_requires_a_complete_idle_measurement_roster_before_io(self) -> None:
        expected, _ = paired_namespace_rows()
        for samples in ({}, {"lo": ()}, [], False):
            with self.subTest(samples=samples), self.assertRaisesRegex(RouteNetlinkError, "Idle measurements"):
                require_paired_link_inventory(expected, idle_samples=samples)
        self.socket_factory.assert_not_called()

    def test_paired_inventory_rechecks_tap_settings_outside_the_identity_projection(self) -> None:
        expected, rows = paired_namespace_rows()
        for position in (2, 3):
            for key, before, after in ((1, bytes(4), pack("=I", 1000)), (5, b"\1", b"\0"), (7, b"\0", b"\1")):
                changed = list(rows)
                self.assertEqual(changed[position].count(attribute(key, before)), 1)
                changed[position] = changed[position].replace(attribute(key, before), attribute(key, after))
                # A generic link read alone does not capture the altered setting.
                self.assertEqual(_link_identity(changed[position][HEADER.size:]), expected[position - 1])
                with self.subTest(position=position, key=key), self.assertRaises(RouteNetlinkError):
                    self.reply(b"".join(changed) + done())
                    require_paired_link_inventory(expected)

    def test_paired_inventory_rejects_extra_down_links_duplicates_and_identity_changes(self) -> None:
        expected, rows = paired_namespace_rows()
        loop, bridge, analysis, simulator = rows
        extra_down = packet(attribute(3, b"eth0\0"), index=17, link_flags=0, flags=MULTI)
        for description, observed in (
            ("extra down link", (*rows, extra_down)),
            ("omitted TAP", rows[:-1]),
            ("duplicate index", (loopback(XDP_DISABLED, index=INDEX), bridge, analysis, simulator)),
            ("duplicate name", (loop, bridge, analysis, member(6, NAME, flags=MULTI, paired=True))),
            ("wrong TAP master", (loop, bridge, member(master=BRIDGE_INDEX + 1, flags=MULTI, paired=True), simulator)),
            ("unproved loopback XDP", (loopback(), bridge, analysis, simulator)),
            ("foreign link instead of loopback", (extra_down, bridge, analysis, simulator)),
        ):
            with self.subTest(description=description), self.assertRaises(RouteNetlinkError):
                self.reply(b"".join(observed) + done())
                require_paired_link_inventory(expected)

    def test_paired_inventory_refuses_filtered_data_or_unsuccessful_completion(self) -> None:
        expected, rows = paired_namespace_rows()
        for reply in (
            b"".join((*rows[:-1], member(6, "chans0", paired=True), done())),
            b"".join(rows) + done(flags=MULTI | FILTERED),
            b"".join(rows) + done(flags=MULTI | 0x10),
            b"".join(rows) + done(status=-ENOBUFS),
        ):
            with self.subTest(reply=reply), self.assertRaises(RouteNetlinkError):
                self.reply(reply)
                require_paired_link_inventory(expected)

    def test_shared_dump_uses_supported_read_types_and_returns_payload_without_padding(self) -> None:
        for request_type, reply_type, minimum_size in ((22, 20, 8), (26, 24, 12), (30, 28, 12), (106, 104, 8)):
            with self.subTest(request_type=request_type):
                payload = bytes(minimum_size) + b"data1"
                self.reply(message(payload, message_type=reply_type, flags=MULTI) + done())
                self.assertEqual(_dump(request_type, bytes(minimum_size), reply_type), (payload,))
                self.client.sendto.assert_called_with(
                    HEADER.pack(HEADER.size + minimum_size, request_type, 0x301, 1, PORT) + bytes(minimum_size),
                    (0, 0),
                )

    def test_dump_rejects_unrecognized_operations_and_incomplete_request_headers(self) -> None:
        for request, payload, reply in ((16, bytes(16), 16), (18, bytes(16), 18), (22, bytes(4), 20),
                                        (26, bytes(13), 24), (30, bytes(260), 28), (106, bytearray(8), 104)):
            with self.subTest(request=request, reply=reply), self.assertRaises(RouteNetlinkError):
                _dump(request, payload, reply)
        with self.assertRaises(RouteNetlinkError):
            dump_bridge_members(-1)
        self.socket_factory.assert_not_called()

    def test_vlan_dump_requires_one_positive_ifindex_in_the_request(self) -> None:
        vlan_header = Struct("=BBHI")
        payload = vlan_header.pack(7, 0, 0, BRIDGE_INDEX)
        self.reply(message(payload, message_type=112, flags=MULTI) + done())
        self.assertEqual(_dump(114, payload, 112), (payload,))
        self.client.sendto.assert_called_once_with(HEADER.pack(24, 114, 0x301, 1, PORT) + payload, (0, 0))
        self.client.sendto.reset_mock()
        for rejected in (vlan_header.pack(0, 0, 0, BRIDGE_INDEX), vlan_header.pack(7, 0, 0, 0),
                         vlan_header.pack(7, 1, 0, BRIDGE_INDEX), payload + attribute(1, bytes(4))):
            with self.subTest(rejected=rejected), self.assertRaises(RouteNetlinkError):
                _dump(114, rejected, 112)
        self.client.sendto.assert_not_called()

    def test_qdisc_dump_requires_the_exact_unfiltered_include_invisible_request(self) -> None:
        header = Struct("=BBHiIII")
        payload = header.pack(0, 0, 0, 0, 0, 0, 0) + attribute(10, b"")
        row = header.pack(0, 0, 0, INDEX, 0, 0xFFFFFFFF, 2)
        for rejected in (
            bytes(header.size), header.pack(0, 0, 0, INDEX, 0, 0, 0) + attribute(10, b""),
            bytes(header.size) + attribute(10, b"\0"), payload + attribute(10, b""),
        ):
            with self.subTest(rejected=rejected), self.assertRaises(RouteNetlinkError):
                _dump(38, rejected, 36)
        with self.assertRaises(RouteNetlinkError):
            _dump(38, payload, 36, require_filtered=True)
        self.socket_factory.assert_not_called()
        self.reply(message(row, message_type=36, flags=MULTI) + done())
        self.assertEqual(_dump(38, payload, 36), (row,))
        self.client.sendto.assert_called_once_with(HEADER.pack(40, 38, 0x301, 1, PORT) + payload, (0, 0))
        for response in (
            message(row, message_type=36, flags=MULTI | FILTERED) + done(),
            message(row, message_type=36, flags=MULTI) + done(flags=MULTI | FILTERED),
        ):
            with self.subTest(response=response), self.assertRaises(RouteNetlinkError):
                self.reply(response)
                _dump(38, payload, 36)

    def test_dump_refuses_interruption_error_spoofed_headers_or_malformed_completion(self) -> None:
        good = member()
        cases = {
            "interrupt row": member(flags=MULTI | FILTERED | 0x10) + done(),
            "interrupt done": good + done(flags=MULTI | 0x10),
            "unavailable status": good + done(status=-ENOBUFS),
            "unexpected status shape": good + message(b"", message_type=3, flags=MULTI),
            "missing multi on done": good + done(flags=0),
            "mismatched port": good + done(port=PORT + 1),
            "mismatched sequence": good + done(sequence=9),
            "second done": good + done() + done(),
            "row after done": done() + good,
            "trailing bytes": good + done() + b"\0\0",
            "missing message padding": message(b"x", message_type=16, flags=MULTI)[:-1],
            "kernel overrun": good + message(b"", message_type=4, flags=MULTI),
            "kernel error": good + message(pack("=i", -ENOBUFS) + bytes(16), message_type=2),
        }
        for label, response in cases.items():
            with self.subTest(label=label), self.assertRaises(RouteNetlinkError):
                self.reply(response)
                dump_bridge_members(BRIDGE_INDEX)

    def test_dump_rejects_untrusted_sender_and_receive_failures_after_partial_data(self) -> None:
        for ending in ((done(), (), 0, (501, 0)), (done(), (), MSG_TRUNC, (0, 0)),
                       OSError(ENOBUFS, "kernel receive overrun"), TimeoutError()):
            with self.subTest(ending=ending), self.assertRaises(RouteNetlinkError):
                self.client.recvmsg.side_effect = [(member(), (), 0, (0, 0)), ending]
                dump_bridge_members(BRIDGE_INDEX)
        self.client.sendto.reset_mock()
        self.client.setsockopt.side_effect = OSError("strict mode unavailable")
        with self.assertRaises(RouteNetlinkError):
            dump_bridge_members(BRIDGE_INDEX)
        self.client.sendto.assert_not_called()

    def test_dump_bounds_wire_bytes_records_and_datagrams(self) -> None:
        cases = {
            "_MAX_DUMP_BYTES": member() + done(),
            "_MAX_DUMP_RECORDS": member() + member(6, "chans0") + done(),
            "_MAX_DUMP_DATAGRAMS": member(),
        }
        for bound, response in cases.items():
            with self.subTest(bound=bound), patch(f"chameleon.route_netlink.{bound}", 1):
                self.reply(response)
                with self.assertRaisesRegex(RouteNetlinkError, "limit"):
                    dump_bridge_members(BRIDGE_INDEX)


class NativeLinuxLinkTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "requires native Linux NETLINK_ROUTE")
    def test_ethernet_counter_reader_rejects_loopback(self) -> None:
        with self.assertRaisesRegex(RouteNetlinkError, "non-loopback Ethernet"):
            inspect_ethernet_counters(socket.if_nametoindex("lo"), expected_name="lo")

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux NETLINK_ROUTE")
    def test_direct_paired_queries_refuse_the_real_loopback_link(self) -> None:
        index = socket.if_nametoindex("lo")
        self.assertEqual(inspect_link(index, expected_name="lo").name, "lo")
        for query in (inspect_link, inspect_ethernet_counters):
            with self.subTest(query=query), self.assertRaisesRegex(RouteNetlinkError, "Ethernet"):
                query(index, expected_name="lo", paired=True)

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux NETLINK_ROUTE and sysfs")
    def test_loopback_counters_fall_between_independent_sysfs_reads(self) -> None:
        link = Path("/sys/class/net/lo")
        index = socket.if_nametoindex("lo")

        def snapshot() -> dict[str, int]:
            self.assertEqual(int((link / "ifindex").read_bytes()), index)
            names = (
                "rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
                "rx_errors", "tx_errors", "rx_dropped", "tx_dropped",
            )
            return {name: int((link / "statistics" / name).read_bytes()) for name in names}

        before = snapshot()
        identity, counters = inspect_link_counters(index, expected_name="lo")
        after = snapshot()
        self.assertEqual((identity.ifindex, identity.name), (index, "lo"))
        for name, lower in before.items():
            with self.subTest(counter=name):
                self.assertLessEqual(lower, getattr(counters, name))
                self.assertLessEqual(getattr(counters, name), after[name])

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux NETLINK_ROUTE")
    def test_namespace_dump_supplies_loopback_counters_between_direct_samples(self) -> None:
        with pin_network_namespace() as pinned:
            index = socket.if_nametoindex("lo")
            _, first = inspect_link_counters(index, expected_name="lo")
            rows = _dump(18, bytes(IFINFO.size), 16)
            row, = (payload for payload in rows if IFINFO.unpack_from(payload)[3] == index)
            self.assertEqual(_link_identity(row).name, "lo")
            attrs = _attributes(memoryview(row)[IFINFO.size:], scalars=(1, 23))
            self.assertEqual(len(attrs[1]), 6)
            observed = _link_counters(attrs[23])
            _, last = inspect_link_counters(index, expected_name="lo")
            pinned.recheck()
        for name in LinkCounters.__slots__:
            with self.subTest(counter=name):
                self.assertLessEqual(getattr(first, name), getattr(observed, name))
                self.assertLessEqual(getattr(observed, name), getattr(last, name))

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux NETLINK_ROUTE")
    def test_reads_only_current_namespace_loopback_by_ifindex(self) -> None:
        index = socket.if_nametoindex("lo")
        result = inspect_link(index, expected_name="lo")
        self.assertEqual((result.ifindex, result.name), (index, "lo"))
        self.assertIs(type(result.admin_up), bool)
        self.assertIsNone(result.master_ifindex)
        self.assertIsNone(result.tun_mode)
        self.assertIsNone(result.persistent)
        self.assertIs(type(result.xdp_attached), bool)

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux NETLINK_ROUTE")
    def test_reads_empty_master_filtered_dump_for_current_namespace_loopback(self) -> None:
        index = socket.if_nametoindex("lo")
        self.assertEqual(dump_bridge_members(index), ())

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux NETLINK_ROUTE")
    def test_complete_kernel_inventory_refuses_pair_claiming_loopback_as_its_bridge(self) -> None:
        with pin_network_namespace():
            loopback = socket.if_nametoindex("lo")
            expected, _ = paired_namespace_rows()
            bridge, analysis, simulator = expected
            first, second = [link.ifindex for link in expected if link.ifindex != loopback][:2]
            # Keep the proposed roster internally consistent. The kernel's
            # loopback alone makes this bridge enrollment impossible.
            links = (
                replace(bridge, ifindex=loopback),
                replace(analysis, ifindex=first, master_ifindex=loopback),
                replace(simulator, ifindex=second, master_ifindex=loopback),
            )
            with self.assertRaises(RouteNetlinkError) as rejected:
                require_paired_link_inventory(links)
            self.assertIn(str(rejected.exception), (
                "The paired namespace must contain exactly loopback, the enrolled bridge, and both TAPs.",
                "The paired namespace inventory differs from the observed bridge and TAPs.",
            ))
