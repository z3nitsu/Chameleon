# SPDX-License-Identifier: GPL-3.0-or-later

import os
import socket
import sys
import unittest
from struct import Struct, pack
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from chameleon.link_topology import LinkTopologyError
from chameleon.simulator_local_probe import _loopback_index
from chameleon.simulator_local_route import SimulatorLocalRouteError, require_simulator_local_route

from test_route_netlink import HEADER, MAX_REPLY, MSG_CTRUNC, MSG_TRUNC, PORT, attribute, message


RTMSG = Struct("=BBBBBBBBI")
ADDRESS = b"\xc0\x00\x02\x02"
LOOPBACK = 1
SOURCE_PORT = 42123
UID = 1001


def route_attributes(table: int = 255) -> dict[int, bytes]:
    return {
        15: pack("=I", table),
        1: ADDRESS,
        2: ADDRESS,
        4: pack("=I", LOOPBACK),
        25: pack("=I", UID),
        12: pack("=IIiIIIII", 2, 11, 0, 0, 3, 0, 0, 0),
    }


def route(attrs: dict[int, bytes] | None = None, *, table: int = 255, extra: bytes = b"", **overrides: int) -> bytes:
    fields = dict(family=2, dst_len=32, src_len=32, tos=0, table=table, proto=0, scope=0, kind=2, flags=0x80000200)
    fields.update(overrides)
    if attrs is None:
        attrs = route_attributes(table)
    return RTMSG.pack(*fields.values()) + b"".join(attribute(kind, data) for kind, data in attrs.items()) + extra


class SimulatorLocalRouteTests(unittest.TestCase):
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

    def receive(self, data: bytes, *, flags: int = 0, sender=(0, 0), ancillary=()) -> None:
        self.client.recvmsg.return_value = (data, ancillary, flags, sender)

    def verify(self, **overrides: int) -> None:
        arguments = dict(loopback=LOOPBACK, protocol=17, source_port=SOURCE_PORT, port=53, uid=UID)
        arguments.update(overrides)
        return require_simulator_local_route(**arguments)

    def test_checks_owned_dns_and_http_flows_without_forcing_an_output_device(self) -> None:
        for protocol, port, table in ((17, 53, 255), (6, 53, 254), (6, 8080, 255)):
            with self.subTest(protocol=protocol, port=port, table=table):
                self.client.reset_mock()
                self.receive(message(route(table=table), message_type=24))
                self.assertIsNone(self.verify(protocol=protocol, port=port))
                payload = (
                    RTMSG.pack(2, 32, 32, 0, 0, 0, 0, 0, 0x1000)
                    + attribute(1, ADDRESS) + attribute(2, ADDRESS) + attribute(25, pack("=I", UID))
                    + attribute(27, bytes((protocol,))) + attribute(28, pack("!H", SOURCE_PORT))
                    + attribute(29, pack("!H", port))
                )
                self.client.sendto.assert_called_once_with(
                    HEADER.pack(HEADER.size + len(payload), 26, 1, 1, PORT) + payload, (0, 0),
                )
                self.client.bind.assert_called_once_with((0, 0))
                self.client.recvmsg.assert_called_once_with(MAX_REPLY)
                self.client.__exit__.assert_called_once()

    def test_rejects_unenrolled_route_selectors_before_socket_creation(self) -> None:
        for overrides in (
            {"loopback": 0}, {"loopback": True}, {"loopback": 2**31}, {"protocol": 1}, {"protocol": 17.0},
            {"port": 8080}, {"port": 443}, {"source_port": 0}, {"source_port": 65536}, {"source_port": True},
            {"uid": -1}, {"uid": 2**32 - 1}, {"uid": False},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(SimulatorLocalRouteError):
                self.verify(**overrides)
        self.socket_factory.assert_not_called()

    def test_requires_a_resolved_local_host_route_in_an_expected_table(self) -> None:
        for overrides in (
            {"family": 10}, {"dst_len": 30}, {"src_len": 0}, {"tos": 4}, {"table": 0}, {"table": 100},
            {"proto": 2}, {"scope": 254}, {"kind": 1}, {"flags": 0x80000000}, {"flags": 0x80040200},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(SimulatorLocalRouteError):
                self.receive(message(route(**overrides), message_type=24))
                self.verify()

    def test_requires_exact_addresses_output_interface_table_uid_and_cache(self) -> None:
        for kind, value in (
            (1, b"\xc0\x00\x02\x01"), (2, b"\xc0\x00\x02\x01"), (4, pack("=I", 3)), (4, b"\x01"),
            (15, pack("=I", 254)), (25, pack("=I", 0)), (12, bytes(31)),
            (12, pack("=IIiIIIII", 0, 0, 1, 0, 0, 0, 0, 0)), (12, pack("=IIiIIIII", 0, 0, 0, 1, 0, 0, 0, 0)),
        ):
            with self.subTest(kind=kind, value=value), self.assertRaises(SimulatorLocalRouteError):
                self.receive(message(route(route_attributes() | {kind: value}), message_type=24))
                self.verify()
        for kind in route_attributes():
            with self.subTest(missing=kind), self.assertRaises(SimulatorLocalRouteError):
                attrs = route_attributes()
                del attrs[kind]
                self.receive(message(route(attrs), message_type=24))
                self.verify()

    def test_refuses_alternate_route_paths_and_unexpected_attributes(self) -> None:
        for kind in (3, 5, 7, 8, 9, 11, 16, 18, 21, 22, 30, 99):
            with self.subTest(kind=kind), self.assertRaises(SimulatorLocalRouteError):
                self.receive(message(route(extra=attribute(kind, bytes(4))), message_type=24))
                self.verify()
        for extra in (attribute(1, ADDRESS), attribute(4 | 0x8000, pack("=I", LOOPBACK)), pack("=HH", 3, 1)):
            with self.subTest(extra=extra), self.assertRaises(SimulatorLocalRouteError):
                self.receive(message(route(extra=extra), message_type=24))
                self.verify()

    def test_rejects_spoofed_senders_truncation_and_wrong_message_framing(self) -> None:
        valid = message(route(), message_type=24)
        cases = (
            (valid, {"flags": MSG_TRUNC}), (valid, {"flags": MSG_CTRUNC}), (valid, {"sender": (PORT, 0)}),
            (valid, {"sender": (0, 1)}), (valid, {"ancillary": [(1, 1, b"data")]}),
            (valid[:-1], {}), (valid + valid, {}), (message(b"", message_type=24), {}),
            (message(route(), message_type=24, sequence=2), {}), (message(route(), message_type=24, port=0), {}),
            (message(route(), message_type=24, flags=2), {}), (message(pack("=i", -113), message_type=2), {}),
        )
        for data, metadata in cases:
            with self.subTest(data=data[:20], metadata=metadata), self.assertRaises(SimulatorLocalRouteError):
                self.receive(data, **metadata)
                self.verify()

    def test_transport_timeouts_are_typed_route_failures(self) -> None:
        self.client.recvmsg.side_effect = TimeoutError
        with self.assertRaises(SimulatorLocalRouteError) as receipt:
            self.verify()
        self.assertIsInstance(receipt.exception, LinkTopologyError)


@unittest.skipUnless(sys.platform == "linux", "requires native Linux Netlink")
class NativeSimulatorLocalRouteTests(unittest.TestCase):
    def test_read_only_native_loopback_route_has_reviewed_transport_framing(self) -> None:
        # Substitute the live host's loopback address only inside this test.
        # The route request goes to Netlink and the IPv4 sockets never connect.
        with patch("chameleon.simulator_local_route._ADDRESS", socket.inet_aton("127.0.0.1")):
            for kind, protocol, port in ((socket.SOCK_DGRAM, socket.IPPROTO_UDP, 53),
                                         (socket.SOCK_STREAM, socket.IPPROTO_TCP, 8080)):
                with self.subTest(protocol=protocol), socket.socket(socket.AF_INET, kind) as client:
                    client.bind(("127.0.0.1", 0))
                    require_simulator_local_route(
                        loopback=_loopback_index(), protocol=protocol, source_port=client.getsockname()[1],
                        port=port, uid=os.fstat(client.fileno()).st_uid,
                    )
