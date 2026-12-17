# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import socket
import struct
import sys
import unittest
from unittest.mock import patch

from chameleon.link_network_state import LinkNetworkCounts, read_link_network_counts
from chameleon.route_netlink import RouteNetlinkError
import test_route_netlink as netlink


IPV4 = socket.AF_INET
IPV6 = socket.AF_INET6


def attr(kind: int, data: bytes) -> bytes:
    length = len(data) + 4
    return struct.pack("=HH", length, kind) + data + b"\x00" * (-length % 4)


def integer(kind: int, value: int) -> bytes:
    return attr(kind, struct.pack("=I", value))


def address(family: int, interface: int) -> bytes:
    width = 4 if family == IPV4 else 16
    return struct.pack("=BBBBI", family, width * 8, 0, 253, interface) + attr(1, bytes(width))


def route(family: int, *attributes: bytes) -> bytes:
    return struct.pack("=BBBBBBBBI", family, 0, 0, 0, 254, 0, 0, 1, 0) + b"".join(attributes)


def proxy(family: int, interface: int, flags: int = 8) -> bytes:
    width = 4 if family == IPV4 else 16
    return struct.pack("=BBHiHBB", family, 0, 0, interface, 0, flags, 1) + attr(1, bytes(width))


def nexthop(identifier: int, *attributes: bytes, family: int = IPV4) -> bytes:
    return struct.pack("=BBBBI", family, 0, 0, 0, 0) + integer(1, identifier) + b"".join(attributes)


class LinkNetworkStateTests(unittest.TestCase):
    def test_counts_all_families_and_only_selected_interfaces(self) -> None:
        next_leg = struct.pack("=HBBi", 8, 0, 0, 12)
        requests = {
            (22, IPV4): (address(IPV4, 12), address(IPV4, 13), address(IPV4, 99)),
            (22, IPV6): (address(IPV6, 12),),
            (30, IPV4): (proxy(IPV4, 12), proxy(IPV4, 0)),
            (30, IPV6): (proxy(IPV6, 14),),
            (26, IPV4): (route(IPV4, integer(4, 12), integer(3, 13)), route(IPV4, integer(4, 99))),
            (26, IPV6): (route(IPV6, integer(4, 14)),),
            (26, 128): (route(128, integer(3, 13), attr(9, next_leg)),),
            (26, 129): (route(129, integer(3, 14)),),
        }

        def rows(kind, payload, _, *, deadline):
            self.assertIsNone(deadline)
            return requests[kind, payload[0]]

        with patch("chameleon.link_network_state._dump", side_effect=rows) as dump:
            observed = read_link_network_counts((12, 13, 14))
        self.assertEqual(observed, {
            12: LinkNetworkCounts(1, 1, 2, 2), 13: LinkNetworkCounts(1, 0, 2, 1),
            14: LinkNetworkCounts(0, 0, 2, 2),
        })
        self.assertEqual(dump.call_count, 8)
        for call in dump.call_args_list:
            if call.args[0] == 30:
                self.assertEqual(call.args[1][10], 8)

    def test_all_dumps_share_the_deadline_including_lazy_nexthop_groups(self) -> None:
        group = struct.pack("=IBBHIBBH", 7, 0, 0, 0, 8, 0, 0, 0)
        rows = (nexthop(7, integer(5, 12)), nexthop(8, integer(5, 13)), nexthop(9, attr(2, group), family=0),
                nexthop(10, attr(4, b"")))

        def dump(kind, payload, _, *, deadline):
            self.assertEqual(deadline, 10.5)
            if kind == 106:
                return rows
            if kind == 26 and payload[0] == IPV4:
                return (route(IPV4, integer(30, 9), integer(4, 12)), route(IPV4, integer(30, 10)))
            return ()

        with patch("chameleon.link_network_state._dump", side_effect=dump) as provider:
            counts = read_link_network_counts((12, 13), deadline=10.5)
        self.assertEqual(counts, {12: LinkNetworkCounts(0, 0, 1, 0), 13: LinkNetworkCounts(0, 0, 1, 0)})
        self.assertCountEqual(
            [(call.args[0], call.args[1][0]) for call in provider.call_args_list],
            [(22, IPV4), (22, IPV6), (30, IPV4), (30, IPV6),
             (26, IPV4), (26, IPV6), (26, 128), (26, 129), (106, socket.AF_UNSPEC)],
        )

    def test_expired_deadline_prevents_opening_a_socket(self) -> None:
        transport = netlink.SyntheticLinkTests()
        self.addCleanup(transport.doCleanups)
        transport.setUp()
        with patch("chameleon.route_netlink.monotonic", return_value=10.0):
            with self.assertRaisesRegex(RouteNetlinkError, "timed out"):
                read_link_network_counts((12,), deadline=10.0)
        transport.socket_factory.assert_not_called()

    def test_rejects_missing_unsupported_and_nested_nexthop_objects(self) -> None:
        group = attr(2, struct.pack("=IBBH", 8, 0, 0, 0))
        reference = route(IPV4, integer(30, 7))
        for bad in ((), (nexthop(7),), (nexthop(7, integer(5, 12), attr(11, b"")),),
                    (nexthop(7, group), nexthop(8, group)), (nexthop(7, integer(5, 12)),) * 2):
            def dump(kind, payload, _, *, deadline):
                if kind == 106:
                    return bad
                return (reference,) if kind == 26 and payload[0] == IPV4 else ()

            with self.subTest(bad=bad), patch("chameleon.link_network_state._dump", side_effect=dump):
                with self.assertRaises(RouteNetlinkError):
                    read_link_network_counts((12,))

    def test_rejects_malformed_selected_and_unrelated_rows(self) -> None:
        cases = (
            (22, address(IPV6, 12)), (22, address(IPV4, 99)[:-1]), (30, proxy(IPV4, 99, flags=0)),
            (26, route(IPV4, integer(4, 12), integer(4, 13))), (26, route(IPV4, attr(9, b"bad"))),
            (26, route(IPV4, integer(4, 99), attr(22, b""))),
        )
        for request, packet in cases:
            with self.subTest(request=request, packet=packet), patch(
                "chameleon.link_network_state._dump", side_effect=lambda kind, payload, _, *, deadline:
                (packet,) if kind == request and payload[0] == IPV4 else (),
            ):
                with self.assertRaises(RouteNetlinkError):
                    read_link_network_counts((12,))

    def test_invalid_scope_and_failure_cannot_produce_zero_counts(self) -> None:
        with patch("chameleon.link_network_state._dump") as dump:
            for indices in ((), (True,), (12, 12), [12], (1, 2, 3, 4)):
                with self.subTest(indices=indices), self.assertRaises(RouteNetlinkError):
                    read_link_network_counts(indices)
            dump.assert_not_called()
        with patch("chameleon.link_network_state._dump", side_effect=RouteNetlinkError("incomplete dump")):
            with self.assertRaisesRegex(RouteNetlinkError, "incomplete dump"):
                read_link_network_counts((12,))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux routing netlink")
    def test_native_loopback_has_ipv4_address_and_route(self) -> None:
        loopback = socket.if_nametoindex("lo")
        values = read_link_network_counts((loopback,))[loopback]
        self.assertGreaterEqual(values.ipv4_addresses, 1)
        self.assertGreaterEqual(values.routes, 1)


if __name__ == "__main__":
    unittest.main()
