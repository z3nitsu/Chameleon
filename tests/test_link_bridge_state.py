# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
import struct
import unittest
from unittest.mock import patch

from chameleon.link_bridge_state import read_bridge_link_state
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.route_netlink import RouteNetlinkError
from test_link_network_state import attr, integer
from test_simulator_link import POLICY


TOPOLOGY = LinkTopologyPolicy(
    link=POLICY,
    namespace=NetworkNamespaceIdentity(boot_id="9edd9a2b-75d2-4d5b-94d7-e4ebfb1e5718", device=4, inode=10),
    analysis_ifindex=21, simulator_ifindex=22,
)
BRIDGE_INDEX = POLICY.bridge.ifindex
XDP_DETACHED = attr(43, attr(2, b"\0"))
XDP_ATTACHED = attr(43, attr(2, b"\1") + integer(4, 13) + integer(5, 13))
# IFLA_TUN_TYPE, OWNER, PI, VNET_HDR, PERSIST and MULTI_QUEUE.
TAP_FIELDS = attr(3, b"\2") + integer(1, 0) + attr(4, b"\0") + attr(5, b"\1") + attr(6, b"\1") + attr(7, b"\0")
ONE_TX_QUEUE = integer(31, 1)


def info_link(index: int, name: str, *info: bytes, master: bytes = b"", xdp: bytes = XDP_DETACHED) -> bytes:
    return struct.pack("=BBHiII", 0, 0, 1, index, 1, 0) + attr(3, name.encode("ascii") + b"\0") + master + attr(
        18 | 0x8000, b"".join(info),
    ) + xdp


def bridge(*extra: bytes, xdp: bytes = XDP_DETACHED) -> bytes:
    fields = (integer(5, 0), attr(7, b"\0"), attr(9, b"\0\0"), attr(25, b"\0"), attr(39, b"\0\0"), *extra)
    return info_link(BRIDGE_INDEX, POLICY.bridge.name, attr(1, b"bridge\0"), attr(2, b"".join(fields)), xdp=xdp)


def tap(
    index: int, name: str, *extra: bytes, tun: bytes = TAP_FIELDS, queues: bytes = ONE_TX_QUEUE,
    proxy_flag: int | None = None, xdp: bytes = XDP_DETACHED,
) -> bytes:
    fields = b"".join(attr(kind, bytes([kind == proxy_flag])) for kind in (4, 10, 12, 29, 32, 33, 43))
    return info_link(index, name, attr(1, b"tun\0"), attr(2, tun), attr(4, b"bridge\0"),
                     attr(5, fields + attr(31, b"\0\0") + b"".join(extra)),
                     master=integer(10, BRIDGE_INDEX), xdp=xdp) + queues


ANALYSIS = tap(21, POLICY.analysis.tap_name)
SIMULATOR = tap(22, POLICY.simulator.tap_name)


class BridgeLinkStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.read = self.enterContext(patch("chameleon.link_bridge_state._read_link", return_value=bridge()))
        self.members = self.enterContext(patch("chameleon.link_bridge_state._bridge_member_payloads",
                                               return_value=(SIMULATOR, ANALYSIS)))
        self.vlans = self.enterContext(patch(
            "chameleon.link_bridge_state._dump", side_effect=lambda _, body, __, *, deadline: (body,),
        ))

    def test_requires_explicit_empty_vlan_rows_for_the_bridge_and_ports(self) -> None:
        result = read_bridge_link_state(TOPOLOGY, deadline=37.25)
        self.read.assert_called_once_with(BRIDGE_INDEX, deadline=37.25)
        self.members.assert_called_once_with(BRIDGE_INDEX, deadline=37.25)
        self.assertEqual([c.kwargs["deadline"] for c in self.vlans.call_args_list], [37.25] * 3)
        self.assertEqual(result.bridge.ifindex, BRIDGE_INDEX)
        self.assertFalse(result.stp_enabled)
        self.assertEqual((result.vlan_filtering, result.vlan_default_pvid, result.group_forward_mask), (False, 0, 0))
        self.assertEqual(result.analysis.link.name, POLICY.analysis.tap_name)
        self.assertEqual(result.simulator.link.name, POLICY.simulator.tap_name)
        for port in (result.analysis, result.simulator):
            self.assertEqual(port.link.num_tx_queues, 1)
            self.assertIs(port.link.tun_packet_info, False)
        for link in (result.bridge, result.analysis.link, result.simulator.link):
            self.assertIs(link.xdp_attached, False)
        self.assertEqual(result.analysis.backup_ifindex, None)
        self.assertFalse(result.analysis.hairpin or result.analysis.isolated or result.analysis.vlan_tunnel)
        self.assertEqual([call.args for call in self.vlans.call_args_list], [
            (114, struct.pack("=BBHI", 7, 0, 0, index), 112) for index in (BRIDGE_INDEX, 21, 22)
        ])

    def test_unavailable_or_nonempty_vlan_database_is_refused(self) -> None:
        for rows in ((), (b"bad",), (struct.pack("=BBHI", 7, 0, 0, BRIDGE_INDEX + 1),),
                     (struct.pack("=BBHI", 7, 0, 0, BRIDGE_INDEX) + attr(1, b"\1\0"),)):
            self.vlans.side_effect = None
            self.vlans.return_value = rows
            with self.subTest(rows=rows), self.assertRaisesRegex(RouteNetlinkError, "empty VLAN database"):
                read_bridge_link_state(TOPOLOGY)

    def test_refuses_unenrolled_tap_members(self) -> None:
        for rows in ((ANALYSIS,), (ANALYSIS, ANALYSIS, SIMULATOR), (ANALYSIS, tap(22, "foreign"))):
            self.members.return_value = rows
            with self.subTest(rows=rows), self.assertRaises(RouteNetlinkError):
                read_bridge_link_state(TOPOLOGY)
        self.vlans.assert_not_called()

    def assert_tap_refused(self, *, tun: bytes = TAP_FIELDS, queues: bytes = ONE_TX_QUEUE) -> None:
        cases = (
            (tap(21, POLICY.analysis.tap_name, tun=tun, queues=queues), SIMULATOR),
            (ANALYSIS, tap(22, POLICY.simulator.tap_name, tun=tun, queues=queues)),
        )
        for role, rows in zip(("analysis", "simulator"), cases, strict=True):
            self.members.return_value = rows
            self.vlans.reset_mock()
            with self.subTest(role=role):
                with self.assertRaises(RouteNetlinkError):
                    read_bridge_link_state(TOPOLOGY)
                self.vlans.assert_not_called()

    def test_requires_explicit_root_owner_and_no_group_on_each_tap(self) -> None:
        owner = integer(1, 0)
        for field in (b"", integer(1, 1000), attr(1, b"\0"), owner * 2, integer(1 | 0x8000, 0),
                      owner + integer(2, 0), owner + integer(2, 1000)):
            with self.subTest(owner_and_group=field):
                self.assert_tap_refused(tun=TAP_FIELDS.replace(owner, field))

    def test_requires_complete_single_queue_tap_framing_on_each_port(self) -> None:
        for kind, expected, wrong in ((3, 2, 1), (4, 0, 1), (5, 1, 0), (6, 1, 0), (7, 0, 1)):
            field = attr(kind, bytes([expected]))
            for replacement in (b"", field * 2, attr(kind, bytes([wrong])), attr(kind, b"\xff"),
                                integer(kind, expected), attr(kind | 0x8000, bytes([expected]))):
                with self.subTest(kind=kind, replacement=replacement):
                    self.assert_tap_refused(tun=TAP_FIELDS.replace(field, replacement))
        for extra in (integer(8, 1), integer(9, 0), attr(10, b"\0")):
            with self.subTest(extra=extra):
                self.assert_tap_refused(tun=TAP_FIELDS + extra)

    def test_requires_one_explicit_tx_queue_on_each_tap(self) -> None:
        for queues in (b"", integer(31, 0), integer(31, 2), attr(31, b"\1"), ONE_TX_QUEUE * 2):
            with self.subTest(queues=queues):
                self.assert_tap_refused(queues=queues)

    def test_refuses_non_ethernet_and_loopback_headers_before_reading_vlans(self) -> None:
        for device in range(3):
            for offset, fmt, value in ((2, "=H", 772), (8, "=I", 9)):
                rows = [bridge(), ANALYSIS, SIMULATOR]
                altered = bytearray(rows[device])
                struct.pack_into(fmt, altered, offset, value)
                rows[device] = bytes(altered)
                self.read.return_value = rows[0]
                self.members.return_value = tuple(rows[1:])
                with self.subTest(device=device, offset=offset), self.assertRaisesRegex(RouteNetlinkError, "Ethernet"):
                    read_bridge_link_state(TOPOLOGY)
        self.vlans.assert_not_called()

    def test_refuses_missing_or_attached_xdp_on_each_enrolled_interface(self) -> None:
        for state in (b"", XDP_ATTACHED):
            cases = (
                (bridge(xdp=state), (ANALYSIS, SIMULATOR)),
                (bridge(), (tap(21, POLICY.analysis.tap_name, xdp=state), SIMULATOR)),
                (bridge(), (ANALYSIS, tap(22, POLICY.simulator.tap_name, xdp=state))),
            )
            for role, (raw_bridge, members) in zip(("bridge", "analysis", "simulator"), cases, strict=True):
                self.read.return_value = raw_bridge
                self.members.return_value = members
                with self.subTest(role=role, attached=bool(state)), self.assertRaisesRegex(RouteNetlinkError, "XDP"):
                    read_bridge_link_state(TOPOLOGY)
        self.vlans.assert_not_called()

    def test_refuses_backup_nexthop_proxying_and_multicast_querier(self) -> None:
        for option in (integer(44, 11), attr(44, b"\1")):
            self.members.return_value = ANALYSIS, tap(22, POLICY.simulator.tap_name, option)
            with self.subTest(option=option), self.assertRaises(RouteNetlinkError):
                read_bridge_link_state(TOPOLOGY)
        for flag in (10, 12, 32, 43):
            self.members.return_value = ANALYSIS, tap(22, POLICY.simulator.tap_name, proxy_flag=flag)
            with self.subTest(flag=flag), self.assertRaisesRegex(RouteNetlinkError, "proxying or neighbor suppression"):
                read_bridge_link_state(TOPOLOGY)
        self.members.return_value = ANALYSIS, SIMULATOR
        raw = bridge()
        self.read.return_value = raw.replace(attr(25, b"\0"), attr(25, b"\1"))
        with self.assertRaisesRegex(RouteNetlinkError, "multicast querier"):
            read_bridge_link_state(TOPOLOGY)

    def test_refuses_missing_bridge_attribute_or_wrong_link(self) -> None:
        self.read.return_value = info_link(BRIDGE_INDEX, POLICY.bridge.name, attr(1, b"bridge\0"), attr(2, integer(5, 0)))
        with self.assertRaisesRegex(RouteNetlinkError, "required bridge option"):
            read_bridge_link_state(TOPOLOGY)
        unenrolled = replace(TOPOLOGY, link=replace(POLICY, bridge=replace(POLICY.bridge, name="other-bridge")))
        self.read.return_value = bridge()
        with self.assertRaisesRegex(RouteNetlinkError, "different name"):
            read_bridge_link_state(unenrolled)


if __name__ == "__main__":
    unittest.main()
