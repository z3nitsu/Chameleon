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


def info_link(index: int, name: str, *info: bytes, master: bytes = b"", xdp: bytes = XDP_DETACHED) -> bytes:
    return struct.pack("=BBHiII", 0, 0, 1, index, 1, 0) + attr(3, name.encode("ascii") + b"\0") + master + attr(
        18 | 0x8000, b"".join(info),
    ) + xdp


def bridge(*extra: bytes, xdp: bytes = XDP_DETACHED) -> bytes:
    fields = (integer(5, 0), attr(7, b"\0"), attr(9, b"\0\0"), attr(25, b"\0"), attr(39, b"\0\0"), *extra)
    return info_link(BRIDGE_INDEX, POLICY.bridge.name, attr(1, b"bridge\0"), attr(2, b"".join(fields)), xdp=xdp)


def tap(index: int, name: str, *extra: bytes, tun_mode: int = 2, xdp: bytes = XDP_DETACHED) -> bytes:
    fields = b"".join(attr(kind, b"\0") for kind in (4, 10, 12, 29, 32, 33, 43)) + attr(31, b"\0\0")
    return info_link(index, name, attr(1, b"tun\0"), attr(2, attr(3, bytes([tun_mode])) + attr(6, b"\1")),
                     attr(4, b"bridge\0"), attr(5, fields + b"".join(extra)), master=integer(10, BRIDGE_INDEX), xdp=xdp)


ANALYSIS = tap(21, POLICY.analysis.tap_name)
SIMULATOR = tap(22, POLICY.simulator.tap_name)


class BridgeLinkStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.read = self.enterContext(patch("chameleon.link_bridge_state._read_link", return_value=bridge()))
        self.members = self.enterContext(patch("chameleon.link_bridge_state._bridge_member_payloads",
                                               return_value=(SIMULATOR, ANALYSIS)))
        self.vlans = self.enterContext(patch("chameleon.link_bridge_state._dump", side_effect=lambda _, body, __: (body,)))

    def test_requires_explicit_empty_vlan_rows_for_the_bridge_and_ports(self) -> None:
        result = read_bridge_link_state(TOPOLOGY)
        self.assertEqual(result.bridge.ifindex, BRIDGE_INDEX)
        self.assertFalse(result.stp_enabled)
        self.assertEqual((result.vlan_filtering, result.vlan_default_pvid, result.group_forward_mask), (False, 0, 0))
        self.assertEqual(result.analysis.link.name, POLICY.analysis.tap_name)
        self.assertEqual(result.simulator.link.name, POLICY.simulator.tap_name)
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

    def test_refuses_unenrolled_and_nonpersistent_tap_members(self) -> None:
        for rows in ((ANALYSIS,), (ANALYSIS, ANALYSIS, SIMULATOR), (ANALYSIS, tap(22, "foreign")),
                     (ANALYSIS, tap(22, POLICY.simulator.tap_name, tun_mode=1))):
            self.members.return_value = rows
            with self.subTest(rows=rows), self.assertRaises(RouteNetlinkError):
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
            self.members.return_value = ANALYSIS, SIMULATOR.replace(attr(flag, b"\0"), attr(flag, b"\1"))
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
