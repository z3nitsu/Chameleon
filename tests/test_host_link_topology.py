# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon.host_link_identity import LinkSysctlObservation
from chameleon.host_link_topology import _snapshot, inspect_host_link_topology
from chameleon.link_bridge_state import BridgeLinkState, BridgePortState
from chameleon.link_network_state import LinkNetworkCounts
from chameleon.link_topology import LinkTopologyError
from chameleon.link_upper_state import SysfsNetworkView
from chameleon.route_netlink import LinkIdentity, RouteNetlinkError
from test_link_bridge_state import TOPOLOGY
from test_tap_channels import channel_pair


NAMESPACE = TOPOLOGY.namespace
VIEW = SysfsNetworkView(NAMESPACE, 17, 1, 42)
BRIDGE = LinkIdentity(TOPOLOGY.link.bridge.ifindex, TOPOLOGY.link.bridge.name, True, None, "bridge", None, None)
ANALYSIS = LinkIdentity(TOPOLOGY.analysis_ifindex, TOPOLOGY.link.analysis.tap_name, True, BRIDGE.ifindex, "tun", "tap", True)
SIMULATOR = LinkIdentity(TOPOLOGY.simulator_ifindex, TOPOLOGY.link.simulator.tap_name, True, BRIDGE.ifindex, "tun", "tap", True)
PORTS = (BridgePortState(ANALYSIS, False, False, False, None, 0), BridgePortState(SIMULATOR, False, False, False, None, 0))
LINKS = BridgeLinkState(BRIDGE, *PORTS, False, False, 0, 0)
COUNTS = {link.ifindex: LinkNetworkCounts(0, 0, 0, 0) for link in (BRIDGE, ANALYSIS, SIMULATOR)}
UPPERS = {BRIDGE.ifindex: (), ANALYSIS.ifindex: (BRIDGE.ifindex,), SIMULATOR.ifindex: (BRIDGE.ifindex,)}
CONTROLS = {link.ifindex: LinkSysctlObservation(NAMESPACE, link, True, False, False, False)
            for link in (BRIDGE, ANALYSIS, SIMULATOR)}


class HostLinkTopologyTests(unittest.TestCase):
    def setUp(self) -> None:
        prefix = "chameleon.host_link_topology."
        self.pinned = SimpleNamespace(identity=NAMESPACE, recheck=Mock())
        self.pin = self.enterContext(patch(prefix + "pin_network_namespace", return_value=nullcontext(self.pinned)))
        self.bridge = self.enterContext(patch(prefix + "read_bridge_link_state", return_value=LINKS))
        self.network = self.enterContext(patch(prefix + "read_link_network_counts", return_value=COUNTS))
        self.uppers = self.enterContext(patch(prefix + "inspect_link_uppers", return_value=UPPERS))
        self.controls = self.enterContext(patch(prefix + "inspect_link_sysctls",
                                                side_effect=lambda _, index, **__: CONTROLS[index]))
        self.inventory = self.enterContext(patch(prefix + "require_paired_link_inventory"))
        self.channels = self.enterContext(patch(prefix + "require_tap_channels"))

    def test_combines_two_complete_brackets_with_enrolled_sources(self) -> None:
        with patch("chameleon.host_link_topology.monotonic_ns", side_effect=(0, 1, 2, 3)):
            value = inspect_host_link_topology(TOPOLOGY, VIEW)
        self.pin.assert_called_once_with(expected=NAMESPACE)
        self.assertEqual(self.bridge.call_count, 2)
        self.assertEqual(self.channels.call_args_list, [
            call(ANALYSIS, attached=False), call(SIMULATOR, attached=False),
        ] * 2)
        self.assertEqual(self.network.call_count, 2)
        self.assertEqual(self.uppers.call_count, 2)
        self.assertEqual(self.controls.call_count, 6)
        self.assertTrue(all(item.kwargs.get("paired") is True for item in self.controls.call_args_list))
        self.assertEqual(self.inventory.call_args_list, [call((BRIDGE, ANALYSIS, SIMULATOR), deadline=5.0)] * 2)
        for query in (self.bridge, self.network, self.controls):
            self.assertTrue(all(item.kwargs["deadline"] == 5.0 for item in query.call_args_list))
        self.assertEqual(value.namespace, NAMESPACE)
        self.assertLess(value.before_ns, value.after_ns)
        self.assertFalse(value.live_containment_verified)

    def test_retains_the_original_two_driver_readings_alongside_their_snapshot(self) -> None:
        for attached in (False, True):
            pair = channel_pair(TOPOLOGY, 105, attached=attached)
            self.channels.side_effect = (pair.analysis, pair.simulator)
            with patch("chameleon.host_link_topology.monotonic_ns", return_value=106):
                result = _snapshot(self.pinned, TOPOLOGY, VIEW, taps_attached=attached)
            self.assertIs(result.channels.analysis, pair.analysis)
            self.assertIs(result.channels.simulator, pair.simulator)
            self.assertEqual(result.topology.observed_at_ns, 106)

    def test_rejects_an_attachment_on_either_idle_tap_in_either_snapshot(self) -> None:
        for offset in range(4):
            self.channels.side_effect = [None] * offset + [LinkTopologyError("unexpected attachment")]
            with self.subTest(offset=offset), self.assertRaisesRegex(LinkTopologyError, "unexpected attachment"):
                inspect_host_link_topology(TOPOLOGY, VIEW)

    def test_rejects_namespace_inventory_drift_in_the_second_snapshot(self) -> None:
        self.inventory.side_effect = (None, RouteNetlinkError("The paired namespace has an unexpected link."))
        with self.assertRaisesRegex(LinkTopologyError, "unexpected link"):
            inspect_host_link_topology(TOPOLOGY, VIEW)
        self.assertEqual(self.inventory.call_count, 2)
        self.assertEqual(self.inventory.call_args_list[0], self.inventory.call_args_list[1])

    def test_rejects_drift_between_link_and_sysctl_observations(self) -> None:
        switched = replace(ANALYSIS, master_ifindex=None)
        self.controls.side_effect = lambda _, index, **__: replace(CONTROLS[index], link=switched)
        with self.assertRaisesRegex(LinkTopologyError, "interface changed"):
            inspect_host_link_topology(TOPOLOGY, VIEW)

    def test_rejects_new_address_and_wrong_upper_even_without_device_drift(self) -> None:
        numbered = COUNTS | {ANALYSIS.ifindex: LinkNetworkCounts(1, 0, 0, 0)}
        self.network.side_effect = (COUNTS, numbered)
        with self.assertRaisesRegex(LinkTopologyError, "host addresses"):
            inspect_host_link_topology(TOPOLOGY, VIEW)
        self.network.side_effect = None
        self.uppers.side_effect = (UPPERS, UPPERS | {ANALYSIS.ifindex: (BRIDGE.ifindex, 99)})
        with self.assertRaisesRegex(LinkTopologyError, "upper interface"):
            inspect_host_link_topology(TOPOLOGY, VIEW)

    def test_rejects_mismatched_sysfs_view_and_expired_bracket(self) -> None:
        with self.assertRaisesRegex(LinkTopologyError, "enrolled sysfs"):
            inspect_host_link_topology(TOPOLOGY, replace(VIEW, namespace=replace(NAMESPACE, inode=123)))
        self.pin.assert_not_called()
        with patch("chameleon.host_link_topology.monotonic_ns", side_effect=(0, 1, 2, 5_000_000_000)):
            with self.assertRaisesRegex(LinkTopologyError, "deadline"):
                inspect_host_link_topology(TOPOLOGY, VIEW)


if __name__ == "__main__":
    unittest.main()
