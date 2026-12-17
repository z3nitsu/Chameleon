# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from contextlib import nullcontext
from dataclasses import replace
from threading import Event
from time import monotonic
from unittest.mock import Mock, patch

from chameleon import connected_link_observation as connected
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.host_link_topology import _HostLinkSnapshot
from chameleon.link_firewall import LinkFirewallFacts
from chameleon.link_firewall_observation import LinkFirewallObservation
from chameleon.link_hook_inventory import LinkHookInventoryError, LinkHookInventoryFacts
from chameleon.link_qdisc_inventory import LinkQdiscInventoryFacts
from chameleon.link_topology import BridgeObservation, LinkTopologyError, LinkTopologyObservation, TapObservation
from chameleon.link_upper_state import SysfsNetworkView
from chameleon.packet_socket_observation import PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity, PacketSocketObservationError
from chameleon.tcx_observation import TCXObservation, TCXSlotObservation
from test_link_hook_inventory import LINK, NAMESPACE, POLICY
from test_link_topology import interface
from test_tap_channels import channel_pair


DEVICES = ((LINK.bridge.name, LINK.bridge.ifindex), (LINK.analysis.tap_name, POLICY.analysis_ifindex),
           (LINK.simulator.tap_name, POLICY.simulator_ifindex))
VIEW = SysfsNetworkView(namespace=NAMESPACE, mount_device=17, mount_inode=1, mount_id=42)


def snapshot(at_ns, *, attached=False):
    bridge_name, bridge_index = DEVICES[0]
    taps = [
        TapObservation(interface=interface(name, "tun", index, bridge_index), mode="tap", persistent=True,
                       hairpin=False, isolated=False, vlan_tunnel=False, backup_ifindex=None, group_forward_mask=0)
        for name, index in DEVICES[1:]
    ]
    topology = LinkTopologyObservation(
        namespace=NAMESPACE, observed_at_ns=at_ns,
        bridge=BridgeObservation(interface=interface(bridge_name, "bridge", bridge_index),
                                 member_ifindices=tuple(index for _, index in DEVICES[1:]),
                                 stp_enabled=False, vlan_filtering=False, vlan_default_pvid=0, group_forward_mask=0),
        analysis=taps[0], simulator=taps[1],
    )
    return _HostLinkSnapshot(topology, channel_pair(POLICY, at_ns, attached=attached))


class ConnectedLinkObservationTests(unittest.TestCase):
    def setUp(self):
        self.namespace = PinnedNetworkNamespace(-1, -1, NAMESPACE)
        firewall = LinkFirewallFacts(LINK.sha256, "a" * 64, "b" * 64, "1.1.6", LINK.bridge.name,
                                     (LINK.analysis.tap_name, LINK.simulator.tap_name))
        self.firewall = LinkFirewallObservation(NAMESPACE, firewall)
        self.hooks = LinkHookInventoryFacts(namespace=NAMESPACE, link_policy_sha256=LINK.sha256,
                                           enrolled_devices=DEVICES, query_count=11, matched_registrations=5)
        self.qdiscs = LinkQdiscInventoryFacts(namespace=NAMESPACE, link_policy_sha256=LINK.sha256,
                                             enrolled_devices=DEVICES, root_handles=(0, 0, 0))
        self.tcx = TCXObservation(NAMESPACE, LINK.sha256, tuple(
            TCXSlotObservation(index, name, direction, 0, 1)
            for name, index in DEVICES for direction in ("ingress", "egress")
        ))
        self.sockets_before = PacketSocketAbsence(NAMESPACE, 201, 202)
        self.sockets_after = PacketSocketAbsence(NAMESPACE, 218, 219)
        self.calls = Mock()
        for name, reader in (
            ("pin_network_namespace", Mock(return_value=nullcontext(self.namespace))),
            ("_snapshot", Mock(side_effect=(snapshot(200), snapshot(220)))),
            ("inspect_packet_socket_absence", Mock(side_effect=(self.sockets_before, self.sockets_after))),
            ("read_nftables_generation", Mock(return_value=8)),
            ("read_link_firewall_observation", Mock(return_value=self.firewall)),
            ("read_link_hook_inventory", Mock()), ("inspect_link_hook_inventory", Mock(return_value=self.hooks)),
            ("inspect_link_qdiscs", Mock(return_value=self.qdiscs)),
            ("read_tcx_observation", Mock(return_value=self.tcx)),
        ):
            self.enterContext(patch.object(connected, name, reader))
            self.calls.attach_mock(reader, name)
        self.budget = Budget("f" * 32, monotonic() + 10)

    def inspect(self):
        return connected.inspect_connected_link_before_capture(
            POLICY, VIEW, self.budget, taps_attached=False, operator_authorized=True,
        )

    def test_binds_all_pre_capture_checks_to_one_pinned_namespace(self):
        facts = self.inspect()
        self.assertEqual(facts.run_id, self.budget.run_id)
        self.assertEqual(facts.topology.namespace, NAMESPACE)
        self.assertEqual(facts.topology.link_policy_sha256, LINK.sha256)
        self.assertEqual((facts.topology.before_ns, facts.topology.after_ns), (200, 220))
        self.assertEqual(facts.ruleset_generation, 8)
        self.assertEqual((facts.firewall, facts.hooks, facts.qdiscs, facts.tcx),
                         (self.firewall, self.hooks, self.qdiscs, self.tcx))
        self.assertEqual((facts.packet_sockets_before, facts.packet_sockets_after), (self.sockets_before, self.sockets_after))
        self.assertFalse(facts.live_containment_verified)
        self.assertEqual([call[0] for call in self.calls.mock_calls], [
            "pin_network_namespace", "_snapshot", "inspect_packet_socket_absence", "read_nftables_generation",
            "read_link_firewall_observation",
            "read_link_hook_inventory", "inspect_link_hook_inventory", "inspect_link_qdiscs", "read_tcx_observation",
            "read_link_firewall_observation", "inspect_packet_socket_absence", "_snapshot", "read_nftables_generation",
        ])
        self.calls.pin_network_namespace.assert_called_once_with(expected=NAMESPACE)
        for call in self.calls._snapshot.call_args_list:
            self.assertEqual(call.args, (self.namespace, POLICY, VIEW))
            self.assertEqual(call.kwargs, {"taps_attached": False, "deadline": self.budget.deadline})
        for name in ("read_nftables_generation", "read_link_firewall_observation", "read_link_hook_inventory",
                     "inspect_link_qdiscs", "read_tcx_observation"):
            for call in getattr(self.calls, name).call_args_list:
                self.assertEqual(call.args, (POLICY,))
                expected = {"namespace": self.namespace, "operator_authorized": True}
                if name != "read_tcx_observation":
                    expected["deadline"] = self.budget.deadline
                self.assertEqual(call.kwargs, expected)

    def test_requires_both_queues_on_each_paused_observation(self):
        self.calls._snapshot.side_effect = (snapshot(200, attached=True), snapshot(220, attached=True))
        facts = connected.inspect_connected_link_before_capture(
            POLICY, VIEW, self.budget, taps_attached=True, operator_authorized=True,
        )
        self.assertEqual([call.kwargs["taps_attached"] for call in self.calls._snapshot.call_args_list], [True, True])

        self.assertEqual(facts.tap_channels.before, channel_pair(POLICY, 200, attached=True))
        self.assertEqual(facts.tap_channels.after, channel_pair(POLICY, 220, attached=True))

    def test_refuses_a_queue_read_with_the_wrong_attachment_state(self):
        self.calls._snapshot.side_effect = (snapshot(200), snapshot(220, attached=True))
        with self.assertRaisesRegex(LinkTopologyError, "queue state"):
            self.inspect()

    def test_refuses_readings_reused_from_before_the_socket_observation(self):
        stale = replace(snapshot(220), channels=channel_pair(POLICY, 216, attached=False))
        self.calls._snapshot.side_effect = (snapshot(200), stale)
        with self.assertRaisesRegex(LinkTopologyError, "packet socket"):
            self.inspect()

    def test_attachment_expectation_requires_an_explicit_boolean(self):
        for invalid in (None, 0, 1, "idle"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(LinkTopologyError, "attachment state"):
                connected.inspect_connected_link_before_capture(
                    POLICY, VIEW, self.budget, taps_attached=invalid, operator_authorized=True,
                )
        self.calls.pin_network_namespace.assert_not_called()

    def test_live_capture_brackets_the_same_socket_alongside_all_existing_checks(self):
        self.calls._snapshot.side_effect = (snapshot(200, attached=True), snapshot(220, attached=True))
        identity = PacketSocketIdentity(POLICY.analysis_ifindex, 574, 1000)
        before = PacketSocketExclusivity(NAMESPACE, 201, 202, identity)
        after = PacketSocketExclusivity(NAMESPACE, 218, 219, identity)
        with patch.object(connected, "inspect_packet_socket_exclusive", side_effect=(before, after)) as sockets:
            facts = connected.inspect_connected_link_during_capture(
                POLICY, VIEW, self.budget, socket_identity=identity, operator_authorized=True,
            )
        self.assertIs(type(facts), connected.ConnectedLinkDuringCaptureFacts)
        self.assertEqual([call.kwargs["taps_attached"] for call in self.calls._snapshot.call_args_list], [True, True])
        self.assertEqual((facts.packet_sockets_before, facts.packet_sockets_after), (before, after))
        self.assertEqual((facts.firewall, facts.hooks, facts.qdiscs, facts.tcx),
                         (self.firewall, self.hooks, self.qdiscs, self.tcx))
        self.assertEqual(sockets.call_count, 2)
        sockets.assert_called_with(self.namespace, expected=NAMESPACE, identity=identity)
        self.calls.inspect_packet_socket_absence.assert_not_called()

    def test_live_capture_rejects_a_different_interface_before_observation(self):
        identity = PacketSocketIdentity(POLICY.simulator_ifindex, 574, 1000)
        with self.assertRaisesRegex(LinkTopologyError, "analysis TAP"):
            connected.inspect_connected_link_during_capture(
                POLICY, VIEW, self.budget, socket_identity=identity, operator_authorized=True,
            )
        self.calls.pin_network_namespace.assert_not_called()

    def test_rejects_an_unenrolled_topology_before_network_wide_queries(self):
        initial = snapshot(200)
        bridge = replace(initial.topology.bridge, member_ifindices=(21, 23))
        drifted = replace(initial, topology=replace(initial.topology, bridge=bridge))
        self.calls._snapshot.side_effect = (drifted,)
        with self.assertRaisesRegex(LinkTopologyError, "exactly its two enrolled"):
            self.inspect()
        self.calls.read_link_firewall_observation.assert_not_called()

    def test_missing_hook_inventory_or_attached_tcx_prevents_the_final_observation(self):
        self.calls.read_link_hook_inventory.side_effect = LinkHookInventoryError("missing hook dump")
        with self.assertRaisesRegex(LinkHookInventoryError, "missing hook dump"):
            self.inspect()
        self.calls.inspect_link_qdiscs.assert_not_called()
        self.calls.read_link_hook_inventory.side_effect = None
        self.calls._snapshot.side_effect = (snapshot(200),)
        self.calls.inspect_packet_socket_absence.side_effect = (self.sockets_before,)
        first, *rest = self.tcx.slots
        self.calls.read_tcx_observation.return_value = replace(self.tcx, slots=(replace(first, program_count=1), *rest))
        self.calls.read_link_firewall_observation.reset_mock()
        with self.assertRaisesRegex(LinkTopologyError, "attached TCX"):
            self.inspect()
        self.assertEqual(self.calls.read_link_firewall_observation.call_count, 1)

    def test_changed_firewall_or_new_packet_consumer_invalidates_the_bracket(self):
        drifted = replace(self.firewall, facts=replace(self.firewall.facts, ruleset_sha256="c" * 64))
        self.calls.read_link_firewall_observation.side_effect = (self.firewall, drifted)
        with self.assertRaisesRegex(LinkTopologyError, "firewall changed"):
            self.inspect()
        self.calls.read_link_firewall_observation.side_effect = None
        self.calls._snapshot.side_effect = (snapshot(200),)
        self.calls.inspect_packet_socket_absence.side_effect = (self.sockets_before, PacketSocketObservationError("socket appeared"))
        with self.assertRaisesRegex(PacketSocketObservationError, "socket appeared"):
            self.inspect()

    def test_ruleset_generation_must_stay_constant_even_when_listing_bytes_match(self):
        self.calls.read_nftables_generation.side_effect = (8, 10)
        with self.assertRaisesRegex(LinkTopologyError, "generation changed"):
            self.inspect()
        self.assertEqual(self.calls.read_link_firewall_observation.call_count, 2)

    def test_cancellation_during_final_listing_prevents_further_kernel_reads(self):
        cancelled = Event()
        self.budget = replace(self.budget, cancellation=cancelled)

        def list_firewall(*_args, **_kwargs):
            if self.calls.read_link_firewall_observation.call_count == 2:
                cancelled.set()
            return self.firewall

        self.calls.read_link_firewall_observation.side_effect = list_firewall
        with self.assertRaises(RunCancelled):
            self.inspect()
        self.calls.inspect_packet_socket_absence.assert_called_once()
        self.calls._snapshot.assert_called_once()
        self.calls.read_nftables_generation.assert_called_once()

    def test_guard_rejects_missing_authorization_or_cancellation_before_opening_the_namespace(self):
        with self.assertRaisesRegex(LinkTopologyError, "operator authorization"):
            connected.inspect_connected_link_before_capture(
                POLICY, VIEW, self.budget, taps_attached=False, operator_authorized=False,
            )
        cancelled = Event()
        cancelled.set()
        self.budget = replace(self.budget, cancellation=cancelled)
        with self.assertRaises(RunCancelled):
            self.inspect()
        self.calls.pin_network_namespace.assert_not_called()
