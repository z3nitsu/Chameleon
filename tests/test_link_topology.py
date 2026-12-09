# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests using synthetic topology observations."""

from dataclasses import replace
import unittest

from chameleon.link_topology import (
    BridgeObservation,
    InterfaceObservation,
    LinkTopologyError,
    LinkTopologyObservation,
    LinkTopologyPolicy,
    NetworkNamespaceIdentity,
    TapObservation,
    validate_link_topology,
)
from chameleon.simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy


def interface(name: str, kind: str, ifindex: int, master: int | None = None) -> InterfaceObservation:
    return InterfaceObservation(
        name=name,
        kind=kind,
        ifindex=ifindex,
        master_ifindex=master,
        upper_ifindices=() if master is None else (master,),
        admin_up=True,
        ipv6_disabled=True,
        proxy_arp=False,
        proxy_arp_pvlan=False,
        proxy_ndp=False,
        ipv4_address_count=0,
        ipv6_address_count=0,
        route_count=0,
        proxy_neighbor_count=0,
        vlan_count=0,
    )


def tap(name: str, ifindex: int) -> TapObservation:
    return TapObservation(
        interface=interface(name, "tun", ifindex, master=11),
        mode="tap",
        persistent=True,
        hairpin=False,
        isolated=False,
        vlan_tunnel=False,
        backup_ifindex=None,
        group_forward_mask=0,
    )


class LinkTopologyTests(unittest.TestCase):
    def setUp(self) -> None:
        link = SimulatorLinkPolicy(
            analysis=LinkEndpoint("aaaaaaaa-0000-4000-8000-000000000001", "cham-analysis", "02:00:00:00:00:01", 1),
            simulator=LinkEndpoint("aaaaaaaa-0000-4000-8000-000000000002", "cham-sim", "02:00:00:00:00:02", 1),
            bridge=LinkBridge("cham-br", 11),
        )
        namespace = NetworkNamespaceIdentity(boot_id="bbbbbbbb-0000-4000-8000-000000000001", device=4, inode=4026531840)
        self.policy = LinkTopologyPolicy(link=link, namespace=namespace, analysis_ifindex=12, simulator_ifindex=13)
        self.before = LinkTopologyObservation(
            namespace=namespace,
            observed_at_ns=200,
            bridge=BridgeObservation(
                interface=interface("cham-br", "bridge", 11),
                member_ifindices=(12, 13),
                stp_enabled=False,
                vlan_filtering=False,
                vlan_default_pvid=0,
                group_forward_mask=0,
            ),
            analysis=tap("cham-analysis", 12),
            simulator=tap("cham-sim", 13),
        )
        self.after = replace(self.before, observed_at_ns=220)

    def test_records_only_enrolled_structure_from_matching_snapshots(self) -> None:
        after = replace(self.after, bridge=replace(self.after.bridge, member_ifindices=(13, 12)))
        projection = validate_link_topology(self.policy, self.before, after)
        self.assertEqual(projection.namespace, self.policy.namespace)
        self.assertEqual(projection.link_policy_sha256, self.policy.link.sha256)
        self.assertEqual((projection.bridge_ifindex, projection.analysis_ifindex, projection.simulator_ifindex), (11, 12, 13))
        self.assertEqual((projection.before_ns, projection.after_ns), (200, 220))
        self.assertEqual(projection.scope, "connected-link-topology")
        self.assertIs(projection.live_containment_verified, False)

    def test_rejects_invalid_namespace_or_duplicate_enrollment(self) -> None:
        for changes in (
            {"boot_id": "BBBBBBBB-0000-4000-8000-000000000001"},
            {"boot_id": "00000000-0000-0000-0000-000000000000"},
            {"device": True}, {"device": 0}, {"inode": 2**64},
        ):
            with self.subTest(changes=changes), self.assertRaises(LinkTopologyError):
                replace(self.policy.namespace, **changes)
        for index in (None, True, 0, 11, 13, 2**31):
            with self.subTest(index=index), self.assertRaises(LinkTopologyError):
                replace(self.policy, analysis_ifindex=index)

    def test_both_snapshots_must_match_namespace_and_bound_monotonic_interval(self) -> None:
        for changes in (
            {"boot_id": "bbbbbbbb-0000-4000-8000-000000000002"}, {"device": 5}, {"inode": 4026531841},
        ):
            namespace = replace(self.policy.namespace, **changes)
            for before, after in (
                (replace(self.before, namespace=namespace), self.after),
                (self.before, replace(self.after, namespace=namespace)),
            ):
                with self.subTest(changes=changes), self.assertRaisesRegex(LinkTopologyError, "differs from enrollment"):
                    validate_link_topology(self.policy, before, after)
        for timestamp in (-1, True, 199, 200, 2**64):
            with self.subTest(timestamp=timestamp), self.assertRaisesRegex(LinkTopologyError, "monotonic"):
                validate_link_topology(self.policy, self.before, replace(self.after, observed_at_ns=timestamp))

    def test_closed_bridge_membership_rejects_missing_duplicate_extra_or_wrong_ports(self) -> None:
        for members in ((12,), (12, 12), (12, 13, 14), (12, 14), (12, 13) * 64, [12, 13]):
            candidate = replace(self.after, bridge=replace(self.after.bridge, member_ifindices=members))
            with self.subTest(members=members), self.assertRaisesRegex(LinkTopologyError, "exactly its two"):
                validate_link_topology(self.policy, self.before, candidate)

    def test_rejects_each_link_if_its_identity_changes(self) -> None:
        for role in ("bridge", "analysis", "simulator"):
            original = getattr(self.after, role)
            for changes in ({"name": "fake"}, {"ifindex": 123}, {"ifindex": True}, {"kind": "veth"}):
                changed = replace(original, interface=replace(original.interface, **changes))
                candidate = replace(self.after, **{role: changed})
                with self.subTest(role=role, changes=changes), self.assertRaisesRegex(LinkTopologyError, "enrolled name"):
                    validate_link_topology(self.policy, self.before, candidate)
        with self.assertRaisesRegex(LinkTopologyError, "enrolled name"):
            validate_link_topology(self.policy, self.before, replace(self.after, analysis=self.after.simulator))

    def test_rejects_other_uppers_and_inconsistent_tap_membership(self) -> None:
        for role, changes in (
            ("bridge", {"master_ifindex": 14}), ("bridge", {"upper_ifindices": (14,)}),
            ("analysis", {"master_ifindex": 14}), ("analysis", {"master_ifindex": None}),
            ("analysis", {"upper_ifindices": ()}), ("simulator", {"upper_ifindices": (11, 14)}),
        ):
            original = getattr(self.after, role)
            changed = replace(original, interface=replace(original.interface, **changes))
            with self.subTest(role=role, changes=changes), self.assertRaisesRegex(LinkTopologyError, "master or upper"):
                validate_link_topology(self.policy, self.before, replace(self.after, **{role: changed}))

    def test_rejects_address_route_proxy_and_vlan_state_on_each_interface(self) -> None:
        for role in ("bridge", "analysis", "simulator"):
            for changes in (
                {"ipv4_address_count": 1}, {"ipv6_address_count": 1}, {"route_count": 1}, {"proxy_neighbor_count": 1},
                {"route_count": False}, {"route_count": None}, {"proxy_neighbor_count": -1}, {"vlan_count": 1},
                {"ipv6_disabled": False}, {"admin_up": False}, {"proxy_arp": True},
                {"proxy_arp_pvlan": True}, {"proxy_ndp": True}, {"proxy_ndp": 0},
            ):
                original = getattr(self.before, role)
                changed = replace(original, interface=replace(original.interface, **changes))
                with self.subTest(role=role, changes=changes), self.assertRaises(LinkTopologyError):
                    validate_link_topology(self.policy, replace(self.before, **{role: changed}), self.after)

    def test_rejects_non_plain_bridge_and_tap_modes(self) -> None:
        for changes in (
            {"stp_enabled": True}, {"vlan_filtering": True}, {"vlan_filtering": 0},
            {"vlan_default_pvid": 1}, {"group_forward_mask": 4},
        ):
            after = replace(self.after, bridge=replace(self.after.bridge, **changes))
            with self.subTest(changes=changes), self.assertRaisesRegex(LinkTopologyError, "bridge STP, VLAN"):
                validate_link_topology(self.policy, self.before, after)
        for changes in (
            {"mode": "tun"}, {"persistent": False}, {"persistent": 1}, {"hairpin": True}, {"isolated": True},
            {"vlan_tunnel": True}, {"backup_ifindex": 12}, {"group_forward_mask": 4},
        ):
            after = replace(self.after, simulator=replace(self.after.simulator, **changes))
            with self.subTest(changes=changes), self.assertRaises(LinkTopologyError):
                validate_link_topology(self.policy, self.before, after)

    def test_untyped_or_missing_nested_observations_are_refused(self) -> None:
        for changes in ({"namespace": {}}, {"bridge": {}}, {"analysis": None}, {"simulator": replace(tap("cham-sim", 13), interface=None)}):
            with self.subTest(changes=changes), self.assertRaises(LinkTopologyError):
                validate_link_topology(self.policy, self.before, replace(self.after, **changes))
        with self.assertRaises(LinkTopologyError):
            validate_link_topology(self.policy, self.before, {})


if __name__ == "__main__":
    unittest.main()
