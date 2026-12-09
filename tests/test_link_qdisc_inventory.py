# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace

from chameleon.link_qdisc_inventory import (
    LinkQdiscInventoryError, QdiscInventoryObservation, QdiscRegistration, inspect_link_qdisc_inventory,
)
from chameleon.route_netlink import LinkIdentity
from test_link_hook_inventory import LINK, NAMESPACE, POLICY


def _observation() -> QdiscInventoryObservation:
    identities = (
        LinkIdentity(ifindex=20, name="fixture_br", admin_up=True, master_ifindex=None,
                     kind="bridge", tun_mode=None, persistent=None, num_tx_queues=1),
        LinkIdentity(ifindex=21, name="fixture_tap0", admin_up=True, master_ifindex=20,
                     kind="tun", tun_mode="tap", persistent=True, num_tx_queues=1),
        LinkIdentity(ifindex=22, name="fixture_tap1", admin_up=True, master_ifindex=20,
                     kind="tun", tun_mode="tap", persistent=True, num_tx_queues=1),
    )
    return QdiscInventoryObservation(
        namespace=NAMESPACE, complete=True, included_invisible=True,
        interfaces=identities,
        registrations=(
            QdiscRegistration(ifindex=20, kind="noqueue", parent=0xFFFFFFFF, handle=0,
                              hardware_offloaded=False, attribute_types=(1, 12, 9, 7, 3)),
            QdiscRegistration(ifindex=21, kind="noqueue", parent=0xFFFFFFFF, handle=0x80010000,
                              hardware_offloaded=False, attribute_types=(1, 12, 7, 9, 3)),
            QdiscRegistration(ifindex=22, kind="noqueue", parent=0xFFFFFFFF, handle=0x10000,
                              hardware_offloaded=False, attribute_types=(1, 12, 7, 3)),
        ),
    )


class LinkQdiscInventoryTests(unittest.TestCase):
    def setUp(self):
        self.observation = _observation()

    def inspect(self, **changes):
        return inspect_link_qdisc_inventory(POLICY, observation=replace(self.observation, **changes))

    def change_registration(self, **changes):
        root, *taps = self.observation.registrations
        return self.inspect(registrations=(replace(root, **changes), *taps))

    def test_matches_the_three_classless_software_roots_by_enrolled_identity(self):
        facts = self.inspect(
            interfaces=self.observation.interfaces[::-1], registrations=self.observation.registrations[::-1],
        )
        self.assertEqual(facts.namespace, NAMESPACE)
        self.assertEqual(facts.link_policy_sha256, LINK.sha256)
        self.assertEqual(facts.enrolled_devices, (("fixture_br", 20), ("fixture_tap0", 21), ("fixture_tap1", 22)))
        self.assertEqual(facts.root_handles, (0, 0x80010000, 0x10000))
        self.assertEqual(facts.scope, "connected-link-classic-qdisc-observations")
        self.assertFalse(facts.live_containment_verified)

    def test_requires_completion_with_invisible_rows_and_the_enrolled_namespace(self):
        for changes in (
            {"complete": False}, {"complete": 1}, {"included_invisible": False}, {"included_invisible": None},
            {"namespace": replace(NAMESPACE, inode=NAMESPACE.inode + 1)},
            {"namespace": replace(NAMESPACE, boot_id="44444444-4444-4444-8444-444444444444")},
        ):
            with self.subTest(changes=changes), self.assertRaises(LinkQdiscInventoryError):
                self.inspect(**changes)

    def test_refuses_omitted_roots_duplicate_roots_and_any_extra_registrations(self):
        root, analysis, simulator = self.observation.registrations
        for rows in (
            (), (analysis, simulator), [root, analysis, simulator], (root, analysis, analysis),
            (root, analysis, simulator, replace(analysis, kind="ingress", parent=0xFFFFFFF1, handle=0xFFFF0000)),
            (root, analysis, simulator, replace(root, parent=0x10001, handle=0x20000)),
            (root, analysis, replace(simulator, ifindex=23)),
        ):
            with self.subTest(rows=rows), self.assertRaises(LinkQdiscInventoryError):
                self.inspect(registrations=rows)

    def test_refuses_unreviewed_qdisc_kinds_and_unexpected_parent_or_handle_values(self):
        for changes in (
            *({"kind": kind} for kind in ("noop", "clsact", "ingress", "mq", "fq_codel", "htb", "netem", "")),
            {"parent": 0xFFFFFFF1}, {"parent": 0x10001}, {"parent": 0}, {"handle": 1}, {"handle": -1},
            {"handle": 0xFFFF0000}, {"handle": 0x100000000}, {"handle": False}, {"ifindex": 20.0},
        ):
            with self.subTest(changes=changes), self.assertRaises(LinkQdiscInventoryError):
                self.change_registration(**changes)

    def test_refuses_unavailable_or_enabled_offload(self):
        for value in (True, None, 0):
            with self.subTest(value=value), self.assertRaisesRegex(LinkQdiscInventoryError, "software-only"):
                self.change_registration(hardware_offloaded=value)

    def test_refuses_shared_blocks_options_size_table_and_unexpected_attributes(self):
        native = (1, 12, 7, 3)
        for attrs in (
            *[(*native, unexpected) for unexpected in (2, 8, 10, 11, 13, 14, 15, 16, 4096)],
            (1, 7, 3), (1, 12), (1, 12, 7, 3, 1), (True, 12, 7, 3), [*native],
            (1, 12, 7, 3, 9, 9, 9),
        ):
            with self.subTest(attrs=attrs), self.assertRaisesRegex(LinkQdiscInventoryError, "attributes"):
                self.change_registration(attribute_types=attrs)

    def test_refuses_link_identity_drift_and_missing_or_additional_tx_queues(self):
        root, analysis, simulator = self.observation.interfaces
        for altered in (
            *[replace(analysis, **changes) for changes in (
                {"ifindex": 20}, {"name": "elsewhere"}, {"kind": "veth"}, {"tun_mode": "tun"},
                {"master_ifindex": None}, {"admin_up": False},
            )],
            *[replace(analysis, num_tx_queues=count) for count in (None, True, 0, 2, 256)],
        ):
            with self.subTest(altered=altered), self.assertRaises(LinkQdiscInventoryError):
                self.inspect(interfaces=(root, altered, simulator))
        for interfaces in ((root, analysis), (root, analysis, analysis), (root, analysis, simulator, simulator)):
            with self.subTest(interfaces=interfaces), self.assertRaises(LinkQdiscInventoryError):
                self.inspect(interfaces=interfaces)


if __name__ == "__main__":
    unittest.main()
