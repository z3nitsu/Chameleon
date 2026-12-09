# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from unittest.mock import patch

from chameleon.link_hook_inventory import (
    HookDump,
    HookInventoryObservation,
    HookQuery,
    HookRegistration,
    LinkHookInventoryError,
    inspect_link_hook_inventory,
    required_hook_queries,
)
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy


LINK = SimulatorLinkPolicy(
    LinkEndpoint("11111111-1111-4111-8111-111111111111", "fixture_tap0", "02:00:00:00:00:01", 2),
    LinkEndpoint("22222222-2222-4222-8222-222222222222", "fixture_tap1", "02:00:00:00:00:02", 2),
    LinkBridge("fixture_br", 20),
)
NAMESPACE = NetworkNamespaceIdentity(boot_id="33333333-3333-4333-8333-333333333333", device=4, inode=208)
POLICY = LinkTopologyPolicy(link=LINK, namespace=NAMESPACE, analysis_ifindex=21, simulator_ifindex=22)


def _bridge(hook: int) -> HookQuery:
    return HookQuery(family=7, hook=hook)


def _device(hook: int, name: str) -> HookQuery:
    return HookQuery(family=5, hook=hook, device=name)


def _observed(query: HookQuery, priority: int, chain: str) -> HookRegistration:
    return HookRegistration(reply_family=query.family, hook=query.hook, priority=priority, kind=1,
                            chain_family=query.family, table="chameleon_link", chain=chain)


def _listing() -> dict[HookQuery, HookDump]:
    # Hand-authored typed fixture independent of the implementation projection.
    bridge = {_bridge(hook): () for hook in range(5)}
    for hook, chain in ((1, "input"), (2, "forward"), (3, "output")):
        key = _bridge(hook)
        bridge[key] = (_observed(key, -200, chain),)
    dev = {_device(hook, name): () for name in ("fixture_br", "fixture_tap0", "fixture_tap1") for hook in (0, 1)}
    for name, chain in (("fixture_tap0", "analysis_ingress"), ("fixture_tap1", "simulator_ingress")):
        key = _device(0, name)
        dev[key] = (_observed(key, -500, chain),)
    return {query: HookDump(query=query, registrations=rows, complete=True) for query, rows in (bridge | dev).items()}


def _batch(dumps, namespace=NAMESPACE):
    return HookInventoryObservation(namespace=namespace, dumps=tuple(dumps))


class LinkHookInventoryTests(unittest.TestCase):
    def test_complete_five_hook_inventory(self):
        listing = _listing()
        self.assertEqual(required_hook_queries(LINK), tuple(listing))
        facts = inspect_link_hook_inventory(POLICY, observation=_batch(reversed(listing.values())))
        self.assertEqual(facts.namespace, NAMESPACE)
        self.assertEqual(facts.link_policy_sha256, LINK.sha256)
        self.assertEqual(facts.enrolled_devices, (("fixture_br", 20), ("fixture_tap0", 21), ("fixture_tap1", 22)))
        self.assertEqual(facts.query_count, 11)
        self.assertEqual(facts.matched_registrations, 5)
        self.assertFalse(facts.live_containment_verified)

    def test_missing_empty_slots_and_duplicate_dumps_are_not_evidence(self):
        listing = _listing()
        for missing in (_bridge(0), _bridge(4), _device(1, "fixture_tap1"), _device(0, "fixture_br")):
            remaining = listing.copy()
            missing_dump = remaining.pop(missing)
            alternatives = (list(remaining.values()), [*remaining.values(), listing[_bridge(1)]],
                            [*remaining.values(), replace(missing_dump, complete=False)])
            for index, observed in enumerate(alternatives):
                with self.subTest(missing=missing, case=index), self.assertRaises(LinkHookInventoryError):
                    inspect_link_hook_inventory(POLICY, observation=_batch(observed))

    def test_request_and_reply_families_hooks_and_roles_are_exact(self):
        listing = _listing()
        key = _device(0, "fixture_tap0")
        dump = listing[key]
        for query in (
            replace(key, device="fixture_tap1"), replace(key, device="elsewhere"), replace(key, device=None),
            replace(key, family=1), replace(key, hook=False), replace(key, hook=1), _bridge(5),
        ):
            listing[key] = replace(dump, query=query)
            with self.subTest(query=query), self.assertRaises(LinkHookInventoryError):
                inspect_link_hook_inventory(POLICY, observation=_batch(listing.values()))
        listing[key] = replace(dump, registrations=_listing()[_device(0, "fixture_tap1")].registrations)
        with self.assertRaises(LinkHookInventoryError):
            inspect_link_hook_inventory(POLICY, observation=_batch(listing.values()))
        for field, value in (("reply_family", 7), ("chain_family", 1), ("hook", 1), ("kind", True),
                             ("priority", -500.0), ("priority", -501), ("table", "alternate"), ("chain", None)):
            listing[key] = replace(dump, registrations=(replace(dump.registrations[0], **{field: value}),))
            with self.subTest(field=field, value=value), self.assertRaises(LinkHookInventoryError):
                inspect_link_hook_inventory(POLICY, observation=_batch(listing.values()))

    def test_additional_nft_legacy_and_bpf_hooks_are_rejected(self):
        for key, kind, family in (
            (_bridge(0), None, None),   # ebtables broute/bridge Netfilter
            (_bridge(2), 1, 7),        # another same-slot nftables chain
            (_bridge(4), 1, 7),        # an extra bridge postrouting chain
            (_device(0, "fixture_tap0"), 1, 1),  # inet ingress on the same list
            (_device(0, "fixture_tap1"), 3, 5),  # flowtable
            (_device(1, "fixture_tap1"), 2, None),  # netfilter BPF
            (_device(1, "fixture_br"), 99, None),
        ):
            listing = _listing()
            dump = listing[key]
            extra = replace(_observed(key, -999, "extra"), kind=kind, chain_family=family)
            listing[key] = replace(dump, registrations=(*dump.registrations, extra))
            with self.subTest(query=key, kind=kind), self.assertRaises(LinkHookInventoryError):
                inspect_link_hook_inventory(POLICY, observation=_batch(listing.values()))

    def test_missing_and_unclassified_replacement_hooks_are_rejected(self):
        listing = _listing()
        key = _bridge(2)
        dump = listing[key]
        for rows in ((), (replace(dump.registrations[0], kind=None),), (replace(dump.registrations[0], kind=2),)):
            listing[key] = replace(dump, registrations=rows)
            with self.subTest(rows=rows), self.assertRaises(LinkHookInventoryError):
                inspect_link_hook_inventory(POLICY, observation=_batch(listing.values()))

    def test_namespace_claim_must_match_boot_and_namespace_identity(self):
        for namespace in (
            replace(NAMESPACE, boot_id="44444444-4444-4444-8444-444444444444"),
            replace(NAMESPACE, device=5), replace(NAMESPACE, inode=209),
        ):
            with self.subTest(namespace=namespace), self.assertRaises(LinkHookInventoryError):
                inspect_link_hook_inventory(POLICY, observation=_batch(_listing().values(), namespace))

    def test_unsigned_and_incomplete_data_are_not_accepted(self):
        listing = _listing()
        key = _bridge(3)
        dump = listing[key]
        for replacement in (replace(dump, complete=1),
                            replace(dump, registrations=(replace(dump.registrations[0], priority=2**32 - 200),)),
                            replace(dump, registrations=list(dump.registrations))):
            listing[key] = replacement
            with self.subTest(dump=replacement), self.assertRaises(LinkHookInventoryError):
                inspect_link_hook_inventory(POLICY, observation=_batch(listing.values()))

    def test_expected_policy_projection_cannot_accept_missing_chain(self):
        with patch("chameleon.link_hook_inventory._policy_objects", return_value=[]):
            with self.assertRaises(LinkHookInventoryError):
                inspect_link_hook_inventory(POLICY, observation=_batch(_listing().values()))


if __name__ == "__main__":
    unittest.main()
