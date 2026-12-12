# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256

from chameleon.link_firewall import (
    MAX_FIREWALL_JSON_BYTES,
    LinkFirewallError,
    inspect_link_firewall,
    render_link_firewall,
)
from chameleon.simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy


POLICY = SimulatorLinkPolicy(
    LinkEndpoint("11111111-1111-4111-8111-111111111111", "analysis_tap", "02:00:00:00:00:01", 2),
    LinkEndpoint("22222222-2222-4222-8222-222222222222", "simulator_tap", "02:00:00:00:00:02", 2),
    LinkBridge("fixture_br", 10),
)


def _saved_fixture(policy: SimulatorLinkPolicy | None = None) -> list[dict]:
    # Synthetic listing with the native metainfo and handle envelope.
    objects = [{"metainfo": {"version": "1.1.6", "release_name": "test fixture", "json_schema_version": 1}}]
    for handle, command in enumerate(json.loads(render_link_firewall(policy or POLICY))["nftables"], 10):
        entry = next(iter(command.values()))
        body = next(iter(entry.values()))
        body["handle"] = handle
        objects.append(entry)
    return objects


def _encode(entries: list[dict]) -> bytes:
    return json.dumps({"nftables": entries}).encode("utf-8")


def _entries(items: list[dict], kind: str, family: str, name: str | None = None) -> list[dict]:
    name_key = "chain" if kind == "rule" else "name"
    return [
        entry[kind] for entry in items if kind in entry and entry[kind]["family"] == family
        and (name is None or entry[kind][name_key] == name)
    ]


def _predicates(rule: dict) -> dict:
    # Read generated conditions as fields, independently of the verifier.
    result = {}
    for expression in rule["expr"][:-1]:
        match = expression["match"]
        assert match["op"] == "=="
        left = match["left"]
        field = (left["payload"]["protocol"], left["payload"]["field"]) if "payload" in left else left["meta"]["key"]
        assert field not in result
        result[field] = match["right"]
    return result


class LinkFirewallTests(unittest.TestCase):
    def test_render_is_deterministic_and_uses_two_private_tables(self):
        expected = render_link_firewall(POLICY)
        self.assertEqual(render_link_firewall(POLICY), expected)
        self.assertNotEqual(render_link_firewall(replace(POLICY, bridge=LinkBridge("other_bridge", 10))), expected)
        commands = json.loads(expected)["nftables"]
        self.assertEqual(
            [command["create"]["table"] for command in commands if "table" in command.get("create", {})],
            [{"family": "bridge", "name": "chameleon_link"}, {"family": "netdev", "name": "chameleon_link"}],
        )
        self.assertTrue(all(set(command) in ({"create"}, {"add"}) for command in commands))
        with self.assertRaises(LinkFirewallError):
            inspect_link_firewall(POLICY, ruleset_json=expected)

    def test_bridge_local_drop_and_forward_direction(self):
        entries = _saved_fixture()
        expected_matches = {
            "input": [{"iifname": endpoint.tap_name} for endpoint in (POLICY.analysis, POLICY.simulator)],
            "output": [{"oifname": endpoint.tap_name} for endpoint in (POLICY.analysis, POLICY.simulator)],
        }
        for chain, matches in expected_matches.items():
            rules = _entries(entries, "rule", "bridge", chain)
            self.assertEqual([_predicates(rule) for rule in rules], matches)
            self.assertTrue(all(rule["expr"][-1] == {"drop": None} for rule in rules))

        forward = _entries(entries, "rule", "bridge", "forward")
        expected_pairs = [
            (POLICY.analysis, POLICY.simulator, "192.0.2.1", "192.0.2.2"),
            (POLICY.simulator, POLICY.analysis, "192.0.2.2", "192.0.2.1"),
        ]
        for index, (source, peer, source_ip, destination_ip) in enumerate(expected_pairs):
            rules = forward[index * 4:(index + 1) * 4]
            self.assertEqual(len(rules), 4)
            for rule in rules:
                self.assertEqual(rule["expr"][-1], {"accept": None})
                fields = _predicates(rule)
                self.assertEqual((fields["iifname"], fields["oifname"]), (source.tap_name, peer.tap_name))
                self.assertEqual((fields["ibrname"], fields["obrname"]), ("fixture_br", "fixture_br"))
            self._assert_frames(rules, source.mac_address, peer.mac_address, source_ip, destination_ip)

        drops = forward[8:]
        self.assertEqual([_predicates(rule) for rule in drops], [
            {"iifname": POLICY.analysis.tap_name}, {"oifname": POLICY.analysis.tap_name},
            {"iifname": POLICY.simulator.tap_name}, {"oifname": POLICY.simulator.tap_name},
        ])
        self.assertTrue(all(rule["expr"][-1] == {"drop": None} for rule in drops))

    def test_both_ingress_chains_are_device_bound_and_default_drop(self):
        entries = _saved_fixture()
        for name, source, peer, source_ip, peer_ip in (
            ("analysis_ingress", POLICY.analysis, POLICY.simulator, "192.0.2.1", "192.0.2.2"),
            ("simulator_ingress", POLICY.simulator, POLICY.analysis, "192.0.2.2", "192.0.2.1"),
        ):
            chain, = _entries(entries, "chain", "netdev", name)
            self.assertEqual((chain["type"], chain["hook"], chain["dev"], chain["policy"], chain["prio"]),
                             ("filter", "ingress", source.tap_name, "drop", -500))
            rules = _entries(entries, "rule", "netdev", name)
            self.assertEqual(len(rules), 4)
            self._assert_frames(rules, source.mac_address, peer.mac_address, source_ip, peer_ip)

    def _assert_frames(self, rules, source_mac, destination_mac, source_ip, destination_ip):
        ipv4, *arp = rules
        ipv4_fields = _predicates(ipv4)
        self.assertEqual({key: value for key, value in ipv4_fields.items() if isinstance(key, tuple)}, {
            ("ether", "daddr"): destination_mac, ("ether", "saddr"): source_mac, ("ether", "type"): "ip",
            ("ip", "version"): 4, ("ip", "saddr"): source_ip, ("ip", "daddr"): destination_ip,
        })
        for rule, eth_destination, op, arp_destination in zip(
            arp,
            ("ff:ff:ff:ff:ff:ff", destination_mac, destination_mac),
            ("request", "request", "reply"),
            ("00:00:00:00:00:00", "00:00:00:00:00:00", destination_mac),
            strict=True,
        ):
            fields = _predicates(rule)
            self.assertEqual({key: value for key, value in fields.items() if isinstance(key, tuple)}, {
                ("ether", "daddr"): eth_destination, ("ether", "saddr"): source_mac, ("ether", "type"): "arp",
                ("arp", "htype"): 1, ("arp", "ptype"): "ip", ("arp", "hlen"): 6, ("arp", "plen"): 4,
                ("arp", "saddr ether"): source_mac, ("arp", "saddr ip"): source_ip,
                ("arp", "daddr ip"): destination_ip, ("arp", "operation"): op,
                ("arp", "daddr ether"): arp_destination,
            })

    def test_saved_listing_binds_the_rules_and_raw_digest(self):
        entries = _saved_fixture()
        # Kernel can group all chain declarations before rules. Use an order
        # independent of the request and do not reuse the generated handles.
        entries = [entries[0], *(entry for entry in entries[1:] if "rule" not in entry),
                   *(entry for entry in entries[1:] if "rule" in entry)]
        for index, entry in enumerate(entries[1:], 50):
            next(iter(entry.values()))["handle"] = index
        raw = _encode(entries)
        facts = inspect_link_firewall(POLICY, ruleset_json=raw)
        self.assertEqual(facts.link_policy_sha256, POLICY.sha256)
        self.assertEqual(facts.rendered_policy_sha256, sha256(render_link_firewall(POLICY)).hexdigest())
        self.assertEqual(facts.ruleset_sha256, sha256(raw).hexdigest())
        self.assertEqual(facts.bridge_name, "fixture_br")
        self.assertEqual(facts.ingress_taps, ("analysis_tap", "simulator_tap"))
        self.assertEqual(facts.nftables_version, "1.1.6")
        self.assertFalse(facts.live_containment_verified)
        with self.assertRaises(LinkFirewallError):
            inspect_link_firewall(replace(POLICY, bridge=LinkBridge("other_bridge", 10)), ruleset_json=raw)

    def test_exclusive_fixture_rejects_unrelated_tables_without_changing_host_inspection(self):
        raw = _encode(_saved_fixture())
        self.assertEqual(
            inspect_link_firewall(POLICY, ruleset_json=raw, exclusive=True),
            inspect_link_firewall(POLICY, ruleset_json=raw),
        )
        listing = _encode([*_saved_fixture(), {"table": {"family": "inet", "name": "other", "handle": 91}}])
        inspect_link_firewall(POLICY, ruleset_json=listing)
        with self.assertRaises(LinkFirewallError):
            inspect_link_firewall(POLICY, ruleset_json=listing, exclusive=True)
        with self.assertRaises(LinkFirewallError):
            inspect_link_firewall(POLICY, ruleset_json=listing, exclusive=0)

    def test_native_dependency_elision(self):
        entries = _saved_fixture()
        for entry in entries:
            rule = entry.get("rule")
            if rule is None:
                continue
            rule["expr"] = [
                expr for expr in rule["expr"]
                if expr.get("match", {}).get("left", {}).get("meta", {}).get("key") not in {"protocol", "iiftype"}
            ]
        inspect_link_firewall(POLICY, ruleset_json=_encode(entries))
        # Outer EtherType matches remain mandatory in both bridge and ingress.
        for family, chain in (("bridge", "forward"), ("netdev", "analysis_ingress")):
            modified = deepcopy(entries)
            del _entries(modified, "rule", family, chain)[0]["expr"][-2]
            with self.subTest(family=family), self.assertRaises(LinkFirewallError):
                inspect_link_firewall(POLICY, ruleset_json=_encode(modified))

    def test_native_payload_order_preserves_the_conjunction_and_final_ethertype(self):
        entries = _saved_fixture()
        field_order = {
            "ip": ("version", "saddr", "daddr"),
            "arp": ("htype", "ptype", "hlen", "plen", "operation", "saddr ether", "saddr ip", "daddr ether", "daddr ip"),
            "ether": ("daddr", "saddr"),
        }
        for rule in _entries(entries, "rule", "bridge", "forward")[:8] + _entries(entries, "rule", "netdev"):
            predicates = rule["expr"][:-2]
            prefix = predicates[:4] if rule["family"] == "bridge" else []
            payload = {}
            for term in predicates:
                field = term["match"]["left"].get("payload")
                if field is not None:
                    payload[field["protocol"], field["field"]] = term
            printed = [
                payload[protocol, name] for protocol, names in field_order.items() for name in names
                if (protocol, name) in payload
            ]
            rule["expr"] = [*prefix, *printed, *rule["expr"][-2:]]
        inspect_link_firewall(POLICY, ruleset_json=_encode(entries))

        rule = _entries(entries, "rule", "bridge", "forward")[0]
        rule["expr"].insert(0, rule["expr"].pop(-2))
        with self.assertRaises(LinkFirewallError):
            inspect_link_firewall(POLICY, ruleset_json=_encode(entries))

    def test_missing_extra_and_reordered_rules_are_rejected(self):
        entries = _saved_fixture()
        first = next(index for index, entry in enumerate(entries) if "rule" in entry)
        forward_indexes = [index for index, entry in enumerate(entries)
                           if entry.get("rule", {}).get("chain") == "forward"]
        reordered = deepcopy(entries)
        reordered[forward_indexes[0]], reordered[forward_indexes[-1]] = (
            reordered[forward_indexes[-1]], reordered[forward_indexes[0]],
        )
        additional = deepcopy(entries[first])
        additional["rule"].update(expr=[{"accept": None}], handle=1000)
        for invalid in (entries[:first] + entries[first + 1:], [*entries, additional], reordered):
            with self.subTest(invalid=invalid is reordered), self.assertRaises(LinkFirewallError):
                inspect_link_firewall(POLICY, ruleset_json=_encode(invalid))

    def test_wrong_hooks_priorities_defaults_and_devices_are_rejected(self):
        for family, chain, field, new_value in (
            ("bridge", "input", "hook", "prerouting"),
            ("bridge", "output", "type", "nat"),
            ("bridge", "forward", "prio", -201),
            ("netdev", "simulator_ingress", "hook", "egress"),
            ("netdev", "analysis_ingress", "policy", "accept"),
            ("netdev", "analysis_ingress", "dev", "analysis*"),
            ("netdev", "analysis_ingress", "dev", ["analysis_tap", "other"]),
        ):
            entries = _saved_fixture()
            _entries(entries, "chain", family, chain)[0][field] = new_value
            with self.subTest(family=family, field=field, value=new_value), self.assertRaises(LinkFirewallError):
                inspect_link_firewall(POLICY, ruleset_json=_encode(entries))
        entries = _saved_fixture()
        entries[:] = [item for item in entries if not any(
            isinstance(value, dict) and value.get("family") == "netdev" for value in item.values()
        )]
        with self.assertRaises(LinkFirewallError):
            inspect_link_firewall(POLICY, ruleset_json=_encode(entries))

    def test_arp_ipv4_protocol_and_mac_changes_are_rejected(self):
        for rule_index, protocol, field, value in (
            (0, "ip", "daddr", "192.0.2.3"),
            (0, "ether", "daddr", "ff:ff:ff:ff:ff:ff"),
            (0, "ether", "type", "ip6"),
            (0, "ip", "version", 4.0),
            (1, "arp", "htype", True),
            (1, "arp", "saddr ip", "0.0.0.0"),
            (1, "arp", "operation", "reply"),
            (3, "arp", "daddr ether", "00:00:00:00:00:00"),
        ):
            entries = _saved_fixture()
            rule = _entries(entries, "rule", "netdev", "analysis_ingress")[rule_index]
            for term in rule["expr"][:-1]:
                match = term["match"]
                if match["left"] == {"payload": {"protocol": protocol, "field": field}}:
                    match["right"] = value
                    break
            else:
                self.fail("Fixture predicate was unavailable")
            with self.subTest(field=field, value=value), self.assertRaises(LinkFirewallError):
                inspect_link_firewall(POLICY, ruleset_json=_encode(entries))

    def test_other_potentially_interacting_hooks_fail_closed(self):
        for family, hook in (("bridge", "prerouting"), ("bridge", "postrouting"), ("netdev", "egress"),
                             ("netdev", "ingress"), ("inet", "ingress")):
            entries = _saved_fixture()
            entries.extend((
                {"table": {"family": family, "name": "other", "handle": 1000}},
                {"chain": {"family": family, "table": "other", "name": "outside", "handle": 1001,
                           "type": "filter", "hook": hook, "prio": -600, "policy": "accept"}},
            ))
            with self.subTest(family=family, hook=hook), self.assertRaises(LinkFirewallError):
                inspect_link_firewall(POLICY, ruleset_json=_encode(entries))
        entries = _saved_fixture()
        entries.extend((
            {"table": {"family": "inet", "name": "other", "handle": 1000}},
            {"chain": {"family": "inet", "table": "other", "name": "outside", "handle": 1001,
                       "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
        ))
        inspect_link_firewall(POLICY, ruleset_json=_encode(entries))
        entries.append({"flowtable": {"family": "inet", "table": "other", "name": "fast", "handle": 1002,
                                      "hook": "ingress", "prio": 0, "dev": "analysis_tap"}})
        with self.assertRaises(LinkFirewallError):
            inspect_link_firewall(POLICY, ruleset_json=_encode(entries))

    def test_saved_envelope_is_bounded_and_rejects_ambiguous_objects(self):
        entries = _saved_fixture()
        strict_fixture = _encode(entries)
        for raw in (b"", b"x" * (MAX_FIREWALL_JSON_BYTES + 1), b"\xff", b"{}", b"[]", strict_fixture[:-1],
                    strict_fixture.replace(b'"version":', b'"version":"fake","version":', 1),
                    strict_fixture.replace(b'"json_schema_version": 1', b'"json_schema_version": true', 1)):
            with self.subTest(size=len(raw)), self.assertRaises(LinkFirewallError):
                inspect_link_firewall(POLICY, ruleset_json=raw)

        for bad_handle in (None, 0, True, "10"):
            modified = deepcopy(entries)
            modified[1]["table"]["handle"] = bad_handle
            with self.subTest(handle=bad_handle), self.assertRaises(LinkFirewallError):
                inspect_link_firewall(POLICY, ruleset_json=_encode(modified))
        modified = deepcopy(entries)
        modified[1]["table"]["flags"] = ["dormant"]
        with self.assertRaises(LinkFirewallError):
            inspect_link_firewall(POLICY, ruleset_json=_encode(modified))


if __name__ == "__main__":
    unittest.main()
