# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify explicit ingress drop observations in the disposable bridge fixture."""

from hashlib import sha256
import json
import unittest

from chameleon.link_control_evidence import bridge_frame_policy
from chameleon.link_drop_counters import DropCounter, inspect_counted_firewall, render_counted_firewall
from chameleon.link_firewall import (
    MAX_FIREWALL_JSON_BYTES, LinkFirewallError, inspect_link_firewall, render_link_firewall,
)
from chameleon.simulator_link import SimulatorLinkPolicy
from test_link_firewall import POLICY, _encode, _entries, _saved_fixture


_POLICY = bridge_frame_policy(2)
_CHAINS = ("analysis_ingress", "simulator_ingress")


def counted_listing(
    policy: SimulatorLinkPolicy, analysis: tuple[int, int] = (0, 0), simulator: tuple[int, int] = (0, 0),
) -> bytes:
    """Synthesize native handles and a (packets, bytes) pair per terminal drop."""
    entries = _saved_fixture(policy)
    for handle, chain, (packets, size) in zip((101, 102), _CHAINS, (analysis, simulator), strict=True):
        entries.append({"rule": {
            "family": "netdev", "table": "chameleon_link", "chain": chain, "handle": handle,
            "expr": [{"counter": {"packets": packets, "bytes": size}}, {"drop": None}],
        }})
    return _encode(entries)


def _listing() -> list[dict]:
    return json.loads(counted_listing(_POLICY))["nftables"]


class LinkDropCounterTests(unittest.TestCase):
    def inspect(self, raw):
        return inspect_counted_firewall(_POLICY, ruleset_json=raw)

    def refuse(self, entries):
        with self.assertRaises(LinkFirewallError):
            self.inspect(_encode(entries))

    def test_renderer_only_adds_terminal_drops_and_keeps_default_drop(self):
        rendered = render_counted_firewall(_POLICY)
        self.assertEqual(rendered, render_counted_firewall(_POLICY))
        base = json.loads(render_link_firewall(_POLICY))["nftables"]
        commands = json.loads(rendered)["nftables"]
        self.assertEqual(commands[:-2], base)
        for command, chain in zip(commands[-2:], _CHAINS, strict=True):
            self.assertEqual(command, {"add": {"rule": {
                "family": "netdev", "table": "chameleon_link", "chain": chain,
                "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"drop": None}],
            }}})
            self.assertEqual(_entries(_listing(), "chain", "netdev", chain)[0]["policy"], "drop")
        with self.assertRaises(LinkFirewallError):
            self.inspect(rendered)

    def test_deployed_and_qualification_profiles_do_not_substitute_for_each_other(self):
        self.refuse(_saved_fixture(_POLICY))
        for exclusive in (False, True):
            with self.subTest(exclusive=exclusive), self.assertRaises(LinkFirewallError):
                inspect_link_firewall(_POLICY, ruleset_json=counted_listing(_POLICY), exclusive=exclusive)
        with self.assertRaises(LinkFirewallError):
            self.inspect(counted_listing(POLICY))

    def test_digest_pins_original_bytes_and_all_stable_listing_data(self):
        zero = counted_listing(_POLICY)
        raw = counted_listing(_POLICY, (6, 321), (1, 46))
        facts = self.inspect(raw)
        self.assertFalse(facts.live_containment_verified)
        self.assertEqual(facts.nftables_version, "1.1.6")
        self.assertEqual(facts.analysis, DropCounter(101, 6, 321))
        self.assertEqual(facts.simulator, DropCounter(102, 1, 46))
        self.assertEqual(facts.rendered_policy_sha256, sha256(render_counted_firewall(_POLICY)).hexdigest())
        self.assertEqual(facts.ruleset_sha256, sha256(raw).hexdigest())
        canonical = json.dumps(json.loads(zero), sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(facts.stable_sha256, sha256(canonical).hexdigest())
        self.assertEqual(facts.stable_sha256, self.inspect(zero).stable_sha256)
        self.assertNotEqual(facts.ruleset_sha256, self.inspect(zero).ruleset_sha256)
        entries = _listing()
        entries[0]["metainfo"]["release_name"] = "other"
        self.assertNotEqual(facts.stable_sha256, self.inspect(_encode(entries)).stable_sha256)
        for index in (1, 2, 5, -2, -1):
            entries = _listing()
            next(iter(entries[index].values()))["handle"] = 900
            self.assertNotEqual(facts.stable_sha256, self.inspect(_encode(entries)).stable_sha256)
        entries = _listing()
        entries[-2], entries[-1] = entries[-1], entries[-2]
        self.assertNotEqual(facts.stable_sha256, self.inspect(_encode(entries)).stable_sha256)

    def test_native_grouping_and_elision_retain_exact_terminal_drop_attribution(self):
        entries = json.loads(counted_listing(_POLICY, (1, 46), (2, 110)))["nftables"]
        for rule in _entries(entries, "rule", "netdev"):
            rule["expr"] = [
                term for term in rule["expr"]
                if term.get("match", {}).get("left", {}).get("meta", {}).get("key") not in {"protocol", "iiftype"}
            ]
        first = next(i for i, e in enumerate(entries) if e.get("rule", {}).get("chain") == _CHAINS[1])
        entries.insert(first, entries.pop(-2))
        facts = self.inspect(_encode(entries))
        self.assertEqual((facts.analysis, facts.simulator), (DropCounter(101, 1, 46), DropCounter(102, 2, 110)))

    def test_counter_fields_are_exact_unsigned_integers(self):
        largest = 2**64 - 1
        facts = self.inspect(counted_listing(_POLICY, (largest, largest)))
        self.assertEqual(facts.analysis, DropCounter(101, largest, largest))
        for index in (-2, -1):
            for field in ("packets", "bytes"):
                for value in (None, False, True, -1, 2**64, 0.0, "0", [], {}):
                    entries = _listing()
                    entries[index]["rule"]["expr"][0]["counter"][field] = value
                    with self.subTest(index=index, field=field, value=value):
                        self.refuse(entries)
            for value in (None, "named", [], {}, {"packets": 1}, {"bytes": 1}, {"packets": 0, "bytes": 0, "x": 1}):
                entries = _listing()
                entries[index]["rule"]["expr"][0]["counter"] = value
                with self.subTest(index=index, counter=value):
                    self.refuse(entries)

    def test_handles_are_required_and_unique_within_the_enrolled_rules(self):
        for index in (-2, -1):
            other = -1 if index == -2 else -2
            existing = _entries(_listing(), "rule", "netdev")[0]["handle"]
            for handle in (False, True, 0, -1, 2**63, "100", 100.0, _listing()[other]["rule"]["handle"], existing):
                entries = _listing()
                entries[index]["rule"]["handle"] = handle
                with self.subTest(index=index, handle=handle):
                    self.refuse(entries)
            entries = _listing()
            del entries[index]["rule"]["handle"]
            self.refuse(entries)

    def test_counter_must_immediately_precede_unconditional_last_drop(self):
        count = {"counter": {"packets": 0, "bytes": 0}}
        drop = {"drop": None}
        for index, chain in ((-2, _CHAINS[0]), (-1, _CHAINS[1])):
            for expr in (
                [], [drop], [count], [drop, count], [count, {"accept": None}], [count, {"drop": False}],
                [count, count, drop], [None, drop], [{**count, "other": None}, drop],
            ):
                entries = _listing()
                entries[index]["rule"]["expr"] = expr
                with self.subTest(chain=chain, expr=expr):
                    self.refuse(entries)
            entries = _listing()
            del entries[index]
            self.refuse(entries)
            entries = _listing()
            before = next(i for i, e in enumerate(entries) if e.get("rule", {}).get("chain") == chain)
            entries.insert(before, entries.pop(index))
            self.refuse(entries)
            entries = _listing()
            entries.append({"rule": {**entries[index]["rule"], "handle": 200}})
            self.refuse(entries)

    def test_rules_and_namespace_are_exclusive(self):
        self.refuse([*_listing(), {"table": {"family": "inet", "name": "other", "handle": 400}}])
        entries = _listing()
        _entries(entries, "rule", "bridge", "input")[0]["expr"][-1] = {"accept": None}
        self.refuse(entries)
        entries = _listing()
        _entries(entries, "chain", "netdev", _CHAINS[1])[0]["policy"] = "accept"
        self.refuse(entries)
        entries = _listing()
        _entries(entries, "rule", "netdev", _CHAINS[0])[0]["expr"].insert(-1, {"counter": {"packets": 0, "bytes": 0}})
        self.refuse(entries)

    def test_listing_envelope_is_strict_and_bounded(self):
        raw = counted_listing(_POLICY)
        for malformed in (
            b"", raw[:-1], b"[]", raw.replace(b'"packets":', b'"packets":3,"packets":', 1),
            raw.ljust(MAX_FIREWALL_JSON_BYTES + 1),
            raw.replace(b'"json_schema_version": 1', b'"json_schema_version": 2'),
        ):
            with self.subTest(size=len(malformed)), self.assertRaises(LinkFirewallError):
                self.inspect(malformed)


if __name__ == "__main__":
    unittest.main()
