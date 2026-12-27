# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline validation of closed, per-machine network environment plans."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest

from chameleon.config import ConfigurationError, read_json_object
from chameleon.network_environment import MachineAllowRule, validate_network_environment


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def world(profile):
    return read_json_object(EXAMPLES / f"{profile}.v1.json")


def machine(identifier, network, address, profile, dns, http):
    return {"id": identifier, "network": network, "address": address, "world": world(profile), "dns": dns, "http": http}


def grant(source, destination, protocol, port):
    return {"source": source, "destination": destination, "protocol": protocol, "port": port}


def enterprise():
    return {
        "version": 1,
        "name": "enterprise-sandbox",
        "networks": [
            {"id": "finance", "subnet": "10.60.2.0/24"},
            {"id": "engineering", "subnet": "10.60.1.0/24"},
            {"id": "inspection", "subnet": "192.0.2.0/24"},
        ],
        "machines": [
            machine("vault", None, None, "blackout", None, None),
            machine("fin-client", "finance", "10.60.2.10", "broken-internet", "shared-dns", "shared-web"),
            machine("dev-client", "engineering", "10.60.1.10", "ghost-internet", "shared-dns", "shared-web"),
            machine("dev-worker", "engineering", "10.60.1.11", "slow-internet", "shared-dns", "shared-web"),
            machine("inspector", "inspection", "192.0.2.10", "custom", None, "shared-web"),
        ],
        "services": [
            {"id": "shared-web", "kind": "http", "frontends": [
                {"network": "inspection", "address": "192.0.2.80"},
                {"network": "finance", "address": "10.60.2.80"},
                {"network": "engineering", "address": "10.60.1.80"},
            ]},
            {"id": "shared-dns", "kind": "dns", "frontends": [
                {"network": "finance", "address": "10.60.2.53"},
                {"network": "engineering", "address": "10.60.1.53"},
            ]},
        ],
        "allow": [
            grant("fin-client", "dev-worker", "tcp", 443),
            grant("dev-client", "dev-worker", "udp", 65535),
            grant("dev-client", "dev-worker", "tcp", 8443),
        ],
    }


def reverse_collections(value):
    if isinstance(value, dict):
        return {key: reverse_collections(item) for key, item in reversed(tuple(value.items()))}
    if isinstance(value, list):
        return [reverse_collections(item) for item in reversed(value)]
    return value


class NetworkEnvironmentTests(unittest.TestCase):
    def assert_rejects(self, cases):
        for path, value in cases:
            with self.subTest(path=path, value=value):
                data = enterprise()
                parent = data
                for field in path[:-1]:
                    parent = parent[field]
                parent[path[-1]] = value
                with self.assertRaises(ConfigurationError):
                    validate_network_environment(data)

    def test_enterprise_plan_keeps_per_machine_worlds_and_segment_specific_shared_services(self):
        plan = validate_network_environment(enterprise())
        effective = plan.settings()
        self.assertEqual([entry["id"] for entry in effective["networks"]], ["engineering", "finance", "inspection"])
        machines = {entry["id"]: entry for entry in effective["machines"]}
        self.assertEqual({name: item["world"]["name"] for name, item in machines.items()}, {
            "dev-client": "ghost-internet", "dev-worker": "slow-internet", "fin-client": "broken-internet",
            "inspector": "custom", "vault": "blackout",
        })
        self.assertEqual(tuple(machines["vault"][key] for key in ("network", "address", "dns", "http")), (None,) * 4)
        self.assertEqual(machines["dev-client"]["world"]["network"]["latency_ms"], 0)
        self.assertEqual(machines["dev-worker"]["world"]["network"]["latency_ms"], 150)
        self.assertEqual(machines["fin-client"]["world"]["network"]["dns"]["response"], "nxdomain")
        self.assertIsNone(machines["inspector"]["dns"])
        self.assertEqual([entry["id"] for entry in effective["services"]], ["shared-dns", "shared-web"])
        for service, expected in zip(effective["services"], (
            [("engineering", "10.60.1.53"), ("finance", "10.60.2.53")],
            [("engineering", "10.60.1.80"), ("finance", "10.60.2.80"), ("inspection", "192.0.2.80")],
        ), strict=True):
            self.assertEqual([(entry["network"], entry["address"]) for entry in service["frontends"]], expected)
        machines["dev-client"]["dns"] = "changed-outside-plan"
        self.assertEqual(plan.settings()["machines"][0]["dns"], "shared-dns")

    def test_rate_limits_are_explicit_on_every_v2_machine_and_change_only_the_plan(self):
        doc = enterprise()
        original = validate_network_environment(doc)
        doc["version"] = 2
        for machine in doc["machines"]:
            machine["rate_bps"] = None
        with self.assertRaises(ConfigurationError):
            validate_network_environment(doc)
        for rate in (8000, 1_000_000_000):
            doc["machines"][2]["rate_bps"] = rate
            plan = validate_network_environment(doc)
            self.assertEqual(plan, validate_network_environment(reverse_collections(doc)))
            self.assertNotEqual(plan.sha256, original.sha256)
            self.assertEqual(plan.rules, original.rules)
            uncapped = plan.settings()
            uncapped["version"] = 1
            for machine in uncapped["machines"]:
                self.assertEqual(machine.pop("rate_bps"), rate if machine["id"] == "dev-client" else None)
            self.assertEqual(validate_network_environment(uncapped), original)
        with self.assertRaises(ConfigurationError):
            validate_network_environment(dict(doc, version=1))
        for invalid in (False, True, "8000", 8000.0, 0, 7999, 1_000_000_001):
            doc["machines"][1]["rate_bps"] = invalid
            with self.subTest(rate=invalid), self.assertRaises(ConfigurationError):
                validate_network_environment(doc)
        doc["machines"][1]["rate_bps"] = None
        doc["machines"][0]["rate_bps"] = 64_000
        with self.assertRaises(ConfigurationError):
            validate_network_environment(doc)
        del doc["machines"][0]["rate_bps"]
        with self.assertRaises(ConfigurationError):
            validate_network_environment(doc)

    def test_rate_example_preserves_directed_peer_policy(self):
        plan = validate_network_environment(read_json_object(EXAMPLES / "networks" / "rate-limited.v2.json"))
        self.assertEqual({m["id"]: m["rate_bps"] for m in plan.settings()["machines"]},
                         {"sender": 32_000, "receiver": None})
        self.assertTrue(plan.allows_machine_flow("sender", "receiver", "udp", 40532))
        self.assertFalse(plan.allows_machine_flow("receiver", "sender", "udp", 40532))

    def test_outage_requires_a_bounded_window_on_an_attached_healthy_frontend(self):
        doc = enterprise()
        doc["version"] = 4
        for host in doc["machines"]:
            host.update(rate_bps=None, http_proxy=False, http_outage=None)
        selected = doc["machines"][2]
        for invalid in (None, [], False, {}, {"first": 1}, {"first": True, "count": 1},
                        {"first": 0, "count": 1}, {"first": 7, "count": 2}, {"first": 1, "count": 0},
                        {"first": 1, "count": 2, "repeat": True}):
            selected["http_outage"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ConfigurationError):
                validate_network_environment(doc)
        selected["http_outage"] = {"first": 7, "count": 1}
        selected.update(http_proxy=True, rate_bps=32_000)
        plan = validate_network_environment(doc)
        self.assertEqual(plan, validate_network_environment(reverse_collections(doc)))
        for invalid in (0, 1):  # Blackout and permanent HTTP 503
            doc["machines"][invalid]["http_outage"] = selected["http_outage"]
            with self.assertRaisesRegex(ConfigurationError, "http_outage"):
                validate_network_environment(doc)
            doc["machines"][invalid]["http_outage"] = None
        with self.assertRaises(ConfigurationError):
            validate_network_environment(dict(doc, version=3))
        del doc["machines"][1]["http_outage"]
        with self.assertRaises(ConfigurationError):
            validate_network_environment(doc)

    def test_proxy_requires_explicit_v3_selection_and_an_attached_http_service(self):
        doc = enterprise()
        doc["version"] = 3
        for machine in doc["machines"]:
            machine.update(http_proxy=False, rate_bps=None)
        with self.assertRaises(ConfigurationError):
            validate_network_environment(doc)
        proxy = doc["machines"][2]
        proxy["http_proxy"] = True
        for rate in (None, 128_000):
            proxy["rate_bps"] = rate
            plan = validate_network_environment(doc)
            self.assertEqual(validate_network_environment(plan.settings()), plan)
            self.assertEqual(plan, validate_network_environment(reverse_collections(doc)))
        for version in (1, 2):
            with self.assertRaises(ConfigurationError):
                validate_network_environment(dict(doc, version=version))
        for value in ("true", None, 0, 1, True):
            doc["machines"][0]["http_proxy"] = value
            with self.subTest(detached=value), self.assertRaises(ConfigurationError):
                validate_network_environment(doc)
        del doc["machines"][0]["http_proxy"]
        with self.assertRaises(ConfigurationError):
            validate_network_environment(doc)
        doc["machines"][0]["http_proxy"] = False
        proxy["world"] = world("custom")
        proxy["world"]["network"]["http"] = {"enabled": False}
        proxy["world"]["network"]["dns"] = {"mode": "simulated", "response": "address"}
        proxy["http"] = None
        with self.assertRaisesRegex(ConfigurationError, "HTTP frontend"):
            validate_network_environment(doc)

    def test_rule_list_only_grants_explicit_direction_protocol_and_port(self):
        data = enterprise()
        plan = validate_network_environment(data)
        self.assertTrue(all(isinstance(rule, MachineAllowRule) for rule in plan.rules))
        self.assertEqual([(r.source, r.destination, r.protocol, r.port) for r in plan.rules], [
            ("dev-client", "dev-worker", "tcp", 8443),
            ("dev-client", "dev-worker", "udp", 65535),
            ("fin-client", "dev-worker", "tcp", 443),
        ])
        self.assertTrue(plan.allows_machine_flow("fin-client", "dev-worker", "tcp", 443))
        self.assertFalse(plan.allows_machine_flow("dev-worker", "fin-client", "tcp", 443))
        self.assertFalse(plan.allows_machine_flow("dev-client", "dev-worker", "udp", 8443))
        self.assertFalse(plan.allows_machine_flow("dev-client", "shared-dns", "udp", 53))
        self.assertFalse(plan.allows_machine_flow("vault", "dev-worker", "tcp", 443))
        restrict = deepcopy(data)
        restrict["allow"] = []
        restricted = validate_network_environment(restrict)
        self.assertEqual(restricted.rules, ())
        self.assertFalse(restricted.allows_machine_flow("fin-client", "dev-worker", "tcp", 443))
        self.assertNotEqual(restricted.sha256, plan.sha256)

    def test_stable_canonical_document_after_reordering_and_resolving_defaults(self):
        document = enterprise()
        original = validate_network_environment(document)
        reordered = reverse_collections(document)
        self.assertEqual(validate_network_environment(reordered), original)
        self.assertEqual(validate_network_environment(original.settings()), original)
        self.assertEqual(original.sha256, hashlib.sha256(original.canonical_json).hexdigest())
        self.assertEqual(original.canonical_json,
                         json.dumps(original.settings(), sort_keys=True, separators=(",", ":")).encode("utf-8"))
        del document["machines"][2]["world"]["experiment"]["timeout_seconds"]
        self.assertEqual(validate_network_environment(document), original)
        document["machines"][2]["world"]["experiment"]["timeout_seconds"] = 61
        self.assertNotEqual(validate_network_environment(document).sha256, original.sha256)

    def test_unbound_and_cross_segment_service_references_fail_closed(self):
        self.assert_rejects([
            (("machines", 1, "dns"), None),
            (("machines", 1, "http"), "unknown-service"),
            (("machines", 1, "dns"), "shared-web"),
            (("machines", 4, "dns"), "shared-dns"),
            (("services", 1, "frontends"), [{"network": "engineering", "address": "10.60.1.53"}]),
            (("services", 0, "frontends", 0, "network"), "unknown-network"),
            (("services", 0, "frontends", 0, "address"), "10.60.1.88"),
            (("machines", 1, "network"), "unknown-network"),
            (("machines", 1, "address"), "10.60.1.70"),
        ])

    def test_rejects_duplicate_ids_rules_frontends_and_addresses(self):
        self.assert_rejects([
            (("networks", 1, "id"), "finance"),
            (("machines", 3, "id"), "dev-client"),
            (("services", 1, "id"), "shared-web"),
            (("machines", 3, "address"), "10.60.1.10"),
            (("services", 0, "frontends", 2, "address"), "10.60.1.10"),
            (("services", 0, "frontends", 2, "address"), "10.60.1.53"),
            (("services", 1, "frontends"), [
                {"network": "finance", "address": "10.60.2.53"},
                {"network": "finance", "address": "10.60.2.54"},
                {"network": "engineering", "address": "10.60.1.53"},
            ]),
            (("allow",), [grant("dev-client", "dev-worker", "tcp", 8443)] * 2),
        ])

    def test_detached_machine_cannot_gain_an_attachment_service_or_flow(self):
        self.assert_rejects([
            (("machines", 0, "network"), "inspection"),
            (("machines", 0, "address"), "192.0.2.45"),
            (("machines", 0, "dns"), "shared-dns"),
            (("machines", 0, "http"), "shared-web"),
            (("allow", 0, "source"), "vault"),
            (("allow", 0, "destination"), "vault"),
            (("allow", 0, "source"), "shared-dns"),
            (("allow", 0, "destination"), "unknown-vm"),
            (("allow", 0, "source"), "dev-worker"),
        ])
        plan = validate_network_environment({
            "version": 1, "name": "offline-control", "networks": [],
            "machines": [machine("vault", None, None, "blackout", None, None)], "services": [], "allow": [],
        })
        self.assertEqual(plan.settings()["networks"], [])
        self.assertEqual(plan.rules, ())

    def test_refuses_overlapping_public_noncanonical_and_non_host_addresses(self):
        self.assert_rejects([
            (("networks", 0, "subnet"), "10.60.0.0/16"),
            (("networks", 2, "subnet"), "192.0.2.1/24"),
            (("networks", 2, "subnet"), "192.0.2.0/31"),
            (("networks", 2, "subnet"), "2001:db8::/64"),
            (("networks", 2, "subnet"), "100.64.0.0/24"),
            (("machines", 4, "address"), "192.0.2.0"),
            (("machines", 4, "address"), "192.0.2.255"),
            (("machines", 4, "address"), "192.0.2.010"),
            (("services", 0, "frontends", 0, "address"), "192.0.2.255"),
        ])

    def test_refuses_hidden_uplinks_unknown_fields_and_malformed_versions_or_ports(self):
        self.assert_rejects([
            (("uplink",), "host-bridge"),
            (("networks", 0, "gateway"), "10.60.2.1"),
            (("machines", 1, "profile_sha256"), "0" * 64),
            (("machines", 1, "world", "network", "external_access"), True),
            (("services", 0, "forwarder"), "external"),
            (("services", 0, "frontends", 0, "native_interface"), "physical-uplink"),
            (("allow", 0, "bidirectional"), True),
            (("version",), True),
            (("version",), 2),
            (("allow", 0, "port"), True),
            (("allow", 0, "port"), 0),
            (("allow", 0, "port"), 65536),
            (("allow", 0, "port"), "443"),
            (("allow", 0, "protocol"), "icmp"),
            (("machines", 2, "world"), "ghost-internet"),
            (("services", 1, "frontends"), []),
            (("services", 1, "kind"), "upstream-dns"),
            (("machines",), []),
        ])
        missing = enterprise()
        del missing["machines"][2]["dns"]
        with self.assertRaises(ConfigurationError):
            validate_network_environment(missing)

    def test_machine_count_and_rule_count_accept_boundaries_and_reject_overflow(self):
        detached = machine("offline", None, None, "blackout", None, None)
        document = {
            "version": 1, "name": "capacity-control", "networks": [], "services": [], "allow": [],
            "machines": [detached | {"id": f"offline-{index:03}"} for index in range(128)],
        }
        self.assertEqual(len(validate_network_environment(document).settings()["machines"]), 128)
        document["machines"].append(detached | {"id": "extra-machine"})
        with self.assertRaises(ConfigurationError):
            validate_network_environment(document)

        flows = enterprise()
        flows["allow"] = [grant("dev-client", "dev-worker", "tcp", port) for port in range(1, 513)]
        plan = validate_network_environment(flows)
        self.assertEqual(len(plan.rules), 512)
        self.assertTrue(plan.allows_machine_flow("dev-client", "dev-worker", "tcp", 1))
        self.assertFalse(plan.allows_machine_flow("dev-client", "dev-worker", "tcp", True))
        flows["allow"].append(grant("dev-client", "dev-worker", "tcp", 513))
        with self.assertRaises(ConfigurationError):
            validate_network_environment(flows)

    def test_config_size_limit_applies_even_within_individual_collection_caps(self):
        data = enterprise()
        template = data["machines"][2]
        data["machines"] = [
            template | {"id": f"engineering-machine-{host:03}", "address": f"10.60.1.{host}"}
            for host in range(1, 131) if host not in (53, 80)
        ]
        data["allow"] = [
            grant("engineering-machine-001", "engineering-machine-002", "tcp", port) for port in range(1, 513)
        ]
        with self.assertRaisesRegex(ConfigurationError, "configuration byte limit"):
            validate_network_environment(data)
