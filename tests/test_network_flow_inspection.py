# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect the fixed enterprise topology through the configured network policy."""

from dataclasses import replace
from pathlib import Path
import unittest

from chameleon.config import ConfigurationError, read_json_object
from chameleon.network_environment import validate_network_environment
from chameleon.network_flow_inspection import inspect_network_flow
from chameleon.simulation import DNS_PORT, HTTP_PORT


_EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "enterprise-network.v1.json"
_DIRECTED_FLOW = {"source": "workstation-a", "destination_address": "10.40.20.10", "protocol": "tcp", "port": 8443}
_UNSHAPED = {"delay_ms": 0, "packet_loss_percent": 0, "loss_seed": None}


class ConfiguredNetworkFlowTests(unittest.TestCase):
    def setUp(self):
        self.plan = validate_network_environment(read_json_object(_EXAMPLE))

    def inspect(self, source, destination, protocol, port):
        return inspect_network_flow(self.plan, {"source": source, "destination_address": destination, "protocol": protocol, "port": port})

    def test_exact_directed_grant_to_peer_and_no_reverse_or_port_inference(self):
        granted = inspect_network_flow(self.plan, _DIRECTED_FLOW)
        self.assertEqual(granted, {
            "scope": "configured-network-policy", "environment_sha256": self.plan.sha256, "flow": _DIRECTED_FLOW,
            "source": {"network_id": "staff", "address": "10.40.10.10"},
            "decision": {"kind": "peer", "destination": "application-server", "network_id": "applications"},
            "shaping": _UNSHAPED,
        })
        for flow in (
            _DIRECTED_FLOW | {"source": "application-server", "destination_address": "10.40.10.10"},
            _DIRECTED_FLOW | {"protocol": "udp"}, _DIRECTED_FLOW | {"port": 8444},
            _DIRECTED_FLOW | {"source": "workstation-b"},
        ):
            with self.subTest(flow=flow):
                result = inspect_network_flow(self.plan, flow)
                self.assertEqual(result["decision"], {"kind": "denied", "reason": "no-matching-policy"})
                self.assertIsNone(result["shaping"])

    def test_service_variants_and_shaping_follow_each_source_machine(self):
        for source, response, answer, status in (
            ("workstation-a", "address", "10.40.10.3", 200), ("workstation-b", "nxdomain", None, 503),
        ):
            with self.subTest(source=source):
                for protocol in ("udp", "tcp"):
                    dns = self.inspect(source, "10.40.10.2", protocol, DNS_PORT)
                    self.assertEqual(dns["decision"], {
                        "kind": "dns", "service": "offline-dns", "response": response, "answer_address": answer,
                    })
                    self.assertEqual(dns["shaping"], _UNSHAPED)
                http = self.inspect(source, "10.40.10.3", "tcp", HTTP_PORT)
                self.assertEqual(http["decision"], {"kind": "http", "service": "offline-http", "status_code": status})
                self.assertEqual(http["shaping"], _UNSHAPED)

        shaped = self.inspect("application-server", "10.40.20.2", "udp", DNS_PORT)
        self.assertEqual(shaped["decision"], {
            "kind": "dns", "service": "offline-dns", "response": "address", "answer_address": "10.40.20.3",
        })
        self.assertEqual(shaped["shaping"], {"delay_ms": 250, "packet_loss_percent": 5, "loss_seed": 17})

    def test_only_allowed_flows_expose_the_source_link_rate(self):
        doc = self.plan.settings()
        doc["version"] = 2
        for machine in doc["machines"]:
            machine["rate_bps"] = 64_000 if machine["id"] == "workstation-a" else None
        self.plan = validate_network_environment(doc)
        self.assertEqual(inspect_network_flow(self.plan, _DIRECTED_FLOW)["shaping"], dict(_UNSHAPED, rate_bps=64_000))
        self.assertIsNone(inspect_network_flow(self.plan, _DIRECTED_FLOW | {"port": 8444})["shaping"])
        self.assertEqual(self.inspect("workstation-b", "10.40.10.2", "udp", DNS_PORT)["shaping"], _UNSHAPED)

    def test_outage_is_visible_only_on_the_enrolled_http_flow(self):
        doc = read_json_object(_EXAMPLE.parent / "networks" / "http-outage.v4.json")
        self.plan = validate_network_environment(doc)
        output = self.inspect("sender", "192.0.2.80", "tcp", HTTP_PORT)
        self.assertEqual(output["decision"], {"kind": "http", "service": "fixture-http", "status_code": 200,
                                              "http_outage": {"first": 2, "count": 1}})
        self.assertEqual(output["shaping"]["rate_bps"], 32_000)
        control = self.inspect("receiver", "198.51.100.80", "tcp", HTTP_PORT)
        self.assertEqual(control["decision"], {"kind": "http", "service": "fixture-http", "status_code": 200})
        self.assertEqual(self.inspect("sender", "198.51.100.80", "tcp", HTTP_PORT)["decision"]["kind"], "denied")

    def test_proxy_replaces_only_the_selected_source_service(self):
        doc = self.plan.settings()
        doc["version"] = 3
        for machine in doc["machines"]:
            machine.update(http_proxy=machine["id"] == "workstation-a", rate_bps=None)
        self.plan = validate_network_environment(doc)
        for machine, allowed, denied, mode, status in (
            ("workstation-a", 3128, HTTP_PORT, "http-proxy", 200),
            ("workstation-b", HTTP_PORT, 3128, "http", 503),
        ):
            self.assertEqual(self.inspect(machine, "10.40.10.3", "tcp", allowed)["decision"],
                             {"kind": mode, "service": "offline-http", "status_code": status})
            self.assertIsNone(self.inspect(machine, "10.40.10.3", "tcp", denied)["shaping"])
            self.assertIsNone(self.inspect(machine, "10.40.10.3", "udp", allowed)["shaping"])

    def test_other_segment_frontends_and_outside_topology_are_denied(self):
        for destination, protocol, port in (
            ("10.40.20.2", "udp", DNS_PORT), ("10.40.20.3", "tcp", HTTP_PORT),
            ("10.40.10.3", "udp", HTTP_PORT), ("203.0.113.7", "tcp", 65535), ("8.8.8.8", "udp", DNS_PORT),
        ):
            with self.subTest(destination=destination, port=port):
                result = self.inspect("workstation-a", destination, protocol, port)
                self.assertEqual(result["decision"], {"kind": "denied", "reason": "no-matching-policy"})
                self.assertEqual(result["source"], {"network_id": "staff", "address": "10.40.10.10"})
                self.assertIsNone(result["shaping"])

    def test_detached_blackout_has_explicit_reason_and_no_address_or_shaping(self):
        reported = self.inspect("offline-control", "10.40.10.2", "udp", DNS_PORT)
        self.assertEqual(reported["decision"], {"kind": "denied", "reason": "detached-source"})
        self.assertEqual(reported["source"], {"network_id": None, "address": None})
        self.assertIsNone(reported["shaping"])

    def test_invalid_queries_and_unknown_source_are_configuration_errors(self):
        invalid_queries = (
            [], None, {"source": "workstation-a"}, _DIRECTED_FLOW | {"unknown": None},
            *(_DIRECTED_FLOW | {"source": value} for value in ("absent", "Workstation-A", "../staff", True, "x" * 65)),
            *(_DIRECTED_FLOW | {"destination_address": value} for value in (
                "10.40.020.10", " 10.40.20.10", "10.40.20.10:8443", "10.40.20.10/32", "::1", "10.4", "0x0a28140a", 1,
            )),
            *(_DIRECTED_FLOW | {"protocol": value} for value in ("TCP", "icmp", ["tcp"])),
            *(_DIRECTED_FLOW | {"port": value} for value in (0, -1, 65536, True, 8443.0, "8443")),
        )
        for query in invalid_queries:
            with self.subTest(query=query), self.assertRaises(ConfigurationError):
                inspect_network_flow(self.plan, query)

    def test_a_manually_inconsistent_plan_cannot_supply_an_answer(self):
        for plan in (self.plan.settings(), replace(self.plan, canonical_json=b"{}"), replace(self.plan, rules=())):
            with self.subTest(plan=type(plan).__name__), self.assertRaises(ConfigurationError):
                inspect_network_flow(plan, _DIRECTED_FLOW)
