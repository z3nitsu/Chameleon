# SPDX-License-Identifier: GPL-3.0-or-later
"""Full-plan capabilities are independent of any adapter's qualification scope."""

import unittest
from dataclasses import replace

from chameleon.config import ConfigurationError
from chameleon.network_capabilities import NetworkCapability as Capability, NetworkRequirement, network_requirements
from chameleon.network_environment import validate_network_environment
from test_network_environment import enterprise, reverse_collections
from test_network_policy import FINANCE, GHOST, SLOW


class NetworkCapabilityTests(unittest.TestCase):
    def test_canonical_requirements_include_selected_services_flows_and_only_active_shaping(self):
        document = enterprise()
        document["services"].append({
            "id": "unused-dns", "kind": "dns", "frontends": [{"network": "finance", "address": "10.60.2.54"}],
        })
        plan = validate_network_environment(document)
        actual = network_requirements(plan)
        expected = {
            *(NetworkRequirement(capability, machine, service_id="shared-dns")
              for machine in (GHOST, FINANCE, SLOW) for capability in (Capability.DNS_UDP, Capability.DNS_TCP)),
            *(NetworkRequirement(Capability.HTTP_TCP, machine, service_id="shared-web")
              for machine in (GHOST, FINANCE, SLOW, "inspector")),
            NetworkRequirement(Capability.PEER_TCP, FINANCE, peer_id=SLOW, destination_port=443),
            NetworkRequirement(Capability.PEER_TCP, GHOST, peer_id=SLOW, destination_port=8443),
            NetworkRequirement(Capability.PEER_UDP, GHOST, peer_id=SLOW, destination_port=65535),
            NetworkRequirement(Capability.LATENCY, SLOW),
            NetworkRequirement(Capability.SEEDED_LOSS, SLOW),
            NetworkRequirement(Capability.LATENCY, "inspector"),
        }
        self.assertEqual(set(actual), expected)
        self.assertEqual(len(actual), len(expected))
        self.assertEqual({item.capability.value for item in actual},
                         {"dns-udp", "dns-tcp", "http-tcp", "peer-udp", "peer-tcp", "latency", "seeded-loss"})
        self.assertEqual(actual, network_requirements(validate_network_environment(reverse_collections(document))))

    def test_blackout_without_attached_services_needs_no_network_capability(self):
        document = enterprise()
        document["machines"] = [machine for machine in document["machines"] if machine["id"] == "vault"]
        document["networks"] = []
        document["services"] = []
        document["allow"] = []
        self.assertEqual(network_requirements(validate_network_environment(document)), ())

    def test_rejects_unvalidated_inputs_and_forged_canonical_rule_projections(self):
        document = enterprise()
        plan = validate_network_environment(document)
        first, *other = plan.rules
        for invalid in (
            document, replace(plan, canonical_json=plan.canonical_json + b"\n"),
            replace(plan, rules=tuple(other)), replace(plan, rules=(replace(first, port=float(first.port)), *other)),
        ):
            with self.subTest(invalid=type(invalid).__name__), self.assertRaises(ConfigurationError):
                network_requirements(invalid)


if __name__ == "__main__":
    unittest.main()
