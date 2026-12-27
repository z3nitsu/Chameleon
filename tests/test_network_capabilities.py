# SPDX-License-Identifier: GPL-3.0-or-later
"""Full-plan capabilities are independent of any adapter's qualification scope."""

import unittest
from dataclasses import replace

from chameleon.config import ConfigurationError
from chameleon.network_capabilities import NetworkCapability as Capability, NetworkRequirement, network_requirements
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_network_scope import require_qemu_network_scope, unsupported_qemu_network_requirements
from chameleon.qemu_stream_network import QemuFrameStreamError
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

    def test_rate_cap_requires_a_complete_shaping_adapter(self):
        document = enterprise()
        document["version"] = 2
        for machine in document["machines"]:
            machine["rate_bps"] = 10_000 if machine["id"] == GHOST else None
        plan = validate_network_environment(document)
        limited = NetworkRequirement(Capability.RATE_LIMIT, GHOST)
        self.assertIn(limited, unsupported_qemu_network_requirements(plan, peer_routing=False))
        self.assertEqual(unsupported_qemu_network_requirements(plan, peer_routing=True), ())
        for scope in ("udp-qualification-v1", "tcp-peer-qualification-v1"):
            with self.assertRaisesRegex(QemuFrameStreamError, "rate-limit"):
                require_qemu_network_scope(plan, scope=scope, peer_routing=True, source_machine_id=GHOST)
        require_qemu_network_scope(plan, scope="complete", peer_routing=True)

    def test_outage_requires_stateful_adapter_even_on_direct_http(self):
        document = enterprise()
        document["version"] = 4
        for machine in document["machines"]:
            outage = {"first": 2, "count": 1} if machine["id"] == GHOST else None
            machine.update(http_proxy=False, rate_bps=None, http_outage=outage)
        plan = validate_network_environment(document)
        required = NetworkRequirement(Capability.HTTP_OUTAGE, GHOST, service_id="shared-web")
        self.assertIn(required, unsupported_qemu_network_requirements(plan, peer_routing=False))
        self.assertIn(replace(required, capability=Capability.HTTP_TCP), network_requirements(plan))
        require_qemu_network_scope(plan, scope="complete", peer_routing=True)
        for scope in ("udp-qualification-v1", "tcp-peer-qualification-v1"):
            with self.assertRaisesRegex(QemuFrameStreamError, "http-outage"):
                require_qemu_network_scope(plan, scope=scope, peer_routing=True, source_machine_id=GHOST)

    def test_proxy_is_an_explicit_capability_in_place_of_direct_http(self):
        document = enterprise()
        document["version"] = 3
        for machine in document["machines"]:
            machine.update(http_proxy=machine["id"] == GHOST, rate_bps=None)
        plan = validate_network_environment(document)
        proxy = NetworkRequirement(Capability.HTTP_PROXY, GHOST, service_id="shared-web")
        self.assertNotIn(replace(proxy, capability=Capability.HTTP_TCP), network_requirements(plan))
        self.assertIn(proxy, unsupported_qemu_network_requirements(plan, peer_routing=False))
        require_qemu_network_scope(plan, scope="complete", peer_routing=True)
        with self.assertRaisesRegex(QemuFrameStreamError, "http-proxy"):
            require_qemu_network_scope(plan, scope="udp-qualification-v1", peer_routing=True, source_machine_id=GHOST)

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
