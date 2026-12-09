# SPDX-License-Identifier: GPL-3.0-or-later
"""Trusted attachment attribution and offline per-machine policy decisions."""

from dataclasses import replace
import unittest

from chameleon.network_attribution import NetworkAttachment, NetworkAttributionError, NetworkEnvironmentBindings
from chameleon.network_environment import validate_network_environment
from chameleon.network_policy import DnsService, HttpService, NetworkImpairment, NetworkIngress, NetworkPolicy
from chameleon.simulation import DNS_PORT, HTTP_PORT
from chameleon.worlds import validate_world
from test_network_environment import enterprise, machine


GHOST = "dev-client"
SLOW = "dev-worker"
BROKEN = "dev-broken"
DNS_ONLY = "dns-only"
FINANCE = "fin-client"
DNS_FRONTEND = "10.60.1.53"
HTTP_FRONTEND = "10.60.1.80"


def _binding(instance, *, allow_peers):
    document = enterprise()
    document["machines"].append(machine(BROKEN, "engineering", "10.60.1.12", "broken-internet", "shared-dns", "shared-web"))
    dns_only = machine(DNS_ONLY, "engineering", "10.60.1.13", "custom", "shared-dns", None)
    dns_only["world"]["network"].update(dns={"mode": "simulated", "response": "address"}, http={"enabled": False})
    document["machines"].append(dns_only)
    document["services"][1]["frontends"].append({"network": "inspection", "address": "192.0.2.53"})
    if not allow_peers:
        document["allow"] = []
    plan = validate_network_environment(document)
    return NetworkEnvironmentBindings(instance, plan, tuple(
        NetworkAttachment(item["id"], item["network"], "shared-adapter", f"{instance}-{item['network']}",
                          f"port-{item['id']}", f"generation-{index}")
        for index, item in enumerate(plan.settings()["machines"]) if item["network"] is not None
    ))


def policy_fixture():
    primary = _binding("primary", allow_peers=True)
    separate = _binding("separate", allow_peers=False)
    return NetworkPolicy((primary, separate)), primary, separate


def attachment_for(binding, machine_id):
    return next(item for item in binding.attachments if item.machine_id == machine_id)


def machine_settings(binding, machine_id):
    return next(item for item in binding.plan.settings()["machines"] if item["id"] == machine_id)


def ingress_for(binding, machine_id, destination, protocol, port):
    attachment = attachment_for(binding, machine_id)
    return NetworkIngress(
        binding.instance_id, attachment.adapter_id, attachment.segment_id, attachment.port_id, attachment.generation,
        machine_settings(binding, machine_id)["address"], destination, protocol, port,
    )


class NetworkPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.primary, self.separate = policy_fixture()

    def test_shared_frontends_apply_only_the_authenticated_sources_world_and_shaping(self):
        profiles = (
            (GHOST, "address", 200, NetworkImpairment(0, 0, None)),
            (BROKEN, "nxdomain", 503, NetworkImpairment(0, 0, None)),
            (SLOW, "address", 200, NetworkImpairment(150, 5, 1)),
        )
        world_hashes = set()
        for machine_id, expected_dns, expected_status, impairment in profiles:
            with self.subTest(machine_id=machine_id):
                settings = machine_settings(self.primary, machine_id)
                expected_world = validate_world(settings["world"]).sha256
                world_hashes.add(expected_world)
                for protocol in ("udp", "tcp"):
                    request = ingress_for(self.primary, machine_id, DNS_FRONTEND, protocol, DNS_PORT)
                    dns = self.policy.decide(request)
                    answer = HTTP_FRONTEND if expected_dns == "address" else None
                    self.assertIsNotNone(dns)
                    self.assertEqual(dns.service, DnsService("shared-dns", DNS_FRONTEND, expected_dns, answer))
                    self.assertIsNone(dns.destination)
                    self.assertEqual((dns.source.instance_id, dns.source.machine_id, dns.source.network_id, dns.source.address),
                                     ("primary", machine_id, "engineering", settings["address"]))
                    self.assertEqual((dns.world_sha256, dns.shaping), (expected_world, impairment))
                request = ingress_for(self.primary, machine_id, HTTP_FRONTEND, "tcp", HTTP_PORT)
                http = self.policy.decide(request)
                self.assertIsNotNone(http)
                self.assertEqual(http.service, HttpService("shared-web", HTTP_FRONTEND, expected_status))
                self.assertIsNone(http.destination)
                self.assertEqual((http.source, http.world_sha256, http.shaping), (dns.source, expected_world, impairment))
        self.assertEqual(len(world_hashes), len(profiles))

    def test_exact_peer_grant_remains_in_its_own_environment_even_with_identical_ips(self):
        destination = machine_settings(self.primary, SLOW)["address"]
        source = machine_settings(self.primary, FINANCE)["address"]
        self.assertEqual(machine_settings(self.separate, SLOW)["address"], destination)
        self.assertEqual(machine_settings(self.separate, FINANCE)["address"], source)
        granted = ingress_for(self.primary, FINANCE, destination, "tcp", 443)
        decision = self.policy.decide(granted)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.destination, attachment_for(self.primary, SLOW))
        self.assertIsNone(decision.service)
        self.assertEqual((decision.source.instance_id, decision.source.machine_id), ("primary", FINANCE))
        self.assertEqual(decision.environment_sha256, self.primary.plan.sha256)
        self.assertEqual(decision.world_sha256, validate_world(machine_settings(self.primary, FINANCE)["world"]).sha256)
        for request in (
            ingress_for(self.separate, FINANCE, destination, "tcp", 443),
            ingress_for(self.primary, SLOW, source, "tcp", 443),
            replace(granted, instance_id="separate"),
            replace(granted, protocol="udp"),
            replace(granted, destination_port=444),
            replace(granted, destination_address=machine_settings(self.primary, GHOST)["address"]),
        ):
            with self.subTest(request=request):
                self.assertIsNone(self.policy.decide(request))

        peer = ingress_for(self.separate, GHOST, HTTP_FRONTEND, "tcp", HTTP_PORT)
        self.assertIsNone(NetworkPolicy((self.primary,)).decide(peer))
        local_service = self.policy.decide(peer)
        self.assertEqual(local_service.source.instance_id, "separate")
        self.assertEqual(local_service.environment_sha256, self.separate.plan.sha256)
        self.assertNotEqual(local_service.environment_sha256, decision.environment_sha256)

    def test_spoofing_foreign_ports_stale_generations_and_wrong_service_transport_are_denied(self):
        request = ingress_for(self.primary, GHOST, HTTP_FRONTEND, "tcp", HTTP_PORT)
        self.assertIsNotNone(self.policy.decide(request))
        foreign = attachment_for(self.separate, GHOST)
        for changes in (
            {"source_address": machine_settings(self.primary, BROKEN)["address"]},
            {"adapter_id": "other-adapter"}, {"segment_id": foreign.segment_id}, {"port_id": "other-port"},
            {"generation": "stale-generation"}, {"generation": True},
            {"instance_id": "absent-instance"}, {"destination_address": "10.60.2.80"},
            {"protocol": "udp"}, {"destination_port": DNS_PORT}, {"destination_port": float(HTTP_PORT)},
            {"destination_address": "198.51.100.4"},
        ):
            with self.subTest(changes=changes):
                self.assertIsNone(self.policy.decide(replace(request, **changes)))
        custom_dns = ingress_for(self.primary, "inspector", "192.0.2.53", "udp", DNS_PORT)
        self.assertIsNone(self.policy.decide(custom_dns))
        self.assertIsNone(self.policy.decide(ingress_for(self.primary, DNS_ONLY, HTTP_FRONTEND, "tcp", HTTP_PORT)))
        dns_only = self.policy.decide(ingress_for(self.primary, DNS_ONLY, DNS_FRONTEND, "udp", DNS_PORT))
        self.assertEqual(dns_only.service, DnsService("shared-dns", DNS_FRONTEND, "address", DNS_FRONTEND))

    def test_reenrollment_fences_the_old_ingress_generation(self):
        previous = attachment_for(self.primary, GHOST)
        updated = replace(previous, generation="replacement-generation")
        fresh = replace(self.primary, attachments=tuple(updated if item == previous else item for item in self.primary.attachments))
        request = ingress_for(self.primary, GHOST, HTTP_FRONTEND, "tcp", HTTP_PORT)
        policy = NetworkPolicy((fresh, self.separate))
        self.assertIsNone(policy.decide(request))
        self.assertIsNotNone(policy.decide(ingress_for(fresh, GHOST, HTTP_FRONTEND, "tcp", HTTP_PORT)))

    def test_invalid_inventory_refuses_missing_duplicate_blackout_and_shared_physical_bindings(self):
        original = self.primary.attachments
        detached = replace(original[0], machine_id="vault", port_id="vault-port")
        alias = replace(original[1], port_id=original[0].port_id, segment_id=original[0].segment_id,
                        network_id=original[0].network_id, generation=original[0].generation)
        for entries in (original[1:], (*original, original[0]), (*original, detached), (original[0], alias, *original[2:])):
            with self.subTest(entries=entries), self.assertRaises(NetworkAttributionError):
                NetworkPolicy((replace(self.primary, attachments=entries),))
        for other in (replace(self.primary, instance_id="overlap"), replace(self.separate, instance_id=self.primary.instance_id)):
            with self.subTest(other=other.instance_id), self.assertRaises(NetworkAttributionError):
                NetworkPolicy((self.primary, other))
