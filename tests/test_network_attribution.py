# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from dataclasses import replace

from chameleon.network_attribution import (
    AttributedNetworkAttachment,
    NetworkAttachment,
    NetworkAttributionError,
    NetworkAttributor,
    NetworkEnvironmentBindings,
)
from chameleon.network_environment import MAX_MACHINES, MachineAllowRule, validate_network_environment


def _plan():
    ghost = {
        "version": 1, "name": "ghost-internet",
        "network": {
            "external_access": False, "dns": {"mode": "simulated", "response": "address"},
            "http": {"enabled": True, "status_code": 200},
        },
        "experiment": {"timeout_seconds": 60, "restore_snapshot": True},
    }
    black = {
        **ghost, "name": "blackout",
        "network": {"external_access": False, "dns": {"mode": "disabled"}, "http": {"enabled": False}},
    }
    return validate_network_environment({
        "version": 1, "name": "attachment-test",
        "networks": [{"id": "web", "subnet": "192.0.2.0/28"}, {"id": "data", "subnet": "198.51.100.0/28"}],
        "machines": [
            {"id": "web-a", "network": "web", "address": "192.0.2.4", "dns": "dns", "http": "http", "world": ghost},
            {"id": "web-b", "network": "web", "address": "192.0.2.5", "dns": "dns", "http": "http", "world": ghost},
            {"id": "db", "network": "data", "address": "198.51.100.4", "dns": "dns", "http": "http", "world": ghost},
            {"id": "offline", "network": None, "address": None, "dns": None, "http": None, "world": black},
        ],
        "services": [
            {"id": "dns", "kind": "dns", "frontends": [
                {"network": "web", "address": "192.0.2.2"}, {"network": "data", "address": "198.51.100.2"},
            ]},
            {"id": "http", "kind": "http", "frontends": [
                {"network": "web", "address": "192.0.2.3"}, {"network": "data", "address": "198.51.100.3"},
            ]},
        ],
        "allow": [],
    })


def _bindings(instance="first", adapter="Provider.1"):
    return NetworkEnvironmentBindings(instance, _plan(), (
        NetworkAttachment("web-a", "web", adapter, "seg.10", "tap.0", "provider:1"),
        NetworkAttachment("web-b", "web", adapter, "seg.10", "tap.1", "provider:1"),
        NetworkAttachment("db", "data", adapter, "seg.11", "tap.0", "provider:1"),
    ))


class NetworkAttributionTests(unittest.TestCase):
    def test_resolves_planned_addresses_in_concurrent_environment_instances(self):
        result = NetworkAttributor((_bindings(), _bindings("second", "Provider.2")))
        self.assertEqual(
            result.attribute("first", "Provider.1", "seg.10", "tap.1", "provider:1"),
            AttributedNetworkAttachment("first", "web-b", "web", "192.0.2.5"),
        )
        self.assertEqual(
            result.attribute("second", "Provider.2", "seg.10", "tap.1", "provider:1"),
            AttributedNetworkAttachment("second", "web-b", "web", "192.0.2.5"),
        )
        self.assertEqual(
            result.attribute("first", "Provider.1", "seg.11", "tap.0", "provider:1"),
            AttributedNetworkAttachment("first", "db", "data", "198.51.100.4"),
        )

    def test_rejects_foreign_stale_and_malformed_observations(self):
        result = NetworkAttributor((_bindings(), _bindings("second", "Provider.2")))
        for identity in (
            ("second", "Provider.1", "seg.10", "tap.1", "provider:1"),
            ("first", "Provider.1", "seg.10", "tap.1", "provider:0"),
            ("first", "Provider.2", "seg.10", "tap.1", "provider:1"),
            ("first", "Provider.1", "seg.99", "tap.1", "provider:1"),
            ("first", "Provider.1", "seg.10", "tap.2", "provider:1"),
            ("first", "Provider.1", "seg.10", "tap.1", True),
            ("first", "Provider.1", "seg.10", "tap.1\n", "provider:1"),
        ):
            with self.subTest(identity=identity), self.assertRaises(NetworkAttributionError):
                result.attribute(*identity)

    def test_new_inventory_matches_only_new_generation(self):
        bindings = _bindings()
        previous, *remaining = bindings.attachments
        current = replace(previous, generation="provider:2")
        result = NetworkAttributor((replace(bindings, attachments=(current, *remaining)),))
        with self.assertRaises(NetworkAttributionError):
            result.attribute("first", "Provider.1", "seg.10", "tap.0", "provider:1")
        self.assertEqual(result.attribute("first", "Provider.1", "seg.10", "tap.0", "provider:2").machine_id, "web-a")

    def test_requires_exact_set_of_networked_machines(self):
        bindings = _bindings()
        first, second, third = bindings.attachments
        for attachments in (
            (first, second),
            (first, second, replace(third, machine_id="unknown")),
            (first, second, replace(third, machine_id="offline")),
            (first, second, third, replace(first, port_id="tap.2")),
            (first, second, replace(third, network_id="web")),
        ):
            with self.subTest(attachments=attachments), self.assertRaises(NetworkAttributionError):
                NetworkAttributor((replace(bindings, attachments=attachments),))

    def test_blackout_only_inventory_is_valid_without_attachments(self):
        settings = _plan().settings()
        settings.update(networks=[], services=[], machines=[m for m in settings["machines"] if m["id"] == "offline"])
        result = NetworkAttributor((NetworkEnvironmentBindings("blackout", validate_network_environment(settings), ()),))
        with self.assertRaises(NetworkAttributionError):
            result.attribute("blackout", "Provider.1", "seg.11", "tap.0", "provider:1")

    def test_port_cannot_be_reused_even_with_distinct_generation(self):
        bindings = _bindings()
        first, second, third = bindings.attachments
        duplicate = replace(second, port_id=first.port_id, generation="provider:2")
        with self.assertRaisesRegex(NetworkAttributionError, "repeated port"):
            NetworkAttributor((replace(bindings, attachments=(first, duplicate, third)),))

    def test_rejects_sharing_a_segment_across_networks_or_instances(self):
        bindings = _bindings()
        first, second, third = bindings.attachments
        intruder = replace(third, segment_id=first.segment_id, port_id="tap.2")
        with self.assertRaisesRegex(NetworkAttributionError, "shared by multiple networks or environments"):
            NetworkAttributor((replace(bindings, attachments=(first, second, intruder)),))
        other = _bindings("second")
        new_ports = tuple(replace(port, port_id=f"new-{index}") for index, port in enumerate(other.attachments))
        with self.assertRaisesRegex(NetworkAttributionError, "shared by multiple networks or environments"):
            NetworkAttributor((bindings, replace(other, attachments=new_ports)))
        with self.assertRaisesRegex(NetworkAttributionError, "enrolled more than once"):
            NetworkAttributor((bindings, _bindings("first", "Provider.2")))

    def test_rejects_splitting_one_network_across_adapter_segments(self):
        bindings = _bindings()
        first, second, third = bindings.attachments
        for misplaced in (replace(second, segment_id="seg.12"), replace(second, adapter_id="Provider.2")):
            with self.subTest(misplaced=misplaced):
                with self.assertRaisesRegex(NetworkAttributionError, "split across multiple adapter segments"):
                    NetworkAttributor((replace(bindings, attachments=(first, misplaced, third)),))

    def test_rejects_noncanonical_forged_plan(self):
        bindings = _bindings()
        edits = (
            replace(bindings.plan, canonical_json=json.dumps(bindings.plan.settings(), indent=2).encode()),
            replace(bindings.plan, canonical_json=b"{"),
            replace(bindings.plan, canonical_json=b" " * (64 * 1024 + 1)),
            replace(bindings.plan, rules=(MachineAllowRule("web-a", "db", "tcp", 8080),)),
        )
        for plan in edits:
            with self.subTest(plan_size=len(plan.canonical_json)), self.assertRaises(NetworkAttributionError):
                NetworkAttributor((replace(bindings, plan=plan),))

    def test_runtime_shapes_are_bounded_and_typed(self):
        bindings = _bindings()
        attachment = bindings.attachments[0]
        for field, value in (("machine_id", "WEB-A"), ("adapter_id", "bad/adapter"), ("generation", "a" * 65)):
            with self.subTest(field=field), self.assertRaises(NetworkAttributionError):
                replace(attachment, **{field: value})
        with self.assertRaises(NetworkAttributionError):
            replace(bindings, attachments=(attachment,) * (MAX_MACHINES + 1))
        with self.assertRaises(NetworkAttributionError):
            replace(bindings, attachments=list(bindings.attachments))
        with self.assertRaises(NetworkAttributionError):
            NetworkAttributor((bindings,) * 33)
        with self.assertRaises(NetworkAttributionError):
            NetworkAttributor([bindings])
