# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError, read_json_object
from chameleon.worlds import MAX_LOSS_SEED, WorldPlan, load_world, validate_connected_world_plan, validate_world

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
EXAMPLE_PATH = EXAMPLES / "blackout.v1.json"


class BlackoutWorldTests(unittest.TestCase):
    def test_hash_covers_canonical_resolved_settings(self) -> None:
        plan = load_world(EXAMPLE_PATH)
        self.assertEqual(plan.timeout_seconds, 60)
        self.assertEqual(plan.sha256, hashlib.sha256(plan.canonical_json).hexdigest())
        self.assertEqual(plan.sha256, "88f11dd3db1fa83a06aa4a905497db64ae22f0de016707a14a11bd1a76e43dac")
        config = read_json_object(EXAMPLE_PATH)
        config["experiment"] = {"restore_snapshot": True}
        self.assertEqual(validate_world(config), plan)
        reversed_config = dict(reversed(list(config.items())))
        self.assertEqual(validate_world(reversed_config), plan)
        config["experiment"]["timeout_seconds"] = 61
        self.assertNotEqual(validate_world(config).sha256, plan.sha256)

    def test_rejects_unsafe_unsupported_and_ambiguous_settings(self) -> None:
        cases = [
            (("name",), "ghost-internet"),
            (("version",), 2),
            (("version",), True),
            (("network",), []),
            (("network", "external_access"), True),
            (("network", "external_access"), 0),
            (("network", "dns", "mode"), "simulated"),
            (("network", "http", "enabled"), True),
            (("network", "latency_ms"), 0),
            (("network", "packet_loss_percent"), 0),
            (("network", "loss_seed"), 1),
            (("experiment", "restore_snapshot"), False),
            (("experiment", "timeout_seconds"), 0),
            (("experiment", "timeout_seconds"), 301),
            (("experiment", "timeout_seconds"), 1.0),
            (("experiment", "timeout_seconds"), True),
        ]
        for path, value in cases:
            with self.subTest(path=path, value=value):
                config = read_json_object(EXAMPLE_PATH)
                parent = config
                for name in path[:-1]:
                    parent = parent[name]
                parent[path[-1]] = value
                with self.assertRaises(ConfigurationError):
                    validate_world(config)

    def test_rejects_missing_required_field(self) -> None:
        config = read_json_object(EXAMPLE_PATH)
        del config["experiment"]["restore_snapshot"]
        with self.assertRaisesRegex(ConfigurationError, "restore_snapshot"):
            validate_world(config)


class ConnectedWorldTests(unittest.TestCase):
    def test_examples_resolve_supported_profiles_and_round_trip_canonical_settings(self) -> None:
        profiles = [
            ("ghost-internet", {"mode": "simulated", "response": "address"}, 200, 0, 0, None),
            ("broken-internet", {"mode": "simulated", "response": "nxdomain"}, 503, 0, 0, None),
            ("slow-internet", {"mode": "simulated", "response": "address"}, 200, 150, 5, 1),
            ("custom", {"mode": "disabled"}, 503, 100, 0, None),
        ]
        for name, dns, http_status, latency, loss, seed in profiles:
            with self.subTest(name=name):
                plan = load_world(EXAMPLES / f"{name}.v1.json")
                resolved = plan.settings()
                self.assertEqual(resolved["name"], name)
                self.assertEqual(resolved["version"], 1)
                self.assertEqual(resolved["experiment"], {"timeout_seconds": 60, "restore_snapshot": True})
                network = {
                    "external_access": False,
                    "dns": dns,
                    "http": {"enabled": True, "status_code": http_status},
                    "latency_ms": latency,
                    "packet_loss_percent": loss,
                }
                if seed is not None:
                    network["loss_seed"] = seed
                self.assertEqual(resolved["network"], network)
                self.assertEqual(validate_world(resolved), plan)
                self.assertEqual(validate_connected_world_plan(plan), plan)

    def test_full_loss_control_preserves_reference_services_and_experiment(self) -> None:
        expected = load_world(EXAMPLES / "ghost-internet.v1.json").settings()
        expected["name"] = "custom"
        expected["network"].update(packet_loss_percent=100, loss_seed=1)
        control = load_world(EXAMPLES / "dns-full-loss.v1.json")
        self.assertEqual(control.settings(), expected)
        self.assertEqual(validate_connected_world_plan(control), control)

    def test_paired_plan_requires_exact_canonical_bytes_and_timeout_type(self) -> None:
        settings = read_json_object(EXAMPLES / "ghost-internet.v1.json")
        settings["experiment"]["timeout_seconds"] = 1
        plan = validate_world(settings)
        invalid = (
            load_world(EXAMPLE_PATH),
            WorldPlan(plan.canonical_json, True),
            WorldPlan(plan.canonical_json, 2),
            WorldPlan(json.dumps(plan.settings()).encode("utf-8"), 1),
            WorldPlan(plan.canonical_json.replace(b'"version":1', b'"version":1,"version":1'), 1),
            WorldPlan(plan.canonical_json.ljust(MAX_CONFIG_BYTES + 1), 1),
        )
        for index, candidate in enumerate(invalid):
            with self.subTest(candidate=index), self.assertRaises(ConfigurationError):
                validate_connected_world_plan(candidate)

    def test_defaults_and_object_key_order_are_canonical(self) -> None:
        ghost = read_json_object(EXAMPLES / "ghost-internet.v1.json")
        original = validate_world(ghost)
        ghost["network"] = {
            "packet_loss_percent": 0,
            "latency_ms": 0,
            "http": {"status_code": 200, "enabled": True},
            "dns": {"response": "address", "mode": "simulated"},
            "external_access": False,
        }
        ghost["experiment"] = {"restore_snapshot": True}
        self.assertEqual(validate_world(ghost), original)

        slow = read_json_object(EXAMPLES / "slow-internet.v1.json")
        original_slow = validate_world(slow)
        del slow["network"]["loss_seed"]
        self.assertEqual(validate_world(slow), original_slow)
        slow["network"]["loss_seed"] = MAX_LOSS_SEED
        self.assertNotEqual(validate_world(slow).sha256, original_slow.sha256)

    def test_custom_supports_either_service_and_maximum_shaping_bounds(self) -> None:
        custom = read_json_object(EXAMPLES / "custom.v1.json")
        custom["network"] = {
            "external_access": False,
            "dns": {"mode": "simulated", "response": "nxdomain"},
            "http": {"enabled": False},
            "latency_ms": 2000,
            "packet_loss_percent": 100,
            "loss_seed": MAX_LOSS_SEED,
        }
        custom["experiment"]["timeout_seconds"] = 300
        plan = validate_world(custom)
        self.assertEqual(plan.settings(), custom)
        self.assertEqual(plan.timeout_seconds, 300)

    def test_rejects_profile_settings_that_change_preset_behavior(self) -> None:
        cases = [
            ("ghost-internet", {"latency_ms": 1}),
            ("ghost-internet", {"dns": {"mode": "disabled"}}),
            ("ghost-internet", {"http": {"enabled": True, "status_code": 503}}),
            ("broken-internet", {"packet_loss_percent": 1}),
            ("broken-internet", {"dns": {"mode": "simulated", "response": "address"}}),
            ("broken-internet", {"http": {"enabled": False}}),
            ("slow-internet", {"latency_ms": 0, "packet_loss_percent": 0}),
            ("slow-internet", {"http": {"enabled": True, "status_code": 503}}),
            ("custom", {"http": {"enabled": False}}),
        ]
        for name, replacements in cases:
            with self.subTest(name=name, replacements=replacements):
                config = read_json_object(EXAMPLES / f"{name}.v1.json")
                config["network"].pop("loss_seed", None)
                config["network"].update(replacements)
                with self.assertRaises(ConfigurationError):
                    validate_world(config)

    def test_slow_requires_only_one_nonzero_shaping_control(self) -> None:
        slow = read_json_object(EXAMPLES / "slow-internet.v1.json")
        slow["network"].pop("loss_seed")
        for latency, loss in ((1, 0), (0, 1)):
            with self.subTest(latency=latency, loss=loss):
                slow["network"].update(latency_ms=latency, packet_loss_percent=loss)
                self.assertEqual(validate_world(slow).settings()["network"]["latency_ms"], latency)

    def test_rejects_unsafe_and_malformed_connected_network_fields(self) -> None:
        cases = [
            ("external_access", True),
            ("external_access", 0),
            ("dns", []),
            ("dns", {"mode": "simulated"}),
            ("dns", {"mode": "simulated", "response": ["address"]}),
            ("dns", {"mode": "simulated", "response": "address", "address": "192.0.2.1"}),
            ("dns", {"mode": "recursive", "response": "address"}),
            ("dns", {"mode": "disabled", "response": "nxdomain"}),
            ("http", {"enabled": True}),
            ("http", {"enabled": True, "status_code": 200.0}),
            ("http", {"enabled": True, "status_code": 201}),
            ("http", {"enabled": 1, "status_code": 200}),
            ("http", {"enabled": False, "status_code": 503}),
            ("http", {"enabled": True, "status_code": 503, "body": "unreviewed"}),
            ("latency_ms", -1),
            ("latency_ms", 2001),
            ("latency_ms", 1.0),
            ("latency_ms", True),
            ("packet_loss_percent", -1),
            ("packet_loss_percent", 101),
            ("packet_loss_percent", 0.25),
            ("packet_loss_percent", False),
            ("loss_seed", 1),
            ("unknown_address", "192.0.2.1"),
        ]
        custom = read_json_object(EXAMPLES / "custom.v1.json")
        for field, value in cases:
            with self.subTest(field=field, value=value):
                config = custom | {"network": custom["network"] | {field: value}}
                with self.assertRaises(ConfigurationError):
                    validate_world(config)

    def test_rejects_invalid_seeds_when_loss_is_enabled(self) -> None:
        slow = read_json_object(EXAMPLES / "slow-internet.v1.json")
        for invalid in (0, -1, MAX_LOSS_SEED + 1, False, 1.0, "1", None):
            with self.subTest(invalid=invalid):
                slow["network"]["loss_seed"] = invalid
                with self.assertRaisesRegex(ConfigurationError, "network.loss_seed"):
                    validate_world(slow)


class ConfigInputTests(unittest.TestCase):
    def test_rejects_invalid_or_oversized_inputs(self) -> None:
        bad_payloads = [
            b'{"outer":{"key":1,"key":2}}',
            b'{"value": NaN}',
            b'{"value": Infinity}',
            b'{"value": 1e9999}',
            b'[]',
            b'{"value":"\xff"}',
            b'{"value":}',
            b"[" * 1500 + b"]" * 1500,
            b" " * MAX_CONFIG_BYTES + b"{}",
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.json"
            for payload in bad_payloads:
                with self.subTest(sample=payload[:64]):
                    path.write_bytes(payload)
                    with self.assertRaises(ConfigurationError):
                        read_json_object(path)

    def test_rejects_missing_and_non_file_paths(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            for path in [Path(folder), Path(folder) / "missing.json", Path(folder) / "test\0.json"]:
                with self.subTest(path=path):
                    with self.assertRaises(ConfigurationError):
                        read_json_object(path)
