# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import tempfile
import unittest
from pathlib import Path

from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError, read_json_object
from chameleon.worlds import load_world, validate_world

EXAMPLE_PATH = Path(__file__).resolve().parents[1] / "examples" / "blackout.v1.json"


class BlackoutWorldTests(unittest.TestCase):
    def test_hash_covers_canonical_resolved_settings(self) -> None:
        plan = load_world(EXAMPLE_PATH)
        self.assertEqual(plan.timeout_seconds, 60)
        self.assertEqual(plan.sha256, hashlib.sha256(plan.canonical_json).hexdigest())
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
