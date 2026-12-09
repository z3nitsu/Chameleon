# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
from pathlib import Path

from chameleon.evidence_manifest import canonical_json
from chameleon.simulation import compile_simulation
from chameleon.simulator_boot import (
    MAX_SIMULATOR_BOOT_BYTES,
    SimulatorBootEnrollment,
    SimulatorBootError,
    decode_simulator_boot,
    enroll_simulator_boot,
)
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import load_world, validate_world


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
GHOST = load_world(EXAMPLES / "ghost-internet.v1.json")
BROKEN = load_world(EXAMPLES / "broken-internet.v1.json")
BLACKOUT = load_world(EXAMPLES / "blackout.v1.json")
HTTP_ONLY = load_world(EXAMPLES / "custom.v1.json")
DNS_PIN, HTTP_PIN = "a" * 64, "b" * 64
BOTH = SimulatorProviderPins(dns_sha256=DNS_PIN, http_sha256=HTTP_PIN)


def digest(world):
    return sha256(canonical_json(compile_simulation(world).to_dict()["files"])).hexdigest()


def record(world=GHOST, providers=None):
    return {"version": 1, "world": world.settings(), "configuration_sha256": digest(world),
            "providers": {"dns": DNS_PIN, "http": HTTP_PIN} if providers is None else providers}


class SimulatorBootTests(unittest.TestCase):
    def test_canonical_round_trip_binds_world_config_and_provider_hashes(self):
        for world in (GHOST, BROKEN):
            with self.subTest(world=world):
                enrollment = enroll_simulator_boot(world, BOTH)
                expected = canonical_json(record(world))
                self.assertEqual(enrollment.canonical_json, expected)
                self.assertEqual(enrollment.sha256, sha256(expected).hexdigest())
                self.assertEqual((enrollment.world, enrollment.pins, enrollment.configuration_sha256),
                                 (world, BOTH, digest(world)))
                self.assertEqual(decode_simulator_boot(expected), enrollment)
                with self.assertRaises(FrozenInstanceError):
                    enrollment.configuration_sha256 = "f" * 64

    def test_digest_changes_for_different_provider_or_world_with_the_same_config(self):
        initial = enroll_simulator_boot(GHOST, BOTH)
        changed_provider = enroll_simulator_boot(GHOST, replace(BOTH, dns_sha256="c" * 64))
        settings = GHOST.settings()
        settings["experiment"]["timeout_seconds"] += 1
        changed_world = enroll_simulator_boot(validate_world(settings), BOTH)
        for changed in (changed_provider, changed_world):
            self.assertEqual(changed.configuration_sha256, initial.configuration_sha256)
            self.assertNotEqual(changed.sha256, initial.sha256)

    def test_exact_provider_keys_for_each_single_service_world(self):
        settings = HTTP_ONLY.settings()
        settings["network"].update(dns={"mode": "simulated", "response": "address"}, http={"enabled": False})
        dns_only = validate_world(settings)
        for world, pins, expected, disabled in (
            (HTTP_ONLY, SimulatorProviderPins(http_sha256=HTTP_PIN), {"http": HTTP_PIN}, "dns"),
            (dns_only, SimulatorProviderPins(dns_sha256=DNS_PIN), {"dns": DNS_PIN}, "http"),
        ):
            with self.subTest(world=world):
                enrollment = enroll_simulator_boot(world, pins)
                self.assertEqual(enrollment.canonical_json, canonical_json(record(world, expected)))
                self.assertEqual(decode_simulator_boot(enrollment.canonical_json), enrollment)
                with self.assertRaisesRegex(SimulatorBootError, "disabled"):
                    enroll_simulator_boot(world, BOTH)
                for value in (None, "d" * 64):
                    with self.subTest(disabled_pin=value), self.assertRaises(SimulatorBootError):
                        decode_simulator_boot(canonical_json(record(world, expected | {disabled: value})))

    def test_requires_typed_canonical_connected_world_and_provider_pins(self):
        class AlternateBytes(bytes):
            pass

        for world, pins in (
            (BLACKOUT, SimulatorProviderPins()), (GHOST.settings(), BOTH), (GHOST, {"dns": DNS_PIN, "http": HTTP_PIN}),
            (replace(GHOST, canonical_json=GHOST.canonical_json + b"\n"), BOTH),
            (replace(GHOST, canonical_json=AlternateBytes(GHOST.canonical_json)), BOTH),
            (replace(GHOST, timeout_seconds=0), BOTH),
            (GHOST, SimulatorProviderPins(dns_sha256=DNS_PIN)),
        ):
            with self.subTest(world=world, pins=pins), self.assertRaises(SimulatorBootError):
                enroll_simulator_boot(world, pins)
        with self.assertRaises(SimulatorBootError):
            SimulatorBootEnrollment(GHOST, SimulatorProviderPins())
        with self.assertRaises(SimulatorBootError):
            decode_simulator_boot(canonical_json(record(BLACKOUT, {})))

    def test_rejects_changed_config_and_bad_or_missing_provider_pins(self):
        data = record()
        with self.assertRaisesRegex(SimulatorBootError, "differs from the compiled world"):
            decode_simulator_boot(canonical_json(data | {"configuration_sha256": digest(BROKEN)}))
        for override in (
            {"configuration_sha256": "A" * 64}, {"configuration_sha256": 0}, {"providers": {"dns": DNS_PIN}},
            {"providers": {"dns": DNS_PIN.upper(), "http": HTTP_PIN}}, {"providers": {"dns": True, "http": HTTP_PIN}},
            {"providers": {"dns": "g" * 64, "http": HTTP_PIN}}, {"providers": {"dns": "a" * 63, "http": HTTP_PIN}},
            {"providers": {"dns": DNS_PIN, "http": HTTP_PIN, "other": "c" * 64}}, {"providers": []},
        ):
            with self.subTest(override=override), self.assertRaises(SimulatorBootError):
                decode_simulator_boot(canonical_json(data | override))

    def test_rejects_duplicate_keys_noncanonical_defaulting_and_unknown_fields(self):
        valid = canonical_json(record())
        duplicate_version = valid.replace(b'"version":1', b'"version":1,"version":1', 1)
        duplicate_provider = valid.replace(b'"providers":{', b'"providers":{"dns":null,', 1)
        settings = GHOST.settings()
        del settings["experiment"]["timeout_seconds"]
        for raw in (
            b" " + valid, valid + b"\n", json.dumps(record()).encode("ascii"), duplicate_version, duplicate_provider,
            canonical_json(record() | {"version": True}), canonical_json(record() | {"version": 2}),
            canonical_json(record() | {"run_id": "f" * 32}), canonical_json(record() | {"world": settings}),
            canonical_json({key: value for key, value in record().items() if key != "providers"}),
        ):
            with self.subTest(raw=raw[:130]), self.assertRaises(SimulatorBootError):
                decode_simulator_boot(raw)

    def test_requires_bounded_utf8_bytes(self):
        self.assertEqual(MAX_SIMULATOR_BOOT_BYTES, 8192)
        valid = canonical_json(record())
        for raw in (b"", b"\xff", b"{}", b"[]", valid.decode("ascii"), bytearray(valid),
                    memoryview(valid), b" " * (MAX_SIMULATOR_BOOT_BYTES + 1), valid[:-1]):
            with self.subTest(input_type=type(raw), size=len(raw)), self.assertRaises(SimulatorBootError):
                decode_simulator_boot(raw)
