# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import FrozenInstanceError
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.world_repeatability_plan import decode_world_repeatability_plan, load_world_repeatability_plan
from chameleon.worlds import WORLD_NAMES


SCOPE = {"boot_id": "6b2ac39a-35ea-4f86-90e8-2150a61d7383", "device": 9, "inode": 4294967279, "analysis_ifindex": 7}


def _document(counts=(3, 1, 1, 1, 1)):
    worlds = {}
    identifier = 1
    for name, count in zip(WORLD_NAMES, counts, strict=True):
        runs = []
        for _ in range(count):
            runs.append({"experiment_id": f"{identifier:032x}", "manifest_sha256": f"{identifier:064x}", "dns_scope": None})
            identifier += 1
        worlds[name] = {"world_sha256": sha256(name.encode("ascii")).hexdigest(), "runs": runs}
    return {"version": 1, "worlds": worlds}


class WorldRepeatabilityPlanTests(unittest.TestCase):
    def test_canonical_digest_ignores_order_but_retains_scope_and_sorting(self):
        document = _document(counts=(3, 2, 1, 1, 1))
        ghost = document["worlds"]["ghost-internet"]["runs"]
        ghost[0]["dns_scope"] = dict(SCOPE)
        canonical = json.dumps(document, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
        expected = sha256(canonical).hexdigest()

        document["worlds"] = dict(reversed(tuple(document["worlds"].items())))
        for cohort in document["worlds"].values():
            cohort["runs"].reverse()
        plan = decode_world_repeatability_plan(document)
        self.assertEqual(plan.sha256, expected)
        self.assertEqual(tuple(cohort.name for cohort in plan.worlds), WORLD_NAMES)
        for cohort in plan.worlds:
            self.assertEqual(cohort.world_sha256, document["worlds"][cohort.name]["world_sha256"])
            identifiers = tuple(run.experiment_id for run in cohort.runs)
            self.assertEqual(identifiers, tuple(sorted(identifiers)))
        namespace, ifindex = plan.worlds[1].runs[0].dns_scope
        self.assertEqual((namespace, ifindex), (
            NetworkNamespaceIdentity(boot_id=SCOPE["boot_id"], device=SCOPE["device"], inode=SCOPE["inode"]), 7,
        ))
        self.assertIsNone(plan.worlds[1].runs[1].dns_scope)
        self.assertEqual(plan.worlds[1].runs[0].manifest_sha256, "4".zfill(64))
        with self.assertRaises(FrozenInstanceError):
            plan.worlds[1].runs[0].experiment_id = "0" * 32

    def test_counts_are_bounded_per_world_and_across_the_plan(self):
        plan = decode_world_repeatability_plan(_document((8, 5, 1, 1, 1)))
        self.assertEqual(sum(len(cohort.runs) for cohort in plan.worlds), 16)
        plan = decode_world_repeatability_plan(_document((3, 8, 1, 1, 1)))
        self.assertEqual(len(plan.worlds[1].runs), 8)
        for counts in ((2, 1, 1, 1, 1), (9, 1, 1, 1, 1), (3, 0, 1, 1, 1), (3, 9, 1, 1, 1), (8, 6, 1, 1, 1)):
            with self.subTest(counts=counts), self.assertRaises(ConfigurationError):
                decode_world_repeatability_plan(_document(counts))

    def test_rejects_duplicate_id_in_one_world_or_separate_worlds(self):
        for same_world in (True, False):
            data = _document()
            reference = data["worlds"]["blackout"]["runs"][0]
            other = data["worlds"]["blackout" if same_world else "custom"]["runs"][-1]
            other["experiment_id"] = reference["experiment_id"]
            with self.subTest(same_world=same_world), self.assertRaisesRegex(ConfigurationError, "distinct"):
                decode_world_repeatability_plan(data)

    def test_rejects_unexpected_fields_types_and_inexact_pins(self):
        for location, replacement in (
            (("version",), True), (("version",), 2), (("worlds", "extra"), {}), (("root",), "private"),
            (("worlds", "ghost-internet", "path"), "private"), (("worlds", "custom", "world_sha256"), "G" * 64),
            (("worlds", "blackout", "runs", 0, "manifest_sha256"), "A" * 64),
            (("worlds", "blackout", "runs", 0, "experiment_id"), "0" * 31),
            (("worlds", "blackout", "runs", 0, "experiment_id"), 1),
            (("worlds", "blackout", "runs", 0, "artifact"), "private"),
        ):
            data = _document()
            parent = data
            for key in location[:-1]:
                parent = parent[key]
            parent[location[-1]] = replacement
            with self.subTest(location=location, replacement=replacement), self.assertRaises(ConfigurationError):
                decode_world_repeatability_plan(data)

        missing_world = _document()
        del missing_world["worlds"]["custom"]
        missing_scope = _document()
        del missing_scope["worlds"]["custom"]["runs"][0]["dns_scope"]
        for data in ([], missing_world, missing_scope):
            with self.assertRaises(ConfigurationError):
                decode_world_repeatability_plan(data)

    def test_ifindex_uuid_and_namespace_scope_are_exact_and_blackout_is_null(self):
        data = _document()
        blackout = data["worlds"]["blackout"]["runs"][0]
        blackout["dns_scope"] = SCOPE
        with self.assertRaisesRegex(ConfigurationError, "Blackout"):
            decode_world_repeatability_plan(data)
        blackout["dns_scope"] = None
        connected = data["worlds"]["slow-internet"]["runs"][0]
        for scope in ([], {**SCOPE, "device": True}, {**SCOPE, "inode": 0}, {**SCOPE, "inode": 2**64},
                      {**SCOPE, "boot_id": SCOPE["boot_id"].upper()}, {**SCOPE, "boot_id": "0" * 36},
                      {**SCOPE, "analysis_ifindex": 2**31}, {**SCOPE, "analysis_ifindex": 0},
                      {**SCOPE, "analysis_ifindex": True}, {**SCOPE, "path": "private"}):
            connected["dns_scope"] = scope
            with self.subTest(scope=scope), self.assertRaises(ConfigurationError):
                decode_world_repeatability_plan(data)

    def test_file_pin_accepts_reordered_selection_and_refuses_a_different_valid_study(self):
        document = _document()
        expected = decode_world_repeatability_plan(document)
        document["worlds"] = dict(reversed(tuple(document["worlds"].items())))
        document["worlds"]["blackout"]["runs"].reverse()
        with TemporaryDirectory() as temp:
            path = Path(temp) / "plan.json"
            path.write_text(json.dumps(document, indent=2), encoding="utf-8")
            self.assertEqual(load_world_repeatability_plan(path, expected_sha256=expected.sha256), expected)

            document["worlds"]["custom"]["runs"][0]["manifest_sha256"] = "a" * 64
            path.write_text(json.dumps(document), encoding="utf-8")
            replacement = load_world_repeatability_plan(path)
            self.assertNotEqual(replacement.sha256, expected.sha256)
            self.assertEqual(load_world_repeatability_plan(path, expected_sha256=None), replacement)
            with self.assertRaisesRegex(ConfigurationError, "does not match the pinned SHA-256"):
                load_world_repeatability_plan(path, expected_sha256=expected.sha256)

    def test_file_pin_requires_an_exact_lowercase_digest(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "plan.json"
            path.write_text(json.dumps(_document()), encoding="utf-8")
            pin = load_world_repeatability_plan(path).sha256
            for invalid in ("", pin.upper(), pin[:-1], pin + "\n", "g" * 64, pin.encode("ascii"), False, 0):
                with self.subTest(pin=invalid), self.assertRaisesRegex(ConfigurationError, "lowercase SHA-256"):
                    load_world_repeatability_plan(path, expected_sha256=invalid)

    def test_file_loader_uses_shared_utf8_duplicate_and_byte_guards(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "plan.json"
            valid = _document()
            path.write_text(json.dumps(valid, indent=2) + "\n", encoding="utf-8")
            self.assertEqual(load_world_repeatability_plan(path), decode_world_repeatability_plan(valid))
            for payload, message in ((b'{"version":1,"version":1}', "Duplicate"), (b'{"version":\xff}', "UTF-8"),
                                     (b" " * (MAX_CONFIG_BYTES + 1), "exceeds")):
                path.write_bytes(payload)
                with self.subTest(message=message), self.assertRaisesRegex(ConfigurationError, message):
                    load_world_repeatability_plan(path)
