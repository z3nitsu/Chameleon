# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import FrozenInstanceError
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError
from chameleon.paired_dns_study_plan import (
    PairedDnsStudyCohort, PairedDnsStudyPlan, PairedDnsStudyRun, decode_paired_dns_study_plan, load_paired_dns_study_plan,
)


def _document(reference_count=2, shaped_count=2):
    return {
        "version": 1,
        "reference": {"world_sha256": "a" * 64, "runs": [_run(index) for index in range(10, 10 + reference_count)]},
        "shaped": {"world_sha256": "b" * 64, "runs": [_run(index) for index in range(100, 100 + shaped_count)]},
    }


def _run(index):
    return {"experiment_id": f"{index:032x}", "manifest_sha256": f"{index:064x}"}


class PairedDnsStudyPlanTests(unittest.TestCase):
    def test_digest_and_typed_runs_use_the_sorted_closed_document(self):
        document = _document()
        canonical = json.dumps(document, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        reordered = dict(reversed(tuple(_document().items())))
        for name in ("reference", "shaped"):
            reordered[name] = dict(reversed(tuple(reordered[name].items())))
            reordered[name]["runs"].reverse()
        plan = decode_paired_dns_study_plan(reordered)
        self.assertIs(type(plan), PairedDnsStudyPlan)
        self.assertIs(type(plan.reference), PairedDnsStudyCohort)
        self.assertEqual(plan.reference.runs, tuple(PairedDnsStudyRun(**run) for run in document["reference"]["runs"]))
        self.assertEqual(plan.shaped.runs, tuple(PairedDnsStudyRun(**run) for run in document["shaped"]["runs"]))
        self.assertEqual(plan.to_dict(), document)
        self.assertEqual(plan.sha256, sha256(canonical + b"\n").hexdigest())
        self.assertEqual(decode_paired_dns_study_plan(plan.to_dict()), plan)
        with self.assertRaises(FrozenInstanceError):
            plan.reference.runs[0].experiment_id = "0" * 32

        changed = plan.to_dict()
        changed["shaped"]["runs"][0]["manifest_sha256"] = "c" * 64
        self.assertNotEqual(decode_paired_dns_study_plan(changed).sha256, plan.sha256)
        self.assertEqual(plan.to_dict(), document)

    def test_cohorts_have_one_through_eight_runs_and_distinct_worlds_and_ids(self):
        for count in (1, 8):
            with self.subTest(count=count):
                plan = decode_paired_dns_study_plan(_document(count, count))
                self.assertEqual((len(plan.reference.runs), len(plan.shaped.runs)), (count, count))
        for limits in ((0, 1), (1, 0), (9, 1), (1, 9)):
            with self.subTest(limits=limits), self.assertRaisesRegex(ConfigurationError, "one through 8"):
                decode_paired_dns_study_plan(_document(*limits))

        duplicated = _document()
        duplicated["shaped"]["world_sha256"] = duplicated["reference"]["world_sha256"]
        with self.assertRaisesRegex(ConfigurationError, "distinct world digests"):
            decode_paired_dns_study_plan(duplicated)

        for name in ("reference", "shaped"):
            duplicated = _document()
            duplicated[name]["runs"][-1]["experiment_id"] = duplicated["reference"]["runs"][0]["experiment_id"]
            with self.subTest(name=name), self.assertRaisesRegex(ConfigurationError, "globally distinct"):
                decode_paired_dns_study_plan(duplicated)

    def test_refuses_noncanonical_pins_and_scope_path_overrides_at_every_level(self):
        for location, value in (
            (("version",), True), (("version",), 1.0), (("version",), 2),
            (("root",), "evidence"), (("shaped", "root"), "evidence"),
            (("reference", "runs", 0, "path"), "evidence"),
            (("reference", "runs", 0, "dns_scope"), None),
            (("shaped", "world_sha256"), "B" * 64),
            (("reference", "runs", 0, "experiment_id"), "a" * 31),
            (("reference", "runs", 0, "experiment_id"), "A" * 32),
            (("shaped", "runs", 0, "manifest_sha256"), "f" * 64 + "\n"),
            (("shaped", "runs", 0, "manifest_sha256"), 7),
        ):
            document = _document()
            parent = document
            for key in location[:-1]:
                parent = parent[key]
            parent[location[-1]] = value
            with self.subTest(location=location, value=value), self.assertRaises(ConfigurationError):
                decode_paired_dns_study_plan(document)
        incomplete = _document()
        del incomplete["reference"]["runs"][0]["manifest_sha256"]
        with self.assertRaises(ConfigurationError):
            decode_paired_dns_study_plan(incomplete)

    def test_loader_is_path_independent_and_rejects_strict_json_and_size_failures(self):
        document = _document()
        with TemporaryDirectory() as directory:
            first = Path(directory) / "compact.json"
            second = Path(directory) / "indented.json"
            first.write_text(json.dumps(document, separators=(",", ":")), encoding="utf-8")
            second.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
            self.assertEqual(load_paired_dns_study_plan(first), load_paired_dns_study_plan(second))
            for raw, reason in (
                (b'{"version":1,"reference":{"runs":[],"runs":[]}}', "Duplicate JSON key"),
                (b'{"version":\xff}', "valid UTF-8"),
                (b" " * (MAX_CONFIG_BYTES + 1), "exceeds"),
            ):
                first.write_bytes(raw)
                with self.subTest(reason=reason), self.assertRaisesRegex(ConfigurationError, reason):
                    load_paired_dns_study_plan(first)
