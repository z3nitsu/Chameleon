# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind independent idle measurements to the sealed deployments and run windows."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

from chameleon.idle_storage_comparison import compare_idle_storage
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.paired_network_smoke_evidence import read_paired_network_smoke_provenance
from chameleon.worlds import WORLD_NAMES
from test_idle_storage_comparison import _report
from test_qemu_resource_capture import observation
import test_world_repeatability_integration as fixtures


def _measurements(bundle):
    run = bundle.manifest.run.to_dict()
    paired = None if run["world"]["name"] == "blackout" else read_paired_network_smoke_provenance(bundle)
    pair = [_report(), _report(after=True)]
    for report, stamp in zip(pair, ("2026-12-07T23:59:59+00:00", "2026-12-08T00:00:03+00:00"), strict=True):
        report["deployment_sha256"] = run["lab"]["binding_sha256"]
        storage = report["storage"]
        roles = storage["roles"]
        if paired is None:
            del report["world_sha256"]
            report.update(scope="idle-zero-nic-network-smoke-preflight",
                          fixture_sha256=run["fixture"]["sha256"], initrd_sha256="f" * 64)
            del roles["simulator"]
            storage["total_allocated_bytes"] = roles["analysis"]["total_allocated_bytes"]
        else:
            report["world_sha256"] = run["world_sha256"]
            for name, role in roles.items():
                role["lab_binding_sha256"] = getattr(paired, name).binding_sha256
                role["initrd"]["logical_bytes"] = getattr(paired, f"{name}_image").archive_bytes
        for role in roles.values():
            role["disk_checked_at_utc"] = stamp
    return pair


class WorldStudyIdleStorageTests(unittest.TestCase):
    def setUp(self):
        case = self.case = fixtures.WorldRepeatabilityIntegrationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.plan_path.write_text(json.dumps(case.plan()), encoding="utf-8")
        self.pairs = {name: _measurements(case.bundles[name][0]) for name in WORLD_NAMES}

    def arguments(self, pairs):
        arguments = []
        for name, pair in pairs.items():
            row = ["--idle-storage", name]
            for label, measurement in zip(("before", "after"), pair, strict=True):
                path = self.case.root / f"private-{name}-{label}.json"
                raw = (json.dumps(measurement) + "\n").encode()
                path.write_bytes(raw)
                row.extend((str(path), sha256(raw).hexdigest()))
            arguments.append(row)
        return arguments

    def verify(self, rows, *options):
        args = [arg for row in rows for arg in row]
        return self.case._verify_prepared(self.case.roots, *options, *args)

    def refused(self, rows):
        code, out, err = self.verify(rows)
        self.assertEqual((code, out), (1, ""))
        self.assertIs(json.loads(err)["ok"], False)
        self.assertNotIn("private-", err)
        self.assertNotIn(self.case.root.name, err)

    def test_each_world_retains_its_pinned_comparison_with_independent_storage_selection(self):
        self.case.bundles["blackout"] = [
            self.case.seal("blackout", i, resource_samples=((10_000, observation(pid=100, start=200)),))
            for i in range(8, 11)
        ]
        self.case.plan_path.write_text(json.dumps(self.case.plan()), encoding="utf-8")
        rows = self.arguments(self.pairs)
        expected = {
            name: compare_idle_storage(Path(before), Path(after), before_sha256=left, after_sha256=right)
            for _, name, before, left, after, right in rows
        }
        for options in ((), ("--include-resources",)):
            with self.subTest(options=options):
                code, out, err = self.verify(reversed(rows), *options)
                self.assertEqual((code, err), (0, ""))
                result = json.loads(out)
                self.assertEqual((result["schema_version"], result["recorded_outcomes_met"]), (4, True))
                self.assertEqual({row["name"]: row["idle_storage"] for row in result["worlds"]}, expected)
                self.assertNotIn("storage_summary", result)
                for world in result["worlds"]:
                    self.assertEqual(world["run_window_utc"], {
                        "earliest_start": "2026-12-08T00:00:00+00:00", "latest_end": "2026-12-08T00:00:02+00:00",
                    })
                    self.assertEqual("resource_summary" in world, bool(options))
                    if options and world["name"] == "blackout":
                        self.assertEqual(world["resource_summary"]["roles"]["analysis"]["sample_count"], 3)
                self.assertNotIn("private-", out)
                self.assertNotIn(self.case.root.name, out)

    @unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation counters")
    def test_sealed_storage_remains_separate_from_idle_guest_allocation(self):
        code, out, err = self.verify(self.arguments(self.pairs), "--include-storage")
        self.assertEqual((code, err), (0, ""))
        result = json.loads(out)
        self.assertEqual(result["schema_version"], 4)
        selected = [
            self.case.roots[name] / bundle.manifest.run.experiment_id
            for name, bundles in self.case.bundles.items() for bundle in bundles
        ]
        self.assertEqual(result["storage_summary"], fixtures._storage_totals(selected))
        code, out, err = self.verify(self.arguments(self.pairs), "--include-spool")
        self.assertEqual((code, err), (0, ""))
        combined = json.loads(out)
        self.assertEqual(combined["schema_version"], 5)
        self.assertEqual(combined["storage_summary"], fixtures._storage_totals(selected, include_spool=True))
        for sealed, managed in zip(result["worlds"], combined["worlds"], strict=True):
            self.assertEqual(managed["idle_storage"], sealed["idle_storage"])
            self.assertEqual(managed["resource_summary"], sealed["resource_summary"])
        for world in result["worlds"]:
            self.assertEqual(world["idle_storage"]["deployment_sha256"], world["lab"]["binding_sha256"])
            self.assertIn("resource_summary", world)

    def test_requires_one_pair_per_world_and_both_exact_pins(self):
        rows = self.arguments(self.pairs)
        self.refused(rows[:-1])
        self.refused([*rows, rows[0]])
        self.refused([*rows[:-1], rows[0]])
        self.refused([*rows[:-1], ["--idle-storage", "private-unknown", *rows[-1][2:]]])
        for index in (2, 4):
            rows = self.arguments(self.pairs)
            path = Path(rows[-1][index])
            path.write_bytes(path.read_bytes() + b"\n")
            self.refused(rows)

    def test_rejects_consistent_report_pairs_from_the_wrong_enrollment(self):
        for field in ("scope", "fixture", "deployment", "world", "analysis", "simulator", "initrd"):
            pairs = deepcopy(self.pairs)
            name = "blackout" if field in ("scope", "fixture") else "ghost-internet"
            for report in pairs[name]:
                if field == "scope":
                    del report["fixture_sha256"], report["initrd_sha256"]
                    report.update(scope="idle-blackout-storage", fixture_id="blackout-smoke")
                elif field == "fixture":
                    report["fixture_sha256"] = NETWORK_SMOKE_FIXTURE_SHA256
                elif field in ("analysis", "simulator"):
                    report["storage"]["roles"][field]["lab_binding_sha256"] = "9" * 64
                elif field == "initrd":
                    report["storage"]["roles"]["simulator"]["initrd"]["logical_bytes"] += 1
                else:
                    report[f"{field}_sha256"] = "9" * 64
            with self.subTest(field=field):
                self.refused(self.arguments(pairs))

    def test_out_of_order_controls_use_the_earliest_start_and_latest_finish(self):
        first = "2026-12-07T23:59:58.750000+00:00"
        last = "2026-12-08T00:00:04+00:00"
        self.case.bundles["blackout"] = [
            self.case.seal("blackout", 8, ended_at=last), self.case.bundles["blackout"][0],
            self.case.seal("blackout", 9, started_at=first),
        ]
        self.case.plan_path.write_text(json.dumps(self.case.plan()), encoding="utf-8")
        before, after = self.pairs["blackout"]
        self.refused(self.arguments(self.pairs))
        before["storage"]["roles"]["analysis"]["disk_checked_at_utc"] = "2026-12-07T23:59:58.749999+00:00"
        self.refused(self.arguments(self.pairs))
        after["storage"]["roles"]["analysis"]["disk_checked_at_utc"] = "2026-12-08T00:00:04.000001+00:00"
        code, out, err = self.verify(self.arguments(self.pairs))
        self.assertEqual((code, err), (0, ""))
        blackout = next(world for world in json.loads(out)["worlds"] if world["name"] == "blackout")
        self.assertEqual(blackout["run_window_utc"], {"earliest_start": first, "latest_end": last})

    def test_requires_every_disk_observation_to_bracket_the_selected_runs(self):
        for index, timestamp in ((0, "2026-12-08T00:00:00+00:00"), (1, "2026-12-08T00:00:02+00:00")):
            pairs = deepcopy(self.pairs)
            pairs["custom"][index]["storage"]["roles"]["simulator"]["disk_checked_at_utc"] = timestamp
            with self.subTest(index=index):
                self.refused(self.arguments(pairs))
