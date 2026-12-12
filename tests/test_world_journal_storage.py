# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind journal storage changes to the ordered sealed runs in each world."""

from copy import deepcopy
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from chameleon.journal_storage_comparison import compare_journal_storage
from test_journal_storage_comparison import _encode, _report
import test_world_repeatability_integration as fixtures
import test_world_study_idle_storage as idle


def _extend(digest, bundles):
    for bundle in bundles:
        run_id = bundle.manifest.run.experiment_id
        digest = sha256(bytes.fromhex(digest) + bytes.fromhex(run_id)).hexdigest()
    return digest


def _measurements(name, bundles, *, paired=None):
    if paired is None:
        paired = name != "blackout"
    before, after = _report(paired=paired), _report(paired=paired, after=True)
    before["files"]["lease"] = deepcopy(after["files"]["lease"])
    for report in (before, after):
        report.update(schema_version=2, host_boot_sha256=sha256(fixtures._SCOPE[0].boot_id.encode()).hexdigest())
        report["deployment_sha256"] = bundles[0].manifest.run.to_dict()["lab"]["binding_sha256"]
        report["state_identity_sha256"] = sha256(name.encode()).hexdigest()
        for role, entry in report["files"].items():
            entry["identity_sha256"] = sha256(f"{name}/{role}".encode()).hexdigest()
    before.update(
        checked_from_utc="2026-12-07T23:59:58+00:00", checked_until_utc="2026-12-07T23:59:59+00:00",
        run_count=1, event_count=12, run_ids_sha256=sha256(f"earlier {name}".encode()).hexdigest(),
    )
    ordered = sorted(bundles, key=lambda bundle: datetime.fromisoformat(bundle.manifest.run.started_at))
    after.update(
        checked_from_utc="2026-12-08T00:00:12+00:00", checked_until_utc="2026-12-08T00:00:13+00:00",
        run_count=1 + len(bundles), event_count=12 * (1 + len(bundles)),
        run_ids_sha256=_extend(before["run_ids_sha256"], ordered),
    )
    return before, after


class WorldJournalStorageTests(unittest.TestCase):
    def setUp(self):
        case = self.case = fixtures.WorldRepeatabilityIntegrationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.tied = case.bundles["blackout"]
        self.select_controls(8)

    def select_controls(self, first):
        self.select("blackout", [
            self.case.seal("blackout", index, started_at=f"2026-12-08T00:00:{start:02d}Z",
                           ended_at=f"2026-12-08T00:00:{start + 2:02d}Z")
            for index, start in enumerate((9, 3, 6), first)
        ])

    def select(self, name, bundles):
        self.case.bundles[name] = bundles
        self.case.plan_path.write_text(json.dumps(self.case.plan()), encoding="utf-8")
        self.pairs = {key: _measurements(key, runs) for key, runs in self.case.bundles.items()}

    def arguments(self, pairs):
        rows = []
        for name, pair in pairs.items():
            row = ["--journal-storage", name]
            for label, report in zip(("before", "after"), pair, strict=True):
                path = self.case.root / f"private-{name}-{label}.json"
                raw = _encode(report)
                path.write_bytes(raw)
                row.extend((str(path), sha256(raw).hexdigest()))
            rows.append(row)
        return rows

    def verify(self, rows, *options):
        args = [arg for row in rows for arg in row]
        return self.case._verify_prepared(self.case.roots, *options, *args)

    def refused(self, rows):
        code, out, err = self.verify(rows)
        self.assertEqual((code, out), (1, ""))
        self.assertIs(json.loads(err)["ok"], False)
        self.assertNotIn("private-", err)
        self.assertNotIn(self.case.root.name, err)

    def test_each_world_retains_its_pinned_comparison_including_out_of_order_controls(self):
        rows = self.arguments(self.pairs)
        expected = {
            name: compare_journal_storage(Path(before), Path(after), before_sha256=left, after_sha256=right)
            for _, name, before, left, after, right in rows
        }
        for options in ((), ("--include-timing", "--include-resources")):
            with self.subTest(options=options):
                code, out, err = self.verify(reversed(rows), *options)
                self.assertEqual((code, err), (0, ""))
                result = json.loads(out)
                self.assertEqual((result["schema_version"], result["recorded_outcomes_met"]), (9, True))
                self.assertEqual({world["name"]: world["journal_storage"] for world in result["worlds"]}, expected)
                self.assertEqual("timing_summary" in result, bool(options))
                self.assertNotIn("private-", out)
                self.assertNotIn(self.case.root.name, out)

    def test_totals_count_deployments_once_and_keep_idle_disk_reads_separate(self):
        rows = self.arguments(self.pairs)
        for name, runs in self.case.bundles.items():
            pair = idle._measurements(runs[0])
            row = ["--idle-storage", name]
            pair[1]["storage"]["roles"]["analysis"]["disk_checked_at_utc"] = "2026-12-08T00:00:12+00:00"
            for label, measurement in zip(("before", "after"), pair, strict=True):
                path = self.case.root / f"idle-{name}-{label}.json"
                data = json.dumps(measurement).encode()
                path.write_bytes(data)
                row.extend((str(path), sha256(data).hexdigest()))
            rows.append(row)
        code, out, err = self.verify(rows, "--canonical")
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertEqual(report["schema_version"], 9)
        self.assertNotIn("storage_summary", report)
        self.assertEqual(report["journal_storage_summary"]["deployment_count"], 5)
        for field in ("run_count", "event_count", "total_logical_bytes", "total_allocated_bytes"):
            left = sum(before[field] for before, _ in self.pairs.values())
            right = sum(after[field] for _, after in self.pairs.values())
            self.assertEqual(report["journal_storage_summary"][field], {
                "before": left, "after": right, "delta": right - left,
            })
        for world in report["worlds"]:
            self.assertEqual(world["idle_storage"]["deployment_sha256"], world["journal_storage"]["deployment_sha256"])
            if world["name"] == "blackout":
                self.assertEqual(world["run_window_utc"], {
                    "earliest_start": "2026-12-08T00:00:03+00:00", "latest_end": "2026-12-08T00:00:11+00:00",
                })

    def test_file_identities_are_unique_within_each_boot(self):
        pairs = deepcopy(self.pairs)
        shared = pairs["ghost-internet"][0]["files"]["controller"]["identity_sha256"]
        for report in pairs["custom"]:
            report["files"]["analysis"]["identity_sha256"] = shared
        self.refused(self.arguments(pairs))
        for report in pairs["custom"]:
            report["host_boot_sha256"] = "e" * 64
        self.assertEqual(self.verify(self.arguments(pairs))[0], 0)

    def test_study_requires_boot_bound_reports_and_matches_dns_and_sealed_admission(self):
        pairs = deepcopy(self.pairs)
        for report in pairs["blackout"]:
            report["schema_version"] = 1
            del report["host_boot_sha256"]
        self.refused(self.arguments(pairs))
        pairs = deepcopy(self.pairs)
        for report in pairs["ghost-internet"]:
            report["host_boot_sha256"] = "e" * 64
        self.refused(self.arguments(pairs))
        self.select("ghost-internet", [self.case.seal("ghost-internet", 11, retain_dns_scope=True)])
        plan = self.case.plan()
        plan["worlds"]["ghost-internet"]["runs"][0]["dns_scope"] = None
        self.case.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        self.assertEqual(self.verify(self.arguments(self.pairs))[0], 0)
        self.refused(self.arguments(pairs))

    def test_valid_journals_preserve_unmet_outcomes(self):
        self.select("ghost-internet", [self.case.seal("ghost-internet", 11, crossed_dns=True)])
        observations = []
        for rows in ([], self.arguments(self.pairs)):
            code, out, err = self.verify(rows)
            self.assertEqual((code, err), (1, ""))
            report = json.loads(out)
            self.assertIs(report["recorded_outcomes_met"], False)
            ghost = next(world for world in report["worlds"] if world["name"] == "ghost-internet")
            self.assertIs(ghost["recorded_outcomes_met"], False)
            self.assertEqual("journal_storage" in ghost, bool(rows))
            observations.append((ghost["issues"], ghost["protocols"], ghost["runs"]))
        self.assertEqual(observations[0], observations[1])

    def test_requires_one_pair_per_world_and_both_exact_pins(self):
        rows = self.arguments(self.pairs)
        self.refused(rows[:-1])
        self.refused([*rows, rows[0]])
        self.refused([*rows[:-1], ["--journal-storage", "private-unknown", *rows[-1][2:]]])
        for index in (2, 4):
            rows = self.arguments(self.pairs)
            path = Path(rows[-1][index])
            path.write_bytes(path.read_bytes() + b"\n")
            self.refused(rows)

    def test_rejects_other_enrollments_wrong_profiles_and_reused_state(self):
        for name in ("blackout", "custom"):
            with self.subTest(profile=name):
                wrong = _measurements(name, self.case.bundles[name], paired=name == "blackout")
                self.refused(self.arguments({**self.pairs, name: wrong}))
        for field, value in (
            ("deployment_sha256", "e" * 64),
            ("state_identity_sha256", self.pairs["ghost-internet"][0]["state_identity_sha256"]),
        ):
            with self.subTest(field=field):
                pairs = deepcopy(self.pairs)
                for report in pairs["custom"]:
                    report[field] = value
                self.refused(self.arguments(pairs))

    def test_rejects_shared_deployment_even_when_both_worlds_match_their_reports(self):
        with patch.object(fixtures, "DEPLOYMENT", self.pairs["custom"][0]["deployment_sha256"]):
            self.select_controls(11)
        self.assertEqual(self.verify([])[0], 0)
        self.refused(self.arguments(self.pairs))

    def test_checks_entire_journal_windows_against_earliest_start_and_latest_end(self):
        for side, field, second in ((0, "checked_until_utc", "03"), (1, "checked_from_utc", "11")):
            with self.subTest(field=field):
                pairs = deepcopy(self.pairs)
                pairs["blackout"][side][field] = f"2026-12-08T00:00:{second}+00:00"
                self.refused(self.arguments(pairs))

    def test_requires_exact_count_and_chronological_extension_of_previous_digest(self):
        before, after = self.pairs["blackout"]
        for side, field, value in (
            (1, "run_count", after["run_count"] + 1),
            (1, "event_count", before["event_count"]),
            (1, "run_ids_sha256", _extend(before["run_ids_sha256"], self.case.bundles["blackout"])),
            (0, "run_ids_sha256", "f" * 64),
        ):
            with self.subTest(side=side, field=field):
                pairs = deepcopy(self.pairs)
                pairs["blackout"][side][field] = value
                self.refused(self.arguments(pairs))

    def test_tied_starts_cannot_establish_journal_order(self):
        self.select("blackout", self.tied)
        self.assertEqual(self.verify([])[0], 0)
        self.refused(self.arguments(self.pairs))
