# SPDX-License-Identifier: GPL-3.0-or-later
"""Check controller clocks against boot-scoped journal observations."""

from datetime import datetime
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from chameleon.network_smoke_store import NetworkSmokeEvidenceStore
import test_study_controller_usage as controllers
import test_world_journal_storage as journals


class WorldJournalControllerTests(unittest.TestCase):
    def setUp(self):
        case = self.case = controllers.StudyControllerUsageTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        storage = journals.WorldJournalStorageTests()
        storage.case = case.study
        with patch.object(NetworkSmokeEvidenceStore, "publish", new=case.measured_publish):
            storage.select_controls(9)
        self.options = [arg for row in storage.arguments(storage.pairs) for arg in row]
        ordered = sorted(
            case.study.bundles["blackout"], key=lambda bundle: datetime.fromisoformat(bundle.manifest.run.started_at),
        )
        self.controls = [bundle.manifest.run.experiment_id for bundle in ordered]

    def review(self, *options):
        code, out, err = self.case._review(reversed(self.case._selected()), *self.options, *options)
        self.assertEqual((code, err), (0, ""))
        result = json.loads(out)
        self.assertEqual(result["schema_version"], 9)
        self.assertIs(result["recorded_outcomes_met"], True)
        self.assertEqual(result["journal_storage_summary"]["run_count"]["delta"], 7)
        return result

    def refused_together(self, reason):
        selected = self.case._selected()
        self.assertEqual(self.case._review(selected)[0], 0)
        self.assertEqual(self.case._review([], *self.options)[0], 0)
        code, out, err = self.case._review(selected, *self.options)
        self.assertEqual((code, out), (1, ""))
        self.assertIn(reason, json.loads(err)["error"].lower())
        self.assertNotIn(self.case.study.root.name, err)

    def test_legacy_and_clocked_reports_retain_their_pins_and_journal_order(self):
        legacy = self.review()
        self.assertNotIn("command_windows", legacy["controller_usage_summary"])
        others = [key for key, _, _ in self.case._selected() if key not in self.controls]
        # Different worlds need no common UTC order. Only Blackout has repeats.
        for index, key in enumerate(self.controls + others):
            self.case._set_clock(key, shift=index * 10_000)
        result = self.review("--include-timing", "--require-separated-commands")
        self.assertIs(result["command_separation_required"], True)
        self.assertIs(result["command_separation_met"], True)
        windows = result["controller_usage_summary"]["command_windows"]
        self.assertIs(windows["strictly_separated"], True)
        self.assertEqual(windows["clock_groups"][0]["chronological_experiment_ids"], self.controls + others)
        for previous, world in zip(legacy["worlds"], result["worlds"], strict=True):
            self.assertEqual(previous["journal_storage"], world["journal_storage"])
            if world["name"] == "blackout":
                self.assertEqual(world["timing_summary"]["chronological_experiment_ids"], self.controls)
            for run in world["runs"]:
                usage = run["controller_usage"]
                self.assertEqual(usage["report_sha256"], self.case.pins[run["experiment_id"]][1])
                boot = usage["start"]["clock"]["boot_id"]
                self.assertEqual(sha256(boot.encode()).hexdigest(), world["journal_storage"]["host_boot_sha256"])

    def test_separation_requires_an_observable_gap_even_when_journal_order_is_clear(self):
        others = [key for key, _, _ in self.case._selected() if key not in self.controls]
        first, second, _ = self.controls
        samples = self.case.measurements
        gap = samples[first]["end"]["after_ns"] - samples[second]["start"]["before_ns"]
        for index, key in enumerate(self.controls + others):
            self.case._set_clock(key, shift=gap if key == second else index * 10_000)
        code, out, err = self.case._review(self.case._selected(), *self.options, "--require-separated-commands", "--canonical")
        self.assertEqual((code, err), (1, ""))
        result = json.loads(out)
        self.assertIs(result["ok"], False)
        self.assertIs(result["recorded_outcomes_met"], True)
        self.assertIsNone(result["command_separation_met"])
        self.assertEqual(result["journal_storage_summary"]["run_count"]["delta"], 7)
        windows = result["controller_usage_summary"]["command_windows"]
        self.assertEqual(windows["inconclusive_pairs"], [{"experiment_ids": [first, second], "reason": "touching"}])
        self.assertEqual(len(windows["separated_pairs"]), 20)

    def test_rejects_repinned_controller_from_another_boot(self):
        self.case._set_clock(self.controls[1], boot="abcdefff-2222-4333-8444-555555555555")
        self.refused_together("boot")

    def test_rejects_proven_reversal_even_across_an_incomparable_middle_command(self):
        first, middle, last = self.controls
        self.case._set_clock(first, shift=20_000)
        self.case._set_clock(middle, inode=99, shift=10_000)
        self.case._set_clock(last)
        self.refused_together("order")

    def test_distinct_time_namespaces_cannot_contradict_journal_order(self):
        first, middle, last = self.controls
        self.case._set_clock(first, inode=99, shift=10_000)
        self.case._set_clock(middle)
        self.case._set_clock(last, shift=20_000)
        windows = self.review()["controller_usage_summary"]["command_windows"]
        self.assertEqual(len(windows["clock_groups"]), 2)
        self.assertEqual([row["experiment_ids"] for row in windows["separated_pairs"]], [[middle, last]])

    def test_touching_command_brackets_do_not_prove_a_reversal(self):
        first, middle, last = self.controls
        samples = self.case.measurements
        shift = samples[middle]["end"]["after_ns"] - samples[first]["start"]["before_ns"]
        self.case._set_clock(first, shift=shift)
        self.case._set_clock(middle)
        self.case._set_clock(last, shift=20_000)
        windows = self.review()["controller_usage_summary"]["command_windows"]
        self.assertEqual(windows["inconclusive_pairs"], [{"experiment_ids": [middle, first], "reason": "touching"}])
