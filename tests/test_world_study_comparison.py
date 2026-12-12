# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare pinned selections against independent, sealed synthetic world cohorts."""

from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from chameleon import world_repeatability
from chameleon.evidence import EvidenceBundle
from chameleon.events import RawReference
from chameleon.world_repeatability_plan import decode_world_repeatability_plan
from chameleon.worlds import WORLD_NAMES
from test_fixture_network_corroboration import exchange
from test_qemu_resource_capture import observation
import test_world_repeatability_integration as fixtures


SLOW = "slow-internet"


class WorldStudyComparisonTests(unittest.TestCase):
    def setUp(self):
        case = self.case = fixtures.WorldRepeatabilityIntegrationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.roots = dict(case.roots)
        self.before = case.seal(SLOW, 8, dns_timeout=True, dns_timestamps=(123,))
        case.bundles[SLOW] = [self.before]
        self.baseline = case.plan()
        self.candidate_root = case.root / "replacement"
        self.candidate_root.mkdir()
        case.roots[SLOW] = self.candidate_root
        self.after = case.seal(SLOW, 9, dns_timestamps=(100, 300))
        case.bundles[SLOW] = [self.after]
        self.candidate = case.plan()

    def compare(self, *, candidate=None, candidate_root=None, options=()):
        other = self.case.root / "candidate.json"
        self.case.plan_path.write_text(json.dumps(self.baseline), encoding="utf-8")
        other.write_text(json.dumps(self.candidate if candidate is None else candidate), encoding="utf-8")
        return self.case._cli(
            "compare-world-repeatability", str(self.case.plan_path), str(other),
            *self.case._root_args(self.roots), "--candidate-root", str(candidate_root or self.candidate_root), *options,
        )

    def assert_refused(self, **kwargs):
        code, out, err = self.compare(**kwargs)
        self.assertEqual((code, out), (1, ""))
        self.assertIs(json.loads(err)["ok"], False)

    def test_check_both_canonical_pins_in_order_before_opening_either_study(self):
        baseline = decode_world_repeatability_plan(self.baseline).sha256
        candidate = decode_world_repeatability_plan(self.candidate).sha256
        pins = ("--plan-sha256", baseline, candidate)
        original = self.compare()
        self.assertEqual(original[0], 0)
        self.candidate["worlds"]["blackout"]["runs"].reverse()
        self.assertEqual(self.compare(options=pins), original)
        with patch.object(EvidenceBundle, "open", side_effect=AssertionError("Opened an unpinned selection")):
            for options, message in (
                (("--plan-sha256", candidate, baseline), "pinned SHA-256"),
                (("--plan-sha256", baseline, baseline), "pinned SHA-256"),
                (("--plan-sha256", baseline, "bad"), "lowercase SHA-256"),
                (pins + pins, "only once"),
            ):
                with self.subTest(options=options):
                    code, out, err = self.compare(options=options)
                    self.assertEqual((code, out), (1, ""))
                    self.assertIn(message, json.loads(err)["error"])

    def test_replacement_preserves_unmet_outcome_and_both_original_dns_records(self):
        self.candidate["worlds"]["blackout"]["runs"].reverse()
        code, out, err = self.compare()
        self.assertEqual((code, err), (0, ""))
        result = json.loads(out)
        self.assertIs(result["ok"], True)
        self.assertEqual(result["scope"], "recorded-world-cohort-comparison")
        self.assertEqual(result["replaced_world"], SLOW)
        self.assertEqual((result["shared_run_count"], result["distinct_run_count"]), (6, 8))
        self.assertEqual(result["configuration_differences"], [])
        controls = {world["name"]: world for world in result["controls"]}
        self.assertEqual(set(controls), set(WORLD_NAMES) - {SLOW})
        for name, control in controls.items():
            self.assertEqual(
                [(row["experiment_id"], row["manifest_sha256"]) for row in control["runs"]],
                [(bundle.manifest.run.experiment_id, bundle.manifest.sha256) for bundle in self.case.bundles[name]],
            )
        for side, plan, expected, bundle in (
            ("baseline", self.baseline, False, self.before), ("candidate", self.candidate, True, self.after),
        ):
            study = result[side]
            self.assertEqual(study["plan_sha256"], decode_world_repeatability_plan(plan).sha256)
            self.assertIs(study["recorded_outcomes_met"], expected)
            self.assertIs(study["cohort"]["recorded_outcomes_met"], expected)
            run, = study["cohort"]["runs"]
            self.assertEqual((run["experiment_id"], run["manifest_sha256"]),
                             (bundle.manifest.run.experiment_id, bundle.manifest.sha256))
            self.assertEqual(run["http"]["status"], "corroborated")
        timeout, = result["baseline"]["cohort"]["runs"]
        reply, = result["candidate"]["cohort"]["runs"]
        self.assertEqual(timeout["dns"]["status"], "recorded-timeout")
        self.assertIsNone(timeout["dns"]["tap_observation"]["response"])
        receipt = RawReference.from_mapping(timeout["dns"]["fixture_receipt"]["raw_ref"])
        self.assertEqual(json.loads(self.before.inspect(receipt))["error"], "timeout")
        self.assertEqual(reply["dns"]["status"], "corroborated")
        response = RawReference.from_mapping(reply["dns"]["tap_observation"]["response"]["raw_ref"])
        self.assertEqual(self.after.inspect(response)[16:], exchange()[1])
        observations = {(row["field"], row["value"]): row for row in result["observations"]}
        for status, side, opposite, run in (
            ("recorded-timeout", "baseline", "candidate", timeout),
            ("corroborated", "candidate", "baseline", reply),
        ):
            row = observations["dns.status", status]
            self.assertEqual(row[side], {"count": 1, "runs": [run["experiment_id"]]})
            self.assertEqual(row[opposite], {"count": 0, "runs": []})
            self.assertIs(row["fraction_changed"], True)
        self.assertIs(observations["http.status", "corroborated"]["fraction_changed"], False)

    def test_fractions_keep_interrupted_runs_in_the_denominator(self):
        interrupted = self.case.seal(SLOW, 11, interrupted=True)
        self.case.bundles[SLOW].append(interrupted)
        code, out, err = self.compare(candidate=self.case.plan())
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertIs(report["candidate"]["recorded_outcomes_met"], False)
        self.assertEqual((report["baseline"]["run_count"], report["candidate"]["run_count"]), (1, 2))
        observations = {(row["field"], row["value"]): row for row in report["observations"]}
        complete = observations["outcome", "completed"]
        self.assertEqual((complete["baseline"]["count"], complete["candidate"]["count"]), (1, 1))
        self.assertIs(complete["fraction_changed"], True)
        self.assertIs(observations["cleanup", "verified"]["fraction_changed"], False)
        partial = observations["evidence_status", "partial"]
        self.assertEqual(partial["candidate"], {"count": 1, "runs": [interrupted.manifest.run.experiment_id]})

    def test_replacing_blackout_reports_baseline_drift_and_no_paired_enrollment(self):
        self.case.bundles[SLOW] = [self.before]
        self.case.roots["blackout"] = self.candidate_root
        self.case.bundles["blackout"] = [self.case.seal("blackout", i, baseline="a" * 64) for i in range(10, 13)]
        code, out, err = self.compare(candidate=self.case.plan())
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertEqual(report["replaced_world"], "blackout")
        self.assertEqual((report["shared_run_count"], report["distinct_run_count"]), (4, 10))
        self.assertEqual(report["configuration_differences"], [
            {"field": "lab.baseline_sha256", "baseline": fixtures.BASELINE, "candidate": "a" * 64},
        ])
        for field in ("paired_enrollment_artifact_sha256", "enrolled_neighbor_mode"):
            entry, = [row for row in report["observations"] if row["field"] == field]
            self.assertIsNone(entry["value"])
            self.assertEqual((entry["baseline"]["count"], entry["candidate"]["count"]), (3, 3))
            self.assertIs(entry["fraction_changed"], False)

    def test_replacing_blackout_can_add_resource_sampling_without_relabeling_legacy_controls(self):
        self.case.bundles[SLOW] = [self.before]
        self.case.roots["blackout"] = self.candidate_root
        samples = ((100_000_000, observation(pid=100, start=200)),)
        self.case.bundles["blackout"] = [self.case.seal("blackout", i, resource_samples=samples) for i in range(10, 13)]
        code, out, err = self.compare(candidate=self.case.plan())
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertEqual([row["field"] for row in report["configuration_differences"]], ["collectors"])
        self.assertFalse(any("has no QEMU resource collector" in item for item in report["limitations"]))
        self.assertEqual(report["baseline"]["cohort"]["resource_summary"]["roles"], {})
        after = report["candidate"]["cohort"]["resource_summary"]
        self.assertEqual(set(after["roles"]), {"analysis"})
        self.assertEqual(after["roles"]["analysis"]["sample_count"], 3)
        self.assertEqual(after["generation_verification_counts"], {"admission-bound": 3, "legacy-unbound": 0})

    def test_unmet_shared_control_affects_both_studies(self):
        name = "ghost-internet"
        self.case.bundles[name] = [self.case.seal(name, 10, crossed_dns=True)]
        self.candidate = self.case.plan()
        self.baseline["worlds"][name] = deepcopy(self.candidate["worlds"][name])
        code, out, err = self.compare()
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertIs(report["candidate"]["cohort"]["recorded_outcomes_met"], True)
        for side in ("baseline", "candidate"):
            self.assertIs(report[side]["recorded_outcomes_met"], False)
        ghost = next(control for control in report["controls"] if control["name"] == name)
        self.assertIs(ghost["recorded_outcomes_met"], False)

    def test_rejects_ambiguous_selection_or_changed_controls_before_opening_bundles(self):
        mixed = deepcopy(self.candidate)
        mixed["worlds"][SLOW]["runs"].extend(self.baseline["worlds"][SLOW]["runs"])
        policy = deepcopy(self.candidate)
        policy["worlds"][SLOW]["world_sha256"] = "8" * 64
        changed_scope = deepcopy(self.candidate)
        changed_scope["worlds"]["ghost-internet"]["runs"][0]["dns_scope"]["analysis_ifindex"] += 1
        changed_pin = deepcopy(self.candidate)
        changed_pin["worlds"]["blackout"]["runs"][0]["manifest_sha256"] = "7" * 64
        with patch.object(EvidenceBundle, "open", side_effect=AssertionError("Read before checking control selections")):
            for label, candidate in (
                ("identical", self.baseline), ("overlap", mixed), ("world policy", policy),
                ("control DNS scope", changed_scope), ("control revision", changed_pin),
            ):
                with self.subTest(label=label):
                    self.assert_refused(candidate=candidate)

    def test_candidate_root_and_revision_must_match_the_selected_replacement(self):
        self.assert_refused(candidate_root=self.roots[SLOW])
        self.candidate["worlds"][SLOW]["runs"][0]["manifest_sha256"] = self.before.manifest.sha256
        self.assert_refused()

    def test_combined_budget_counts_controls_once_and_both_replacement_rosters_before_review(self):
        unique_events = self.before.manifest.event_count + sum(
            bundle.manifest.event_count for bundles in self.case.bundles.values() for bundle in bundles
        )
        with patch.object(world_repeatability, "MAX_COMPARISON_EVENTS", unique_events):
            code, _, err = self.compare()
            self.assertEqual((code, err), (0, ""))
        with (
            patch.object(world_repeatability, "MAX_COMPARISON_EVENTS", unique_events - 1),
            patch.object(EvidenceBundle, "verify", side_effect=AssertionError("Read before checking combined budget")),
        ):
            self.assert_refused()

    def test_tampered_shared_or_replaced_evidence_prevents_any_report(self):
        for root, bundle in (
            (self.roots["blackout"], self.case.bundles["blackout"][0]),
            (self.roots[SLOW], self.before), (self.candidate_root, self.after),
        ):
            events = root / bundle.manifest.run.experiment_id / "events.jsonl"
            original = events.read_bytes()
            with self.subTest(root=root.name):
                try:
                    events.write_bytes(original + b"\n")
                    self.assert_refused()
                finally:
                    events.write_bytes(original)
