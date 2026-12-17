# SPDX-License-Identifier: GPL-3.0-or-later
"""Check controller reports against a portable five-world evidence selection."""

from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
import json
import sys
import unittest
from unittest.mock import patch

from chameleon import controller_usage, world_repeatability as repeatability
from chameleon.config import ConfigurationError
from chameleon.controller import Outcome
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import canonical_json
from chameleon.events import Event
from chameleon.host_link_identity import pin_network_namespace
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore
from chameleon.smoke_cli import _managed_record_result
from chameleon.world_repeatability_plan import decode_world_repeatability_plan
import test_paired_dns_capture_evidence as dns_fixture
import test_resource_qualification as resources
import test_world_repeatability_integration as fixture


class _PublicationStudy(unittest.TestCase):
    real_counters = False
    command_offset = 0

    def setUp(self):
        self.study = fixture.WorldRepeatabilityIntegrationTests()
        self.addCleanup(self.study.doCleanups)
        self.pins = {}
        self.measurements = {}
        publish = NetworkSmokeEvidenceStore.publish

        def measured_publish(store, record):
            def dispatch():
                nonlocal bundle
                bundle = publish(store, record)
                settled = replace(record, pending=False, publication_pending=False)
                ok = record.outcome is Outcome.COMPLETED
                return _managed_record_result(settled, ok=ok, status="completed" if ok else "failed")

            bundle = None
            index = int(record.run_id, 16)
            peak = 2048 if index in (1, 3, 7, 8) else 1024 + index
            shift = self.command_offset
            samples = (
                controller_usage.Sample(shift + 100, 50, 1000, shift + 110),
                controller_usage.Sample(shift + 110 + index * 100, 50 + index * 10, peak, shift + 120 + index * 100),
            )
            counters = nullcontext() if self.real_counters else patch.object(controller_usage, "_sample", side_effect=samples)
            with counters:
                _, report = controller_usage.measure_controller(dispatch)
            usage = report["controller_usage"]
            self.assertEqual(usage["status"], "recorded")
            raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8")
            path = self.study.root / f"report-{record.run_id}.json"
            path.write_bytes(raw)
            digest = sha256(raw).hexdigest()
            self.pins[record.run_id] = (path, digest)
            self.measurements[record.run_id] = {**usage, "report_sha256": digest}
            return bundle

        self.measured_publish = measured_publish
        with patch.object(NetworkSmokeEvidenceStore, "publish", new=measured_publish):
            self.study.setUp()
            # Keep one valid, unselected report available for substitution and selection checks.
            self.crossed = self.study.seal("ghost-internet", 8, crossed_dns=True)

    def _selected(self):
        ids = (bundle.manifest.run.experiment_id for bundles in self.study.bundles.values() for bundle in bundles)
        return [(run_id, *self.pins[run_id]) for run_id in ids]

    def _review(self, reports, *options):
        self.study.plan_path.write_text(json.dumps(self.study.plan()), encoding="utf-8")
        flags = [arg for run_id, path, digest in reports for arg in ("--controller-report", run_id, str(path), digest)]
        return self.study._verify_prepared(self.study.roots, *options, *flags)


@unittest.skipUnless(sys.platform == "linux", "requires Linux process counters and time namespace")
class LinuxControllerStudyTests(_PublicationStudy):
    real_counters = True

    def setUp(self):
        # Align the synthetic DNS observations with the real controller's boot.
        namespace = self.enterContext(pin_network_namespace()).identity
        self.enterContext(patch.object(fixture, "_SCOPE", (namespace, fixture._SCOPE[1])))
        for field in ("BEFORE", "AFTER", "CLOSED"):
            observation = replace(getattr(dns_fixture, field), namespace=namespace)
            self.enterContext(patch.object(dns_fixture, field, observation))
        super().setUp()

    def test_sequential_publications_share_the_host_clock_and_have_positive_gaps(self):
        rows = self._selected()
        code, out, err = self._review(reversed(rows), "--require-separated-commands")
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertEqual(report["schema_version"], 8)
        for field in ("ok", "recorded_outcomes_met", "command_separation_required", "command_separation_met"):
            self.assertIs(report[field], True)
        summary = report["controller_usage_summary"]["command_windows"]
        self.assertIs(summary["strictly_separated"], True)
        group, = summary["clock_groups"]
        ids = [row[0] for row in rows]
        self.assertEqual(group["chronological_experiment_ids"], ids)
        self.assertEqual(len(summary["separated_pairs"]), 21)
        for pair in summary["separated_pairs"]:
            left, right = pair["experiment_ids"]
            gap = self.measurements[right]["start"]["before_ns"] - self.measurements[left]["end"]["after_ns"]
            self.assertGreater(gap, 0)
            self.assertEqual(pair["gap_ns"], gap)


class StudyControllerUsageTests(_PublicationStudy):
    def _assert_measured(self, result, indices):
        run_ids = [f"{i:032x}" for i in indices]
        peak = max(self.measurements[key]["lifetime_peak_rss_bytes"] for key in run_ids)
        self.assertEqual(result["controller_usage_summary"], {
            "run_count": len(indices),
            "sum_cpu_delta_ns": sum(indices) * 10,
            "sum_elapsed_ns": sum(indices) * 100,
            "max_lifetime_peak_rss_bytes": peak,
            "peak_rss_runs": sorted(
                key for key in run_ids if self.measurements[key]["lifetime_peak_rss_bytes"] == peak
            ),
        })

    def test_unordered_reports_are_bound_to_runs_and_summarized_without_implying_other_options(self):
        selected = self._selected()
        code, out, err = self._review(reversed(selected))
        self.assertEqual((code, err), (0, ""))
        self.assertNotIn(self.study.root.name, out)
        self.assertEqual(self._review(selected), (code, out, err))
        result = json.loads(out)
        self.assertEqual(result["schema_version"], 7)
        self.assertTrue(result["recorded_outcomes_met"])
        self.assertNotIn("timing_summary", result)
        self.assertNotIn("storage_summary", result)
        self._assert_measured(result, range(1, 8))
        for world in result["worlds"]:
            self.assertNotIn("resource_summary", world)
            self.assertNotIn("timing_summary", world)
            ids = [bundle.manifest.run.experiment_id for bundle in self.study.bundles[world["name"]]]
            self._assert_measured(world, [int(key, 16) for key in ids])
            for run, run_id in zip(world["runs"], ids, strict=True):
                self.assertEqual(run["experiment_id"], run_id)
                self.assertEqual(run["controller_usage"], self.measurements[run_id])

    def test_controller_totals_include_unmet_outcomes_alongside_timing_and_qemu_observations(self):
        self.study.bundles["ghost-internet"] = [self.crossed]
        options = ("--include-timing", "--include-resources")
        code, out, err = self._review([], *options)
        self.assertEqual((code, err), (1, ""))
        previous = json.loads(out)
        self.assertEqual(previous["schema_version"], 6)
        self.assertNotIn("controller_usage_summary", previous)
        code, out, err = self._review(self._selected(), *options)
        self.assertEqual((code, err), (1, ""))
        result = json.loads(out)
        self.assertEqual(result["schema_version"], 7)
        self.assertFalse(result["recorded_outcomes_met"])
        self.assertEqual(result["plan_sha256"], previous["plan_sha256"])
        self.assertEqual(result["timing_summary"], previous["timing_summary"])
        self._assert_measured(result, (1, 2, 3, 8, 5, 6, 7))
        for old, world in zip(previous["worlds"], result["worlds"], strict=True):
            self.assertNotIn("controller_usage_summary", old)
            self.assertEqual(world["resource_summary"], old["resource_summary"])
            for original, run in zip(old["runs"], world["runs"], strict=True):
                self.assertEqual(run.pop("controller_usage"), self.measurements[run["experiment_id"]])
                self.assertEqual(run, original)

    @unittest.skipUnless(sys.platform == "linux", "requires Linux directory descriptors")
    def test_storage_stays_open_through_the_last_controller_report(self):
        selected = self._selected()
        options = ("--include-spool", "--include-timing")
        code, out, err = self._review(selected, *options)
        self.assertEqual((code, err), (0, ""))
        result = json.loads(out)
        self._assert_measured(result, range(1, 8))
        for world in result["worlds"]:
            for row in world["runs"]:
                self.assertEqual(row["storage"]["experiment_id"], row["controller_usage"]["experiment_id"])
                self.assertEqual(row["qemu_resources"]["manifest_sha256"], row["controller_usage"]["manifest_sha256"])

        first = self.study.roots["blackout"] / ".network-smoke" / selected[0][0] / "console.stage"
        verify = repeatability.read_controller_usage

        def change_first_spool(manifest, pin):
            checked = verify(manifest, pin)
            if manifest.run.experiment_id == selected[-1][0]:
                first.write_bytes(first.read_bytes() + b"x")
            return checked

        with patch.object(repeatability, "read_controller_usage", side_effect=change_first_spool):
            code, out, err = self._review(selected, *options)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("spool file changed", json.loads(err)["error"])

    def _set_clock(self, run_id, *, boot=fixture._SCOPE[0].boot_id, inode=12345, pid_inode=None, shift=0):
        path, _ = self.pins[run_id]
        report = json.loads(path.read_bytes())
        counters = report["controller_usage"]
        counters["schema_version"] = 2 if pid_inode is None else 3
        for side in ("start", "end"):
            counters[side]["clock"] = {"boot_id": boot, "time_namespace_device": 4, "time_namespace_inode": inode}
            if pid_inode is None:
                counters[side].pop("pid_namespace", None)
            else:
                counters[side]["pid_namespace"] = {"device": 4, "inode": pid_inode}
            for key in ("before_ns", "after_ns"):
                counters[side][key] += shift
        raw = json.dumps(report).encode()
        path.write_bytes(raw)
        self.pins[run_id] = (path, sha256(raw).hexdigest())
        return self.pins[run_id]

    def _check_separation_requirement(self, expected_ok, *options):
        selected = self._selected()
        code, out, err = self._review(selected, *options)
        self.assertEqual(err, "")
        original = json.loads(out)
        self.assertNotIn("command_separation_required", original)
        self.assertNotIn("command_separation_met", original)
        self.assertIs(original["ok"], original["recorded_outcomes_met"])
        self.assertEqual(code, 0 if original["ok"] else 1)
        code, out, err = self._review(reversed(selected), *options, "--require-separated-commands", "--canonical")
        self.assertEqual((code, err), (0 if expected_ok else 1, ""))
        windows = original["controller_usage_summary"].get("command_windows")
        expected = {
            **original, "ok": expected_ok, "command_separation_required": True,
            "command_separation_met": windows["strictly_separated"] if windows is not None else None,
        }
        self.assertEqual(out.encode(), canonical_json(expected) + b"\n")
        return original

    def test_command_requirement_needs_reports_and_distinguishes_missing_clocks_from_bad_inputs(self):
        code, out, err = self._review([], "--require-separated-commands")
        self.assertEqual((code, out), (1, ""))
        self.assertIs(json.loads(err)["ok"], False)
        self.assertIn("controller report", json.loads(err)["error"])
        legacy = self._check_separation_requirement(False)
        self.assertTrue(legacy["recorded_outcomes_met"])
        self.assertNotIn("command_windows", legacy["controller_usage_summary"])

    def test_command_requirement_needs_a_positive_outer_gap_and_cannot_override_failed_outcomes(self):
        ids = [run_id for run_id, _, _ in self._selected()]
        for index, run_id in enumerate(ids[:-1]):
            self._set_clock(run_id, shift=index * 10_000)
        # The last command starts exactly at the end of the first command's final counter read.
        shift = self.measurements[ids[0]]["end"]["after_ns"] - self.measurements[ids[-1]]["start"]["before_ns"]
        self._set_clock(ids[-1], shift=shift)
        touching = self._check_separation_requirement(False)
        windows = touching["controller_usage_summary"]["command_windows"]
        self.assertIsNone(windows["strictly_separated"])
        self.assertEqual(windows["inconclusive_pairs"], [{"experiment_ids": [ids[0], ids[-1]], "reason": "touching"}])
        self._set_clock(ids[-1], shift=1)
        separated = self._check_separation_requirement(True, "--include-timing")
        self.assertIs(separated["timing_summary"]["strictly_separated"], False)
        self.assertIs(separated["controller_usage_summary"]["command_windows"]["strictly_separated"], True)
        self.study.bundles["ghost-internet"] = [self.crossed]
        self._set_clock(self.crossed.manifest.run.experiment_id, shift=80_000)
        failed = self._check_separation_requirement(False)
        self.assertIs(failed["recorded_outcomes_met"], False)
        self.assertIs(failed["controller_usage_summary"]["command_windows"]["strictly_separated"], True)

    def test_study_compares_only_commands_with_matching_clocks_independently_of_manifest_time(self):
        ids = [run_id for run_id, _, _ in self._selected()]
        for index, run_id in enumerate(ids[:-1]):
            self._set_clock(run_id, shift=index * 10_000)

        def review(*, separated=False):
            result = self._check_separation_requirement(separated, "--include-timing")
            self.assertIs(result["recorded_outcomes_met"], True)
            self.assertEqual(result["schema_version"], 8)
            self.assertIs(result["timing_summary"]["strictly_separated"], False)
            return result["controller_usage_summary"]["command_windows"]

        mixed = review()
        self.assertIsNone(mixed["strictly_separated"])
        self.assertEqual(mixed["missing_clock_ids"], ids[-1:])
        self.assertEqual(mixed["incomparable_pair_count"], 6)
        self._set_clock(ids[-1], inode=99, shift=60_000)
        distinct = review()
        self.assertIsNone(distinct["strictly_separated"])
        self.assertEqual(distinct["missing_clock_ids"], [])
        self.assertEqual(distinct["incomparable_pair_count"], 6)
        self._set_clock(ids[-1])
        sequential = review(separated=True)
        self.assertIs(sequential["strictly_separated"], True)
        self.assertEqual(len(sequential["separated_pairs"]), 21)
        self.assertEqual(sequential["clock_groups"][0]["chronological_experiment_ids"], ids)
        self.assertEqual(self._review(self._selected()), self._review(reversed(self._selected())))
        self._set_clock(ids[-1], shift=-60_000)
        concurrent = review()
        self.assertIs(concurrent["strictly_separated"], False)
        self.assertEqual(concurrent["overlapping_pairs"], [{"experiment_ids": [ids[0], ids[-1]], "overlap_ns": 100}])

    def test_command_gaps_and_per_role_intervals_are_independent_requirements(self):
        options = ("--require-separated-commands", "--require-resource-intervals", "--canonical")
        for index, (run_id, _, _) in enumerate(self._selected()):
            self._set_clock(run_id, shift=index * 10_000)
        code, out, err = self._review(self._selected(), *options)
        self.assertEqual((code, err), (1, ""))
        incomplete = json.loads(out)
        self.assertIs(incomplete["recorded_outcomes_met"], True)
        self.assertIs(incomplete["command_separation_met"], True)
        self.assertIs(incomplete["resource_intervals_met"], False)
        self.assertIs(incomplete["ok"], False)

        self.assertIsNone(incomplete["guest_generations_met"])
        self.assertTrue(incomplete["guest_generation_summary"]["unverified_roles"])

    def _measured_study(self, *, reuse=False, last_start=None):
        # Give every guest two samples inside its own controller measurement.
        with patch.object(NetworkSmokeEvidenceStore, "publish", new=self.measured_publish):
            self.study.bundles = {name: [] for name in fixture.WORLD_NAMES}
            for index, name in enumerate(("blackout", "blackout", *fixture.WORLD_NAMES), 9):
                self.command_offset = shift = index * 10_000
                # A PID can be reused after a previous guest has retired.
                first = (102, 18) if reuse and index == 15 else (100, index * 2)
                second = (100, 18) if reuse and index == 15 else (101, index * 2 + 1)
                if last_start is not None and index == 15:
                    first = (103, last_start)
                analysis = tuple((shift + t, fixture.observation(pid=first[0], start=first[1])) for t in (110, 210))
                simulator = tuple((shift + t, fixture.observation(pid=second[0], start=second[1])) for t in (120, 220))
                bundle = self.study.seal(
                    name, index, retain_host_admission=True, generations=(first, second),
                    resource_samples=analysis if name == "blackout" else (analysis, simulator),
                )
                self.study.bundles[name].append(bundle)
                self._set_clock(bundle.manifest.run.experiment_id, pid_inode=54321)

    def _generation_review(self, expected, *options):
        code, out, err = self._review(
            reversed(self._selected()), "--require-separated-commands", "--require-resource-intervals", "--canonical",
            *options,
        )
        self.assertEqual((code, err), (0 if expected else 1, ""))
        report = json.loads(out)
        self.assertEqual(report["schema_version"], 10)
        self.assertIs(report["ok"], expected is True)
        self.assertIs(report["resource_intervals_met"], True)
        self.assertIs(report["command_separation_met"], True)
        self.assertEqual(report["resource_interval_issues"], [])
        self.assertIs(report["guest_generations_required"], True)
        self.assertIs(report["guest_generations_met"], expected)
        return report["guest_generation_summary"]

    def test_sequential_measurements_require_a_shared_process_view(self):
        self._measured_study(last_start=29)  # Distinct processes can start in the same kernel tick.
        ids = [run_id for run_id, _, _ in self._selected()]
        accepted = self._generation_review(True)
        self.assertEqual(accepted, {
            "scope_groups": [ids], "missing_scope_ids": [], "unverified_roles": [], "reused_generations": [], "reversed_starts": [],
        })
        self._set_clock(ids[-1], pid_inode=54322)
        self.assertEqual(self._generation_review(None)["scope_groups"], [ids[:-1], ids[-1:]])
        self._set_clock(ids[-1])
        self.assertEqual(self._generation_review(None)["missing_scope_ids"], ids[-1:])
        for flag in ("--require-separated-commands", "--require-resource-intervals"):
            code, out, err = self._review(self._selected(), flag)
            self.assertEqual((code, err), (0, ""))
            self.assertNotIn("guest_generations_met", json.loads(out))

    def test_later_analysis_cannot_predate_an_earlier_publication(self):
        self._measured_study(last_start=28)
        ids = [run_id for run_id, _, _ in self._selected()]
        self.assertEqual(self._generation_review(False)["reversed_starts"], [[
            {"experiment_id": ids[-2], "role": "simulator"},
            {"experiment_id": ids[-1], "role": "analysis"},
        ]])
        self._set_clock(ids[-1], pid_inode=54322)
        self.assertEqual(self._generation_review(None)["reversed_starts"], [])

    def test_same_process_cannot_supply_blackout_and_paired_intervals(self):
        self._measured_study(reuse=True)
        ids = [run_id for run_id, _, _ in self._selected()]
        self.assertEqual(self._generation_review(False)["reused_generations"], [[
            {"experiment_id": ids[0], "role": "analysis"},
            {"experiment_id": ids[-1], "role": "simulator"},
        ]])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux storage accounting")
    def test_generation_check_also_applies_to_storage_reviews(self):
        self._measured_study(reuse=True)
        self.assertTrue(self._generation_review(False, "--include-storage")["reused_generations"])

    def test_legacy_dns_scope_rejects_an_unrelated_shared_controller_boot(self):
        for index, (run_id, *_) in enumerate(self._selected()):
            self._set_clock(run_id, boot="abcdefff-2222-4333-8444-555555555555", shift=index * 10_000)
        code, out, err = self._review(self._selected(), "--require-separated-commands")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("enrolled boot", json.loads(err)["error"])

    def test_legacy_dns_scope_must_differ_from_controller_namespaces(self):
        run_id = self.study.bundles["ghost-internet"][0].manifest.run.experiment_id
        self._set_clock(run_id, pid_inode=54321)
        self.assertEqual(self._review(self._selected())[0], 0)
        for field, message in (("inode", "time and network"), ("pid_inode", "PID and network")):
            with self.subTest(field=field):
                self._set_clock(run_id, **{field: fixture._SCOPE[0].inode})
                code, out, err = self._review(self._selected())
                self.assertEqual((code, out), (1, ""))
                self.assertIn(message, json.loads(err)["error"])

    def test_admitted_capture_scope_must_differ_from_controller_namespaces(self):
        bundle = self._measured_pair()
        run_id = bundle.manifest.run.experiment_id
        self.assertTrue(self._verify_pair(bundle, *self._set_clock(run_id, pid_inode=54321))["ok"])
        for field, message in (("inode", "time and network"), ("pid_inode", "PID and network")):
            with self.subTest(field=field):
                changed = self._set_clock(run_id, **{field: fixture._SCOPE[0].inode})
                with self.assertRaisesRegex(ConfigurationError, message):
                    self._verify_pair(bundle, *changed)

    def test_paired_admission_checks_the_saved_boot_even_with_a_new_controller_digest(self):
        bundle = self._measured_pair()
        run_id = bundle.manifest.run.experiment_id
        pin = self._set_clock(run_id)
        self.assertTrue(self._verify_pair(bundle, *pin)["ok"])
        self.assertEqual(self._review(self._selected())[0], 0)
        changed = self._set_clock(run_id, boot="abcdefff-2222-4333-8444-555555555555")
        with self.assertRaisesRegex(ConfigurationError, "admitted host boot"):
            self._verify_pair(bundle, *changed)
        code, out, err = self._review(self._selected())
        self.assertEqual((code, out), (1, ""))
        self.assertIn("admitted host boot", json.loads(err)["error"])

    def _measured_pair(self):
        # The first analysis and last simulator readings tie the command's
        # inner endpoints. Both roles use the host monotonic clock.
        with patch.object(NetworkSmokeEvidenceStore, "publish", new=self.measured_publish):
            bundle = self.study.seal("ghost-internet", 9, retain_dns_scope=True, resource_samples=(
                ((110, fixture.observation(pid=100, start=200)),),
                ((710, fixture.observation(pid=101, start=201)), (1010, fixture.observation(pid=101, start=201))),
            ))
        self.study.bundles["ghost-internet"] = [bundle]
        return bundle

    def _verify_pair(self, bundle, path, digest):
        return controller_usage.verify_controller_usage(
            self.study.roots["ghost-internet"], bundle.manifest.run.experiment_id,
            manifest_sha256=bundle.manifest.sha256, report=path, report_sha256=digest,
        )

    def test_each_role_must_fall_in_the_measured_command_even_without_resource_output(self):
        bundle = self._measured_pair()
        run_id = bundle.manifest.run.experiment_id
        path, pin = self.pins[run_id]
        self.assertTrue(self._verify_pair(bundle, path, pin)["ok"])
        self.assertEqual(self._review(self._selected())[0], 0)
        original = path.read_bytes()
        for shift in (-1, 1, 1000):
            with self.subTest(shift=shift):
                report = json.loads(original)
                for sample in ("start", "end"):
                    for field in ("before_ns", "after_ns"):
                        report["controller_usage"][sample][field] += shift
                path.write_bytes(json.dumps(report).encode())
                digest = sha256(path.read_bytes()).hexdigest()
                self.pins[run_id] = (path, digest)
                with self.assertRaisesRegex(ConfigurationError, "outside the measured controller interval"):
                    self._verify_pair(bundle, path, digest)
                for options in ((), ("--include-resources", "--include-timing")):
                    code, out, err = self._review(self._selected(), *options)
                    self.assertEqual((code, out), (1, ""))
                    self.assertIn("outside the measured controller interval", json.loads(err)["error"])

    def test_controller_review_reconstructs_samples_even_without_resource_output(self):
        bundle = self._measured_pair()
        run_id = bundle.manifest.run.experiment_id
        path, _ = self.pins[run_id]
        events = list(bundle.verify())
        index = next(i for i, event in enumerate(events) if event.collector.id == "host-qemu-stat-analysis")
        altered = events[index].to_dict()
        altered["payload"]["memory_bytes"] += 4096
        events[index] = Event.from_mapping(altered)
        other = self.study.root / "other"
        other.mkdir()
        rewritten = resources.ResourceQualificationTests()._reseal(bundle, root=other, events=events)
        self.study.bundles["ghost-internet"] = [rewritten]
        self.study.roots["ghost-internet"] = other
        report = json.loads(path.read_bytes())
        report["controller_usage"]["manifest_sha256"] = rewritten.manifest.sha256
        path.write_bytes(json.dumps(report).encode())
        digest = sha256(path.read_bytes()).hexdigest()
        self.pins[run_id] = (path, digest)
        with self.assertRaises(ConfigurationError):
            self._verify_pair(rewritten, path, digest)
        code, out, err = self._review(self._selected())
        self.assertEqual((code, out), (1, ""))
        self.assertIn("retained samples", json.loads(err)["error"])

    def test_inexact_selection_or_invalid_final_report_never_returns_partial_totals(self):
        rows = self._selected()
        extra_id = self.crossed.manifest.run.experiment_id
        last, path, digest = rows[-1]
        other, other_path, other_digest = rows[-2]
        swapped = [(other, path, digest), (last, other_path, other_digest)]
        changed = json.loads(path.read_bytes())
        changed["controller_usage"]["end"]["cpu_ns"] += 1
        altered = self.study.root / "changed.json"
        altered.write_bytes(json.dumps(changed).encode("utf-8"))
        repinned = (last, altered, sha256(altered.read_bytes()).hexdigest())
        for label, selection, reason in (
            ("missing", rows[:-1], "every selected experiment"),
            ("duplicate", rows + [rows[0]], "only once per experiment"),
            ("extra", rows + [(extra_id, *self.pins[extra_id])], "every selected experiment"),
            ("wrong run", rows[:-2] + swapped, "another experiment or manifest"),
            ("wrong digest", rows[:-1] + [(last, path, "f" * 64)], "differs from the supplied digest"),
            ("repinned counter", rows[:-1] + [repinned], "differs from its counters"),
        ):
            with self.subTest(label=label):
                code, out, err = self._review(selection)
                self.assertEqual((code, out), (1, ""))
                error = json.loads(err)
                self.assertIs(error["ok"], False)
                self.assertIn(reason, error["error"])

    def test_python_api_rejects_mismatched_keys_and_invalid_pins_before_opening_evidence(self):
        plan = decode_world_repeatability_plan(self.study.plan())
        pins = {
            key: controller_usage.ControllerReportPin(path=path, sha256=digest)
            for key, path, digest in self._selected()
        }
        key = next(iter(pins))
        with patch.object(EvidenceBundle, "open", side_effect=AssertionError("Unexpected evidence access")) as opened:
            for invalid in ({}, {**pins, "f" * 32: pins[key]}, {**pins, key: self.pins[key]}):
                with self.subTest(count=len(invalid)), self.assertRaises(repeatability.WorldRepeatabilityError):
                    repeatability.verify_world_repeatability(plan, self.study.roots, controller_reports=invalid)
            opened.assert_not_called()
