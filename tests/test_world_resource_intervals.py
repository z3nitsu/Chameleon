# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise per-role resource interval decisions on sealed five-world studies."""

import json
import unittest

from chameleon.evidence_manifest import canonical_json
from test_qemu_resource_capture import observation
import test_world_repeatability_integration as fixture


def _samples(pid, *times):
    return tuple((ns, observation(pid=pid, start=pid + 100)) for ns in times)


_ANALYSIS = _samples(100, 100, 101)
_SIMULATOR = _samples(101, 200, 300)


class WorldResourceIntervalTests(unittest.TestCase):
    def setUp(self):
        self.study = fixture.WorldRepeatabilityIntegrationTests()
        self.addCleanup(self.study.doCleanups)
        self.study.setUp()

    def _review(self, expected_issues, *, outcomes=True):
        self.study.plan_path.write_bytes(canonical_json(self.study.plan()) + b"\n")
        options = ("--canonical", "--include-timing")
        code, out, err = self.study._verify_prepared(self.study.roots, "--include-resources", *options)
        self.assertEqual((code, err), (0 if outcomes else 1, ""))
        original = json.loads(out)
        self.assertIs(original["recorded_outcomes_met"], outcomes)
        for field in ("resource_intervals_required", "resource_intervals_met", "resource_interval_issues"):
            self.assertNotIn(field, original)

        code, out, err = self.study._verify_prepared(self.study.roots, "--require-resource-intervals", *options)
        ok = outcomes and not expected_issues
        self.assertEqual((code, err), (0 if ok else 1, ""))
        result = json.loads(out)
        self.assertEqual(out.encode(), canonical_json(result) + b"\n")
        self.assertIs(result.pop("ok"), ok)
        self.assertIs(result.pop("resource_intervals_required"), True)
        self.assertIs(result.pop("resource_intervals_met"), not expected_issues)
        self.assertCountEqual(result.pop("resource_interval_issues"), [
            {"experiment_id": f"{index:032x}", "role": role, "reason": reason}
            for index, role, reason in expected_issues
        ])
        original.pop("ok")
        self.assertEqual(result, original)
        return {world["name"]: world["runs"] for world in result["worlds"]}

    def test_missing_blackout_roles_and_unselected_paired_collectors_are_distinct(self):
        self._review(
            [(i, "analysis", "missing-role") for i in range(1, 4)]
            + [(i, role, "not-selected") for i in range(4, 8) for role in ("analysis", "simulator")]
        )

    def _measured_study(self):
        self.study.bundles["blackout"] = [
            self.study.seal("blackout", i, resource_samples=_ANALYSIS) for i in range(8, 11)
        ]
        for i, name in enumerate(fixture.WORLD_NAMES[1:], 11):
            self.study.bundles[name] = [
                self.study.seal(name, i, retain_host_admission=True, resource_samples=(_ANALYSIS, _SIMULATOR))
            ]

    def test_positive_individual_spans_allow_zero_cpu_delta_and_disjoint_paired_windows(self):
        self._measured_study()
        worlds = self._review([])
        for name, runs in worlds.items():
            for run in runs:
                roles = run["qemu_resources"]["resources"]
                self.assertEqual(set(roles), {"analysis"} if name == "blackout" else {"analysis", "simulator"})
                self.assertEqual(roles["analysis"]["sample_interval_ns"], 1)
                for sample in roles.values():
                    self.assertEqual(sample["cpu_counter_delta_ns"], 0)
                if name != "blackout":
                    self.assertEqual(run["paired_sample_overlap_ns"], 0)

        self.study.bundles["ghost-internet"] = [
            self.study.seal("ghost-internet", 15, retain_dns_scope=True, crossed_dns=True,
                            resource_samples=(_ANALYSIS, _SIMULATOR))
        ]
        self._review([], outcomes=False)

    def test_single_samples_missing_peers_and_unbound_generations_are_reported_per_run(self):
        self._measured_study()
        seal = self.study.seal
        self.study.bundles["blackout"][1:] = [
            seal("blackout", 15, resource_samples=_ANALYSIS[:1]), seal("blackout", 16, resource_samples=()),
        ]
        self.study.bundles["ghost-internet"].append(
            seal("ghost-internet", 17, retain_dns_scope=True, resource_samples=(_ANALYSIS, ()))
        )
        self.study.bundles["broken-internet"] = [
            seal("broken-internet", 18, resource_samples=(_ANALYSIS, _SIMULATOR[:1]))
        ]
        self.study.bundles["slow-internet"] = [
            seal("slow-internet", 19, retain_dns_scope=True, resource_samples=(_ANALYSIS, _SIMULATOR[:1]))
        ]
        self._review([
            (15, "analysis", "missing-interval"), (16, "analysis", "unavailable"),
            (17, "simulator", "unavailable"), (18, "analysis", "unbound-generation"),
            (18, "simulator", "unbound-generation"), (19, "simulator", "missing-interval"),
        ])
