# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable checks of campaign projections over sealed application evidence."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.application_guest import plan_settings
from chameleon.application_packets import PacketScheduler
from chameleon.comparison import compare_bundles
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.shared_campaign_summary import SharedSummary
from test_application_services import BASE
from test_application_shared_trace import shared_bundle


class SharedSummaryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def project(self, before, after, policy, *, scheduler=None, omit=False):
        report = compare_bundles(before, after).to_dict()
        if omit:
            for name in ("findings", "scopes"):
                report["omitted_" + name] += len(report[name])
                report[name] = []
        raw = canonical_json(report)
        groups = []
        for service in (BASE, policy):
            guest = {**plan_settings(None, service, scheduler), "application_sha256": "b" * 64}
            groups.append({"machines": {"alpha": {"plan": guest}}})
        pair = {"baseline_group": 1, "candidate_group": 2, "machine": "alpha",
                "report_sha256": sha256(raw).hexdigest(), "html_sha256": "d" * 64}
        summary = SharedSummary()
        summary.collect(pair["report_sha256"], report, before, after)
        result = summary.finish({"groups": groups, "repeat": len(before)},
                                {"plan_sha256": "e" * 64, "comparisons": [pair]}, "f" * 64)
        self.assertIs(result["execution_allowed"], False)
        row, = result["comparisons"]
        self.assertEqual({key: row[key] for key in pair}, pair)
        return row

    def test_overlapping_codes_prefer_the_changed_record_and_count_each_run_once(self):
        policy = replace(BASE, http_outage={"first": 2, "count": 1})
        before = [shared_bundle(self.root, BASE, None, http_codes=(200, 200)) for _ in range(2)]
        after = [shared_bundle(self.root, policy, None, http_codes=codes) for codes in ((200,), (200, 503, 200))]
        row = self.project(before[::-1], after, policy)
        # Both candidate runs have a 200 first. Only one has a second reply.
        self.assertIsNone(row["service_order"]["first_consistent_difference"])
        self.assertEqual(row["candidate"]["policy"]["http_outage"], {"first": 2, "count": 1})
        example = row["responses"]["first_difference"]
        self.assertEqual(example["candidate"]["codes"],
                         [{"code": 200, "observed_runs": 2}, {"code": 503, "observed_runs": 1}])
        self.assertEqual(example["baseline"]["example"]["code"], 200)
        record = example["candidate"]["example"]
        self.assertEqual(record["code"], 503)
        self.assertEqual(record["experiment_id"], after[1].manifest.run.experiment_id)
        event, = [e for e in after[1].verify() if e.event_id == record["event_id"]]
        self.assertEqual(event.raw_ref.to_dict(), record["raw_ref"])
        self.assertEqual(json.loads(after[1].inspect(event.raw_ref))["code"], 503)
        ordered = sorted(after, key=lambda bundle: bundle.manifest.run.experiment_id)
        for run, bundle in zip(row["candidate"]["runs"], ordered, strict=True):
            self.assertEqual(run["manifest_sha256"], bundle.manifest.sha256)
            self.assertEqual(run["simulator"]["written"], 3 if bundle is after[1] else 1)

    def test_one_sided_replies_and_missing_scopes_cannot_establish_absence(self):
        policy = replace(BASE, loss_percent=100)
        before = [shared_bundle(self.root, BASE, "dns") for _ in range(2)]
        after = [shared_bundle(self.root, policy, protocol) for protocol in ("dns", None)]
        row = self.project(before, after, policy, omit=True)
        self.assertEqual(row["responses"], {"different_code_sets": 0, "same_code_sets": 0, "unpaired": 1,
                                            "first_difference": None})
        self.assertGreater(row["omitted_scopes"], 0)
        self.assertGreater(row["findings"]["omitted"], 0)
        self.assertIsNone(row["findings"]["first_indeterminate"])
        runs = row["candidate"]["runs"]
        self.assertCountEqual([run["simulator"]["dropped"] for run in runs], [0, 1])
        idle = next(i for i, run in enumerate(runs) if run["simulator"]["requests"] == 0)
        self.assertEqual(row["service_order"]["candidate_without_exchanges"], [idle])
        self.assertIsNone(row["service_order"]["first_consistent_difference"])
        for run in runs:
            self.assertIsNone(run["file_create_coverage"])
            self.assertEqual(run["file_create_absence_blocked_by"], "scope-not-retained")

    def test_packet_counter_is_not_a_simulator_drop_and_summary_is_bounded(self):
        scheduler = PacketScheduler(None)
        policy = replace(BASE, loss_percent=10)
        before = [shared_bundle(self.root, BASE, scheduler=scheduler) for _ in range(2)]
        after = [shared_bundle(self.root, policy, scheduler=scheduler, counters=(12, 1, 0)) for _ in range(2)]
        row = self.project(before, after, policy, scheduler=scheduler)
        self.assertEqual(row["layer"], "packet")
        self.assertEqual(row["responses"]["same_code_sets"], 1)
        for run in row["candidate"]["runs"]:
            self.assertEqual(run["simulator"], {"requests": 1, "dropped": 0, "written": 1, "tls_starts": 1})
        with patch("chameleon.shared_campaign_summary.MAX_REPORT_BYTES", 128), self.assertRaises(ConfigurationError):
            self.project(before, after, policy, scheduler=scheduler)
