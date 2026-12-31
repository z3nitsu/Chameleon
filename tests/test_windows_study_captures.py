# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce private guest receipts alongside every synthetic Windows study archive."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from chameleon import windows_guest_prelaunch as guest
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_guest_capture import capture_receipt
from chameleon.windows_observation_plan import check_prelaunch_archive
import test_windows_study_archives as archives
from test_windows_bundle import digest
from test_windows_observation_study import CHANGE, FIRST, SECOND


class WindowsStudyCaptureTests(unittest.TestCase):
    render_xml = archives.WindowsStudyArchiveTests.render_xml
    review = archives.WindowsStudyArchiveTests.review

    def prepare(self, *, missing_exit=False, repeat_trial=False, repeat_copy=False, values=False):
        for name in ("_computer", "observe_collector", "require_sysmon_channel", "read_guest_sysmon_xml"):
            self.enterContext(patch.object(guest, name, side_effect=AssertionError("Unexpected live guest access")))
        archives.WindowsStudyArchiveTests.prepare(
            self, require_profile=True, prelaunch=True, require_prelaunch=True, missing_exit=missing_exit,
            extended=(FIRST, SECOND, CHANGE) if values else (),
        )
        study = Path(self.plan[1]), self.plan[2]
        plan = json.loads(study[0].read_bytes())["plan"]
        self.assertEqual(plan["schema_version"], 4)
        inputs = plan["inputs"]
        self.captures = {}
        for index, (run, row) in enumerate(self.rows.items()):
            copy_pin = digest(b"restored copy " + (FIRST if repeat_copy and run == SECOND else run).encode())
            context = json.loads(Path(row[2]).read_bytes())
            before = self.root / f"private-before-{run}.evtx"
            before.write_bytes(b"synthetic prelaunch " + run.encode())
            pin = digest(before.read_bytes())
            # The prepared post-trial export starts with service and configuration records.
            source = self.xml[Path(row[4])]
            self.xml[before] = b"</Event>".join(source.split(b"</Event>", 2)[:2]) + b"</Event></Events>"
            saved = check_prelaunch_archive(
                before, pin, context["computer"], study_plan=study, experiment_id=run,
                application=(Path(self.args[4]), inputs["application_sha256"]), include_registry_values=values,
            )
            self.assertEqual(saved["prelaunch"], context["prelaunch"])
            trial_pin = digest(b"prepared trial " + (FIRST if repeat_trial and run == SECOND else run).encode())
            collector = guest.CollectorInstance("Sysmon", 8173 + index, 133000000000000000, inputs["collector_sha256"])
            receipt = guest.prelaunch_receipt(saved, copy_pin, trial_pin, collector.summary())
            receipt_pin = digest(canonical_json(receipt) + b"\n")
            condition = saved["condition"]
            assignment = {"condition": condition, "invocation_sha256": inputs[condition + "_invocation_sha256"]}
            capture = capture_receipt(receipt, assignment, self.selections[run], receipt_pin)
            path = self.root / f"private-capture-{run}.json"
            path.write_bytes(canonical_json(capture) + b"\n")
            self.captures[run] = ["--trial-capture", run, str(before), pin, receipt_pin, str(path),
                                  digest(path.read_bytes()), trial_pin, copy_pin]
        self.render.reset_mock()

    def reject(self, *captures):
        failure = self.review(*self.rows.values(), *captures)
        self.assertNotIn("guest_captures", failure)

    def test_reverse_order_reproduces_every_capture_without_upgrading_evidence(self):
        self.prepare()
        previous = self.review(*self.rows.values(), success=True)
        self.assertEqual(previous["schema_version"], 3)
        self.assertNotIn("guest_captures", previous)
        self.render.reset_mock()
        result = self.review(*self.rows.values(), *reversed(self.captures.values()), success=True)
        self.assertEqual(result["schema_version"], 4)
        self.assertEqual(result["archive_selections"], self.selections)
        self.assertEqual(result["cohorts"], previous["cohorts"])
        self.assertEqual(result["guest_captures"].keys(), self.captures.keys())
        for run, row in self.captures.items():
            self.assertEqual(result["guest_captures"][run], {
                "prelaunch_archive_sha256": row[3], "prelaunch_receipt_sha256": row[4], "capture_sha256": row[6],
                "trial_sha256": row[7], "copy_sha256": row[8], "exit_recorded": True, "coverage_status": "partial",
            })
        self.assertEqual(result["evidence_status"], "partial")
        self.assertIs(result["execution_allowed"], False)
        for field in ("containment", "outcome", "cleanup"):
            self.assertEqual(result[field], "unverified")
        self.assertEqual({call.args[0] for call in self.render.call_args_list}, self.xml.keys())

    def test_missing_exit_is_preserved_in_the_cohort_and_capture(self):
        self.prepare(missing_exit=True, values=True)
        result = self.review(*self.rows.values(), *self.captures.values(), success=True)
        self.assertTrue(all(call.kwargs["include_registry_values"] for call in self.render.call_args_list))
        self.assertIs(result["guest_captures"][CHANGE]["exit_recorded"], False)
        self.assertEqual(result["guest_captures"][CHANGE]["coverage_status"], "partial")
        self.assertEqual(result["cohorts"]["changed"]["trials"][0]["missing"], ["process-exit"])
        self.assertEqual(result["evidence_status"], "partial")

    def test_captures_need_the_plan_and_exactly_one_matching_archive_and_receipt_per_trial(self):
        self.prepare()
        first, second, changed = self.captures.values()
        self.review(first, second, changed)
        self.review(*self.rows.values(), first, second, changed, planned=False)
        self.reject(first, second)
        self.reject(first, second, changed, first)
        self.reject(first[:2] + second[2:], second[:2] + first[2:], changed)
        self.reject(first[:5] + second[5:7] + first[7:], second, changed)
        self.reject(first[:2] + second[2:4] + first[4:], second, changed)

    def test_matching_receipts_cannot_reuse_a_prepared_trial_pin(self):
        self.prepare(repeat_trial=True)
        self.reject(*self.captures.values())
        self.render.assert_not_called()

    def test_distinct_trials_cannot_claim_the_same_local_restore(self):
        self.prepare(repeat_copy=True)
        self.reject(*self.captures.values())
        self.render.assert_not_called()

    def test_malformed_guest_data_fails_without_echoing_private_fields(self):
        self.prepare()
        first, second, changed = self.captures.values()
        path = Path(first[5])
        for raw in (b'{"private-key":1,"private-key":2}', b'{"running_collector":[]}', b'\xff',
                    b'{"running_collector":{"service":"private-replacement"}}', b'x' * 65537):
            with self.subTest(size=len(raw)):
                path.write_bytes(raw)
                first[6] = digest(raw)
                self.reject(first, second, changed)

    def test_each_independent_pin_and_the_prelaunch_rendering_are_verified(self):
        self.prepare()
        first, second, changed = self.captures.values()
        for index in (3, 4, 6, 7, 8):
            with self.subTest(index=index):
                amended = changed.copy()
                amended[index] = "aa" * 32
                self.reject(first, second, amended)
        self.assertNotEqual(self.xml[Path(changed[2])], self.xml[Path(first[2])])
        self.xml[Path(changed[2])] = self.xml[Path(first[2])]
        self.reject(first, second, changed)

    def test_rehashing_an_altered_capture_cannot_change_the_selection_or_claim_liveness(self):
        self.prepare()
        first, second, changed = self.captures.values()
        path = Path(first[5])
        saved = json.loads(path.read_bytes())
        path.write_bytes(canonical_json(saved))
        first[6] = digest(path.read_bytes())
        self.reject(first, second, changed)
        for changes in (dict(selection=self.selections[SECOND]), dict(live_verified=True), dict(exit_recorded=False),
                        dict(running_collector=saved["running_collector"] | {"instance_sha256": "ab" * 32}),
                        dict(extra="private-unrecognized-field")):
            with self.subTest(fields=list(changes)):
                path.write_bytes(canonical_json(saved | changes) + b"\n")
                first[6] = digest(path.read_bytes())
                self.reject(first, second, changed)
