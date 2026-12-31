# SPDX-License-Identifier: GPL-3.0-or-later
"""Link offline per-trial preflight receipts to a complete synthetic Windows study."""

from functools import partial
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from chameleon import windows_guest_account as account
from chameleon import windows_guest_prelaunch as guest
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_guest_capture import capture_receipt
from chameleon.windows_guest_preflight import preflight_receipt
from chameleon.windows_observation_plan import check_prelaunch_archive
from chameleon.windows_observation_study import review_study
from chameleon.windows_study_capture import index_preflights
from chameleon.windows_study_trial import StudyTrialPin, _assignment, _trial_digest
import test_windows_study_archives as suite
from test_windows_bundle import digest
from test_windows_observation_study import CHANGE, FIRST, SECOND, study_inputs, study_receipt
from test_windows_study_collector import COLLECTOR, PROFILE


def receipt_pin(value):
    return digest(canonical_json(value) + b"\n")


class WindowsStudyPreflightTests(unittest.TestCase):
    render_xml = suite.WindowsStudyArchiveTests.render_xml
    review = suite.WindowsStudyArchiveTests.review

    def test_incomplete_or_oversized_input_pairs_fail_before_file_access(self):
        path = Path("private-unused")
        item = path, "a" * 64
        for files in ((path,), (path, path, path), (path, None)):
            with self.assertRaisesRegex(EvidenceError, "collector files"):
                review_study(path, comparison=item, application=item, control=item, changed=item,
                             user_sid_sha256=item[1], preflights=[(FIRST, item[1])], collector_files=files)
        for row in ((FIRST,), (FIRST, item[1], item[1])):
            with self.assertRaises(EvidenceError):
                index_preflights({FIRST}, [row])

    def prepare(self, *, level="Medium", missing_exit=False, forged_trial=False, partial_account=False, values=False):
        for module, checks in (
            (account, ("_computer", "current_account", "fixture_access")),
            (guest, ("_computer", "observe_collector", "require_sysmon_channel", "read_guest_sysmon_xml")),
        ):
            for name in checks:
                self.enterContext(patch.object(module, name, side_effect=AssertionError("Unexpected live access")))
        inputs = study_receipt()["plan"]["inputs"]
        inputs.update(collector_sha256=digest(COLLECTOR), collector_config_sha256=digest(PROFILE.read_bytes()))
        levels = dict.fromkeys((FIRST, SECOND, CHANGE), level)
        with (
            patch.object(suite, "study_receipt", partial(study_receipt, inputs=inputs)),
            patch.object(suite, "study_inputs", partial(study_inputs, levels=levels)),
        ):
            suite.WindowsStudyArchiveTests.prepare(
                self, require_profile=True, prelaunch=True, require_prelaunch=True, missing_exit=missing_exit,
                extended=(FIRST, SECOND, CHANGE) if values else (),
            )

        study = Path(self.plan[1]), self.plan[2]
        binary, profile = self.root / "private-collector.exe", self.root / "private-profile.xml"
        binary.write_bytes(COLLECTOR)
        profile.write_bytes(PROFILE.read_bytes())
        self.collector = ["--study-collector", str(binary), str(profile)]
        files = dict(application=Path(self.args[self.args.index("--windows-application") + 1]),
                     control=Path(self.args[self.args.index("--control-invocation") + 1]),
                     changed=Path(self.args[self.args.index("--changed-invocation") + 1]),
                     collector=binary, collector_config=profile)
        self.captures, self.pins, self.accounts = {}, {}, {}
        for index, (run, row) in enumerate(self.rows.items()):
            _, assignment = _assignment(study, run, **files)
            copy_pin = digest(b"restored copy " + run.encode())
            trial_pin = _trial_digest(assignment, copy_pin)
            if forged_trial and run == CHANGE:
                trial_pin = _trial_digest(assignment, digest(b"different copy"))
            trial = StudyTrialPin(study_plan=study, experiment_id=run, trial_sha256=trial_pin, **files)
            user = account.account_receipt(
                trial, assignment, copy_pin, check_fixture_access=not (partial_account and run == CHANGE),
                check_registry_access=True,
            )
            self.accounts[run] = receipt_pin(user)
            source = self.xml[Path(row[4])]
            before = self.root / f"private-before-{run}.evtx"
            before.write_bytes(b"saved prelaunch " + run.encode())
            self.xml[before] = b"</Event>".join(source.split(b"</Event>", 2)[:2]) + b"</Event></Events>"
            archive_pin = digest(before.read_bytes())
            saved = check_prelaunch_archive(
                before, archive_pin, json.loads(Path(row[2]).read_bytes())["computer"],
                study_plan=study, experiment_id=run, application=(trial.application, inputs["application_sha256"]),
                include_registry_values=values,
            )
            instance = guest.CollectorInstance("Sysmon", 8173 + index, 133000000000000000, inputs["collector_sha256"])
            start = guest.prelaunch_receipt(saved, copy_pin, trial_pin, instance.summary())
            start_pin = receipt_pin(start)
            preflight = preflight_receipt(assignment, start, self.accounts[run], start_pin)
            self.pins[run] = ["--trial-preflight", run, receipt_pin(preflight)]
            capture = capture_receipt(start, assignment, self.selections[run], start_pin)
            path = self.root / f"private-capture-{run}.json"
            path.write_bytes(canonical_json(capture) + b"\n")
            self.captures[run] = ["--trial-capture", run, str(before), archive_pin, start_pin, str(path),
                                  digest(path.read_bytes()), trial_pin, copy_pin]
        self.base = [*self.rows.values(), *self.captures.values()]
        self.strict = [self.collector, *reversed(self.pins.values())]
        self.render.reset_mock()

    def reject(self, *rows):
        result = self.review(*rows)
        self.assertNotIn("guest_captures", result)

    def test_reverse_order_preserves_prior_review_and_partial_coverage(self):
        self.prepare(missing_exit=True)
        previous = self.review(*self.base, success=True)
        self.assertEqual(previous["schema_version"], 4)
        result = self.review(*self.base, *self.strict, success=True)
        self.assertEqual(result["schema_version"], 5)
        for run, summary in previous["guest_captures"].items():
            self.assertNotIn("preflight_sha256", summary)
            self.assertEqual(result["guest_captures"][run], summary | {
                "preflight_sha256": self.pins[run][2], "account_receipt_sha256": self.accounts[run],
            })
            self.assertEqual(summary["coverage_status"], "partial")
        self.assertIs(result["guest_captures"][CHANGE]["exit_recorded"], False)
        self.assertEqual(result["evidence_status"], "partial")
        self.assertIs(result["execution_allowed"], False)
        for key in ("archive_selections", "cohorts", "plan_sha256"):
            self.assertEqual(result[key], previous[key])
        for key in ("containment", "outcome", "cleanup"):
            self.assertEqual(result[key], "unverified")

    def test_collector_captures_and_distinct_pins_are_required_together(self):
        self.prepare()
        first, second, changed = self.pins.values()
        self.reject(*self.rows.values(), *self.strict)
        self.reject(*self.base, *self.pins.values())
        self.reject(*self.base, self.collector)
        self.reject(*self.base, self.collector, first, second)
        self.reject(*self.base, *self.strict, first)
        self.reject(*self.base, self.collector, first, second, ["--trial-preflight", "44" * 16, changed[2]])
        self.reject(*self.base, self.collector, first, second, changed[:2] + [first[2]])
        self.reject(*self.base, self.collector, first, second, changed[:2] + ["private-malformed-pin"])
        self.render.assert_not_called()

    def test_valid_digest_syntax_does_not_allow_swapped_pins_or_an_account_digest(self):
        self.prepare()
        first, second, changed = self.pins.values()
        self.reject(*self.base, self.collector, first[:2] + [second[2]], second[:2] + [first[2]], changed)
        self.reject(*self.base, self.collector, first, second, changed[:2] + [self.accounts[CHANGE]])

    def test_changed_collector_or_profile_breaks_the_preparation(self):
        self.prepare()
        self.review(*self.base, *self.strict, success=True)
        for name in self.collector[1:]:
            with self.subTest(name=name):
                path = Path(name)
                original = path.read_bytes()
                path.write_bytes(original + b"changed")
                self.reject(*self.base, *self.strict)
                path.write_bytes(original)

    def test_uniform_missing_or_high_process_integrity_cannot_confirm_medium(self):
        for level in (None, "High"):
            with self.subTest(level=level):
                self.prepare(level=level)
                self.review(*self.base, success=True)
                self.reject(*self.base, *self.strict)

    def test_self_consistent_receipts_cannot_substitute_another_copy_or_partial_account(self):
        for fault in ("forged_trial", "partial_account"):
            with self.subTest(fault=fault):
                self.prepare(**{fault: True})
                self.review(*self.base, success=True)
                self.reject(*self.base, *self.strict)
