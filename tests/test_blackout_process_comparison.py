# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare reviewed Blackout traces through sealed evidence and strict source verification."""

from io import BytesIO
import sqlite3
import unittest

from chameleon.blackout_observation_evidence import verify_blackout_comparison_root
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.events import EventType
from chameleon.smoke_trace import COLLECTOR_ID
from fixtures import blackout_smoke_supervisor as supervisor
import test_blackout_lifecycle_publication as lifecycle
import test_blackout_observation_evidence as observations
import test_quiet_blackout_evidence as quiet
import test_smoke_evidence as smoke


_SECOND = "b" * 32
_ROOT = {"anchor": "reviewed-blackout-fixture-root", "lineage": [supervisor.PYTHON]}
_CHILD = _ROOT | {"lineage": [supervisor.PYTHON, supervisor.PYTHON]}


def _console(trace):
    capture = supervisor._Capture(outcome="exited", returncode=0)
    capture.stdout.append(smoke.stdout())
    capture.trace.append(trace)
    output = BytesIO()
    supervisor._emit(output, capture)
    return output.getvalue()


class BlackoutProcessComparisonTests(unittest.TestCase):
    def setUp(self):
        self.smoke = observations.BlackoutObservationEvidenceTests()
        self.addCleanup(self.smoke.doCleanups)
        self.smoke.setUp()
        self.quiet = quiet.QuietBlackoutEvidenceTests()
        self.addCleanup(self.quiet.doCleanups)
        self.quiet.setUp()

    def _assert_matches(self, baseline, candidate):
        report = compare_bundles([baseline], [candidate]).to_dict()
        self.assertEqual(report["normalization_version"], 2)
        self.assertEqual({row["classification"] for row in report["findings"]}, {"observed-in-both"})
        for side, bundle in (("baseline", baseline), ("candidate", candidate)):
            events = bundle.verify()
            root = verify_blackout_comparison_root(bundle, events)
            self.assertIs(root, events[0])
            self.assertIsNone(root.payload.parent_pid)
            self.assertIn(b"execve(", bundle.inspect(root.raw_ref))
            refs = []
            for row in report["findings"]:
                self.assertNotIn("pid", row["normalized"])
                self.assertNotIn("parent_pid", row["normalized"])
                run, = row[side]["runs"]
                self.assertEqual(run["status"], "observed")
                self.assertEqual(run["comparison_limited_by"], "clock-domain-unqualified")
                refs.extend(run["references"])
            self.assertCountEqual(
                refs, [{"experiment_id": event.experiment_id, "event_id": event.event_id,
                        "observed_at": event.observed_at.to_dict(), "raw_ref": event.raw_ref.to_dict()}
                       for event in events],
            )
        return report["findings"]

    def test_smoke_root_child_and_files_match_across_pid_and_temp_directory_changes(self):
        baseline = self.smoke.seal()
        trace = (smoke.trace().replace(b"10    ", b"603   ").replace(b"11    ", b"714   ")
                 .replace(b"resumed>) = 11\n", b"resumed>) = 714\n").replace(b"abcd1234", b"new87654"))
        candidate = self.smoke.seal(run_id=_SECOND, console_bytes=_console(trace))
        for bundle, expected in ((baseline, [(10, None), (11, 10)]), (candidate, [(603, None), (714, 603)])):
            starts = [event.payload for event in bundle.verify() if event.event_type is EventType.PROCESS_START]
            self.assertEqual([(start.pid, start.parent_pid) for start in starts], expected)

        findings = self._assert_matches(baseline, candidate)
        self.assertEqual(len(findings), 7)
        for kind in ("process-start", "process-exit"):
            processes = [row["normalized"]["process"] for row in findings if row["event_type"] == kind]
            self.assertCountEqual(processes, [_ROOT, _CHILD])
        for row in findings:
            if row["event_type"].startswith("file-"):
                self.assertEqual(row["normalized"], {"process": _ROOT, "path": {"fixture_temp": "activity.txt"}})
                for side in ("baseline", "candidate"):
                    run, = row[side]["runs"]
                    self.assertEqual(run["observed_count"], 2 if row["event_type"] == "file-modify" else 1)

    def test_quiet_root_matches_across_pids_without_fabricating_file_observations(self):
        baseline = self.quiet.seal()
        candidate = self.quiet.seal(run_id=_SECOND, trace=quiet._CLEAN.replace(b"250   ", b"914   "))
        findings = self._assert_matches(baseline, candidate)
        self.assertCountEqual([row["event_type"] for row in findings], ["process-start", "process-exit"])
        for row in findings:
            self.assertEqual(row["normalized"]["process"], _ROOT)

    def test_version_one_keeps_the_historical_unknown_parent_semantics(self):
        for fixture in (self.smoke, self.quiet):
            with self.subTest(fixture=type(fixture).__name__):
                left, right = fixture.seal(), fixture.seal(run_id=_SECOND)
                report = compare_bundles([left], [right], normalization_version=1).to_dict()
                self.assertEqual((report["normalization_version"], report["findings"]), (1, []))
                for index, bundle in enumerate((left, right)):
                    unmatched = sum(scope["runs"][index]["unmatchable_event_count"] for scope in report["scopes"])
                    self.assertEqual(unmatched, len(bundle.verify()))

    def test_failed_reset_and_one_byte_overflow_support_only_indeterminate_guest_findings(self):
        case = lifecycle.BlackoutLifecyclePublicationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        control = case.fixture.control
        control.reset.side_effect = sqlite3.OperationalError("reset unavailable")
        first = case.run_fixture(case.controller())
        self.assertTrue(first.recovery_required)
        control.reset.side_effect = None
        recovered = case.controller().recover(expected_run_id=first.run_id, expected_spec=first.spec)
        reset = case.bundle(recovered.run_id)
        control.capture.return_value = smoke.capture(smoke.console()[:1], overflow=True)
        overflow = case.bundle(case.run_fixture(case.controller()).run_id)
        for bundle in (reset, overflow):
            self.assertIs(bundle.manifest.outcome, Outcome.FAILED)
            case.assert_lifecycle(bundle)
        self.assertEqual((reset.manifest.exit_code, reset.manifest.evidence_status), (0, EvidenceStatus.COMPLETE))
        self.assertEqual(
            (overflow.manifest.exit_code, overflow.manifest.evidence_status), (None, EvidenceStatus.PARTIAL),
        )
        for left, right, positive, missing in (
            (reset, overflow, "baseline", "candidate"), (overflow, reset, "candidate", "baseline"),
        ):
            with self.subTest(positive=positive):
                report = compare_bundles([left], [right]).to_dict()
                self.assertEqual(report["normalization_version"], 2)
                guest = [row for row in report["findings"] if row["collector_id"] == COLLECTOR_ID]
                self.assertEqual(len(guest), 7)
                for row in guest:
                    self.assertEqual(row["classification"], "indeterminate")
                    self.assertEqual(row[positive]["observed_absence_runs"], 0)
                    self.assertEqual(row[missing]["observed_absence_runs"], 0)
                    observed, = row[positive]["runs"]
                    unknown, = row[missing]["runs"]
                    self.assertEqual((observed["status"], observed["comparison_limited_by"]),
                                     ("observed", "fixture-completion-unconfirmed"))
                    self.assertTrue(observed["references"])
                    self.assertEqual((unknown["status"], unknown["comparison_limited_by"], unknown["observed_count"]),
                                     ("indeterminate", "coverage-unavailable", None))

    def test_interruption_with_a_parseable_complete_trace_does_not_authorize_its_root(self):
        baseline = self.smoke.seal()
        partial = self.smoke.seal(run_id=_SECOND, evidence=EvidenceStatus.PARTIAL)
        self.assertEqual(self.smoke.collection_report(partial)["collection"]["trace"]["status"], "observed")
        self.assertIsNone(verify_blackout_comparison_root(partial, partial.verify()))
        report = compare_bundles([baseline], [partial]).to_dict()
        self.assertEqual({row["classification"] for row in report["findings"]}, {"indeterminate"})
        unmatched = sum(scope["runs"][1]["unmatchable_event_count"] for scope in report["scopes"])
        self.assertEqual(unmatched, len(partial.verify()))

    def test_first_surviving_child_cannot_replace_a_missing_or_ambiguous_fixture_root(self):
        first, remainder = smoke.trace().split(b"\n", 1)
        duplicate = first.replace(b"10    ", b"99    ") + b"\n" + smoke.trace()
        missing, ambiguous = (
            self.smoke.seal(run_id=run, evidence=EvidenceStatus.PARTIAL, console_bytes=_console(trace))
            for run, trace in ((smoke.RUN, remainder), (_SECOND, duplicate))
        )
        for bundle in (missing, ambiguous):
            events = bundle.verify()
            self.assertEqual(events[0].event_type, EventType.PROCESS_START)
            first_event = events[0]
            self.assertEqual((first_event.source_sequence, first_event.payload.pid, first_event.payload.parent_pid),
                             (1, 11, None))
            self.assertEqual(self.smoke.collection_report(bundle)["collection"]["trace"]["status"], "limited")
            self.assertIsNone(verify_blackout_comparison_root(bundle, events))
        report = compare_bundles([missing], [ambiguous]).to_dict()
        self.assertEqual((report["normalization_version"], report["findings"]), (2, []))

    def test_unreviewed_hash_or_collector_roster_cannot_opt_into_blackout_normalization(self):
        originals = self.smoke.seal(), self.smoke.seal(run_id=_SECOND)
        for change in ("digest", "collectors"):
            with self.subTest(change=change):
                bundles = []
                for original in originals:
                    metadata = original.manifest.run.to_dict()
                    if change == "digest":
                        metadata["fixture"]["sha256"] = "0" * 64
                    else:
                        metadata["collectors"].append({"id": "unreviewed", "version": "1"})
                    bundles.append(self.quiet.reseal(original, self.smoke.fixture.root / change, metadata=metadata))
                args = bundles[:1], bundles[1:]
                report = compare_bundles(*args).to_dict()
                self.assertEqual((report["normalization_version"], report["findings"]), (1, []))
                with self.assertRaises(ComparisonError):
                    compare_bundles(*args, normalization_version=2)

    def test_resealed_parent_pid_zero_cannot_replace_the_unknown_root_parent(self):
        baseline = self.smoke.seal()
        candidate = self.smoke.seal(run_id=_SECOND)
        records = [event.to_dict() for event in candidate.verify()]
        records[0]["payload"]["parent_pid"] = 0
        altered = self.smoke.reseal(candidate, "changed-parent", events=records)
        for version in (1, 2):
            with self.subTest(version=version), self.assertRaisesRegex(ComparisonError, "Blackout observation"):
                compare_bundles([baseline], [altered], normalization_version=version)

    def test_quiet_fixture_hash_mismatch_cannot_fall_back_to_generic_process_keys(self):
        altered = []
        for bundle in (self.quiet.seal(), self.quiet.seal(run_id=_SECOND)):
            metadata = bundle.manifest.run.to_dict()
            metadata["fixture"]["sha256"] = "0" * 64
            altered.append(self.quiet.reseal(bundle, self.quiet.fixture.root / "changed-digest", metadata=metadata))
        with self.assertRaisesRegex(ComparisonError, "Blackout observation"):
            compare_bundles(altered[:1], altered[1:])
