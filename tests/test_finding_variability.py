# SPDX-License-Identifier: GPL-3.0-or-later
"""Check finding summaries against sealed synthetic comparisons."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO, TextIOWrapper
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.comparison import MAX_FINDINGS, compare_bundles
from chameleon.evidence_manifest import canonical_json
from chameleon.fixture_profile_report import report_fixture_profiles
import test_comparison as strict_fixture
import test_fixture_profile_report as profile_fixture


class FindingVariabilityTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.saved = directory / "comparison.json"
        self.root = directory / "evidence"
        self.root.mkdir()
        self.fixture = strict_fixture.ComparisonTests()
        self.fixture.root, self.fixture.next_id = self.root, 1

    def bundle(self, world, *paths, coverage="complete"):
        events = tuple(self.fixture.file(path) for path in paths)
        return self.fixture.bundle(world, events, file_coverage=coverage)

    def summarize(self, raw, *, pin=None, candidate_root=None, success=True):
        self.saved.write_bytes(raw)
        digest = sha256(raw).hexdigest()
        args = ["summarize-report", str(self.saved), str(self.root), "--report-sha256", digest if pin is None else pin]
        if candidate_root is not None:
            args.extend(("--candidate-root", str(candidate_root)))
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        if not success:
            self.assertEqual((code, out.getvalue()), (1, ""))
            self.assertIs(json.loads(err.getvalue())["ok"], False)
            return
        self.assertEqual((code, err.getvalue()), (0, ""), err.getvalue())
        result = json.loads(out.getvalue())
        self.assertIs(result["ok"], True)
        self.assertEqual(result["report_sha256"], digest)
        summary = result["variability"]
        report = json.loads(raw)
        self.assertEqual(summary["version"], 1)
        self.assertEqual(summary["omitted_findings"], report["omitted_findings"])
        for index, (row, source) in enumerate(zip(summary["findings"], report["findings"], strict=True)):
            self.assertEqual(row["source"], f"/findings/{index}")
            for field in ("collector_id", "event_type", "normalized"):
                self.assertEqual(row[field], source[field])
        return {row["normalized"]["path"]: row for row in summary["findings"]}

    def test_summary_preserves_legacy_pin_and_emits_one_lf_on_a_translating_stream(self):
        baseline = self.bundle("ghost-internet", "/same")
        candidate = self.bundle("broken-internet", "/same")
        raw = canonical_json(compare_bundles([baseline], [candidate]).to_dict()) + b"\r\n"
        self.saved.write_bytes(raw)
        pin = sha256(raw).hexdigest()
        with TextIOWrapper(BytesIO(), encoding="utf-8", newline="\r\n") as out, redirect_stdout(out):
            code = main(["summarize-report", str(self.saved), str(self.root), "--report-sha256", pin])
            out.flush()
            output = out.buffer.getvalue()
        self.assertEqual(code, 0)
        result = json.loads(output)
        self.assertEqual(result["report_sha256"], pin)
        self.assertEqual(output, canonical_json(result) + b"\n")
        self.assertEqual(self.saved.read_bytes(), raw)

    def test_unequal_cohorts_preserve_run_indexes_and_reproducible_presence_changes(self):
        baseline = [
            self.bundle("ghost-internet", "/same", "/gone", "/variable", "/variable"),
            self.bundle("ghost-internet", "/same", "/gone"),
            self.bundle("ghost-internet", "/same", "/gone"),
        ]
        other = self.saved.parent / "candidate"
        other.mkdir()
        self.fixture.root = other
        candidate = [self.bundle("broken-internet", "/same", "/new", "/variable") for _ in range(2)]
        report = compare_bundles(baseline[::-1], candidate).to_dict()
        raw = canonical_json({"ok": True, **report}) + b"\r\n"
        rows = self.summarize(raw, candidate_root=other)
        for path, difference, direction in (
            ("/same", 0, "equal"), ("/new", 6, "higher"), ("/gone", -6, "lower"), ("/variable", 4, "higher"),
        ):
            self.assertEqual(rows[path]["presence_change"], {
                "lower": difference, "upper": difference, "denominator": 6, "direction": direction,
            })
        self.assertEqual(rows["/variable"]["baseline"], {
            "total_runs": 3, "observed_runs": 1, "observed_absence_runs": 2, "indeterminate_runs": 0,
            "complete_count_runs": 3, "limited_run_indexes": [],
            "counts": [{"count": 0, "run_indexes": [1, 2]}, {"count": 2, "run_indexes": [0]}],
        })
        self.assertEqual(rows["/same"]["candidate"]["counts"], [{"count": 1, "run_indexes": [0, 1]}])

    def test_partial_positive_proves_presence_but_only_complete_counts_enter_the_histogram(self):
        baseline = [
            self.bundle("ghost-internet", coverage=None),
            self.bundle("ghost-internet", "/item", "/item", coverage="partial"),
            self.bundle("ghost-internet"),
        ]
        candidate = [
            self.bundle("broken-internet", "/added", coverage="partial"),
            self.bundle("broken-internet", "/item", "/added"),
        ]
        rows = self.summarize(canonical_json(compare_bundles(baseline, candidate).to_dict()))
        self.assertEqual(rows["/item"]["baseline"], {
            "total_runs": 3, "observed_runs": 1, "observed_absence_runs": 1, "indeterminate_runs": 1,
            "complete_count_runs": 1, "counts": [{"count": 0, "run_indexes": [2]}], "limited_run_indexes": [0, 1],
        })
        self.assertEqual(rows["/item"]["candidate"], {
            "total_runs": 2, "observed_runs": 1, "observed_absence_runs": 0, "indeterminate_runs": 1,
            "complete_count_runs": 1, "counts": [{"count": 1, "run_indexes": [1]}], "limited_run_indexes": [0],
        })
        # Candidate presence is between 1/2 and 2/2, baseline between 1/3 and 2/3.
        self.assertEqual(rows["/item"]["presence_change"],
                         {"lower": -1, "upper": 4, "denominator": 6, "direction": "unresolved"})
        self.assertEqual(rows["/added"]["presence_change"],
                         {"lower": 2, "upper": 6, "denominator": 6, "direction": "higher"})

    def test_omitted_findings_remain_explicit(self):
        baseline = self.bundle("ghost-internet", *(f"/item-{i}" for i in range(MAX_FINDINGS + 1)))
        report = compare_bundles([baseline], [self.bundle("broken-internet")]).to_dict()
        self.assertEqual(report["omitted_findings"], 1)
        self.assertEqual(len(self.summarize(canonical_json(report))), MAX_FINDINGS)

    def test_rejects_stale_byte_pin_and_repinned_finding_that_does_not_reproduce(self):
        before = self.bundle("ghost-internet")
        after = self.bundle("broken-internet", "/added")
        report = compare_bundles([before], [after]).to_dict()
        raw = canonical_json(report)
        self.summarize(raw + b"\n", pin=sha256(raw).hexdigest(), success=False)
        report["findings"][0]["candidate"]["runs"][0]["observed_count"] = 2
        self.summarize(canonical_json(report), success=False)

    def test_verified_fixture_profiles_are_outside_the_strict_comparison_scope(self):
        fixture = profile_fixture.FixtureProfileReportTests()
        fixture.root, fixture.next_run = self.root, 1
        before = fixture.bundle(fixture_exit=1)
        after = fixture.bundle(world="broken-internet", fixture_exit=0, paired=True)
        self.summarize(canonical_json(report_fixture_profiles([before], [after])), success=False)
