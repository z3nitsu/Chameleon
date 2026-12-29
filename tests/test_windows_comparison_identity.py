# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep overlapping Sysmon selections out of strict comparison statistics."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.comparison import RepeatedSysmonSelection, _reproduce_strict, compare_bundles
from chameleon.comparison_verification import ReportVerificationError, summarize_report, verify_comparison_report
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.html_report import _verified_html
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from test_platform_observations import OTHER_GUID, selection
from test_windows_bundle import digest
from test_windows_sysmon import GUID, sysmon_event


BEFORE, AFTER, OTHER = "11" * 16, "22" * 16, "33" * 16


class StrictSysmonIdentityTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.before = selection(self.root, BEFORE, sysmon_event(26, 9))
        self.after = selection(self.root, AFTER, sysmon_event(26, 9), sysmon_event(5, 10))

    def cli(self, *args, status=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(list(map(str, args))), status)
        self.assertEqual((out if status else err).getvalue(), "")
        message = (err if status else out).getvalue()
        for private in (GUID, OTHER_GUID, "LAB.example"):
            self.assertNotIn(private.casefold(), message.casefold())
        return json.loads(message)

    def test_overlaps_blocked_within_and_across_cohorts_even_with_explicit_schema(self):
        other = selection(self.root, OTHER, guid=OTHER_GUID)
        api = ResearchAPI(self.root)
        for before, after in (([BEFORE], [AFTER]), ([BEFORE, AFTER], [OTHER]), ([OTHER], [AFTER, BEFORE])):
            with self.subTest(before=before), self.assertRaisesRegex(ResearchAPIError, "computer and process GUID") as err:
                api.compare(before, after)
            self.assertEqual(err.exception.problem, ResearchProblem.INCOMPATIBLE)
        for version in (1, 2):
            with self.assertRaises(RepeatedSysmonSelection):
                compare_bundles([other], [self.after, self.before], report_schema_version=version)
        result = self.cli("compare", self.root, "--baseline", BEFORE, "--candidate", AFTER, status=1)
        self.assertIs(result["ok"], False)

    def test_casefolded_computer_collision_across_evidence_roots(self):
        secondary = Path(self.enterContext(TemporaryDirectory())).resolve()
        selection(secondary, OTHER, computer="lab.EXAMPLE")
        result = self.cli("compare", self.root, "--baseline", BEFORE, "--candidate", OTHER,
                          "--candidate-root", secondary, status=1)
        self.assertIn("computer and process GUID", str(result))

    def test_distinct_pairs_with_equal_pids_remain_comparable(self):
        selection(self.root, OTHER, guid=OTHER_GUID)
        second = "44" * 16
        selection(self.root, second, computer="SECOND.example")
        api = ResearchAPI(self.root)
        report = api.compare([BEFORE], [OTHER, second]).to_dict()
        path = self.root / "valid.json"
        path.write_bytes(canonical_json(report))
        self.assertEqual(api.verify_saved_report(path.read_bytes())["report"], report)
        self.assertNotIn("repeated_sysmon_selection", self.cli("verify-report", path, self.root))

    def test_previously_saved_duplicate_is_reproducible_only_with_a_warning(self):
        original, repeated = _reproduce_strict(
            [self.before], [self.after], report_schema_version=1, normalization_version=None,
        )
        self.assertTrue(repeated)
        raw = canonical_json(original.to_dict())
        # Whole-report digest recorded before enforcing selection uniqueness.
        self.assertEqual(digest(raw), "28b71e7b6bc98b5310a5bfb8771a71ff36b0846279d0b40cc9603b367ee658cc")
        path = self.root / "old.json"
        path.write_bytes(raw)
        verified = self.cli("verify-report", path, self.root)
        self.assertIs(verified["repeated_sysmon_selection"], True)
        self.assertEqual(verified["report_sha256"], digest(raw))
        self.assertIn("more than once", verified["warning"])
        with self.assertRaisesRegex(ReportVerificationError, "more than once"):
            summarize_report(path, self.root, report_sha256=digest(raw))
        with self.assertRaisesRegex(ResearchAPIError, "more than once"):
            ResearchAPI(self.root).verify_saved_report(raw)
        with self.assertRaisesRegex(ConfigurationError, "more than once"):
            _verified_html(path, self.root, None)
        self.assertEqual(path.read_bytes(), raw)
        path.write_bytes(canonical_json(original.to_dict() | {"findings": []}))
        with self.assertRaisesRegex(ReportVerificationError, "differs"):
            verify_comparison_report(path, self.root)
