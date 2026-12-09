# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from http.client import HTTPResponse
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import canonical_json
from chameleon.events import MAX_COUNTER
from chameleon.research_api import ResearchAPI
import test_comparison as strict_fixture
import test_fixture_profile_report as profile_fixture
import test_research_http as http_fixture


REPOSITORY = Path(__file__).resolve().parents[1]


class SavedComparisonVerificationTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.primary = self.directory / "primary"
        self.candidate = self.directory / "candidate"
        self.saved = self.directory / "report.json"
        self.primary.mkdir()
        self.candidate.mkdir()

    def _strict_cohorts(self):
        fixture = strict_fixture.ComparisonTests()
        fixture.root, fixture.next_id = self.primary, 1
        first = fixture.bundle("ghost-internet", (
            fixture.file("/shared"), fixture.file("/baseline"),
            ("resource-sample", {"scope": "guest", "memory_bytes": MAX_COUNTER}),
        ))
        second = fixture.bundle("ghost-internet", (fixture.file("/shared"),))
        candidate = fixture.bundle("broken-internet", (fixture.file("/shared"), fixture.file("/candidate")))
        return {"baseline": [second.manifest.run.experiment_id, first.manifest.run.experiment_id],
                "candidate": [candidate.manifest.run.experiment_id]}

    def _profile_cohorts(self):
        fixture = profile_fixture.FixtureProfileReportTests()
        fixture.root, fixture.next_run = self.primary, 11
        baseline = fixture.bundle(fixture_exit=1)
        fixture.root = self.candidate
        candidate = fixture.bundle(world="broken-internet", fixture_exit=0, paired=True, timeout=73)
        return {"baseline": [baseline.manifest.run.experiment_id], "candidate": [candidate.manifest.run.experiment_id]}

    def _api_report(self, cohorts, *, profiles=False):
        fixture = http_fixture.ResearchHTTPTests()
        fixture.api = ResearchAPI(self.primary, candidate_root=self.candidate if profiles else None)
        server = fixture._server_without_socket()
        target = "/api/v1/fixture-profiles" if profiles else "/api/v1/compare"
        payload = canonical_json(cohorts)
        headers = (
            f"POST {target} HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\nOrigin: {server.origin}\r\n"
            f"Authorization: Bearer {server.bearer_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n"
        ).encode("ascii")
        stream = http_fixture._RequestStream(headers + payload, close_input=True, chunk_size=4096)
        server.RequestHandlerClass(stream, ("127.0.0.1", 2), server)
        with HTTPResponse(stream) as response:
            response.begin()
            self.assertEqual(response.status, 200)
            return response.read()

    def _cli_report(self, cohorts, *, profiles=False, candidate_root=None):
        args = ["compare", str(self.primary), "--baseline", *cohorts["baseline"], "--candidate", *cohorts["candidate"]]
        if profiles:
            args.append("--fixture-profiles")
            candidate_root = self.candidate
        if candidate_root is not None:
            args.extend(("--candidate-root", str(candidate_root)))
        code, output, errors = self._main(args)
        self.assertEqual((code, errors), (0, ""))
        self.assertIs(json.loads(output)["ok"], True)
        return output.encode("utf-8")

    @staticmethod
    def _main(args):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = main(args)
        return code, output.getvalue(), errors.getvalue()

    def _verify(self, data, *, candidate_root=None, subprocess_entry=False, report_path=None):
        path = report_path or self.saved
        if data is not None:
            path.write_bytes(data)
        args = ["verify-report", str(path), str(self.primary)]
        if candidate_root is not None:
            args.extend(("--candidate-root", str(candidate_root)))
        if subprocess_entry:
            process = subprocess.run([sys.executable, "-B", "-m", "chameleon", *args], cwd=REPOSITORY,
                                     encoding="utf-8", capture_output=True, timeout=15, check=False)
            return process.returncode, process.stdout, process.stderr
        return self._main(args)

    def _expected(self, data, cohorts, kind, *, candidate_root=None):
        expected = {"ok": True, "kind": kind, "report_sha256": sha256(data).hexdigest()}
        for cohort, root in (("baseline", self.primary), ("candidate", candidate_root or self.primary)):
            expected[cohort] = [
                {"experiment_id": run_id, "manifest_sha256": sha256((root / run_id / "manifest.json").read_bytes()).hexdigest()}
                for run_id in sorted(cohorts[cohort])
            ]
        return expected

    def _assert_rejected(self, data, *, reason=None, **options):
        code, output, errors = self._verify(data, **options)
        self.assertEqual((code, output), (1, ""))
        error = json.loads(errors)
        self.assertIs(error["ok"], False)
        self.assertTrue(error["error"])
        self.assertNotIn(str(self.directory), error["error"])
        if reason is not None:
            self.assertIn(reason, error["error"])

    def test_strict_workspace_body_and_cli_envelope_verify_exact_large_integer(self):
        cohorts = self._strict_cohorts()
        cli = self._cli_report(cohorts)
        for source, data in (("workspace", self._api_report(cohorts)), ("cli", cli),
                             ("cli-crlf", cli.rstrip(b"\r\n") + b"\r\n")):
            with self.subTest(source=source):
                self.assertIn(b'"maximum_observed":9223372036854775807', data)
                code, output, errors = self._verify(data, subprocess_entry=(source == "workspace"))
                self.assertEqual((code, errors), (0, ""))
                self.assertEqual(json.loads(output), self._expected(data, cohorts, "strict"))
                self.assertEqual(self.saved.read_bytes(), data)

    def test_strict_cli_report_accepts_an_explicit_separate_candidate_root(self):
        cohorts = self._strict_cohorts()
        run_id, = cohorts["candidate"]
        (self.primary / run_id).rename(self.candidate / run_id)
        data = self._cli_report(cohorts, candidate_root=self.candidate)
        code, output, errors = self._verify(data, candidate_root=self.candidate)
        self.assertEqual((code, errors), (0, ""))
        self.assertEqual(json.loads(output), self._expected(data, cohorts, "strict", candidate_root=self.candidate))
        self._assert_rejected(data)

    def test_fixture_profile_workspace_body_and_cli_envelope_require_candidate_root(self):
        cohorts = self._profile_cohorts()
        for source, data in (("workspace", self._api_report(cohorts, profiles=True)), ("cli", self._cli_report(cohorts, profiles=True))):
            with self.subTest(source=source):
                code, output, errors = self._verify(data, candidate_root=self.candidate, subprocess_entry=(source == "cli"))
                self.assertEqual((code, errors), (0, ""))
                self.assertEqual(json.loads(output), self._expected(data, cohorts, "fixture-profiles", candidate_root=self.candidate))
                self._assert_rejected(data)
                self._assert_rejected(data, candidate_root=self.primary)

    def test_changed_finding_locator_coverage_counter_and_manifest_pin_are_rejected(self):
        original = self._api_report(self._strict_cohorts())
        for change in ("finding", "locator", "coverage", "counter", "manifest pin"):
            with self.subTest(change=change):
                report = json.loads(original)
                if change == "finding":
                    report["findings"][0]["normalized"]["path"] = "/changed"
                elif change == "locator":
                    report["resource_measurements"][0]["maximum_reference"]["raw_ref"]["offset"] += 1
                elif change == "coverage":
                    coverage = next(run["coverage"] for scope in report["scopes"] for run in scope["runs"]
                                    if run["coverage"] is not None)
                    coverage["status"] = "partial"
                elif change == "counter":
                    report["resource_measurements"][0]["maximum_observed"] -= 1
                else:
                    report["baseline"]["runs"][0]["manifest_sha256"] = "0" * 64
                self._assert_rejected(canonical_json(report))

    def test_original_manifest_pin_detects_a_valid_resealed_run_with_same_report_observations(self):
        cohorts = self._strict_cohorts()
        original = self._api_report(cohorts)
        run_id = cohorts["candidate"][0]
        run_path = self.primary / run_id / "run.json"
        manifest_path = self.primary / run_id / "manifest.json"
        run, manifest = json.loads(run_path.read_bytes()), json.loads(manifest_path.read_bytes())
        run["replay_of"] = manifest["run"]["replay_of"] = "f" * 32
        for path, updated in ((run_path, run), (manifest_path, manifest)):
            path.write_bytes(canonical_json(updated) + b"\n")
        EvidenceBundle.open(self.primary, run_id).verify()
        rebuilt = json.loads(self._api_report(cohorts))
        original_report = json.loads(original)
        self.assertNotEqual(rebuilt["candidate"]["runs"][0]["manifest_sha256"],
                            original_report["candidate"]["runs"][0]["manifest_sha256"])
        rebuilt["candidate"]["runs"][0]["manifest_sha256"] = original_report["candidate"]["runs"][0]["manifest_sha256"]
        self.assertEqual(rebuilt, original_report)
        self._assert_rejected(original)

    def test_original_report_cannot_verify_against_changed_raw_evidence(self):
        cohorts = self._profile_cohorts()
        original = self._api_report(cohorts, profiles=True)
        raw_path = self.candidate / cohorts["candidate"][0] / "artifact-fixture-stdout.raw"
        original_raw = raw_path.read_bytes()
        raw_path.write_bytes(original_raw[:-1] + b"x")
        self._assert_rejected(original, candidate_root=self.candidate)

    def test_json_boolean_is_not_a_count_and_missing_manifest_pin_fails(self):
        original = self._api_report(self._strict_cohorts())
        report = json.loads(original)
        self.assertEqual(report["resource_measurements"][0]["observed_samples"], 1)
        report["resource_measurements"][0]["observed_samples"] = True
        self._assert_rejected(canonical_json(report), reason="differs from the recomputed comparison")

        report = json.loads(original)
        del report["baseline"]["runs"][0]["manifest_sha256"]
        self._assert_rejected(canonical_json(report), reason="invalid manifest SHA-256")

    def test_invalid_envelope_duplicates_run_paths_and_extent_are_rejected(self):
        original = self._api_report(self._strict_cohorts())
        report = json.loads(original)
        traversal = json.loads(original)
        traversal["baseline"]["runs"][0]["experiment_id"] = "../outside"
        duplicate_run = json.loads(original)
        duplicate_run["candidate"]["runs"].append(duplicate_run["candidate"]["runs"][0].copy())
        for label, data in (
            ("false envelope", canonical_json({"ok": False, **report})),
            ("integer envelope", canonical_json({"ok": 1, **report})),
            ("duplicate JSON field", b'{"schema_version":1,' + original[1:]),
            ("escaped path", canonical_json(traversal)),
            ("duplicate cohort run", canonical_json(duplicate_run)),
            ("out of bounds", b" " * (4 * 1024 * 1024) + original),
        ):
            with self.subTest(label=label):
                self._assert_rejected(data)
        self._assert_rejected(None, report_path=self.primary)
