# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import redirect_stderr, redirect_stdout
from errno import EACCES, EADDRNOTAVAIL, EAFNOSUPPORT, EPERM
from hashlib import sha256
from http.client import HTTPConnection, HTTPResponse
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from chameleon.__main__ import main
from chameleon.comparison import compare_bundles
from chameleon.comparison_verification import MAX_SAVED_REPORT_BYTES, ReportVerificationError, verify_comparison_report
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import canonical_json
from chameleon.events import MAX_COUNTER
from chameleon.research_api import ResearchAPI
from chameleon.research_http import MAX_BODY_BYTES, create_research_server
import test_blackout_observation_evidence as blackout_fixture
import test_comparison as strict_fixture
import test_fixture_profile_report as profile_fixture
import test_research_http as http_fixture


REPOSITORY = Path(__file__).resolve().parents[1]
VERIFY_ROUTE = "/api/v1/reports/verify"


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

    def _verification_server(self, *, separate=True):
        fixture = http_fixture.ResearchHTTPTests()
        fixture.root = self.directory
        fixture.api = ResearchAPI(self.primary, candidate_root=self.candidate if separate else None)
        fixture.server = fixture._server_without_socket()
        fixture.host = f"127.0.0.1:{fixture.server.port}"
        fixture.authorization = f"Bearer {fixture.server.bearer_token}"
        return fixture

    @staticmethod
    def _upload(fixture, raw, *, target=VERIFY_ROUTE, authorized=True, headers=None):
        fields = {
            "Host": fixture.host, "Content-Type": "application/json; charset=utf-8", "Content-Length": str(len(raw)),
        }
        if authorized:
            fields["Authorization"] = fixture.authorization
        fields.update(headers or {})
        request = f"POST {target} HTTP/1.1\r\n" + "".join(f"{key}: {value}\r\n" for key, value in fields.items())
        return fixture.raw(request.encode("ascii") + b"\r\n" + raw, close_input=True, chunk_size=509)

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

    def test_blackout_normalization_is_reproduced_independently_of_report_schema(self):
        smoke = blackout_fixture.BlackoutObservationEvidenceTests()
        self.addCleanup(smoke.doCleanups)
        smoke.setUp()
        baseline = smoke.seal(run_id="a" * 32)
        candidate = smoke.seal(run_id="b" * 32)
        root = smoke.fixture.root
        api = ResearchAPI(root)
        # Pin the canonical reports produced before reviewed Blackout roots were attributable.
        for schema, historical_digest in (
            (1, "c906a93732b6fbce34084292291827796375b8a0d0bba253d232f254995644c3"),
            (2, "71af16f64b875756504544fc3c51466be208896e072a212d21260a4fcda01c8c"),
        ):
            for version, wrong_version in ((1, 2), (2, 1)):
                with self.subTest(schema=schema, normalization=version):
                    report = compare_bundles(
                        [baseline], [candidate], report_schema_version=schema, normalization_version=version,
                    ).to_dict()
                    self.assertEqual((report["schema_version"], report["normalization_version"]), (schema, version))
                    raw = canonical_json(report)
                    if version == 1:
                        self.assertEqual(sha256(raw).hexdigest(), historical_digest)
                    else:
                        self.assertTrue(report["findings"])
                    self.saved.write_bytes(raw)
                    verified = verify_comparison_report(self.saved, root)
                    self.assertEqual(verified.report_sha256, sha256(raw).hexdigest())
                    self.assertEqual(api.verify_saved_report(raw)["report"], report)
                    self.saved.write_bytes(canonical_json(report | {"normalization_version": wrong_version}))
                    with self.assertRaisesRegex(ReportVerificationError, "differs from the recomputed comparison"):
                        verify_comparison_report(self.saved, root)

    def test_normalization_requires_supported_integer_and_compatible_report_kind(self):
        report = json.loads(self._api_report(self._strict_cohorts()))
        for version in (None, True, False, 1.0, 2.0, "1", "2", [], {}, 0, 3):
            with self.subTest(normalization=version):
                self._assert_rejected(canonical_json(report | {"normalization_version": version}), reason="normalization version")
        self._assert_rejected(canonical_json(report | {"normalization_version": 2}))
        del report["normalization_version"]
        self._assert_rejected(canonical_json(report), reason="normalization version")
        profiles = json.loads(self._api_report(self._profile_cohorts(), profiles=True))
        for version in (None, 1, 2):
            with self.subTest(profile_normalization=version):
                self._assert_rejected(
                    canonical_json(profiles | {"normalization_version": version}),
                    candidate_root=self.candidate, reason="normalization version",
                )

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

    def test_http_reopens_original_workspace_and_cli_bytes_without_persisting_them(self):
        cohorts = self._strict_cohorts()
        browser_report = self._api_report(cohorts)
        cli_report = self._cli_report(cohorts).rstrip(b"\r\n") + b"\r\n"
        self.assertGreater(len(browser_report), MAX_BODY_BYTES)
        fixture = self._verification_server()
        before = {path: path.read_bytes() for path in self.directory.rglob("*") if path.is_file()}
        for raw in (browser_report, cli_report):
            with self.subTest(report_sha256=sha256(raw).hexdigest()):
                status, _, result = self._upload(fixture, raw)
                self.assertEqual(status, 200)
                self.assertEqual(result, {
                    "kind": "strict", "report_sha256": sha256(raw).hexdigest(), "candidate_source": "primary",
                    "report": json.loads(browser_report),
                })
                self.assertEqual(result["report"]["resource_measurements"][0]["maximum_observed"], MAX_COUNTER)
        self.assertEqual({path: path.read_bytes() for path in self.directory.rglob("*") if path.is_file()}, before)
        fixture.assert_error(self._upload(fixture, browser_report, target="/api/v1/compare"), 413, "limit_exceeded")

    def test_http_pins_canonical_source_routing_for_strict_and_profile_reports(self):
        cohorts = self._strict_cohorts()
        strict = self._api_report(cohorts)
        candidate_id, = cohorts["candidate"]
        (self.primary / candidate_id).rename(self.candidate / candidate_id)
        fixture = self._verification_server()
        fixture.assert_error(self._upload(fixture, strict), 409, "incompatible")
        status, _, verified = self._upload(fixture, strict, target=VERIFY_ROUTE + "?candidate_source=candidate")
        self.assertEqual((status, verified["candidate_source"], verified["report"]), (200, "candidate", json.loads(strict)))

        profiles = self._api_report(self._profile_cohorts(), profiles=True)
        status, _, verified = self._upload(fixture, profiles)
        self.assertEqual((status, verified["kind"], verified["candidate_source"], verified["report"]), (
            200, "fixture-profiles", "candidate", json.loads(profiles),
        ))
        fixture.assert_error(self._upload(fixture, profiles, target=VERIFY_ROUTE + "?candidate_source=primary"), 409, "incompatible")
        self.assertEqual(fixture.api.verify_saved_report(strict, candidate_source="candidate"), {
            "kind": "strict", "report_sha256": sha256(strict).hexdigest(), "candidate_source": "candidate",
            "report": json.loads(strict),
        })

        candidate_id = verified["report"]["candidate"]["runs"][0]["experiment_id"]
        (self.candidate / candidate_id).rename(self.primary / candidate_id)
        alias = self._verification_server(separate=False)
        status, _, verified = self._upload(alias, profiles)
        self.assertEqual((status, verified["candidate_source"], verified["report"]), (200, "candidate", json.loads(profiles)))

    def test_http_rejects_invalid_stale_and_unframed_saved_reports(self):
        valid = self._api_report(self._strict_cohorts())
        fixture = self._verification_server()
        for raw, options, status, code in (
            (valid, {"authorized": False}, 401, "unauthorized"),
            (valid, {"target": VERIFY_ROUTE + "?candidate_root=elsewhere"}, 400, "invalid_request"),
            (valid, {"target": VERIFY_ROUTE + "?candidate_source=outside"}, 400, "invalid_request"),
            (valid, {"target": VERIFY_ROUTE + "?candidate_source=primary&candidate_source=candidate"}, 400, "invalid_request"),
            (b"\xff", {}, 400, "invalid_request"),
            (b'{"schema_version":1,' + valid[1:], {}, 400, "invalid_request"),
            (valid[:5], {"headers": {"Content-Length": "6"}}, 400, "invalid_request"),
            (valid, {"headers": {"Content-Encoding": "gzip"}}, 415, "unsupported_media_type"),
            (valid, {"headers": {"Transfer-Encoding": "chunked"}}, 400, "invalid_request"),
            (b"", {"headers": {"Content-Length": str(MAX_SAVED_REPORT_BYTES + 1)}}, 413, "limit_exceeded"),
        ):
            with self.subTest(options=options, status=status):
                fixture.assert_error(self._upload(fixture, raw, **options), status, code)
        changed = json.loads(valid)
        changed["findings"][0]["normalized"]["path"] = "/changed"
        fixture.assert_error(self._upload(fixture, canonical_json(changed)), 409, "incompatible")
        stale = json.loads(valid)
        stale["candidate"]["runs"][0]["manifest_sha256"] = "0" * 64
        fixture.assert_error(self._upload(fixture, canonical_json(stale)), 409, "incompatible")

    def test_saved_report_upload_over_owned_loopback(self):
        original = self._api_report(self._strict_cohorts())
        try:
            server = create_research_server(ResearchAPI(self.primary))
        except OSError as exc:
            if exc.errno in (EACCES, EPERM, EADDRNOTAVAIL, EAFNOSUPPORT) or getattr(exc, "winerror", None) == 10013:
                self.skipTest("Owned loopback sockets are unavailable")
            raise
        with server:
            worker = Thread(target=server.handle_request, daemon=True)
            worker.start()
            connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
            try:
                connection.request("POST", VERIFY_ROUTE, original, {
                    "Authorization": f"Bearer {server.bearer_token}", "Content-Type": "application/json",
                })
                with connection.getresponse() as response:
                    self.assertEqual(response.status, 200)
                    verified = json.loads(response.read())
            finally:
                connection.close()
                worker.join(3)
            self.assertFalse(worker.is_alive())
        self.assertEqual(verified["report_sha256"], sha256(original).hexdigest())
        self.assertEqual(verified["report"], json.loads(original))
