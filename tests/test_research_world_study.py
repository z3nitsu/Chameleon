# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify pinned five-world studies through the read-only research service."""

import json
import unittest
from unittest.mock import patch

from chameleon.config import MAX_CONFIG_BYTES
from chameleon.evidence import EvidenceBundle, _raw_path
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.world_repeatability import verify_world_repeatability
from chameleon.world_repeatability_plan import decode_world_repeatability_plan
import test_research_http as http_fixture
import test_world_repeatability_integration as study_fixture
from test_world_resource_intervals import populate_measured_study


_VERIFY = "/api/v1/studies/worlds/verify"


class ResearchWorldStudyTests(unittest.TestCase):
    def setUp(self):
        self.fixture = study_fixture.WorldRepeatabilityIntegrationTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.primary = self.fixture.roots["blackout"]
        self.candidate = self.fixture.roots["ghost-internet"]
        self.api = ResearchAPI(self.primary, candidate_root=self.candidate)
        self.http = http_fixture.ResearchHTTPTests()
        self.http.root, self.http.api = self.fixture.root, self.api
        self.http.server = self.http._server_without_socket()
        self.http.host = f"127.0.0.1:{self.http.server.port}"
        self.http.authorization = f"Bearer {self.http.server.bearer_token}"
        self._select_plan()

    def _select_plan(self):
        self.plan = self.fixture.plan()
        self.digest = decode_world_repeatability_plan(self.plan).sha256
        self.plan["worlds"]["blackout"]["runs"].reverse()
        self.raw = json.dumps(self.plan, indent=2).encode("utf-8")
        self.target = f"{_VERIFY}?plan_sha256={self.digest}"
        self.split_target = self.target + "&connected_source=candidate"

    def _place_runs(self, connected):
        roots = {}
        for name, cohort in self.plan["worlds"].items():
            root = self.primary if name == "blackout" else connected
            roots[name] = root
            if root != self.fixture.roots[name]:
                for pin in cohort["runs"]:
                    run_id = pin["experiment_id"]
                    (self.fixture.roots[name] / run_id).rename(root / run_id)
        return roots

    def _post(self, target, raw):
        headers = self.http.headers("POST", target)
        framing = f"Content-Type: application/json\r\nContent-Length: {len(raw)}\r\n\r\n"
        return self.http.raw(headers + framing.encode("ascii") + raw)

    def _assert_cli_parity(self, *, split, met):
        if not met:
            self.fixture.bundles["ghost-internet"] = [self.fixture.seal("ghost-internet", 8, crossed_dns=True)]
            self._select_plan()
        roots = self._place_runs(self.candidate if split else self.primary)
        if not split:
            # The unenrolled replacement must be ignored when only primary is selected.
            self.candidate.rename(self.fixture.root / "unused")
            self.candidate.mkdir()
        raw = self.raw.ljust(MAX_CONFIG_BYTES)
        self.fixture.plan_path.write_bytes(raw)
        code, output, errors = self.fixture._verify_prepared(
            roots, "--plan-sha256", self.digest, "--include-resources", "--include-timing",
        )
        self.assertEqual((code, errors), (0 if met else 1, ""))
        expected = json.loads(output)
        self.assertEqual(expected["schema_version"], 6)
        self.assertIs(expected["ok"], met)
        self.assertIs(expected["recorded_outcomes_met"], met)
        options = {"connected_source": "candidate"} if split else {}
        self.assertEqual(self.api.verify_world_study(raw, plan_sha256=self.digest, **options), expected)
        status, _, actual = self._post(self.split_target if split else self.target, raw)
        self.assertEqual((status, actual), (200, expected))

    def test_primary_study_matches_cli_with_canonical_pin_and_unused_candidate_replaced(self):
        self._assert_cli_parity(split=False, met=True)

    def test_split_study_matches_cli(self):
        self._assert_cli_parity(split=True, met=True)

    def test_primary_study_returns_complete_unmet_report(self):
        self._assert_cli_parity(split=False, met=False)

    def test_split_study_returns_complete_unmet_report(self):
        self._assert_cli_parity(split=True, met=False)

    def _assert_interval_parity(self, *, measured):
        if measured:
            populate_measured_study(self.fixture)
            self._select_plan()
        roots = self._place_runs(self.candidate)
        self.fixture.plan_path.write_bytes(self.raw)
        code, output, errors = self.fixture._verify_prepared(
            roots, "--plan-sha256", self.digest, "--require-resource-intervals", "--include-timing",
        )
        self.assertEqual((code, errors), (0 if measured else 1, ""))
        expected = json.loads(output)
        self.assertIs(expected["recorded_outcomes_met"], True)
        self.assertIs(expected["resource_intervals_met"], measured)
        self.assertIs(expected["ok"], measured)
        self.assertEqual(len(expected["resource_interval_issues"]), 0 if measured else 11)
        status, _, actual = self._post(self.split_target + "&require_resource_intervals=true", self.raw)
        self.assertEqual((status, actual), (200, expected))

    def test_every_selected_role_has_a_measured_interval(self):
        self._assert_interval_parity(measured=True)

    def test_unmet_interval_requirement_preserves_matched_protocols_and_all_issues(self):
        self._assert_interval_parity(measured=False)

    def test_plan_and_pin_validation_precede_any_evidence_access(self):
        duplicate = self.raw.replace(b'"runs":', b'"runs": [], "runs":', 1)
        extra = json.dumps({**self.plan, "root": "/private/path"}).encode()
        invalid = (duplicate, extra, b"\xff", b"[", b"[]", b'{"private":0,"private":1}', self.raw + b"{}")
        with patch("chameleon.research_api._EvidenceRoot.check") as check, patch.object(EvidenceBundle, "open") as opened:
            for flag in (1, None, "true"):
                with self.subTest(flag=flag), self.assertRaises(ResearchAPIError) as raised:
                    self.api.verify_world_study(self.raw, plan_sha256=self.digest, require_resource_intervals=flag)
                self.assertIs(raised.exception.problem, ResearchProblem.INVALID_REQUEST)
            for raw in invalid:
                with self.subTest(raw=raw[:32]):
                    result = self._post(self.target, raw)
                    self.http.assert_error(result, 400, "invalid_request")
                    self.assertNotIn("private", result[2]["error"]["message"])
            for raw, pin, source, problem in (
                (self.plan, self.digest, "primary", ResearchProblem.INVALID_REQUEST),
                (self.raw, None, "primary", ResearchProblem.INVALID_REQUEST),
                (self.raw, "A" * 64, "primary", ResearchProblem.INVALID_REQUEST),
                (self.raw, self.digest, self.primary, ResearchProblem.INVALID_REQUEST),
                (self.raw, "0" * 64, "candidate", ResearchProblem.INCOMPATIBLE),
                (self.raw.ljust(MAX_CONFIG_BYTES + 1), self.digest, "primary", ResearchProblem.LIMIT_EXCEEDED),
            ):
                with self.subTest(problem=problem), self.assertRaises(ResearchAPIError) as raised:
                    self.api.verify_world_study(raw, plan_sha256=pin, connected_source=source)
                self.assertIs(raised.exception.problem, problem)
            changed = self.fixture.plan()
            changed["worlds"]["custom"]["world_sha256"] = "0" * 64
            self.http.assert_error(self.http.exchange("POST", self.split_target, body=changed), 409, "incompatible")
            check.assert_not_called()
            opened.assert_not_called()

    def test_http_requires_authentication_and_closed_bounded_requests(self):
        exchange = self.http.exchange
        with patch.object(EvidenceBundle, "open") as opened:
            self.http.assert_error(exchange("POST", self.target, body=self.plan, authorize=False), 401, "unauthorized")
            self.http.assert_error(exchange("GET", self.target), 405, "method_not_allowed")
            text_body = exchange("POST", self.target, body=self.plan, extra={"Content-Type": "text/plain"})
            self.http.assert_error(text_body, 415, "unsupported_media_type")
            self.http.assert_error(self._post(self.target, self.raw.ljust(MAX_CONFIG_BYTES + 1)), 413, "limit_exceeded")
            for target in (
                _VERIFY, _VERIFY + "?connected_source=primary", _VERIFY + "?plan_sha256=123",
                self.target + "&require_resource_intervals=1", self.target + "&require_resource_intervals=false",
                self.target + "&require_resource_intervals=true&require_resource_intervals=true",
                self.target + "&root=alternate", self.target + "&connected_source=other",
                self.target + "&plan_sha256=" + self.digest, self.split_target + "&connected_source=primary",
            ):
                with self.subTest(target=target):
                    self.http.assert_error(exchange("POST", target, body=self.plan), 400, "invalid_request")
            opened.assert_not_called()

    def test_no_root_fallback_or_partial_report_for_missing_or_tampered_evidence(self):
        self._place_runs(self.candidate)
        custom = self.plan["worlds"]["custom"]["runs"][0]
        run_id = custom["experiment_id"]
        run = self.candidate / run_id
        with patch.object(EvidenceBundle, "open") as opened:
            self.http.assert_error(self._post(self.target, self.raw), 404, "not_found")
            moved = run.rename(self.primary / run_id)
            self.http.assert_error(self._post(self.split_target, self.raw), 404, "not_found")
            moved.rename(run)
            opened.assert_not_called()
        custom["manifest_sha256"] = "0" * 64
        pin = decode_world_repeatability_plan(self.plan).sha256
        target = f"{_VERIFY}?plan_sha256={pin}&connected_source=candidate"
        self.http.assert_error(self.http.exchange("POST", target, body=self.plan), 503, "unavailable")
        artifact = _raw_path(run, "fixture-stdout")
        artifact.write_bytes(b"!" + artifact.read_bytes()[1:])
        result = self._post(self.split_target, self.raw)
        self.http.assert_error(result, 503, "unavailable")
        self.assertNotIn(run_id, result[2]["error"]["message"])
        self.assertNotIn("fixture-stdout", result[2]["error"]["message"])

    def test_selected_root_replacement_before_or_during_verification_invalidates_the_study(self):
        self._place_runs(self.candidate)
        for root in (self.primary, self.candidate):
            original = self.fixture.root / "original"

            def replace_after_read(*args, **kwargs):
                report = verify_world_repeatability(*args, **kwargs)
                root.rename(original)
                root.mkdir()
                return report

            with self.subTest(root=root), patch("chameleon.research_api.verify_world_repeatability", replace_after_read):
                self.http.assert_error(self._post(self.split_target, self.raw), 503, "unavailable")
                self.assertTrue(original.is_dir())
                with patch.object(EvidenceBundle, "open") as opened:
                    self.http.assert_error(self._post(self.split_target, self.raw), 503, "unavailable")
                    opened.assert_not_called()
                root.rmdir()
                original.rename(root)
