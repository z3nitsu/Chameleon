# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise comparison evidence pins over the Python API and HTTP routes."""

from base64 import b64decode
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

from chameleon.evidence import EvidenceBundle
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
import test_fixture_profile_report as profile_fixture
import test_research_http as http_fixture


class ResearchManifestPinTests(unittest.TestCase):
    def setUp(self):
        fixture = profile_fixture.FixtureProfileReportTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.root = fixture.root
        self.primary = self.root / "primary"
        self.candidate = self.root / "candidate"
        self.replacement = self.root / "replacement"
        for directory in (self.primary, self.candidate, self.replacement):
            directory.mkdir()

        def build(directory, world, exit_code):
            fixture.root = directory
            fixture.next_run = 1
            return fixture.bundle(world=world, fixture_exit=exit_code)

        self.original_primary = build(self.primary, "blackout", 1)
        self.original_candidate = build(self.candidate, "ghost-internet", 0)
        self.new_candidate = build(self.replacement, "ghost-internet", 1)
        self.run_id = self.original_candidate.manifest.run.experiment_id
        self.event_id = "network-fixture-exit"
        self.api = ResearchAPI(self.primary, candidate_root=self.candidate)
        self.http = http_fixture.ResearchHTTPTests()
        self.http.root, self.http.api = self.primary, self.api
        self.http.server = self.http._server_without_socket()
        self.http.host = f"127.0.0.1:{self.http.server.port}"
        self.http.authorization = f"Bearer {self.http.server.bearer_token}"

        run = f"/api/v1/runs/{self.run_id}"
        self.reads = (
            (self.api.events, (self.run_id,), f"{run}/events", {}),
            (self.api.event_window, (self.run_id, self.event_id), f"{run}/event-window", {"anchor_event_id": self.event_id}),
            (self.api.inspect, (self.run_id, self.event_id), f"{run}/events/{self.event_id}/raw", {}),
            (self.api.inspect_fixture_receipt, (self.run_id, "terminal"), f"{run}/fixture-receipts/terminal/raw", {}),
        )

    def assert_problem(self, problem, method, *args, **kwargs):
        with self.assertRaises(ResearchAPIError) as raised:
            method(*args, **kwargs)
        self.assertIs(raised.exception.problem, problem)

    def test_pin_matches_the_selected_evidence_root(self):
        for method, args, route, query in self.reads:
            with self.subTest(route=route):
                for source, bundle in (("primary", self.original_primary), ("candidate", self.original_candidate)):
                    pin = bundle.manifest.sha256
                    expected = method(*args, source=source).to_dict()
                    self.assertEqual(method(*args, source=source, manifest_sha256=pin).to_dict(), expected)
                    url = f"{route}?{urlencode({**query, 'source': source, 'manifest_sha256': pin})}"
                    status, _, body = self.http.exchange("GET", url)
                    self.assertEqual((status, body), (200, expected))

                self.assert_problem(
                    ResearchProblem.INCOMPATIBLE, method, *args,
                    manifest_sha256=self.original_candidate.manifest.sha256,
                )

    def test_old_pin_cannot_read_a_coherent_same_id_replacement(self):
        def raw_anchor(bundle):
            return next(event for event in bundle.verify() if event.event_id == self.event_id)

        original, replacement = (raw_anchor(bundle) for bundle in (self.original_candidate, self.new_candidate))
        self.assertEqual((original.experiment_id, original.observed_at, original.raw_ref),
                         (replacement.experiment_id, replacement.observed_at, replacement.raw_ref))
        old_pin, new_pin = (bundle.manifest.sha256 for bundle in (self.original_candidate, self.new_candidate))
        self.assertNotEqual(old_pin, new_pin)
        (self.candidate / self.run_id).rename(self.root / "original-candidate")
        (self.replacement / self.run_id).rename(self.candidate / self.run_id)

        with patch.object(EvidenceBundle, "verify", side_effect=AssertionError("read data before rejecting stale pin")):
            for method, args, route, query in self.reads:
                with self.subTest(route=route):
                    self.assert_problem(ResearchProblem.INCOMPATIBLE, method, *args, source="candidate", manifest_sha256=old_pin)
                    url = f"{route}?{urlencode({**query, 'source': 'candidate', 'manifest_sha256': old_pin})}"
                    self.http.assert_error(self.http.exchange("GET", url), 409, "incompatible")

        for method, args, route, query in self.reads:
            with self.subTest(route=route):
                current = method(*args, source="candidate").to_dict()
                self.assertEqual(method(*args, source="candidate", manifest_sha256=new_pin).to_dict(), current)
                url = f"{route}?{urlencode({**query, 'source': 'candidate', 'manifest_sha256': new_pin})}"
                status, _, body = self.http.exchange("GET", url)
                self.assertEqual((status, body), (200, current))
        raw = self.api.inspect(self.run_id, self.event_id, source="candidate")
        self.assertEqual(raw.raw_ref, original.raw_ref)
        self.assertIn(b"exited with 1", b64decode(raw.data, validate=True))

    def test_malformed_pins_are_rejected_before_opening_evidence(self):
        with patch.object(EvidenceBundle, "open", side_effect=AssertionError("opened evidence for an invalid pin")):
            for method, args, route, query in self.reads:
                with self.subTest(route=route):
                    for invalid in ("", "a" * 63, "A" * 64, "g" * 64, 12):
                        self.assert_problem(ResearchProblem.INVALID_REQUEST, method, *args, manifest_sha256=invalid)
                    url = f"{route}?{urlencode({**query, 'manifest_sha256': 'A' * 64})}"
                    self.http.assert_error(self.http.exchange("GET", url), 400, "invalid_request")
                    duplicate = f"{route}?{urlencode({**query, 'manifest_sha256': 'a' * 64})}&manifest_sha256={'a' * 64}"
                    self.http.assert_error(self.http.exchange("GET", duplicate), 400, "invalid_request")


if __name__ == "__main__":
    unittest.main()
