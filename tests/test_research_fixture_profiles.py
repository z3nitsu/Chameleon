# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import unittest
from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from errno import EACCES, EADDRNOTAVAIL, EAFNOSUPPORT, EPERM
from http.client import HTTPConnection
from threading import Thread

import test_fixture_profile_report as profile_fixture
import test_research_http as http_fixture
from chameleon.__main__ import main
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.research_http import create_research_server


_RUNS = "/api/v1/runs"
_PROFILES = "/api/v1/fixture-profiles"


class ResearchFixtureProfilesTests(unittest.TestCase):
    def setUp(self):
        self.fixture = profile_fixture.FixtureProfileReportTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        base = self.fixture.root
        self.primary = base / "primary"
        self.candidate = base / "candidate"
        self.primary.mkdir()
        self.candidate.mkdir()
        self.fixture.root = self.primary
        self.baseline_bundle = self.fixture.bundle(fixture_exit=1)
        self.fixture.root = self.candidate
        self.candidate_bundle = self.fixture.bundle(world="broken-internet", fixture_exit=0, paired=True)
        self.baseline_id = self.baseline_bundle.manifest.run.experiment_id
        self.candidate_id = self.candidate_bundle.manifest.run.experiment_id
        self.cohorts = {"baseline": [self.baseline_id], "candidate": [self.candidate_id]}
        self.api = ResearchAPI(self.primary, candidate_root=self.candidate)
        self.http = http_fixture.ResearchHTTPTests()
        self.http.api = self.api
        self.http.root = self.primary
        self.http.server = self.http._server_without_socket()
        self.http.host = f"127.0.0.1:{self.http.server.port}"
        self.http.authorization = f"Bearer {self.http.server.bearer_token}"

    def _state(self):
        return {
            path.relative_to(self.primary.parent): path.read_bytes() if path.is_file() else None
            for path in self.primary.parent.rglob("*")
        }

    def _cli_report(self, *, descriptive):
        argv = [
            "compare", str(self.primary), "--candidate-root", str(self.candidate),
            "--baseline", self.baseline_id, "--candidate", self.candidate_id,
        ]
        if descriptive:
            argv.append("--fixture-profiles")
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = main(argv)
        return code, output.getvalue(), errors.getvalue()

    def _assert_problem(self, problem, action, *args, **kwargs):
        with self.assertRaises(ResearchAPIError) as raised:
            action(*args, **kwargs)
        self.assertIs(raised.exception.problem, problem)
        self.assertNotIn(str(self.primary.parent), str(raised.exception))

    def _receipt_url(self, run_id, kind="dns", source="candidate"):
        return f"{_RUNS}/{run_id}/fixture-receipts/{kind}/raw?source={source}"

    def test_separate_roots_match_cli_profile_report_without_weakening_strict_compare(self):
        before = self._state()
        report = self.api.fixture_profiles(**self.cohorts)
        self.assertEqual(report["scope"], "descriptive-fixture-profiles")
        self.assertNotIn("findings", report)
        self.assertEqual(report["candidate"]["runs"][0]["fixture_receipts"]["dns"]["rcode"], 3)
        self.assertEqual(report["candidate"]["runs"][0]["fixture_receipts"]["http"]["status_code"], 503)
        code, stdout, stderr = self._cli_report(descriptive=True)
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), {"ok": True, **report})
        http_code, _, body = self.http.exchange("POST", _PROFILES, body=self.cohorts)
        self.assertEqual((http_code, body), (200, report))
        self._assert_problem(ResearchProblem.NOT_FOUND, self.api.compare, **self.cohorts)
        self.http.assert_error(self.http.exchange("POST", "/api/v1/compare", body=self.cohorts), 404, "not_found")
        code, stdout, stderr = self._cli_report(descriptive=False)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("incompatible lab", json.loads(stderr)["error"])
        self.assertEqual(self._state(), before)

        self.fixture.root = self.primary
        mixed = self.fixture.bundle(world="broken-internet", fixture_exit=0, paired=True)
        mismatched = {"baseline": [self.baseline_id], "candidate": [mixed.manifest.run.experiment_id]}
        self._assert_problem(ResearchProblem.INCOMPATIBLE, self.api.compare, **mismatched)
        self.http.assert_error(self.http.exchange("POST", "/api/v1/compare", body=mismatched), 409, "incompatible")

    def test_inventory_and_original_bytes_are_bound_to_the_selected_root(self):
        before = self._state()
        for source, run_id, fixture_exit in (
            ("primary", self.baseline_id, 1), ("candidate", self.candidate_id, 0),
        ):
            with self.subTest(source=source):
                result = self.api.list_runs(source=source).to_dict()
                self.assertEqual([item["experiment_id"] for item in result["runs"]], [run_id])
                status, _, inventory = self.http.exchange("GET", f"{_RUNS}?source={source}")
                self.assertEqual((status, inventory), (200, result))
                _, trace, fixture_stdout = profile_fixture.transcript(fixture_exit)
                offset = 0
                for kind, line in zip(("dns", "http", "terminal"), fixture_stdout.splitlines(keepends=True), strict=True):
                    raw = self.api.inspect_fixture_receipt(run_id, kind, source=source).to_dict()
                    self.assertEqual(raw["experiment_id"], run_id)
                    self.assertEqual(raw["encoding"], "base64")
                    self.assertEqual(raw["raw_ref"], {"artifact_id": "fixture-stdout", "offset": offset, "length": len(line)})
                    self.assertEqual(b64decode(raw["data"], validate=True), line)
                    status, _, response = self.http.exchange("GET", self._receipt_url(run_id, kind, source))
                    self.assertEqual((status, response), (200, raw))
                    offset += len(line)
                endpoint = f"{_RUNS}/{run_id}/events/network-fixture-exit/raw?source={source}"
                raw = self.api.inspect(run_id, "network-fixture-exit", source=source).to_dict()
                self.assertEqual(b64decode(raw["data"], validate=True), trace.splitlines(keepends=True)[-1])
                status, _, response = self.http.exchange("GET", endpoint)
                self.assertEqual((status, response), (200, raw))
        self.assertEqual(self._state(), before)

    def test_unauthorized_and_malformed_requests_cannot_select_another_path(self):
        before = self._state()
        receipt = self._receipt_url(self.candidate_id)
        self.http.assert_error(self.http.exchange("GET", receipt, authorize=False), 401, "unauthorized")
        self.http.assert_error(self.http.exchange("POST", _PROFILES, body=self.cohorts, authorize=False), 401, "unauthorized")
        self.http.assert_error(self.http.exchange("POST", _PROFILES, body={**self.cohorts, "root": "outside"}),
                               400, "invalid_request")
        for target in (
            receipt + "&source=primary",
            receipt.replace("source=candidate", "source=outside"),
            receipt.replace("source=candidate", "root=outside"),
            receipt.replace(self.candidate_id, "%2e%2e"),
            self._receipt_url(self.candidate_id, "not-a-receipt"),
        ):
            with self.subTest(target=target):
                self.http.assert_error(self.http.exchange("GET", target), 400, "invalid_request")
        self.http.assert_error(self.http.exchange("GET", self._receipt_url(self.candidate_id, source="primary")),
                               404, "not_found")
        self.http.assert_error(self.http.exchange("GET", self._receipt_url(self.baseline_id)), 404, "not_found")
        self.assertEqual(self._state(), before)

    def test_changed_raw_artifact_is_unavailable_and_absent_receipt_is_not_found(self):
        missing = self.fixture.bundle(world="broken-internet", paired=True)
        missing_id = missing.manifest.run.experiment_id
        self.http.assert_error(self.http.exchange("GET", self._receipt_url(missing_id)), 404, "not_found")
        path = self.candidate / self.candidate_id / "artifact-fixture-stdout.raw"
        original = path.read_bytes()
        tampered = original.replace(b"503", b"504", 1)
        self.assertNotEqual(tampered, original)
        self.assertEqual(len(tampered), len(original))
        path.write_bytes(tampered)
        before = self._state()
        self._assert_problem(ResearchProblem.UNAVAILABLE, self.api.inspect_fixture_receipt,
                             self.candidate_id, "dns", source="candidate")
        self._assert_problem(ResearchProblem.UNAVAILABLE, self.api.fixture_profiles, **self.cohorts)
        for result in (self.http.exchange("GET", self._receipt_url(self.candidate_id)),
                       self.http.exchange("POST", _PROFILES, body=self.cohorts)):
            self.http.assert_error(result, 503, "unavailable")
            self.assertNotIn(str(self.candidate), result[2]["error"]["message"])
        self.assertEqual(self._state(), before)

    def test_loopback_transport_serves_the_candidate_receipt(self):
        try:
            server = create_research_server(self.api)
            self.addCleanup(server.server_close)
            client = HTTPConnection("127.0.0.1", server.port, timeout=3)
            self.addCleanup(client.close)
            client.connect()
        except OSError as exc:
            if exc.errno in (EACCES, EADDRNOTAVAIL, EAFNOSUPPORT, EPERM) or getattr(exc, "winerror", None) in (
                10013, 10047, 10049,
            ):
                self.skipTest("IPv4 loopback socket access is unavailable.")
            raise
        handler = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        handler.start()
        try:
            auth = {"Authorization": f"Bearer {server.bearer_token}"}
            client.request("POST", _PROFILES, body=json.dumps(self.cohorts).encode("utf-8"),
                           headers=auth | {"Content-Type": "application/json"})
            reply = client.getresponse()
            self.assertEqual(reply.status, 200)
            report = json.loads(reply.read())
            self.assertEqual(report["candidate"]["runs"][0]["experiment_id"], self.candidate_id)

            client.request("GET", self._receipt_url(self.candidate_id),
                           headers=auth)
            reply = client.getresponse()
            self.assertEqual(reply.status, 200)
            data = json.loads(reply.read())
            self.assertEqual(b64decode(data["data"], validate=True), profile_fixture.transcript(0)[2].splitlines(True)[0])
        finally:
            server.shutdown()
            handler.join(timeout=3)
            self.assertFalse(handler.is_alive())


if __name__ == "__main__":
    unittest.main()
