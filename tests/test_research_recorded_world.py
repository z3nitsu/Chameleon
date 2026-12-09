# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import test_evidence as evidence_fixture
import test_research_http as http_fixture
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.research_api import RecordedWorld, ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.worlds import load_world


RUN = evidence_fixture.RUN_ID
ROUTE = f"/api/v1/runs/{RUN}/world"


class RecordedWorldTests(unittest.TestCase):
    def setUp(self) -> None:
        parent = Path(self.enterContext(TemporaryDirectory()))
        self.primary = parent / "primary"
        self.candidate = parent / "candidate"
        self.primary.mkdir()
        self.candidate.mkdir()
        self.api = ResearchAPI(self.primary, candidate_root=self.candidate)
        self.blackout = load_world(evidence_fixture.REPOSITORY / "examples" / "blackout.v1.json")
        self.slow = load_world(evidence_fixture.REPOSITORY / "examples" / "slow-internet.v1.json")
        http_fixture.seal(self.primary, RUN)
        metadata = evidence_fixture.metadata()
        metadata.update(world=self.slow.settings(), world_sha256=self.slow.sha256)
        writer = EvidenceWriter(self.candidate, metadata)
        evidence_fixture.seal(
            writer, [evidence_fixture.coverage("unavailable")], outcome="interrupted", exit_code=None,
        )

    def test_uses_verified_effective_world_from_selected_source_regardless_of_run_outcome(self) -> None:
        self.assertEqual(EvidenceBundle.open(self.candidate, RUN).manifest.evidence_status.value, "unavailable")
        for source, expected in (("primary", self.blackout), ("candidate", self.slow)):
            with self.subTest(source=source):
                recorded = self.api.recorded_world(RUN, source=source)
                self.assertIsInstance(recorded, RecordedWorld)
                self.assertEqual(recorded.world, expected)
                self.assertEqual(recorded.world_sha256, expected.sha256)
                self.assertEqual(recorded.to_dict(), {
                    "experiment_id": RUN, "world": expected.settings(), "world_sha256": expected.sha256,
                })
        single_root = ResearchAPI(self.primary)
        self.assertEqual(single_root.recorded_world(RUN, source="candidate"), single_root.recorded_world(RUN))

    def test_refuses_unsealed_missing_and_invalid_runs(self) -> None:
        metadata = evidence_fixture.metadata()
        metadata["experiment_id"] = http_fixture.SECOND
        EvidenceWriter(self.primary, metadata)
        for run_id, source, problem in (
            (http_fixture.SECOND, "primary", ResearchProblem.UNAVAILABLE),
            (http_fixture.MISSING, "primary", ResearchProblem.NOT_FOUND),
            ("../foreign", "primary", ResearchProblem.INVALID_REQUEST),
            (RUN, "foreign", ResearchProblem.INVALID_REQUEST),
        ):
            with self.subTest(run_id=run_id, source=source), self.assertRaises(ResearchAPIError) as caught:
                self.api.recorded_world(run_id, source=source)
            self.assertIs(caught.exception.problem, problem)

    def test_refuses_corrupted_world_digest_or_raw_artifact(self) -> None:
        manifest = self.candidate / RUN / "manifest.json"
        metadata = json.loads(manifest.read_bytes())
        metadata["run"]["world_sha256"] = self.blackout.sha256
        manifest.write_text(json.dumps(metadata), encoding="utf-8")
        artifact = self.primary / RUN / "artifact-source-log.raw"
        artifact.write_bytes(b"x" * artifact.stat().st_size)
        for source in ("primary", "candidate"):
            with self.subTest(source=source), self.assertRaises(ResearchAPIError) as caught:
                self.api.recorded_world(RUN, source=source)
            self.assertIs(caught.exception.problem, ResearchProblem.UNAVAILABLE)

    def test_http_authenticates_and_allows_only_the_optional_source_query(self) -> None:
        client = http_fixture.ResearchHTTPTests()
        client.root, client.api = self.primary, self.api
        client.server = client._server_without_socket()
        client.authorization = f"Bearer {client.server.bearer_token}"
        client.host = f"127.0.0.1:{client.server.port}"
        for suffix, source in (("", "primary"), ("?source=candidate", "candidate")):
            status, _, body = client.exchange("GET", ROUTE + suffix)
            self.assertEqual(status, 200)
            self.assertEqual(body, self.api.recorded_world(RUN, source=source).to_dict())
        client.assert_error(client.exchange("GET", ROUTE, authorize=False), 401, "unauthorized")
        client.assert_error(client.exchange("POST", ROUTE, body={}), 405, "method_not_allowed")
        client.assert_error(client.exchange("GET", ROUTE, body={}), 400, "invalid_request")
        for suffix in ("?limit=1", "?source=foreign", "?source=primary&source=candidate"):
            client.assert_error(client.exchange("GET", ROUTE + suffix), 400, "invalid_request")
        path = f"/api/v1/runs/{http_fixture.MISSING}/world"
        client.assert_error(client.exchange("GET", path), 404, "not_found")
