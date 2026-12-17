# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect sealed paired startup through the research API and HTTP handler."""

from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.config import decode_json_object
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.paired_network_smoke_evidence import PAIRED_STARTUP_INDEX, read_paired_host_admission
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem, verify_paired_raw_collectors
from test_network_smoke_store import RUN
import test_paired_network_smoke_store as paired_fixture
from test_paired_run_journal import launch_record
import test_research_http as http_fixture


PATH = f"/api/v1/runs/{RUN}/paired-startup"


class ResearchPairedStartupTests(unittest.TestCase):
    def setUp(self):
        self.http = http_fixture.ResearchHTTPTests()
        self.addCleanup(self.http.doCleanups)
        self.http.setUp()
        self.fixture, self.bundle = self._publish("qualified")
        self.pin = self.bundle.manifest.sha256
        self.url = self._url(self.pin)
        self.api = ResearchAPI(self.fixture.root)
        self.http.server._api = self.api

    def _publish(self, status):
        fixture = paired_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        if status == "unavailable":
            fixture.store.reserve(RUN, **fixture.reservation)
            record = fixture.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
            return fixture, fixture.store.publish(record)
        admission = None
        if status == "qualified":
            admission = fixture._host_admission(qualification=launch_record(paired_fixture.HOST_BOOT))
        elif status == "admitted":
            admission = fixture._host_admission(retain_role_identities=True)
        bundle, _ = fixture._seal_startup_only(fixture.prefix, host_admission=admission)
        return fixture, bundle

    def _url(self, pin, *, source=None):
        return f"{PATH}?manifest_sha256={pin}" + ("" if source is None else f"&source={source}")

    def _assert_report(self, fixture, bundle, status, *, source="primary"):
        pin = bundle.manifest.sha256
        original = digest = None
        if status != "unavailable":
            with bundle.open_artifact(PAIRED_STARTUP_INDEX) as stream:
                original = stream.read()
            digest = sha256(original).hexdigest()
        expected = {
            "schema_version": 1, "scope": "sealed-paired-startup", "status": status, "source": source,
            "experiment_id": RUN, "manifest_sha256": pin,
            "deployment_sha256": fixture.provenance.deployment_sha256, "world_sha256": fixture.world.sha256,
            "index_json": None if original is None else original.decode("ascii"), "index_sha256": digest,
            "reports_verified": False, "journals_verified": False, "live_containment_verified": False,
        }
        direct = self.http.server._api.paired_startup(RUN, manifest_sha256=pin, source=source)
        code, _, response = self.http.exchange("GET", self._url(pin, source=source))
        self.assertEqual((code, response, direct), (200, expected, expected))
        for key in ("reports_verified", "journals_verified", "live_containment_verified"):
            self.assertIs(response[key], False)
        serialized = json.dumps(response)
        for private in (fixture.root.name, self.http.server.bearer_token, "guest chatter", "later output"):
            self.assertNotIn(private, serialized)

    def _assert_problem(self, problem, run_id=RUN, **options):
        with self.assertRaises(ResearchAPIError) as caught:
            self.http.server._api.paired_startup(run_id, **options)
        self.assertIs(caught.exception.problem, problem)

    def test_exact_index_and_trust_flags_for_all_startup_statuses(self):
        self._assert_report(self.fixture, self.bundle, "qualified")
        for status in ("admitted", "guest-only", "unavailable"):
            with self.subTest(status=status):
                fixture, bundle = self._publish(status)
                self.http.server._api = ResearchAPI(fixture.root)
                self._assert_report(fixture, bundle, status)

    def test_primary_and_candidate_use_their_own_manifest_pin_for_the_same_run(self):
        candidate, bundle = self._publish("admitted")
        pin = bundle.manifest.sha256
        self.assertNotEqual(self.pin, pin)
        self.http.server._api = ResearchAPI(self.fixture.root, candidate_root=candidate.root)
        self._assert_report(self.fixture, self.bundle, "qualified")
        self._assert_report(candidate, bundle, "admitted", source="candidate")
        for source, wrong_pin in (("primary", pin), ("candidate", self.pin), ("primary", "0" * 64)):
            with self.subTest(source=source, pin=wrong_pin):
                self._assert_problem(ResearchProblem.INCOMPATIBLE, manifest_sha256=wrong_pin, source=source)
                result = self.http.exchange("GET", self._url(wrong_pin, source=source))
                self.http.assert_error(result, 409, "incompatible")

    def test_requires_authentication_exact_pin_and_closed_selectors(self):
        with patch("chameleon.research_api.verify_paired_raw_collectors") as verify:
            for pin in (None, True, "", "1" * 63, "A" * 64):
                with self.subTest(pin=pin):
                    self._assert_problem(ResearchProblem.INVALID_REQUEST, manifest_sha256=pin)
            self._assert_problem(ResearchProblem.INVALID_REQUEST, manifest_sha256=self.pin, source="other")
            for query in (
                "", "?source=primary", "?manifest_sha256=", "?manifest_sha256=" + "A" * 64,
                f"?manifest_sha256={self.pin}&manifest_sha256={self.pin}",
                f"?manifest_sha256={self.pin}&source=primary&source=candidate",
                f"?manifest_sha256={self.pin}&source=other", f"?manifest_sha256={self.pin}&path=relative",
                f"?manifest_sha256={self.pin}&artifact_id=simulator-startup&offset=0",
            ):
                with self.subTest(query=query):
                    self.http.assert_error(self.http.exchange("GET", PATH + query), 400, "invalid_request")
            self.http.assert_error(self.http.exchange("GET", self.url.replace(RUN, "..")), 400, "invalid_request")
            self.http.assert_error(self.http.exchange("GET", self.url.replace(RUN, "f" * 32)), 404, "not_found")
            self.http.assert_error(self.http.exchange("GET", self.url, authorize=False), 401, "unauthorized")
            self.http.assert_error(self.http.exchange("GET", self.url, extra={"Host": "foreign.invalid"}), 403, "forbidden")
            self.http.assert_error(self.http.exchange("GET", self.url, body={"source": "primary"}), 400, "invalid_request")
            self.http.assert_error(self.http.exchange("POST", self.url), 405, "method_not_allowed")
            verify.assert_not_called()

    def test_nonpaired_run_is_distinct_from_unavailable_startup(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        http_fixture.seal(root, RUN)
        bundle = EvidenceBundle.open(root, RUN)
        self.http.server._api = ResearchAPI(root)
        pin = bundle.manifest.sha256
        self._assert_problem(ResearchProblem.INCOMPATIBLE, manifest_sha256=pin)
        self.http.assert_error(self.http.exchange("GET", self._url(pin)), 409, "incompatible")

    def _assert_private_unavailable(self, root, pin):
        self._assert_problem(ResearchProblem.UNAVAILABLE, manifest_sha256=pin)
        result = self.http.exchange("GET", self._url(pin))
        self.http.assert_error(result, 503, "unavailable")
        self.assertEqual(result[2]["error"]["message"], "Paired startup evidence failed verification.")
        for private in (root.name, "index_json", "after_report_sha256", "guest chatter"):
            self.assertNotIn(private, json.dumps(result[2]))

    def test_corrupt_or_coherently_resealed_qualification_cannot_be_exposed(self):
        with self.bundle.open_artifact(PAIRED_STARTUP_INDEX) as stream:
            index = decode_json_object(stream.read())
        index["host_admission"]["before_start"]["qualification"]["after_report_sha256"] = "9" * 64
        changed = self.fixture._reseal_startup(
            self.bundle, prefix=self.fixture.prefix, index=canonical_json(index) + b"\n",
        )
        changed.verify()
        with self.assertRaisesRegex(EvidenceError, "readiness digest"):
            read_paired_host_admission(changed, self.fixture.provenance)
        changed_root = changed._path.parent
        self.http.server._api = ResearchAPI(changed_root)
        self._assert_private_unavailable(changed_root, changed.manifest.sha256)

        self.http.server._api = self.api
        path = self.fixture.root / RUN / f"artifact-{PAIRED_STARTUP_INDEX}.raw"
        original = path.read_bytes()
        path.write_bytes(b"[" + original[1:])
        self._assert_private_unavailable(self.fixture.root, self.pin)

    def test_evidence_root_replacement_during_verification_refuses_response(self):
        root = self.http.root / "enrolled"
        root.mkdir()
        copytree(self.fixture.root / RUN, root / RUN)
        self.http.server._api = ResearchAPI(root)

        def replace_after_read(*args):
            result = verify_paired_raw_collectors(*args)
            root.rename(self.http.root / "previous")
            root.mkdir()
            return result

        with patch("chameleon.research_api.verify_paired_raw_collectors", side_effect=replace_after_read) as verify:
            failure = self.http.exchange("GET", self.url)
            self.http.assert_error(failure, 503, "unavailable")
            self.assertEqual(failure[2]["error"]["message"], "Evidence root is unavailable.")
            verify.assert_called_once()
