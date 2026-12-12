# SPDX-License-Identifier: GPL-3.0-or-later
"""Read a pinned process tree from sealed runs through the CLI and research service."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch

from chameleon import research_api
from chameleon.__main__ import main
from chameleon.controller import EvidenceStatus
from chameleon.events import EventType
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import MAX_EVENTS
from chameleon.process_tree import MAX_PROCESS_PAGE, process_tree_page
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
import test_blackout_observation_evidence as blackout
import test_research_http as http
from test_smoke_evidence import RUN


class ProcessTreeAPITests(unittest.TestCase):
    def setUp(self):
        self.smoke = blackout.BlackoutObservationEvidenceTests()
        self.addCleanup(self.smoke.doCleanups)
        self.smoke.setUp()
        self.root = self.smoke.fixture.root
        self.bundle = self.smoke.seal()
        self.pin = self.bundle.manifest.sha256
        self.api = ResearchAPI(self.root)
        self.client = http.ResearchHTTPTests()
        self.addCleanup(self.client.doCleanups)
        self.client.setUp()
        self.client.server._api = self.api
        self.path = f"/api/v1/runs/{RUN}/process-tree"
        self.pinned = f"{self.path}?manifest_sha256={self.pin}"

    def cli(self, pin, *options, root=None):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["evidence", "process-tree", str(root or self.root), RUN, "--manifest-sha256", pin, *options])
        return code, out.getvalue(), err.getvalue()

    def test_pages_follow_node_order_and_link_across_intervening_file_events(self):
        events = self.bundle.verify()
        first = self.api.process_tree(RUN, manifest_sha256=self.pin, limit=1)
        second = self.api.process_tree(RUN, manifest_sha256=self.pin, limit=1, after=first["next_cursor"])
        parent, child = first["nodes"][0], second["nodes"][0]
        for index, (page, node, start, end) in enumerate(((first, parent, events[0], events[7]),
                                                           (second, child, events[4], events[5]))):
            self.assertEqual((page["schema_version"], page["scope"], page["source"]), (1, "process-tree", "primary"))
            self.assertEqual((page["experiment_id"], page["manifest_sha256"]), (RUN, self.pin))
            self.assertEqual((page["matching_count"], page["start_index"], page["next_cursor"]),
                             (2, index, 1 if index == 0 else None))
            self.assertEqual((node["depth"], node["child_count"], node["lifetime_status"]), (index, 1 - index, "exited"))
            self.assertEqual((node["start"], node["exit"]), (start.to_dict(), end.to_dict()))
            status, _, response = self.client.exchange("GET", f"{self.pinned}&after={index}&limit=1")
            self.assertEqual((status, response), (200, page))
            code, out, err = self.cli(self.pin, "--after", str(index), "--limit", "1")
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(json.loads(out), {"ok": True, **page})
            for event in (start, end):
                path = f"/api/v1/runs/{RUN}/events/{event.event_id}/raw?manifest_sha256={self.pin}"
                status, _, raw = self.client.exchange("GET", path)
                self.assertEqual((status, raw["raw_ref"]), (200, event.raw_ref.to_dict()))
                self.assertEqual(b64decode(raw["data"], validate=True), self.bundle.inspect(event.raw_ref))
        self.assertIsNone(parent["parent_event_id"])
        self.assertEqual((child["parent_status"], child["parent_event_id"]), ("linked", parent["start"]["event_id"]))
        end = self.api.process_tree(RUN, manifest_sha256=self.pin, after=2)
        self.assertEqual((end["nodes"], end["matching_count"], end["next_cursor"]), ([], 2, None))

    def test_same_run_id_in_two_roots_requires_the_selected_manifest(self):
        partial = blackout.BlackoutObservationEvidenceTests()
        self.addCleanup(partial.doCleanups)
        partial.setUp()
        other = partial.seal(evidence=EvidenceStatus.PARTIAL)
        pin = other.manifest.sha256
        self.assertNotEqual(pin, self.pin)
        api = ResearchAPI(self.root, candidate_root=partial.fixture.root)
        self.client.server._api = api
        status, _, response = self.client.exchange("GET", f"{self.path}?source=candidate&manifest_sha256={pin}")
        self.assertEqual((status, response), (200, api.process_tree(RUN, source="candidate", manifest_sha256=pin)))
        self.assertEqual((response["source"], response["manifest_sha256"], len(response["nodes"])), ("candidate", pin, 2))
        for target in (f"{self.pinned}&source=candidate", f"{self.path}?manifest_sha256={pin}"):
            self.client.assert_error(self.client.exchange("GET", target), 409, "incompatible")

    def test_managed_stream_cannot_hide_a_resealed_nonprocess_omission(self):
        events = [event.to_dict() for event in self.bundle.verify() if event.event_type is not EventType.FILE_DELETE]
        altered = self.smoke.reseal(self.bundle, "missing-delete", events=events)
        pin = altered.manifest.sha256
        root = self.root / "missing-delete"
        self.client.server._api = ResearchAPI(root)
        result = self.client.exchange("GET", f"{self.path}?manifest_sha256={pin}&limit=1")
        self.client.assert_error(result, 503, "unavailable")
        code, out, err = self.cli(pin, "--limit", "1", root=root)
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(json.loads(err), {"ok": False, "error": result[2]["error"]["message"]})
        self.assertNotIn(str(root), err)

    def test_requires_authentication_get_and_exact_bounded_query(self):
        exchange = self.client.exchange
        self.client.assert_error(exchange("GET", self.pinned, authorize=False), 401, "unauthorized")
        self.client.assert_error(exchange("POST", self.pinned, body={}), 405, "method_not_allowed")
        self.client.assert_error(exchange("GET", self.pinned, body={}), 400, "invalid_request")
        for path in (
            self.path, f"{self.path}?manifest_sha256=bad", f"{self.pinned}&manifest_sha256={self.pin}",
            f"{self.pinned}&source=other", f"{self.pinned}&after=01", f"{self.pinned}&after=-1",
            f"{self.pinned}&after={MAX_EVENTS + 1}", f"{self.pinned}&limit=0",
            f"{self.pinned}&limit={MAX_PROCESS_PAGE + 1}", f"{self.pinned}&event_type=process-start",
        ):
            with self.subTest(path=path):
                self.client.assert_error(exchange("GET", path), 400, "invalid_request")

    def test_invalid_api_and_cli_selectors_are_refused_before_projection(self):
        with patch.object(research_api, "process_tree_page") as project:
            for options in ({"manifest_sha256": None}, {"manifest_sha256": "A" * 64}, {"after": True},
                            {"limit": 1.5}, {"source": []}):
                with self.subTest(options=options), self.assertRaises(ResearchAPIError) as caught:
                    self.api.process_tree(RUN, **({"manifest_sha256": self.pin} | options))
                self.assertEqual(caught.exception.problem, ResearchProblem.INVALID_REQUEST)
            for pin, options in (("0" * 64, ()), ("invalid", ()), (self.pin, ("--limit", "65")), (self.pin, ("--after", "-1"))):
                code, out, err = self.cli(pin, *options)
                self.assertEqual((code, out, json.loads(err)["ok"]), (1, "", False))
                self.assertNotIn(str(self.root), err)
            project.assert_not_called()

    def test_projection_errors_are_inert_and_never_return_a_fallback_timeline(self):
        with patch.object(research_api, "process_tree_page", side_effect=ValueError("private-marker")):
            result = self.client.exchange("GET", self.pinned)
        self.client.assert_error(result, 503, "unavailable")
        self.assertNotIn("private-marker", repr(result))

    def test_root_identity_is_checked_again_after_projecting_the_page(self):
        root = self.client.root / "evidence"
        root.mkdir()
        http.seal(root, RUN)
        pin = EvidenceBundle.open(root, RUN).manifest.sha256
        self.client.server._api = ResearchAPI(root)

        def project(*args, **kwargs):
            report = process_tree_page(*args, **kwargs)
            root.rename(self.client.root / "previous")
            root.mkdir()
            return report

        with patch.object(research_api, "process_tree_page", side_effect=project):
            self.client.assert_error(self.client.exchange("GET", f"{self.path}?manifest_sha256={pin}"), 503, "unavailable")
