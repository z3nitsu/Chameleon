# SPDX-License-Identifier: GPL-3.0-or-later

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.research_api import MAX_EVENT_PAGE, ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.worlds import load_world
from test_research_api import END, EXAMPLES, FIRST, START
import test_research_http as http_fixture


TRACE = {"id": "window-trace", "version": "1"}
SIDE = {"id": "other-trace", "version": "2"}
EVENT_COUNT = 67


class EventWindowTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory()))
        self.root, self.candidate = self.parent / "primary", self.parent / "candidate"
        self.root.mkdir()
        self.candidate.mkdir()
        self.api = ResearchAPI(self.root, candidate_root=self.candidate)
        self.primary_events = self.write_bundle(self.root, "primary")
        self.candidate_events = self.write_bundle(self.candidate, "candidate")

    def write_bundle(self, root, prefix):
        world = load_world(EXAMPLES / "blackout.v1.json")
        writer = EvidenceWriter(root, {
            "experiment_id": FIRST, "fixture": {"id": "window-fixture", "sha256": "1" * 64},
            "world": world.settings(), "world_sha256": world.sha256,
            "lab": {"binding_sha256": "2" * 64, "vm_uuid": "12345678-1234-4234-8234-123456789abc",
                    "snapshot_name": "window-snapshot", "baseline_sha256": "3" * 64},
            "started_at": START, "collectors": [TRACE, SIDE], "required_coverage": [], "replay_of": None,
        })
        writer.add_artifact("trace", TRACE["id"], BytesIO(b"original trace bytes"))
        writer.add_artifact("side", SIDE["id"], BytesIO(b"independent collector bytes"))

        def record(identifier, collector, sequence, domain, basis, timestamp):
            return writer.add_event({
                "schema_version": 1, "experiment_id": FIRST, "event_id": identifier, "event_type": "file-create",
                "collector": collector, "source_sequence": sequence, "payload": {"path": "/tmp/test-file"},
                "observed_at": {"clock_domain": domain, "basis": basis, "timestamp": timestamp},
                "raw_ref": {"artifact_id": "trace" if collector == TRACE else "side", "offset": 0, "length": 4},
            })

        matched = []
        for index in range(EVENT_COUNT):
            if index == 35:
                record("alternate-basis", TRACE, 4 * index + 1, "window-clock", "utc", START)
                record("alternate-domain", TRACE, 4 * index + 2, "other-clock", "monotonic", 501)
                record("alternate-collector", SIDE, 1, "window-clock", "monotonic", 501)
            matched.append(record(f"{prefix}-{index}", TRACE, 4 * index + 4, "window-clock", "monotonic", 1000 - index))
        writer.seal(ended_at=END, outcome="interrupted", exit_code=None, cleanup="verified", coverage=[], limitations=[])
        return tuple(matched)

    def test_centers_exact_clock_and_collector_without_sorting_observed_timestamps(self):
        window = self.api.event_window(FIRST, "primary-35", limit=5)
        self.assertEqual(window.events, self.primary_events[33:38])
        self.assertEqual((window.start_index, window.matching_count), (33, EVENT_COUNT))
        self.assertEqual(set(window.to_dict()), {"experiment_id", "anchor_event_id", "events", "start_index", "matching_count"})
        for identifier in ("alternate-basis", "alternate-domain", "alternate-collector"):
            with self.subTest(identifier=identifier):
                isolated = self.api.event_window(FIRST, identifier)
                self.assertEqual((isolated.start_index, isolated.matching_count), (0, 1))
                self.assertEqual([event.event_id for event in isolated.events], [identifier])

    def test_shifts_at_both_boundaries_and_default_is_bounded(self):
        left = self.api.event_window(FIRST, "primary-0", limit=6)
        self.assertEqual((left.start_index, left.events), (0, self.primary_events[:6]))
        right = self.api.event_window(FIRST, "primary-66", limit=6)
        self.assertEqual((right.start_index, right.events), (EVENT_COUNT - 6, self.primary_events[-6:]))
        default = self.api.event_window(FIRST, "primary-66")
        self.assertEqual((default.start_index, default.events), (EVENT_COUNT - MAX_EVENT_PAGE, self.primary_events[-MAX_EVENT_PAGE:]))

    def test_invalid_selectors_and_missing_anchor_have_specific_problems(self):
        for identifier, settings in (
            ("../elsewhere", {}), ("primary-35", {"source": "foreign"}),
            ("primary-35", {"limit": 0}), ("primary-35", {"limit": True}), ("primary-35", {"limit": 65}),
        ):
            with self.subTest(identifier=identifier, settings=settings), self.assertRaises(ResearchAPIError) as caught:
                self.api.event_window(FIRST, identifier, **settings)
            self.assertIs(caught.exception.problem, ResearchProblem.INVALID_REQUEST)
        with self.assertRaises(ResearchAPIError) as caught:
            self.api.event_window(FIRST, "primary-35", source="candidate")
        self.assertIs(caught.exception.problem, ResearchProblem.NOT_FOUND)

    def test_fails_closed_on_other_collector_corruption_and_candidate_root_replacement(self):
        (self.root / FIRST / "artifact-side.raw").write_bytes(b"corrupted unrelated collector")
        with self.assertRaises(ResearchAPIError) as caught:
            self.api.event_window(FIRST, "primary-35")
        self.assertIs(caught.exception.problem, ResearchProblem.UNAVAILABLE)

        verify = EvidenceBundle.verify

        def replace_after_read(bundle):
            events = verify(bundle)
            self.candidate.rename(self.parent / "old-candidate")
            self.candidate.mkdir()
            return events

        with patch.object(EvidenceBundle, "verify", replace_after_read), self.assertRaises(ResearchAPIError) as replaced:
            self.api.event_window(FIRST, "candidate-35", source="candidate")
        self.assertIs(replaced.exception.problem, ResearchProblem.UNAVAILABLE)

    def test_http_route_exposes_only_an_authenticated_bounded_window(self):
        client = http_fixture.ResearchHTTPTests()
        client.root, client.api = self.root, self.api
        client.server = client._server_without_socket()
        client.authorization = f"Bearer {client.server.bearer_token}"
        client.host = f"127.0.0.1:{client.server.port}"
        route = f"/api/v1/runs/{FIRST}/event-window"
        url = f"{route}?anchor_event_id=candidate-35&source=candidate&limit=5"
        status, _, body = client.exchange("GET", url)
        self.assertEqual(status, 200)
        self.assertEqual(body, self.api.event_window(FIRST, "candidate-35", source="candidate", limit=5).to_dict())
        self.assertEqual([event["event_id"] for event in body["events"]], [f"candidate-{index}" for index in range(33, 38)])
        client.assert_error(client.exchange("GET", url, authorize=False), 401, "unauthorized")
        client.assert_error(client.exchange("POST", url, body={}), 405, "method_not_allowed")
        for suffix in ("", "?limit=5", "?anchor_event_id=primary-0&after=1", "?anchor_event_id=primary-0&limit=05",
                       "?anchor_event_id=primary-0&anchor_event_id=primary-1"):
            with self.subTest(suffix=suffix):
                client.assert_error(client.exchange("GET", route + suffix), 400, "invalid_request")
        client.assert_error(client.exchange("GET", route + "?anchor_event_id=missing"), 404, "not_found")
