# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect pinned file activity and the original event ranges through each reader."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
import unittest
from unittest.mock import patch

from chameleon import research_api
from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import MAX_EVENTS, canonical_json
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
import test_blackout_observation_evidence as blackout
import test_evidence as evidence
import test_research_http as http
from test_smoke_evidence import RUN, trace


def _candidate(root):
    """Seal a different observation of the same run ID with three unresolved file actors."""
    rows = [
        ("lifecycle", {"phase": "execute"}),
        ("file-create", {"path": "/tmp/<sample>"}),
        ("file-modify", {"path": "/tmp/<sample>", "pid": 17}),
        ("process-start", {"pid": 17}),
        ("process-start", {"pid": 17}),
        ("file-delete", {"path": "/tmp/<sample>", "pid": 17}),
    ]
    lines = [canonical_json({"type": kind, "payload": payload}) + b"\n" for kind, payload in rows]
    writer = EvidenceWriter(root, evidence.metadata() | {"experiment_id": RUN})
    writer.add_artifact("source-log", "test-source", BytesIO(b"".join(lines)))
    offset = 0
    for sequence, ((kind, payload), raw) in enumerate(zip(rows, lines, strict=True), 1):
        writer.add_event(evidence.observed() | {
            "experiment_id": RUN, "source_sequence": sequence, "event_id": f"candidate-{sequence}",
            "event_type": kind, "payload": payload,
            "raw_ref": {"artifact_id": "source-log", "offset": offset, "length": len(raw)},
        })
        offset += len(raw)
    evidence.seal(writer, [evidence.coverage(event_type=kind) for kind in sorted({kind for kind, _ in rows})])
    return EvidenceBundle.open(root, RUN), lines


class FileActivityAPITests(unittest.TestCase):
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
        self.path = f"/api/v1/runs/{RUN}/file-activity"
        self.pinned = f"{self.path}?manifest_sha256={self.pin}"

    def cli(self, pin, *options, root=None):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(["evidence", "file-activity", str(root or self.root), RUN, "--manifest-sha256", pin, *options])
        return code, out.getvalue(), err.getvalue()

    def assert_raw(self, page, event, expected):
        source, pin = page["source"], page["manifest_sha256"]
        event_id = event["event_id"]
        inspected = self.api.inspect(RUN, event_id, manifest_sha256=pin, source=source)
        path = f"/api/v1/runs/{RUN}/events/{event_id}/raw?source={source}&manifest_sha256={pin}"
        status, _, raw = self.client.exchange("GET", path)
        self.assertEqual((status, raw), (200, inspected.to_dict()))
        self.assertEqual((raw["experiment_id"], raw["event_id"], raw["raw_ref"]), (RUN, event_id, event["raw_ref"]))
        self.assertEqual(b64decode(raw["data"], validate=True), expected)

    def test_pages_count_only_file_events_and_retain_the_original_process_and_file_ranges(self):
        events = self.bundle.verify()
        lines = trace().splitlines(keepends=True)
        cursor = 0
        for index, (position, line) in enumerate(((1, 1), (2, 2), (3, 3), (6, 8))):
            with self.subTest(index=index):
                page = self.api.file_activity(RUN, manifest_sha256=self.pin, after=cursor, limit=1)
                self.assertEqual(page, {
                    "schema_version": 1, "scope": "file-activity", "source": "primary",
                    "experiment_id": RUN, "manifest_sha256": self.pin, "matching_count": 4, "start_index": index,
                    "next_cursor": index + 1 if index < 3 else None,
                    "records": [{
                        "event": events[position].to_dict(), "process_start": events[0].to_dict(), "attribution": "linked",
                    }],
                })
                status, _, body = self.client.exchange("GET", f"{self.pinned}&after={cursor}&limit=1")
                self.assertEqual((status, body), (200, page))
                code, output, errors = self.cli(self.pin, "--after", str(cursor), "--limit", "1")
                self.assertEqual((code, errors, json.loads(output)), (0, "", {"ok": True, **page}))
                record, = page["records"]
                self.assert_raw(page, record["event"], lines[line])
                self.assert_raw(page, record["process_start"], lines[0])
                cursor = page["next_cursor"]
        end = self.api.file_activity(RUN, manifest_sha256=self.pin, after=4)
        self.assertEqual((end["records"], end["matching_count"], end["next_cursor"]), ([], 4, None))

    def test_same_run_in_two_roots_preserves_missing_and_ambiguous_attribution(self):
        candidate, lines = _candidate(self.client.root)
        pin = candidate.manifest.sha256
        self.assertNotEqual(pin, self.pin)
        self.api = self.client.server._api = ResearchAPI(self.root, candidate_root=self.client.root)
        target = f"{self.path}?source=candidate&manifest_sha256={pin}"
        status, _, page = self.client.exchange("GET", target)
        self.assertEqual((status, page), (200, self.api.file_activity(RUN, manifest_sha256=pin, source="candidate")))
        self.assertEqual((page["source"], page["manifest_sha256"], page["matching_count"]), ("candidate", pin, 3))
        events = candidate.verify()
        expected = ((1, "unreported"), (2, "unresolved"), (5, "ambiguous"))
        for record, (position, attribution) in zip(page["records"], expected, strict=True):
            self.assertEqual(record, {"attribution": attribution, "event": events[position].to_dict(), "process_start": None})
            self.assert_raw(page, record["event"], lines[position])
        for path in (f"{self.pinned}&source=candidate", f"{self.path}?manifest_sha256={pin}"):
            self.client.assert_error(self.client.exchange("GET", path + "&after=1"), 409, "incompatible")
        with self.assertRaises(ResearchAPIError) as caught:
            self.api.file_activity(RUN, manifest_sha256=pin, after=1)
        self.assertIs(caught.exception.problem, ResearchProblem.INCOMPATIBLE)
        code, output, errors = self.cli(pin, "--after", "1")
        self.assertEqual((code, output, json.loads(errors)["ok"]), (1, "", False))

    def test_replacing_a_sealed_run_invalidates_the_next_page_and_both_raw_links(self):
        first = self.api.file_activity(RUN, manifest_sha256=self.pin, limit=1)
        record, = first["records"]
        (self.root / RUN).rename(self.root / "previous")
        replacement, _ = _candidate(self.root)
        self.assertNotEqual(replacement.manifest.sha256, self.pin)
        page = self.client.exchange("GET", f"{self.pinned}&after={first['next_cursor']}&limit=1")
        self.client.assert_error(page, 409, "incompatible")
        for event in (record["event"], record["process_start"]):
            path = f"/api/v1/runs/{RUN}/events/{event['event_id']}/raw?manifest_sha256={self.pin}"
            self.client.assert_error(self.client.exchange("GET", path), 409, "incompatible")

    def test_resealed_missing_process_exit_invalidates_even_the_first_file_page(self):
        events = [event.to_dict() for event in self.bundle.verify()[:-1]]
        altered = self.smoke.reseal(self.bundle, "missing-exit", events=events)
        pin = altered.manifest.sha256
        root = self.root / "missing-exit"
        self.client.server._api = ResearchAPI(root)
        result = self.client.exchange("GET", f"{self.path}?manifest_sha256={pin}&limit=1")
        self.client.assert_error(result, 503, "unavailable")
        code, output, errors = self.cli(pin, "--limit", "1", root=root)
        self.assertEqual((code, output), (1, ""))
        self.assertEqual(json.loads(errors), {"ok": False, "error": result[2]["error"]["message"]})
        self.assertNotIn(str(root), errors)

    def test_http_requires_authenticated_get_and_bounded_selectors(self):
        exchange = self.client.exchange
        self.client.assert_error(exchange("GET", self.pinned, authorize=False), 401, "unauthorized")
        self.client.assert_error(exchange("POST", self.pinned, body={}), 405, "method_not_allowed")
        self.client.assert_error(exchange("GET", self.pinned, body={}), 400, "invalid_request")
        for path in (
            self.path, f"{self.path}?manifest_sha256=bad", f"{self.pinned}&manifest_sha256={self.pin}",
            f"{self.pinned}&source=other", f"{self.pinned}&source=primary&source=candidate",
            f"{self.pinned}&after=01", f"{self.pinned}&after=-1", f"{self.pinned}&after={MAX_EVENTS + 1}",
            f"{self.pinned}&limit=0", f"{self.pinned}&limit=65", f"{self.pinned}&event_type=file-create",
        ):
            with self.subTest(path=path):
                self.client.assert_error(exchange("GET", path), 400, "invalid_request")

    def test_invalid_api_or_cli_requests_never_project_a_page(self):
        with patch.object(research_api, "file_activity_page") as project:
            for options in (
                {"manifest_sha256": None}, {"manifest_sha256": "A" * 64}, {"source": []},
                {"after": True}, {"after": MAX_EVENTS + 1}, {"limit": 1.5}, {"limit": 0}, {"limit": 65},
            ):
                with self.subTest(options=options), self.assertRaises(ResearchAPIError) as caught:
                    self.api.file_activity(RUN, **({"manifest_sha256": self.pin} | options))
                self.assertIs(caught.exception.problem, ResearchProblem.INVALID_REQUEST)
            for pin, options in (("invalid", ()), (self.pin, ("--after", "-1")), (self.pin, ("--limit", "65"))):
                code, output, errors = self.cli(pin, *options)
                self.assertEqual((code, output, json.loads(errors)["ok"]), (1, "", False))
                self.assertNotIn(str(self.root), errors)
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as missing:
                main(["evidence", "file-activity", str(self.root), RUN])
            self.assertEqual(missing.exception.code, 2)
            project.assert_not_called()

    def test_projection_errors_never_expose_private_details_or_a_fallback_timeline(self):
        with patch.object(research_api, "file_activity_page", side_effect=ValueError("private-marker")):
            result = self.client.exchange("GET", self.pinned)
        self.client.assert_error(result, 503, "unavailable")
        self.assertNotIn("private-marker", repr(result))

    def test_replacing_the_evidence_root_before_the_page_returns_is_detected(self):
        root = self.client.root / "evidence"
        root.mkdir()
        http.seal(root, RUN)
        pin = EvidenceBundle.open(root, RUN).manifest.sha256
        self.client.server._api = ResearchAPI(root)
        project = research_api.file_activity_page

        def replace_root(*args, **kwargs):
            page = project(*args, **kwargs)
            root.rename(self.client.root / "previous")
            root.mkdir()
            return page

        with patch.object(research_api, "file_activity_page", side_effect=replace_root):
            result = self.client.exchange("GET", f"{self.path}?manifest_sha256={pin}")
        self.client.assert_error(result, 503, "unavailable")
