# SPDX-License-Identifier: GPL-3.0-or-later
"""Authenticated, revision-pinned event searches through the in-memory HTTP handler."""

from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import MAX_EVENTS
from chameleon.research_api import MAX_EVENT_PAGE, ResearchAPI
import test_evidence as evidence
import test_research_http as http_fixture


SEARCH = f"{http_fixture.EVENTS}/search"
LITERAL = r'/tmp/Case.[a-z]+("x")\tail'


class EventSearchTests(unittest.TestCase):
    def setUp(self):
        parent = Path(self.enterContext(TemporaryDirectory()))
        primary, candidate = parent / "primary", parent / "candidate"
        primary.mkdir()
        candidate.mkdir()
        http_fixture.seal(candidate, evidence.RUN_ID)
        self.candidate_pin = EvidenceBundle.open(candidate, evidence.RUN_ID).manifest.sha256

        # The first matching file is beyond the largest unfiltered event page.
        writer = EvidenceWriter(primary, evidence.metadata())
        writer.add_artifact("source-log", "test-source", BytesIO(evidence.ARTIFACT))
        for index in range(1, 65):
            writer.add_event(dict(evidence.observed(), event_id=f"early-{index}", source_sequence=index))
        for index, path in enumerate((LITERAL, "/tmp/other", LITERAL.lower()), 65):
            writer.add_event(dict(evidence.observed(), event_id=f"late-{index}", source_sequence=index,
                                  event_type="file-create", payload={"path": path, "pid": 91827}))
        manifest = evidence.seal(writer, [evidence.coverage("partial"), evidence.coverage("partial", "file-create")],
                                 outcome="interrupted", exit_code=None)
        self.pin = {"source": "primary", "manifest_sha256": manifest.sha256}
        self.http = http_fixture.ResearchHTTPTests()
        self.http.root = primary
        self.http.api = ResearchAPI(primary, candidate_root=candidate)
        self.http.server = self.http._server_without_socket()
        self.http.host = f"127.0.0.1:{self.http.server.port}"
        self.http.authorization = f"Bearer {self.http.server.bearer_token}"

    def search(self, text, **options):
        body = {**self.pin, "text": text, **options}
        status, _, result = self.http.exchange("POST", SEARCH, body=body)
        self.assertEqual(status, 200)
        self.assertEqual(result["source"], body["source"])
        self.assertEqual(result["manifest_sha256"], body["manifest_sha256"])
        return result

    def test_literal_decoded_text_filters_before_paging_and_preserves_partial_coverage(self):
        filters = {"event_type": "file-create", "collector_id": "test-source"}
        original = self.http.api.events(evidence.RUN_ID, **filters).to_dict()
        self.assertEqual(original["evidence_status"], "partial")
        self.assertEqual([entry["status"] for entry in original["coverage"]], ["partial"])
        first = self.search(LITERAL.upper(), **filters, limit=1)
        self.assertEqual(first, {**original, **self.pin, "matching_count": 2, "next_cursor": 1,
                                 "events": original["events"][:1]})
        last = self.search(LITERAL, **filters, after=first["next_cursor"], limit=1)
        self.assertEqual(last, {**original, **self.pin, "matching_count": 2, "events": original["events"][2:]})
        self.assertEqual(self.search(".*", **filters), {**original, **self.pin, "matching_count": 0, "events": []})
        self.assertEqual(self.search(LITERAL, event_type="lifecycle")["matching_count"], 0)
        self.assertEqual(self.search(LITERAL, collector_id="other-source")["matching_count"], 0)

    def test_searchable_fields_and_stored_order_across_the_page_boundary(self):
        for query, count in (("TEST-SOURCE", 67), ("FILE-CREATE", 3), ("PaTh", 3), ("91827", 3),
                             ("EXECUTE", 64), ("x" * 256, 0)):
            with self.subTest(query=query):
                self.assertEqual(self.search(query)["matching_count"], count)
        late = self.search("LaTe-67")
        self.assertEqual([item["event_id"] for item in late["events"]], ["late-67"])
        page = self.search("test-source", after=63, limit=MAX_EVENT_PAGE)
        self.assertEqual([item["event_id"] for item in page["events"]], ["early-64", "late-65", "late-66", "late-67"])
        self.assertEqual((page["matching_count"], page["next_cursor"]), (67, None))

    def test_authentication_and_selected_source_pin_are_required_even_for_no_matches(self):
        body = {**self.pin, "text": "no-match"}
        self.http.assert_error(self.http.exchange("POST", SEARCH, body=body, authorize=False), 401, "unauthorized")
        self.http.assert_error(self.http.exchange("GET", SEARCH), 405, "method_not_allowed")
        for changes in ({"source": "candidate"}, {"manifest_sha256": "0" * 64}):
            with self.subTest(changes=changes):
                self.http.assert_error(self.http.exchange("POST", SEARCH, body=body | changes), 409, "incompatible")
        result = self.search("FIRST-EVENT", source="candidate", manifest_sha256=self.candidate_pin)
        self.assertEqual([item["event_id"] for item in result["events"]], ["first-event"])

    def test_zero_matches_still_require_intact_source_artifacts(self):
        source = self.http.root / evidence.RUN_ID / "artifact-source-log.raw"
        source.write_bytes(b"corrupt")
        body = {**self.pin, "text": "private search term"}
        response = self.http.exchange("POST", SEARCH, body=body)
        self.http.assert_error(response, 503, "unavailable")
        self.assertNotIn(body["text"], response[2]["error"]["message"])

    def test_closed_json_selectors_and_bounds(self):
        body = {**self.pin, "text": "late"}
        invalid = [{k: v for k, v in body.items() if k != missing} for missing in body]
        invalid.extend(body | {"text": value} for value in ("", " \t\n", "a\x00b", "x" * 257, None, 1, []))
        invalid.extend(body | changes for changes in (
            {"source": "foreign"}, {"manifest_sha256": "bad"}, {"event_type": "unknown"},
            {"collector_id": "../outside"}, {"limit": 0}, {"limit": MAX_EVENT_PAGE + 1},
            {"limit": True}, {"after": -1}, {"after": MAX_EVENTS + 1}, {"after": "0"}, {"regex": True},
        ))
        for request in invalid:
            with self.subTest(request=request):
                self.http.assert_error(self.http.exchange("POST", SEARCH, body=request), 400, "invalid_request")
        self.http.assert_error(self.http.exchange("POST", SEARCH + "?limit=1", body=body), 400, "invalid_request")

    def test_malformed_and_duplicate_json_rejected_before_search(self):
        valid = json.dumps({**self.pin, "text": "late"}).encode("ascii")
        for raw in (valid[:-1], b'{"text":"early",' + valid[1:], valid.replace(b"late", b"\xff")):
            with self.subTest(raw=raw):
                headers = self.http.headers("POST", SEARCH)
                headers += f"Content-Type: application/json\r\nContent-Length: {len(raw)}\r\n\r\n".encode("ascii")
                self.http.assert_error(self.http.raw(headers + raw), 400, "invalid_request")
