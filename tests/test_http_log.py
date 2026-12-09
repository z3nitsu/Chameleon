# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chameleon.collection import ingest_http_log
from chameleon.comparison import compare_bundles
from chameleon.evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from chameleon.events import MAX_COUNTER, EventType, RawReference
from chameleon.http_log import (
    HTTP_LOG_CLOCK_DOMAIN,
    HTTP_LOG_COLLECTOR,
    HttpLogError,
    HttpLogIssue,
    HttpLogStatus,
    normalize_http_log,
)
from chameleon.normalization import normalize_events
from chameleon.worlds import load_world


RUN_ID = "a" * 32
ARTIFACT_ID = "http-access"
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "ghost-internet.v1.json"
LINE = (
    b'{"schema_version":1,"msec":"1735689600.123","host":"fixture.test",'
    b'"method":"GET","target":"/fixture","server_addr":"192.0.2.2","server_port":"8080","status":"200"}\n'
)


def line(**changes) -> bytes:
    value = json.loads(LINE) | changes
    return json.dumps(value, separators=(",", ":")).encode("ascii") + b"\n"


def observe(data: bytes, **options):
    return normalize_http_log(data, experiment_id=RUN_ID, artifact_id=ARTIFACT_ID, **options)


class HttpLogTests(unittest.TestCase):
    def test_exact_line_bytes_bind_both_events_and_response_has_request_id(self) -> None:
        result = observe(LINE, source_sequence_start=14)
        self.assertEqual(result.health.status, HttpLogStatus.PARSED)
        self.assertEqual(result.health.capture_completeness, "unknown")
        self.assertEqual((result.health.line_records, result.health.skipped_records, result.health.issues), (1, 0, ()))
        request, response = result.events
        self.assertEqual(request.event_type, EventType.HTTP_REQUEST)
        self.assertEqual(response.event_type, EventType.HTTP_RESPONSE)
        self.assertEqual(request.payload.host, "fixture.test")
        self.assertEqual(request.payload.method, "GET")
        self.assertEqual(request.payload.target, "/fixture")
        self.assertEqual(response.payload.request_event_id, request.event_id)
        self.assertEqual(response.payload.status_code, 200)
        self.assertEqual((request.source_sequence, response.source_sequence), (14, 15))
        self.assertEqual(request.observed_at.timestamp, "2025-01-01T00:00:00.123+00:00")
        self.assertEqual(request.observed_at.clock_domain, HTTP_LOG_CLOCK_DOMAIN)
        self.assertEqual(response.observed_at, request.observed_at)
        self.assertEqual(request.collector, HTTP_LOG_COLLECTOR)
        self.assertEqual(request.raw_ref, response.raw_ref)
        self.assertEqual(request.raw_ref.artifact_id, ARTIFACT_ID)
        self.assertEqual(request.raw_ref.offset, 0)
        self.assertEqual(request.raw_ref.length, len(LINE))
        normalized = normalize_events(result.events, "network-smoke")
        self.assertTrue(all(event.comparable for event in normalized))
        self.assertEqual(json.loads(normalized[1].key)["request"], {"method": "GET", "target": "/fixture", "host": "fixture.test"})

    def test_multiple_lines_keep_physical_order_sequences_and_distinct_raw_spans(self) -> None:
        unrelated = line(method="POST")
        broken = line(status="503", host="192.0.2.2", msec="1735689600.122")
        raw = LINE + unrelated + broken
        result = observe(raw, source_sequence_start=9)
        self.assertEqual(result.health.status, HttpLogStatus.PARSED)
        self.assertEqual(result.health.line_records, 3)
        self.assertEqual(result.health.skipped_records, 1)
        self.assertEqual(dict(result.health.issues), {HttpLogIssue.OUTSIDE_SCOPE: 1})
        req1, res1, req2, res2 = result.events
        self.assertEqual([event.source_sequence for event in result.events], [9, 10, 13, 14])
        self.assertEqual((res1.payload.status_code, res2.payload.status_code), (200, 503))
        self.assertNotEqual(req1.event_id, req2.event_id)
        self.assertEqual(res2.payload.request_event_id, req2.event_id)
        self.assertEqual(req2.observed_at.timestamp, "2025-01-01T00:00:00.122+00:00")
        for event, source in zip(result.events, (LINE, LINE, broken, broken), strict=True):
            ref = event.raw_ref
            self.assertEqual(raw[ref.offset:ref.offset + ref.length], source)
        self.assertEqual(req2.raw_ref.offset, len(LINE) + len(unrelated))

    def test_last_partial_line_is_never_interpreted_as_an_event(self) -> None:
        result = observe(LINE + line(status="503")[:-1])
        self.assertEqual(result.health.status, HttpLogStatus.PARTIAL)
        self.assertEqual(result.health.line_records, 1)
        self.assertEqual(result.health.skipped_records, 0)
        self.assertEqual(dict(result.health.issues), {HttpLogIssue.TRUNCATED_LINE: 1})
        self.assertEqual(len(result.events), 2)
        empty = observe(b"")
        self.assertEqual(empty.events, ())
        self.assertEqual(empty.health.capture_completeness, "unknown")

    def test_malformed_framing_json_and_duplicate_keys_do_not_hide_later_observations(self) -> None:
        invalid = (
            b"\n",
            LINE.replace(b'"host":', b'"host":"fixture.test","host":', 1),
            b"{\xff}\n",
            LINE[:-1] + b"\r\n",
            line(extra="field"),
            line(status=200),
            line(status="+200"),
            line(schema_version=True),
            line(host=["fixture.test"]),
        )
        for bad in invalid:
            with self.subTest(record=bad):
                result = observe(bad + LINE)
                self.assertEqual(result.health.status, HttpLogStatus.PARTIAL)
                self.assertEqual(result.health.line_records, 2)
                self.assertEqual(result.health.skipped_records, 1)
                self.assertEqual(dict(result.health.issues), {HttpLogIssue.MALFORMED_LINE: 1})
                self.assertEqual(result.events[0].source_sequence, 3)
                self.assertEqual(result.events[0].raw_ref.offset, len(bad))

    def test_request_paths_and_hosts_are_exact_original_wire_fields(self) -> None:
        for changes in (
            {"target": "/fixture?query=1"},
            {"target": "/%66ixture"},
            {"target": "//fixture"},
            {"target": "/../fixture"},
            {"target": '/fixture"\n{"status":"200"}'},
            {"target": "http://fixture.test/fixture"},
            {"method": "HEAD"},
            {"host": "fixture.test:8080"},
            {"host": "fixture.test.evil.test"},
            {"server_addr": "192.0.2.3"},
            {"server_port": "08080"},
        ):
            with self.subTest(changes=changes):
                result = observe(line(**changes))
                self.assertEqual(result.events, ())
                self.assertEqual(dict(result.health.issues), {HttpLogIssue.OUTSIDE_SCOPE: 1})

    def test_recorded_out_of_profile_status_or_schema_is_explicit(self) -> None:
        for status in ("000", "301", "499", "500"):
            with self.subTest(status=status):
                result = observe(line(status=status))
                self.assertEqual(result.events, ())
                self.assertEqual(dict(result.health.issues), {HttpLogIssue.UNSUPPORTED_STATUS: 1})
        self.assertEqual(
            dict(observe(line(schema_version=2)).health.issues), {HttpLogIssue.UNSUPPORTED_SCHEMA: 1},
        )

    def test_timestamp_is_bounded_canonical_epoch_seconds_with_milliseconds(self) -> None:
        for msec in ("-1.000", "01.001", "1.10", "1.1000", "1e3", "999999999999.999", "1.\u0660\u0660\u0660"):
            with self.subTest(msec=msec):
                result = observe(line(msec=msec))
                self.assertEqual(result.events, ())
                self.assertEqual(dict(result.health.issues), {HttpLogIssue.MALFORMED_LINE: 1})
        self.assertEqual(observe(line(msec="0.000")).events[0].observed_at.timestamp, "1970-01-01T00:00:00.000+00:00")

    def test_independent_byte_line_record_and_sequence_budgets(self) -> None:
        with patch("chameleon.http_log.MAX_HTTP_LOG_BYTES", len(LINE) - 1):
            result = observe(LINE)
            self.assertEqual(result.events, ())
            self.assertEqual(result.health.status, HttpLogStatus.INVALID)
            self.assertEqual(dict(result.health.issues), {HttpLogIssue.CAPTURE_LIMIT: 1})
        with patch("chameleon.http_log.MAX_HTTP_LOG_LINE_BYTES", len(LINE)):
            oversized = b"x" * len(LINE) + b"\n"
            result = observe(oversized + LINE)
            self.assertEqual(dict(result.health.issues), {HttpLogIssue.LINE_LIMIT: 1})
            self.assertEqual(result.events[0].raw_ref.offset, len(oversized))
        with patch("chameleon.http_log.MAX_HTTP_LOG_RECORDS", 1):
            result = observe(LINE * 2)
            self.assertEqual(len(result.events), 2)
            self.assertEqual(dict(result.health.issues), {HttpLogIssue.RECORD_LIMIT: 1})
        result = observe(LINE * 2, source_sequence_start=MAX_COUNTER - 1)
        self.assertEqual([event.source_sequence for event in result.events], [MAX_COUNTER - 1, MAX_COUNTER])
        self.assertEqual(dict(result.health.issues), {HttpLogIssue.SEQUENCE_LIMIT: 1})

    def test_invalid_caller_metadata_cannot_be_used_as_evidence_identity(self) -> None:
        with self.assertRaises(HttpLogError):
            normalize_http_log(LINE, experiment_id=RUN_ID, artifact_id="../other")
        with self.assertRaises(HttpLogError):
            normalize_http_log(LINE, experiment_id="invalid", artifact_id=ARTIFACT_ID)
        for value in (True, 0, MAX_COUNTER):
            with self.subTest(value=value), self.assertRaises(HttpLogError):
                observe(LINE, source_sequence_start=value)

    def test_store_retains_raw_line_bytes_with_unknown_capture_completeness(self) -> None:
        world = load_world(EXAMPLE)
        metadata = {
            "experiment_id": RUN_ID,
            "fixture": {"id": "network-smoke", "sha256": "1" * 64},
            "world": world.settings(),
            "world_sha256": world.sha256,
            "lab": {
                "binding_sha256": "2" * 64,
                "vm_uuid": "12345678-1234-4234-8234-123456789abc",
                "snapshot_name": "reviewed-snapshot",
                "baseline_sha256": "3" * 64,
            },
            "started_at": "2025-01-01T00:00:00Z",
            "collectors": [HTTP_LOG_COLLECTOR.to_dict()],
            "required_coverage": [],
            "replay_of": None,
        }
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            writer = EvidenceWriter(root, metadata)
            result = ingest_http_log(writer, LINE, artifact_id=ARTIFACT_ID)
            self.assertEqual(result, observe(LINE))
            writer.seal(
                ended_at="2025-01-01T00:00:01Z", outcome="failed", exit_code=None, cleanup="verified",
                coverage=[], limitations=["Synthetic server-side log with unknown capture coverage."],
            )
            bundle = EvidenceBundle.open(root, RUN_ID)
            self.assertEqual(bundle.verify(), result.events)
            self.assertEqual(bundle.inspect(result.events[0].raw_ref), LINE)
            self.assertEqual(bundle.inspect(result.events[1].raw_ref), LINE)
            self.assertEqual(bundle.manifest.evidence_status.value, "partial")

            broken = load_world(EXAMPLE.with_name("broken-internet.v1.json"))
            broken_writer = EvidenceWriter(root, metadata | {
                "experiment_id": "b" * 32, "world": broken.settings(), "world_sha256": broken.sha256,
            })
            server_error = line(status="503")
            ingest_http_log(broken_writer, server_error, artifact_id=ARTIFACT_ID)
            broken_writer.seal(
                ended_at="2025-01-01T00:00:01Z", outcome="failed", exit_code=None, cleanup="verified",
                coverage=[], limitations=["Synthetic server-side log with unknown capture coverage."],
            )
            candidate = EvidenceBundle.open(root, "b" * 32)
            report = compare_bundles([bundle], [candidate]).to_dict()
            findings = {finding["normalized"].get("status_code"): finding for finding in report["findings"]}
            self.assertEqual(set(findings), {None, 200, 503})
            self.assertEqual(findings[None]["classification"], "observed-in-both")
            for status, side, evidence, original in (
                (200, "baseline", bundle, LINE), (503, "candidate", candidate, server_error),
            ):
                finding = findings[status]
                self.assertEqual(finding["classification"], "indeterminate")
                observed = finding[side]["runs"][0]
                self.assertEqual(observed["status"], "observed")
                ref = RawReference.from_mapping(observed["references"][0]["raw_ref"])
                self.assertEqual(evidence.inspect(ref), original)

            wrong = EvidenceWriter(root, metadata | {
                "experiment_id": "c" * 32, "fixture": {"id": "blackout-smoke", "sha256": "1" * 64},
            })
            with self.assertRaisesRegex(EvidenceError, "requires the reviewed network fixture"):
                ingest_http_log(wrong, LINE, artifact_id=ARTIFACT_ID)
