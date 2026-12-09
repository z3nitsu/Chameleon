# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path

from chameleon.collection import FIXTURE_STDOUT_COLLECTOR, ingest_fixture_stdout
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import EvidenceError
from chameleon.fixture_receipts import (
    MAX_FIXTURE_STDOUT_BYTES,
    MAX_RECEIPT_LINE_BYTES,
    FixtureId,
    FixtureReceiptReport,
    ProbeOutcome,
    ReceiptEvent,
    ReceiptIssueCode,
    ReceiptStatus,
    decode_fixture_receipts,
)
from chameleon.worlds import load_world


ARTIFACT = "test-fixture-stdout"


def line(fixture: FixtureId, event: str, **fields: object) -> bytes:
    data = {"schema_version": 1, "source": "fixture", "fixture_id": fixture, "event": event} | fields
    return json.dumps(data, sort_keys=True).encode("utf-8") + b"\n"


def network(event: str, **fields: object) -> bytes:
    return line(FixtureId.NETWORK, event, **fields)


def blackout(event: str, **fields: object) -> bytes:
    return line(FixtureId.BLACKOUT, event, **fields)


def decode(payload: bytes, fixture_id: FixtureId = FixtureId.NETWORK) -> FixtureReceiptReport:
    return decode_fixture_receipts(payload, fixture_id=fixture_id, artifact_id=ARTIFACT)


class FixtureReceiptTests(unittest.TestCase):
    def test_ingestion_retains_fixture_bytes_but_does_not_set_the_observed_exit(self) -> None:
        content = b"".join([
            network("dns_reply", outcome="observed", rcode=3),
            network("http_reply", outcome="observed", status_code=503),
            network("fixture_completed", exit_code=0),
        ])
        world = load_world(Path(__file__).resolve().parents[1] / "examples" / "broken-internet.v1.json")
        run_id = "a" * 32
        metadata = {
            "experiment_id": run_id,
            "fixture": {"id": "network-smoke", "sha256": "1" * 64},
            "world": world.settings(),
            "world_sha256": world.sha256,
            "lab": {
                "binding_sha256": "2" * 64,
                "vm_uuid": "12345678-1234-4234-8234-123456789abc",
                "snapshot_name": "approved-snapshot",
                "baseline_sha256": "3" * 64,
            },
            "started_at": "2026-12-08T00:00:00Z",
            "collectors": [FIXTURE_STDOUT_COLLECTOR.to_dict()],
            "required_coverage": [],
            "replay_of": None,
        }
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            writer = EvidenceWriter(root, metadata)
            report = ingest_fixture_stdout(writer, content, artifact_id=ARTIFACT)
            writer.seal(
                ended_at="2026-12-08T00:00:03Z", outcome="interrupted", exit_code=None, cleanup="verified",
                coverage=[], limitations=["Synthetic fixture stdout, no launcher exit observed."],
            )
            bundle = EvidenceBundle.open(root, run_id)
            self.assertEqual(report.reported_exit_code, 0)
            self.assertIsNone(bundle.manifest.exit_code)
            self.assertEqual(bundle.verify(), ())
            self.assertEqual(bundle.inspect(report.receipts[0].raw_ref), content.splitlines(keepends=True)[0])

            foreign_id = "b" * 32
            wrong_source = [{"id": FIXTURE_STDOUT_COLLECTOR.id, "version": "2"}]
            wrong_writer = EvidenceWriter(root, {**metadata, "experiment_id": foreign_id, "collectors": wrong_source})
            with self.assertRaisesRegex(EvidenceError, "version was not declared"):
                ingest_fixture_stdout(wrong_writer, content, artifact_id=ARTIFACT)
            self.assertFalse((root / foreign_id / f"artifact-{ARTIFACT}.raw").exists())

    def test_network_results_report_protocol_codes_and_exact_raw_locations(self) -> None:
        records = [
            network("dns_reply", outcome="observed", rcode=3),
            network("http_reply", outcome="observed", status_code=503).replace(b"\n", b"\r\n"),
            network("fixture_completed", exit_code=0),
        ]
        payload = b"".join(records)
        report = decode(payload)
        self.assertIs(report.status, ReceiptStatus.COMPLETE)
        self.assertEqual(report.reported_exit_code, 0)
        self.assertEqual(report.issues, ())
        self.assertEqual((report.receipts[0].rcode, report.receipts[1].status_code), (3, 503))
        self.assertEqual(report.receipts[0].source, "fixture")
        offset = 0
        for receipt, original in zip(report.receipts, records, strict=True):
            reference = receipt.raw_ref
            self.assertEqual(
                (reference.artifact_id, reference.offset, reference.length), (ARTIFACT, offset, len(original))
            )
            self.assertEqual(payload[reference.offset:reference.offset + reference.length], original)
            offset += len(original)
        self.assertEqual(report.to_dict()["receipts"][0]["outcome"], "observed")
        self.assertNotIn("observed_at", report.to_dict()["receipts"][0])

    def test_complete_network_stream_can_report_unavailable_probes(self) -> None:
        report = decode(
            network("dns_reply", outcome="unavailable", error="timeout")
            + network("http_reply", outcome="unavailable", error="socket-error")
            + network("fixture_completed", exit_code=1)
        )
        self.assertIs(report.status, ReceiptStatus.COMPLETE)
        self.assertEqual(report.reported_exit_code, 1)
        self.assertIs(report.receipts[0].outcome, ProbeOutcome.UNAVAILABLE)
        self.assertEqual(report.receipts[0].error, "timeout")
        self.assertNotIn("rcode", report.receipts[0].to_dict())
        self.assertNotIn("status_code", report.receipts[1].to_dict())

    def test_blackout_success_and_expected_failure_tracks(self) -> None:
        file_changes = blackout("file_created", name="activity.txt") + blackout("file_modified", name="activity.txt")
        child_ok = blackout("child_completed") + blackout("child_exited", exit_code=0)
        deleted = blackout("file_deleted", name="activity.txt")
        for payload, events, expected_exit in (
            (file_changes + child_ok + deleted, 6, 0),
            (file_changes + blackout("child_receipt_invalid") + blackout("child_exited", exit_code=0), 5, 1),
            (file_changes + blackout("child_completed") + blackout("child_exited", exit_code=-9), 5, 1),
            (blackout("fixture_error", error_type="PermissionError"), 2, 1),
            (file_changes + child_ok + deleted + blackout("fixture_error", error_type="OSError"), 7, 1),
        ):
            with self.subTest(events=events, code=expected_exit):
                report = decode(payload + blackout("parent_completed", exit_code=expected_exit), FixtureId.BLACKOUT)
                self.assertIs(report.status, ReceiptStatus.COMPLETE)
                self.assertEqual(report.reported_exit_code, expected_exit)
                self.assertEqual(len(report.receipts), events)

    def test_argument_error_is_a_complete_single_statement_for_either_fixture(self) -> None:
        for fixture in FixtureId:
            with self.subTest(fixture=fixture):
                report = decode(line(fixture, "invalid_arguments", exit_code=2), fixture)
                self.assertIs(report.status, ReceiptStatus.COMPLETE)
                self.assertEqual(report.reported_exit_code, 2)

    def test_missing_and_truncated_streams_preserve_distinct_statuses(self) -> None:
        self.assertIs(decode(b"").status, ReceiptStatus.MISSING)
        dns = network("dns_reply", outcome="observed", rcode=0)
        http = network("http_reply", outcome="observed", status_code=200)
        missing = decode(dns)
        self.assertIs(missing.status, ReceiptStatus.INCOMPLETE)
        self.assertIs(missing.issues[0].code, ReceiptIssueCode.MISSING_TERMINAL)
        self.assertIsNone(missing.issues[0].raw_ref)
        truncated = decode(dns + http[:-1])
        self.assertIs(truncated.status, ReceiptStatus.INCOMPLETE)
        self.assertEqual(len(truncated.receipts), 1)
        self.assertIs(truncated.issues[0].code, ReceiptIssueCode.TRUNCATED_LINE)
        self.assertEqual(truncated.issues[0].raw_ref.offset, len(dns))
        self.assertEqual(truncated.issues[0].raw_ref.length, len(http) - 1)
        self.assertIsNone(truncated.reported_exit_code)

    def test_malformed_json_and_duplicate_keys_retain_previous_receipts(self) -> None:
        dns = network("dns_reply", outcome="observed", rcode=0)
        valid = network("http_reply", outcome="observed", status_code=200)
        duplicate = valid.replace(b'"status_code":', b'"status_code": 503, "status_code":')
        for invalid in (b"\xff\n", b"[]\n", b"\n", duplicate):
            with self.subTest(invalid=invalid):
                report = decode(dns + invalid + valid)
                self.assertIs(report.status, ReceiptStatus.INVALID)
                self.assertIs(report.receipts[0].event, ReceiptEvent.DNS_REPLY)
                self.assertEqual(len(report.receipts), 1)
                self.assertIs(report.issues[0].code, ReceiptIssueCode.INVALID_JSON)
                reference = report.issues[0].raw_ref
                self.assertEqual((reference.offset, reference.length), (len(dns), len(invalid)))

    def test_schema_rejects_unknown_fields_and_tampered_identity_or_values(self) -> None:
        invalid_records = (
            network("dns_reply", outcome="observed", rcode=True),
            network("dns_reply", outcome="observed", rcode=16),
            network("dns_reply", outcome="observed", rcode=0, error="timeout"),
            network("dns_reply", outcome="unavailable", error="timeout", rcode=0),
            network("dns_reply", outcome="unavailable", error="unknown"),
            network("dns_reply", outcome="unavailable"),
            network("dns_reply", outcome="observed", rcode=0, source="collector"),
            network("dns_reply", outcome="observed", rcode=0, fixture_id="blackout-smoke"),
            network("dns_reply", outcome="observed", rcode=0, schema_version=True),
            network("dns_reply", outcome="observed", rcode=0, schema_version=2),
            network("dns_reply", outcome="observed", rcode=0, observed_at="2026-12-08T15:00:00Z"),
            network("other"),
        )
        for raw in invalid_records:
            with self.subTest(raw=raw):
                report = decode(raw)
                self.assertIs(report.status, ReceiptStatus.INVALID)
                self.assertEqual(report.receipts, ())
                self.assertIs(report.issues[0].code, ReceiptIssueCode.INVALID_SCHEMA)

    def test_invalid_order_or_contradictory_exit_never_claims_completion(self) -> None:
        dns = network("dns_reply", outcome="observed", rcode=0)
        http = network("http_reply", outcome="observed", status_code=200)
        wrong_network = decode(dns + http + network("fixture_completed", exit_code=1))
        self.assertIs(wrong_network.status, ReceiptStatus.INVALID)
        self.assertEqual(len(wrong_network.receipts), 2)
        self.assertIs(wrong_network.issues[0].code, ReceiptIssueCode.UNEXPECTED_RECEIPT)
        self.assertIsNone(wrong_network.reported_exit_code)
        self.assertIs(decode(http + dns).status, ReceiptStatus.INVALID)
        wrong_blackout = decode(
            blackout("file_created", name="activity.txt") + blackout("parent_completed", exit_code=0),
            FixtureId.BLACKOUT,
        )
        self.assertIs(wrong_blackout.status, ReceiptStatus.INVALID)
        self.assertEqual(len(wrong_blackout.receipts), 1)
        self.assertIs(wrong_blackout.issues[0].code, ReceiptIssueCode.UNEXPECTED_RECEIPT)

    def test_terminal_receipt_followed_by_more_bytes_is_invalid(self) -> None:
        terminal = network("invalid_arguments", exit_code=2)
        for suffix in (terminal, b"extra", b"\n"):
            with self.subTest(suffix=suffix):
                report = decode(terminal + suffix)
                self.assertIs(report.status, ReceiptStatus.INVALID)
                self.assertEqual(len(report.receipts), 1)
                self.assertEqual(report.receipts[0].exit_code, 2)
                self.assertIsNone(report.reported_exit_code)

    def test_limits_are_enforced_with_bounded_issue_ranges(self) -> None:
        dns = network("dns_reply", outcome="observed", rcode=0)
        overlong = decode(dns + (b" " * MAX_FIXTURE_STDOUT_BYTES))
        self.assertIs(overlong.status, ReceiptStatus.INVALID)
        self.assertIs(overlong.issues[0].code, ReceiptIssueCode.LINE_LIMIT)
        self.assertEqual(overlong.issues[0].raw_ref.length, MAX_RECEIPT_LINE_BYTES)
        records = [
            blackout("file_created", name="activity.txt"),
            blackout("file_modified", name="activity.txt"),
            blackout("child_completed"),
            blackout("child_exited", exit_code=0),
            blackout("file_deleted", name="activity.txt"),
            blackout("fixture_error", error_type="OSError"),
            blackout("parent_completed", exit_code=1),
        ]
        padded = b"".join(record[:-1].ljust(MAX_RECEIPT_LINE_BYTES - 1) + b"\n" for record in records)
        self.assertEqual(len(padded), MAX_FIXTURE_STDOUT_BYTES)
        self.assertIs(decode(padded, FixtureId.BLACKOUT).status, ReceiptStatus.COMPLETE)
        overflow = decode(padded + b"extra", FixtureId.BLACKOUT)
        self.assertIs(overflow.status, ReceiptStatus.INVALID)
        self.assertEqual(len(overflow.receipts), len(records))
        self.assertEqual(overflow.issues[0].raw_ref.offset, MAX_FIXTURE_STDOUT_BYTES)

    def test_caller_supplies_supported_fixture_and_safe_artifact_id(self) -> None:
        with self.assertRaises(ValueError):
            decode_fixture_receipts(b"", fixture_id="other-fixture", artifact_id=ARTIFACT)
        with self.assertRaises(ValueError):
            decode_fixture_receipts(b"", fixture_id=FixtureId.NETWORK, artifact_id="directory/console")
