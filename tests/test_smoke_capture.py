# SPDX-License-Identifier: GPL-3.0-or-later

import tempfile
import unittest
from base64 import b64encode
from hashlib import sha256
from pathlib import Path

from chameleon.collection import SMOKE_CONSOLE_COLLECTOR, ingest_blackout_smoke_console
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import EvidenceError
from chameleon.fixture_receipts import MAX_FIXTURE_STDOUT_BYTES
from chameleon.smoke_capture import (
    MAX_SMOKE_CONSOLE_BYTES,
    MAX_TRACE_BYTES,
    SmokeCapture,
    SmokeCaptureProblem,
    Stream,
    decode_smoke_capture,
)
from chameleon.worlds import load_world


ARTIFACT = "smoke-console"
PREFIX = b"CHAMELEON_BLACKOUT_SMOKE_V1 "
BEGIN = PREFIX + b"BEGIN\n"
END = PREFIX + b"END\n"
OMITTED_TRACE = PREFIX + b"TRACE OMITTED limit\n"
OMITTED_WAIT = PREFIX + b"WAIT OMITTED unavailable\n"


def frame(tag: bytes, data: bytes, newline: bytes = b"\n") -> bytes:
    return PREFIX + tag + b" " + sha256(data).hexdigest().encode() + b" " + b64encode(data) + newline


def decode(data: bytes) -> SmokeCapture:
    return decode_smoke_capture(data, artifact_id=ARTIFACT)


class SmokeCaptureTests(unittest.TestCase):
    def test_streams_round_trip_and_refer_to_original_console_lines(self) -> None:
        content = (b"fixture output\n", b"strace observation\x00\xff\n", b'{"status":"exited"}\n')
        records = tuple(
            frame(tag, value, b"\r\n")
            for tag, value in zip((b"STDOUT", b"TRACE", b"WAIT"), content, strict=True)
        )
        raw = b"boot messages\r\n" + BEGIN + b"".join(records) + END + b"system powered off\r\n"
        report = decode(raw)
        self.assertIsNone(report.problem)
        self.assertEqual(tuple(entry.stream for entry in report.frames), tuple(Stream))
        for entry, record, data in zip(report.frames, records, content, strict=True):
            self.assertEqual(entry.data, data)
            self.assertIsNone(entry.omission)
            self.assertEqual(entry.raw_ref.artifact_id, ARTIFACT)
            self.assertEqual(raw[entry.raw_ref.offset:entry.raw_ref.offset + entry.raw_ref.length], record)

    def test_empty_stream_differs_from_each_explicit_omission(self) -> None:
        report = decode(BEGIN + frame(b"STDOUT", b"") + OMITTED_TRACE + OMITTED_WAIT + END)
        self.assertIsNone(report.problem)
        self.assertEqual([(entry.data, entry.omission) for entry in report.frames], [
            (b"", None), (None, "limit"), (None, "unavailable"),
        ])

    def test_incomplete_and_repeated_markers_preserve_earlier_valid_frames(self) -> None:
        heard = BEGIN + frame(b"STDOUT", b"heard")
        complete = heard + OMITTED_TRACE + OMITTED_WAIT + END
        cases = (
            (b"boot only", SmokeCaptureProblem.MISSING_END, 0),
            (heard + PREFIX + b"TRACE OMITTED", SmokeCaptureProblem.MISSING_END, 1),
            (heard + OMITTED_WAIT, SmokeCaptureProblem.UNEXPECTED_FRAME, 1),
            (heard + frame(b"STDOUT", b"twice"), SmokeCaptureProblem.UNEXPECTED_FRAME, 1),
            (complete + END, SmokeCaptureProblem.UNEXPECTED_FRAME, 3),
            (complete + PREFIX + b"BEGIN", SmokeCaptureProblem.UNEXPECTED_FRAME, 3),
            (heard + OMITTED_TRACE + OMITTED_WAIT + END.rstrip(), SmokeCaptureProblem.MISSING_END, 3),
        )
        for value, problem, retained in cases:
            with self.subTest(value=value):
                report = decode(value)
                self.assertIs(report.problem, problem)
                self.assertEqual(len(report.frames), retained)

    def test_payload_digest_canonical_encoding_and_omission_are_checked(self) -> None:
        record = frame(b"STDOUT", b"a")
        for invalid in (
            record.replace(b"YQ==", b"Y!=="),
            record.replace(b"YQ==", b"YR=="),
            record.replace(b"YQ==", b"Yg=="),
            record.replace(b"YQ==", b"YQ== "),
            PREFIX + b"STDOUT OMITTED later\n",
        ):
            with self.subTest(invalid=invalid):
                report = decode(BEGIN + invalid + OMITTED_TRACE + OMITTED_WAIT + END)
                self.assertIs(report.problem, SmokeCaptureProblem.INVALID_PAYLOAD)
                self.assertEqual(report.frames, ())

    def test_global_and_distinct_stream_limits_include_exact_boundary(self) -> None:
        stdout = frame(b"STDOUT", b"s" * MAX_FIXTURE_STDOUT_BYTES)
        trace = frame(b"TRACE", b"t" * MAX_TRACE_BYTES)
        raw = BEGIN + stdout + trace + OMITTED_WAIT + END
        self.assertIsNone(decode(raw).problem)
        self.assertIs(decode(raw + b"x" * (MAX_SMOKE_CONSOLE_BYTES + 1 - len(raw))).problem,
                      SmokeCaptureProblem.SIZE_LIMIT)
        oversized_trace = frame(b"TRACE", b"t" * (MAX_TRACE_BYTES + 1))
        report = decode(BEGIN + stdout + oversized_trace + OMITTED_WAIT + END)
        self.assertIs(report.problem, SmokeCaptureProblem.INVALID_PAYLOAD)
        self.assertEqual(len(report.frames), 1)

    def test_ingestion_keeps_raw_bytes_and_reports_truncation_without_run_outcome(self) -> None:
        stdout = frame(b"STDOUT", b"declared output")
        raw = BEGIN + stdout + OMITTED_TRACE + OMITTED_WAIT + END
        capture = ConsoleCaptureResult(raw, CaptureEnd.OVERFLOW, len(raw) + 16, LogIdentity(1, 1))
        world = load_world(Path(__file__).resolve().parents[1] / "examples" / "blackout.v1.json")
        run_id = "a" * 32
        metadata = {
            "experiment_id": run_id,
            "fixture": {"id": "blackout-smoke", "sha256": "1" * 64},
            "world": world.settings(),
            "world_sha256": world.sha256,
            "lab": {
                "binding_sha256": "2" * 64,
                "vm_uuid": "12345678-1234-4234-8234-123456789abc",
                "snapshot_name": "approved-snapshot",
                "baseline_sha256": "3" * 64,
            },
            "started_at": "2026-12-08T00:00:00Z",
            "collectors": [SMOKE_CONSOLE_COLLECTOR.to_dict()],
            "required_coverage": [],
            "replay_of": None,
        }
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            writer = EvidenceWriter(root, metadata)
            report = ingest_blackout_smoke_console(writer, capture, artifact_id=ARTIFACT)
            writer.seal(
                ended_at="2026-12-08T00:00:03Z", outcome="interrupted", exit_code=None, cleanup="verified",
                coverage=[], limitations=["Synthetic console with simulated capture truncation."],
            )
            bundle = EvidenceBundle.open(root, run_id)
            self.assertIs(report.problem, SmokeCaptureProblem.SIZE_LIMIT)
            self.assertEqual(bundle.verify(), ())
            self.assertEqual(bundle.inspect(report.frames[0].raw_ref), stdout)
            artifact, = bundle.manifest.artifacts
            self.assertEqual((artifact.artifact_id, artifact.sha256), (ARTIFACT, sha256(raw).hexdigest()))
            self.assertIsNone(bundle.manifest.exit_code)
            self.assertEqual(bundle.manifest.event_count, 0)

            foreign = dict(metadata, experiment_id="b" * 32, fixture={"id": "network-smoke", "sha256": "1" * 64})
            wrong_writer = EvidenceWriter(root, foreign)
            with self.assertRaisesRegex(EvidenceError, "reviewed Blackout smoke fixture"):
                ingest_blackout_smoke_console(wrong_writer, capture, artifact_id=ARTIFACT)
            self.assertFalse((root / foreign["experiment_id"] / f"artifact-{ARTIFACT}.raw").exists())
