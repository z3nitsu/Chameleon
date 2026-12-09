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
    decode_network_smoke_capture,
    decode_smoke_capture,
)
from chameleon.worlds import load_world


ARTIFACT = "smoke-console"
PREFIX = b"CHAMELEON_BLACKOUT_SMOKE_V1 "
NETWORK_PREFIX = b"CHAMELEON_NETWORK_SMOKE_V1 "
BEGIN = PREFIX + b"BEGIN\n"
END = PREFIX + b"END\n"
OMITTED_TRACE = PREFIX + b"TRACE OMITTED limit\n"
OMITTED_WAIT = PREFIX + b"WAIT OMITTED unavailable\n"


def frame(tag: bytes, data: bytes, newline: bytes = b"\n", *, prefix: bytes = PREFIX) -> bytes:
    return prefix + tag + b" " + sha256(data).hexdigest().encode() + b" " + b64encode(data) + newline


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


class NetworkSmokeCaptureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.begin = NETWORK_PREFIX + b"BEGIN\n"
        self.end = NETWORK_PREFIX + b"END\n"
        self.stdout = frame(b"STDOUT", b"fixture output\n", b"\r\n", prefix=NETWORK_PREFIX)
        self.trace = frame(b"TRACE", b"strace observation\x00\xff\n", prefix=NETWORK_PREFIX)
        self.wait = NETWORK_PREFIX + b"WAIT OMITTED unavailable\n"
        self.complete = self.begin + self.stdout + self.trace + self.wait + self.end

    def test_network_frames_keep_original_byte_locators_and_omit_unavailable_streams(self) -> None:
        chatter = b"boot\xff\r\nquoting " + PREFIX + b"BEGIN\n"
        raw = chatter + self.complete + b"powered off\n"
        report = decode_network_smoke_capture(raw, artifact_id=ARTIFACT)
        self.assertIsNone(report.problem)
        self.assertEqual(tuple(entry.stream for entry in report.frames), tuple(Stream))
        self.assertEqual([(entry.data, entry.omission) for entry in report.frames], [
            (b"fixture output\n", None), (b"strace observation\x00\xff\n", None), (None, "unavailable"),
        ])
        offset = len(chatter + self.begin)
        for entry, record in zip(report.frames, (self.stdout, self.trace, self.wait), strict=True):
            ref = entry.raw_ref
            self.assertEqual((ref.artifact_id, ref.offset, ref.length), (ARTIFACT, offset, len(record)))
            self.assertEqual(raw[ref.offset:ref.offset + ref.length], record)
            offset += len(record)

    def test_network_decoder_refuses_blackout_only_or_mixed_transcripts(self) -> None:
        blackout = BEGIN + frame(b"STDOUT", b"blackout output") + OMITTED_TRACE + OMITTED_WAIT + END
        cases = (
            blackout,
            blackout + self.complete,
            self.complete + blackout,
            self.complete + PREFIX + b"BEGIN",  # Missing LF still identifies the foreign profile.
            self.begin + self.stdout + OMITTED_TRACE + self.trace + self.wait + self.end,
            self.begin + self.stdout + self.trace.replace(b" TRACE ", b" WAIT ", 1) + blackout,
        )
        for raw in cases:
            with self.subTest(raw=raw):
                report = decode_network_smoke_capture(raw, artifact_id=ARTIFACT)
                self.assertEqual(report, SmokeCapture((), SmokeCaptureProblem.UNEXPECTED_FRAME))
        self.assertEqual(decode(blackout + self.complete), decode(blackout))
        self.assertEqual(decode(self.complete), SmokeCapture((), SmokeCaptureProblem.MISSING_END))

    def test_network_truncation_and_invalid_payload_retain_only_complete_valid_frames(self) -> None:
        heard = self.begin + self.stdout
        corrupt = frame(b"TRACE", b"a", prefix=NETWORK_PREFIX).replace(b"YQ==", b"YR==")
        cases = (
            (heard + self.trace[:-1], SmokeCaptureProblem.MISSING_END, 1),
            (heard + corrupt + self.wait + self.end, SmokeCaptureProblem.INVALID_PAYLOAD, 1),
            (self.complete[:-1], SmokeCaptureProblem.MISSING_END, 3),
            (self.complete + NETWORK_PREFIX + b"BEGIN", SmokeCaptureProblem.UNEXPECTED_FRAME, 3),
        )
        for raw, problem, retained in cases:
            with self.subTest(problem=problem, retained=retained):
                report = decode_network_smoke_capture(raw, artifact_id=ARTIFACT)
                self.assertIs(report.problem, problem)
                self.assertEqual(len(report.frames), retained)
                self.assertEqual(report.frames[0].data, b"fixture output\n")

    def test_network_decoder_checks_transcript_and_payload_limits(self) -> None:
        trace_at_limit = frame(b"TRACE", b"a" * MAX_TRACE_BYTES, prefix=NETWORK_PREFIX)
        raw = self.begin + self.stdout + trace_at_limit + self.wait + self.end
        at_limit = raw.ljust(MAX_SMOKE_CONSOLE_BYTES, b"x")
        self.assertIsNone(decode_network_smoke_capture(at_limit, artifact_id=ARTIFACT).problem)
        self.assertEqual(decode_network_smoke_capture(at_limit + b"x", artifact_id=ARTIFACT),
                         SmokeCapture((), SmokeCaptureProblem.SIZE_LIMIT))
        too_large = frame(b"TRACE", b"a" * (MAX_TRACE_BYTES + 1), prefix=NETWORK_PREFIX)
        report = decode_network_smoke_capture(self.begin + self.stdout + too_large + self.wait + self.end,
                                             artifact_id=ARTIFACT)
        self.assertIs(report.problem, SmokeCaptureProblem.INVALID_PAYLOAD)
        self.assertEqual([entry.stream for entry in report.frames], [Stream.STDOUT])
