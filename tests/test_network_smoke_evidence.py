# SPDX-License-Identifier: GPL-3.0-or-later

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.comparison import compare_bundles
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.controller import EvidenceStatus
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, EvidenceError
from chameleon.events import EventType, RawReference
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.network_smoke_evidence import (
    NETWORK_SMOKE_COLLECTORS, NETWORK_SMOKE_REQUIRED_COVERAGE, ingest_network_smoke_capture,
)
from chameleon.worlds import load_world
from fixtures import blackout_smoke_supervisor as supervisor
from test_fixture_receipts import network


_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_IDENTITY = LogIdentity(1, 2)
_EXEC = (
    b'72 1760001000.000000 execve("/usr/bin/python3.14", ["/usr/bin/python3.14", "-I", "-S", "-B", '
    b'"/fixture/network_smoke.py"], NULL) = 0\n'
)


def metadata(run_id: str, world: str) -> dict:
    plan = load_world(_EXAMPLES / f"{world}.v1.json")
    return {
        "experiment_id": run_id,
        "fixture": {"id": "network-smoke", "sha256": NETWORK_SMOKE_FIXTURE_SHA256},
        "world": plan.settings(), "world_sha256": plan.sha256,
        "lab": {
            "binding_sha256": "1" * 64, "vm_uuid": "12345678-1234-4234-8234-123456789abc",
            "snapshot_name": "approved", "baseline_sha256": "2" * 64,
        },
        "started_at": "2026-12-08T00:00:00Z",
        "collectors": [source.to_dict() for source in NETWORK_SMOKE_COLLECTORS],
        "required_coverage": [
            {"collector_id": source, "event_type": kind.value} for source, kind in NETWORK_SMOKE_REQUIRED_COVERAGE
        ],
        "replay_of": None,
    }


def transcript(
    fixture_exit: int, *, trace_exit: int | None = None, wait_exit: int | None = None, stderr: bytes = b"",
    end_time: bytes = b"1760001000.010000",
) -> tuple[bytes, bytes, bytes]:
    trace_exit = fixture_exit if trace_exit is None else trace_exit
    wait_exit = fixture_exit if wait_exit is None else wait_exit
    trace = _EXEC + b"72 " + end_time + f" +++ exited with {trace_exit} +++\n".encode("ascii")
    if fixture_exit == 1:
        stdout = network("dns_reply", outcome="unavailable", error="socket-error")
        stdout += network("http_reply", outcome="unavailable", error="socket-error")
    else:
        stdout = network("dns_reply", outcome="observed", rcode=3)
        stdout += network("http_reply", outcome="observed", status_code=503)
    stdout += network("fixture_completed", exit_code=fixture_exit)
    capture = supervisor._Capture(outcome="exited", returncode=wait_exit)
    capture.trace.append(trace)
    capture.stdout.append(stdout)
    capture.stderr.append(stderr)
    output = BytesIO()
    supervisor._emit(output, capture, prefix=supervisor._NETWORK_PREFIX)
    return output.getvalue(), trace, stdout


def result(data: bytes, *, overflow: bool = False) -> ConsoleCaptureResult:
    return ConsoleCaptureResult(data, CaptureEnd.OVERFLOW if overflow else CaptureEnd.EOF, len(data) + overflow, _IDENTITY)


class NetworkSmokeEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def observe(self, character, data, *, world="blackout", overflow=False, interrupted=False):
        run_id = character * 32
        writer = EvidenceWriter(self.root, metadata(run_id, world))
        observation = ingest_network_smoke_capture(writer, result(data, overflow=overflow), interrupted=interrupted)
        return writer, observation

    def seal(self, writer, observation, *, outcome="completed"):
        writer.seal(
            ended_at="2026-12-08T00:00:02Z", outcome=outcome, exit_code=observation.exit_code, cleanup="verified",
            coverage=[item.to_dict() for item in observation.coverage], limitations=list(observation.limitations),
        )
        bundle = EvidenceBundle.open(self.root, writer.run_metadata.experiment_id)
        expected = observation.trace.events if observation.trace else ()
        if observation.exit_event is not None:
            expected += (observation.exit_event,)
        self.assertEqual(bundle.verify(), expected)
        self.assertEqual(bundle.manifest.evidence_status, observation.evidence)
        return bundle

    def test_cross_world_bundles_verify_identical_fixture_and_different_observed_exits(self):
        bundles = []
        for code, character, world in ((1, "a", "blackout"), (0, "b", "broken-internet")):
            raw, trace, stdout = transcript(code)
            writer, observed = self.observe(character, raw, world=world)
            self.assertEqual(observed.exit_code, code)
            self.assertIs(observed.evidence, EvidenceStatus.COMPLETE)
            self.assertEqual({item.event_type for item in observed.coverage}, {EventType.PROCESS_START, EventType.PROCESS_EXIT})
            bundle = self.seal(writer, observed)
            bundles.append(bundle)
            first_frame = observed.console.frames[0].raw_ref
            self.assertEqual(bundle.inspect(first_frame), raw.splitlines(keepends=True)[1])
            self.assertEqual(bundle.inspect(observed.fixture.receipts[0].raw_ref), stdout.splitlines(keepends=True)[0])
            self.assertEqual(bundle.inspect(observed.trace.events[-1].raw_ref), trace.splitlines(keepends=True)[-1])
            self.assertEqual(observed.exit_event.raw_ref, observed.trace.events[-1].raw_ref)
            self.assertEqual(bundle.manifest.run.to_dict()["fixture"]["sha256"], NETWORK_SMOKE_FIXTURE_SHA256)
        comparison = compare_bundles(bundles[:1], bundles[1:]).to_dict()
        self.assertEqual(
            {(finding["event_type"], finding["normalized"]["exit_code"]) for finding in comparison["findings"]},
            {("fixture-exit", 0), ("fixture-exit", 1)},
        )
        self.assertTrue(all(finding["classification"] == "indeterminate" for finding in comparison["findings"]))
        for finding in comparison["findings"]:
            code = finding["normalized"]["exit_code"]
            source = finding["baseline" if code == 1 else "candidate"]["runs"][0]
            reference = RawReference.from_mapping(source["references"][0]["raw_ref"])
            self.assertTrue(bundles[1 - code].inspect(reference).endswith(f"+++ exited with {code} +++\n".encode("ascii")))

    def test_conflicting_or_noisy_exit_is_unconfirmed_and_process_bytes_remain(self):
        cases = (
            transcript(1, trace_exit=0), transcript(1, wait_exit=0), transcript(1, stderr=b"tracer warning"),
        )
        for character, (raw, trace, _) in zip("abc", cases, strict=True):
            with self.subTest(character=character):
                writer, observed = self.observe(character, raw)
                self.assertIsNone(observed.exit_code)
                self.assertIsNone(observed.exit_event)
                self.assertIs(observed.evidence, EvidenceStatus.PARTIAL)
                self.assertTrue(all(row.status is CoverageStatus.PARTIAL for row in observed.coverage))
                bundle = self.seal(writer, observed, outcome="failed")
                self.assertEqual(bundle.inspect(observed.trace.events[-1].raw_ref), trace.splitlines(keepends=True)[-1])

    def test_overflow_or_interruption_never_promotes_process_coverage(self):
        raw, _, _ = transcript(0)
        for character, overflow, interrupted in (("a", True, False), ("b", False, True)):
            with self.subTest(overflow=overflow, interrupted=interrupted):
                writer, observed = self.observe(character, raw, overflow=overflow, interrupted=interrupted)
                self.assertIs(observed.evidence, EvidenceStatus.PARTIAL)
                self.assertEqual(observed.exit_code, None if overflow else 0)
                self.assertTrue(all(row.status is CoverageStatus.PARTIAL for row in observed.coverage))
                self.seal(writer, observed, outcome="interrupted")

    def test_failed_supervisor_retains_network_process_bytes_without_confirming_exit(self):
        _, trace, stdout = transcript(0)
        received = supervisor._Capture()
        received.trace.append(trace)
        received.stdout.append(stdout)
        failed = supervisor._Capture.unavailable(supervisor._Failure("trace-read", "os-error", 5), retained=received)
        output = BytesIO()
        supervisor._emit(output, failed, prefix=supervisor._NETWORK_PREFIX)
        writer, observed = self.observe("a", output.getvalue())
        self.assertIsNone(observed.exit_code)
        self.assertIsNone(observed.exit_event)
        self.assertIs(observed.evidence, EvidenceStatus.PARTIAL)
        self.assertTrue(all(row.status is CoverageStatus.PARTIAL for row in observed.coverage))
        bundle = self.seal(writer, observed, outcome="failed")
        self.assertEqual(b"".join(bundle.inspect(event.raw_ref) for event in bundle.verify()), trace)

    def test_reversed_guest_clock_keeps_positives_without_coverage(self):
        raw, _, _ = transcript(0, end_time=b"1760000999.900000")
        writer, observed = self.observe("a", raw)
        self.assertIs(observed.evidence, EvidenceStatus.PARTIAL)
        self.assertFalse(observed.coverage)
        self.seal(writer, observed, outcome="failed")

    def test_mixed_profiles_retain_console_bytes_without_attributed_events(self):
        raw, _, _ = transcript(0)
        raw += b"CHAMELEON_BLACKOUT_SMOKE_V1 BEGIN\n"
        writer, observed = self.observe("a", raw)
        self.assertIsNone(observed.exit_code)
        self.assertIs(observed.evidence, EvidenceStatus.UNAVAILABLE)
        bundle = self.seal(writer, observed, outcome="failed")
        self.assertEqual([artifact.artifact_id for artifact in bundle.manifest.artifacts], ["network-smoke-console"])

    def test_refuses_other_fixture_digest_or_inconsistent_console_extent(self):
        raw, _, _ = transcript(0)
        declined = metadata("a" * 32, "blackout")
        declined["fixture"]["sha256"] = "0" * 64
        writer = EvidenceWriter(self.root, declined)
        with self.assertRaisesRegex(EvidenceError, "reviewed network smoke capture profile"):
            ingest_network_smoke_capture(writer, result(raw))
        writer = EvidenceWriter(self.root, metadata("b" * 32, "blackout"))
        with self.assertRaisesRegex(EvidenceError, "consistent extent"):
            ingest_network_smoke_capture(writer, ConsoleCaptureResult(raw, CaptureEnd.EOF, len(raw) + 1, _IDENTITY))
