# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise synthetic supervisor frames and retained paired measurement observations."""

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.controller import EvidenceStatus
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus
from chameleon.events import EventType
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
from chameleon.network_smoke_evidence import (
    _assess_network_smoke_capture, _assess_network_smoke_console, network_smoke_collection_profile, verify_network_smoke_trace,
)
from chameleon.network_smoke_trace import (
    DNS_QDISC_COLLECTOR_VERSION, normalize_network_smoke_trace, normalize_paired_dns_measurement_trace,
    normalize_paired_dns_qdisc_measurement_trace,
)
from chameleon.observation_verification import read_verified_timeline
from chameleon.paired_dns_measurement_protocol import PROFILE, encode_line
from chameleon.smoke_trace import TraceStatus
from fixtures import blackout_smoke_supervisor as supervisor
from test_network_smoke_evidence import metadata, result, transcript as legacy_transcript
from test_network_smoke_trace import ARTIFACT, PID, RUN_ID, launch, row
from test_paired_dns_measurement_receipts import _encode, _records


_SCRIPT = "/fixture/paired_dns_measurement.py"
_QDISC_SCRIPT = "/fixture/paired_dns_qdisc_measurement.py"


def _trace(code, *, script=_SCRIPT):
    return launch(script=script) + row(PID, f"+++ exited with {code} +++", "1796742000.865123")


def _console(stdout, trace, wait_code=0, *, stderr=b""):
    capture = supervisor._Capture(outcome="exited", returncode=wait_code)
    capture.stdout.append(stdout)
    capture.trace.append(trace)
    capture.stderr.append(stderr)
    output = BytesIO()
    supervisor._emit(output, capture, prefix=supervisor._NETWORK_PREFIX)
    return output.getvalue()


def _assessment(raw, *, overflow=False, interrupted=False, fixture_sha256=NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256):
    return _assess_network_smoke_capture(
        RUN_ID, result(raw, overflow=overflow), interrupted=interrupted, fixture_sha256=fixture_sha256,
    )


class NetworkSmokeMeasurementEvidenceTests(unittest.TestCase):
    def test_trace_process_identity_does_not_accept_legacy_or_variant_paths(self):
        raw = _trace(1)
        report = normalize_paired_dns_measurement_trace(raw, experiment_id=RUN_ID, artifact_id=ARTIFACT, source_sequence_start=7)
        self.assertIs(report.status, TraceStatus.OBSERVED)
        self.assertEqual(report.root_exit_code, 1)
        expected = list(zip((EventType.PROCESS_START, EventType.PROCESS_EXIT), raw.splitlines(keepends=True), strict=True))
        for sequence, (event, (kind, line)) in enumerate(zip(report.events, expected, strict=True), 7):
            locator = event.raw_ref
            self.assertIs(event.event_type, kind)
            self.assertEqual((event.collector.id, event.collector.version, event.source_sequence), ("network-smoke-strace", "3", sequence))
            self.assertEqual(raw[locator.offset:locator.offset + locator.length], line)
        for script in ("/fixture/network_smoke.py", "/fixture/network_smoke_files.py", "/tmp/paired_dns_measurement.py"):
            foreign = raw.replace(_SCRIPT.encode(), script.encode())
            self.assertFalse(normalize_paired_dns_measurement_trace(foreign, experiment_id=RUN_ID, artifact_id=ARTIFACT).events)
        for filesystem in (False, True):
            self.assertFalse(normalize_network_smoke_trace(raw, experiment_id=RUN_ID, artifact_id=ARTIFACT, filesystem=filesystem).events)

    def test_qdisc_wrapper_has_its_own_process_profile_and_the_same_stdout(self):
        profile = network_smoke_collection_profile(NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256)
        self.assertTrue(profile.measurement)
        self.assertEqual(profile.trace.version, DNS_QDISC_COLLECTOR_VERSION)
        stdout, trace = _encode(_records()), _trace(0, script=_QDISC_SCRIPT)
        assessment = _assessment(_console(stdout, trace), fixture_sha256=NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256)
        observed = assessment.observation
        self.assertEqual((observed.exit_code, observed.evidence), (0, EvidenceStatus.COMPLETE))
        self.assertEqual(observed.measurement, _assessment(_console(stdout, _trace(0))).observation.measurement)
        self.assertEqual(tuple(event.collector.version for event in observed.trace.events), ("4", "4"))
        self.assertIn(("fixture-stdout", "fixture-stdout", stdout), assessment.artifacts)
        self.assertFalse(normalize_paired_dns_measurement_trace(trace, experiment_id=RUN_ID, artifact_id=ARTIFACT).events)
        self.assertFalse(normalize_paired_dns_qdisc_measurement_trace(_trace(0), experiment_id=RUN_ID, artifact_id=ARTIFACT).events)

        failed_terminal = _console(stdout, _trace(1, script=_QDISC_SCRIPT), wait_code=1)
        failed = _assessment(failed_terminal, fixture_sha256=NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256).observation
        self.assertEqual((failed.exit_code, failed.exit_event, failed.evidence), (None, None, EvidenceStatus.PARTIAL))

    def test_original_measurement_digest_still_decodes_the_reviewed_console(self):
        original = "d24db2fce2d2de9c6702eac7a9524b9379402672b4b2393e2d59a619711b89d8"
        self.assertNotEqual(original, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256)
        raw = _console(_encode(_records()), _trace(0))
        self.assertEqual(_assessment(raw, fixture_sha256=original), _assessment(raw))

    def test_sealed_measurement_retains_exact_artifacts_and_agreed_exit(self):
        stdout, trace = _encode(_records()), _trace(0)
        raw = _console(stdout, trace)
        assessment = _assessment(raw)
        self.assertEqual(assessment, _assess_network_smoke_console(
            RUN_ID, raw, console_eof=True, interrupted=False, fixture_sha256=NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256,
        ))
        observed = assessment.observation
        profile = network_smoke_collection_profile(NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256)
        self.assertTrue(profile.measurement)
        self.assertFalse(profile.filesystem)
        self.assertEqual((observed.exit_code, observed.evidence, observed.fixture), (0, EvidenceStatus.COMPLETE, None))
        self.assertEqual(observed.measurement.reported_exit_code, 0)
        self.assertEqual([event.event_type for event in assessment.events], [
            EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT,
        ])
        self.assertTrue(all(scope.status is CoverageStatus.COMPLETE for scope in observed.coverage))

        with TemporaryDirectory() as location:
            root = Path(location)
            data = metadata(RUN_ID, "ghost-internet")
            data["fixture"]["sha256"] = NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
            data["collectors"] = [source.to_dict() for source in profile.collectors]
            writer = EvidenceWriter(root, data)
            assessment.retain(writer, lambda: None)
            writer.seal(
                ended_at="2026-12-08T00:00:02Z", outcome="completed", exit_code=0, cleanup="verified",
                coverage=[scope.to_dict() for scope in observed.coverage], limitations=list(observed.limitations),
            )
            bundle = EvidenceBundle.open(root, RUN_ID)
            self.assertEqual(bundle.verify(), assessment.events)
            self.assertEqual(read_verified_timeline(bundle).events, assessment.events)
            self.assertEqual(verify_network_smoke_trace(bundle, list(observed.trace.events), profile=profile), observed.trace)
            for name, expected in (("network-smoke-console", raw), ("fixture-stdout", stdout), ("network-smoke-trace", trace)):
                with bundle.open_artifact(name) as source:
                    self.assertEqual(source.read(), expected)
            self.assertEqual(bundle.inspect(observed.measurement.attempts[0].raw_ref), stdout.splitlines(keepends=True)[1])
            self.assertEqual(bundle.inspect(observed.exit_event.raw_ref), trace.splitlines(keepends=True)[-1])

    def test_explicit_failed_workload_retains_complete_process_evidence(self):
        stdout = encode_line({"profile": PROFILE, "origin_ns": 100}) + encode_line({
            "end_ns": 275, "exit_code": 1, "attempts": 0, "error": "setup",
        })
        observed = _assessment(_console(stdout, _trace(1), 1)).observation
        self.assertEqual((observed.exit_code, observed.evidence), (1, EvidenceStatus.COMPLETE))
        self.assertEqual(observed.measurement.terminal.error, "setup")
        self.assertEqual(observed.measurement.attempts, ())

    def test_untrusted_stdout_retains_raw_bytes_and_trace_positives_without_exit_agreement(self):
        trace = _trace(0)
        _, _, legacy_stdout = legacy_transcript(0)
        for stdout in (_encode(_records())[:-1], legacy_stdout):
            with self.subTest(stdout=stdout[:120]):
                assessment = _assessment(_console(stdout, trace))
                observed = assessment.observation
                self.assertIs(observed.evidence, EvidenceStatus.PARTIAL)
                self.assertEqual((observed.measurement, observed.fixture, observed.exit_code, observed.exit_event), (None,) * 4)
                self.assertEqual([event.event_type for event in assessment.events], [EventType.PROCESS_START, EventType.PROCESS_EXIT])
                self.assertIn(("fixture-stdout", "fixture-stdout", stdout), assessment.artifacts)
                self.assertIn(("network-smoke-trace", "network-smoke-strace", trace), assessment.artifacts)
                self.assertTrue(all(scope.status is CoverageStatus.PARTIAL for scope in observed.coverage))

    def test_noisy_conflicting_incomplete_and_interrupted_observations_stay_partial(self):
        stdout, trace = _encode(_records()), _trace(0)
        raw = _console(stdout, trace)
        cases = (
            (_console(stdout, _trace(1)), False, False, None), (_console(stdout, trace, 1), False, False, None),
            (_console(stdout, trace, stderr=b"warning"), False, False, None),
            (raw[:raw.rfind(b"CHAMELEON_NETWORK_SMOKE_V1 END")], False, False, None),
            (raw, True, False, None), (raw, False, True, 0),
        )
        for console, overflow, interrupted, exit_code in cases:
            with self.subTest(overflow=overflow, interrupted=interrupted, console_tail=console[-60:]):
                observed = _assessment(console, overflow=overflow, interrupted=interrupted).observation
                self.assertEqual((observed.evidence, observed.exit_code), (EvidenceStatus.PARTIAL, exit_code))
                self.assertTrue(all(scope.status is CoverageStatus.PARTIAL for scope in observed.coverage))
                self.assertIsNotNone(observed.measurement)
