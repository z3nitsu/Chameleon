# SPDX-License-Identifier: GPL-3.0-or-later
"""Check supervisor failure handling across readers of sealed network fixture evidence."""

from base64 import b64decode
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.controller import EvidenceStatus
from chameleon.evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from chameleon.events import EventType
from chameleon.fixture_network_corroboration import FixtureNetworkCorroborationError, corroborate_fixture_network
from chameleon.fixture_profile_report import report_fixture_profiles
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256, NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.network_smoke_evidence import ingest_network_smoke_capture, network_smoke_collection_profile
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from fixtures import blackout_smoke_supervisor as supervisor
from test_network_smoke_evidence import metadata, result, transcript
from test_network_smoke_files_evidence import _transcript as files_transcript


_PROFILES = (
    (NETWORK_SMOKE_FIXTURE_SHA256, transcript),
    (NETWORK_SMOKE_FILES_FIXTURE_SHA256, files_transcript),
)


def _unavailable_wait(trace, stdout):
    received = supervisor._Capture()
    received.trace.append(trace)
    received.stdout.append(stdout)
    failure = supervisor._Failure("trace-read", "os-error", 5)
    output = BytesIO()
    supervisor._emit(output, supervisor._Capture.unavailable(failure, retained=received), prefix=supervisor._NETWORK_PREFIX)
    return output.getvalue()


class NetworkSmokeReadbackTests(unittest.TestCase):
    def _seal(self, root, run_id, digest, console, *, claim_from=None):
        profile = network_smoke_collection_profile(digest)
        data = metadata(run_id, "blackout")
        data["fixture"]["sha256"] = digest
        data["collectors"] = [source.to_dict() for source in profile.collectors]
        data["required_coverage"] = [
            {"collector_id": source, "event_type": kind.value} for source, kind in profile.required_coverage
        ]
        writer = EvidenceWriter(root, data)
        capture = ingest_network_smoke_capture(writer, result(console))
        if claim_from is not None:
            # Keep the original failed WAIT in both the console and extracted stream.
            # Reuse only the success claims and terminal event from the positive control.
            self.assertIsNone(capture.exit_event)
            self.assertIsNotNone(capture.wait.failure)
            writer.add_event(claim_from.exit_event.to_dict() | {"experiment_id": run_id})
            capture = claim_from
        writer.seal(
            ended_at="2026-12-08T00:00:02Z", cleanup="verified",
            outcome="completed" if capture.exit_code is not None else "failed", exit_code=capture.exit_code,
            coverage=[item.to_dict() for item in capture.coverage], limitations=list(capture.limitations),
        )
        return EvidenceBundle.open(root, run_id), capture

    def test_completed_claim_is_refused_when_supervisor_reported_a_read_error(self):
        for digest, source in _PROFILES:
            with self.subTest(profile=digest), TemporaryDirectory() as directory:
                root = Path(directory)
                raw, trace, stdout = source(1)[:3]
                original, capture = self._seal(root, "a" * 32, digest, raw)
                run_id = "b" * 32
                altered, _ = self._seal(root, run_id, digest, _unavailable_wait(trace, stdout), claim_from=capture)
                self.assertIs(altered.manifest.evidence_status, EvidenceStatus.COMPLETE)
                self.assertIs(altered.verify()[-1].event_type, EventType.FIXTURE_EXIT)
                pin = altered.manifest.sha256
                with self.subTest(reader="events"):
                    with self.assertRaises(ResearchAPIError) as refused:
                        ResearchAPI(root).events(run_id, event_type=EventType.FIXTURE_EXIT, manifest_sha256=pin)
                    self.assertIs(refused.exception.problem, ResearchProblem.UNAVAILABLE)
                with self.subTest(reader="fixture profiles"), self.assertRaises(EvidenceError):
                    report_fixture_profiles([original], [altered])
                with self.subTest(reader="corroboration"), self.assertRaises(FixtureNetworkCorroborationError):
                    corroborate_fixture_network(altered, manifest_sha256=pin)
                with self.subTest(reader="strict comparison"), self.assertRaises(ComparisonError):
                    compare_bundles([original], [altered])
                with self.subTest(reader="replay"), self.assertRaises(ReplayError):
                    prepare_bundle_replay(altered, manifest_sha256=pin)

    def test_completed_managed_bundle_cannot_drop_the_console_and_keep_the_extracted_streams(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            original, _ = self._seal(root, "a" * 32, NETWORK_SMOKE_FIXTURE_SHA256, transcript(1)[0])
            run_id = "b" * 32
            writer = EvidenceWriter(root, metadata(run_id, "blackout"))
            for artifact in original.manifest.artifacts:
                if artifact.artifact_id != "network-smoke-console":
                    with original.open_artifact(artifact.artifact_id) as stream:
                        writer.add_artifact(artifact.artifact_id, artifact.collector_id, stream)
            for event in original.verify():
                writer.add_event(event.to_dict() | {"experiment_id": run_id})
            writer.seal(
                ended_at=original.manifest.ended_at, outcome="completed", exit_code=1, cleanup="verified",
                coverage=[item.to_dict() for item in original.manifest.coverage],
                limitations=list(original.manifest.limitations),
            )
            altered = EvidenceBundle.open(root, run_id)
            self.assertEqual(len(altered.verify()), 3)
            with self.assertRaises(ReplayError):
                prepare_bundle_replay(altered)
            with self.assertRaises(ResearchAPIError):
                ResearchAPI(root).inspect_fixture_receipt(run_id, "terminal", manifest_sha256=altered.manifest.sha256)

    def test_full_console_prefix_and_interrupted_capture_preserve_the_original_coverage(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for run_id, overflow in (("a" * 32, True), ("b" * 32, False)):
                writer = EvidenceWriter(root, metadata(run_id, "blackout"))
                observed = ingest_network_smoke_capture(
                    writer, result(transcript(1)[0], overflow=overflow), interrupted=not overflow,
                )
                writer.seal(
                    ended_at="2026-12-08T00:00:02Z", outcome="interrupted", exit_code=None, cleanup="verified",
                    coverage=[item.to_dict() for item in observed.coverage], limitations=list(observed.limitations),
                )
                bundle = EvidenceBundle.open(root, run_id)
                page = ResearchAPI(root).events(run_id, manifest_sha256=bundle.manifest.sha256)
                self.assertIs(page.evidence_status, EvidenceStatus.PARTIAL)
                self.assertEqual(page.events, bundle.verify())
                self.assertEqual(any(event.event_type is EventType.FIXTURE_EXIT for event in page.events), not overflow)

    def test_failed_wait_keeps_positive_process_evidence_and_unconfirmed_exit(self):
        for digest, source in _PROFILES:
            with self.subTest(profile=digest), TemporaryDirectory() as directory:
                root = Path(directory)
                raw, trace, stdout = source(1)[:3]
                original, _ = self._seal(root, "a" * 32, digest, raw)
                partial, _ = self._seal(root, "b" * 32, digest, _unavailable_wait(trace, stdout))
                api = ResearchAPI(root)
                for bundle, status in ((original, EvidenceStatus.COMPLETE), (partial, EvidenceStatus.PARTIAL)):
                    run_id, pin = bundle.manifest.run.experiment_id, bundle.manifest.sha256
                    page = api.events(run_id, manifest_sha256=pin)
                    self.assertIs(page.evidence_status, status)
                    self.assertEqual(page.events, bundle.verify())
                    process_exit, = (event for event in page.events if event.event_type is EventType.PROCESS_EXIT)
                    inspected = api.inspect(run_id, process_exit.event_id, manifest_sha256=pin)
                    self.assertEqual(b64decode(inspected.data, validate=True), trace.splitlines(keepends=True)[-1])
                self.assertEqual(prepare_bundle_replay(original).source_experiment_id, "a" * 32)
                with self.assertRaises(ReplayError):
                    prepare_bundle_replay(partial)
                descriptive = report_fixture_profiles([original], [partial])
                candidate, = descriptive["candidate"]["runs"]
                self.assertIsNone(candidate["recorded_exit_code"])
                self.assertIsNone(candidate["trace"]["recorded_exit_reference"])
                self.assertEqual(candidate["trace"]["references"], [event.to_dict() for event in partial.verify()])
                strict = compare_bundles([original], [partial]).to_dict()
                exit_finding, = (finding for finding in strict["findings"] if finding["event_type"] == "fixture-exit")
                self.assertEqual(exit_finding["classification"], "indeterminate")
                self.assertEqual(exit_finding["candidate"]["observed_absence_runs"], 0)
