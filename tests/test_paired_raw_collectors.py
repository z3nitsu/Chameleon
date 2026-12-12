# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep paired enrollment, startup and queue artifacts outside normalized event streams."""

from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from chameleon.events import EventType
from chameleon.paired_network_smoke_evidence import (
    PAIRED_ENROLLMENT_ARTIFACT, PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_COLLECTOR,
)
from chameleon.paired_qdisc_evidence import PAIRED_QDISC_COLLECTOR, PAIRED_QDISC_CONSOLE
from chameleon.replay import prepare_bundle_replay
from chameleon.replay_verification import verify_replay_bundles
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from test_network_smoke_evidence import result, transcript
import test_paired_network_smoke_store as paired


_ORIGINAL = "1" * 32
_REPLAY = "2" * 32


class PairedRawCollectorTests(unittest.TestCase):
    def setUp(self):
        self.lab = paired.PairedNetworkSmokeStoreTests()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        _, self.capture, _, _ = self.lab._qdisc_samples()

    def publish(self, run_id, *, source=None, interrupted=False):
        lab = self.lab
        lineage = {} if source is None else {
            "replay_of": source.manifest.run.experiment_id, "replay_source_manifest_sha256": source.manifest.sha256,
        }
        lab.store.reserve(run_id, **lab.reservation, capture_qdisc=True, **lineage)
        admission = lab._host_admission(run_id=run_id, retain_role_identities=True)
        lab.store.stage_simulator_readiness(run_id, lab.prefix, host_admission=admission)
        if interrupted:
            return lab.store.publish(lab.terminal(
                run_id=run_id, outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE,
            ))
        lab.store.stage_qdisc_capture(run_id, self.capture)
        lab.store.stage_capture(run_id, result(transcript(0)[0]))
        return lab.store.publish(lab.terminal(run_id=run_id))

    def reseal(self, bundle, collector, artifact, *, coverage_only=False):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        manifest = bundle.manifest
        writer = EvidenceWriter(root, manifest.run.to_dict())
        for record in manifest.artifacts:
            with bundle.open_artifact(record.artifact_id) as stream:
                writer.add_artifact(record.artifact_id, record.collector_id, BytesIO(stream.read()))
        events = bundle.verify()
        for event in events:
            writer.add_event(event.to_dict())
        coverage = [scope.to_dict() for scope in manifest.coverage]
        if coverage_only:
            coverage.append({
                "collector_id": collector.id, "event_type": EventType.PROCESS_START.value, "status": "unavailable",
                "window_start": None, "window_end": None, "artifact_id": None,
            })
        else:
            start = next(event for event in events if event.event_type is EventType.PROCESS_START)
            writer.add_event(start.to_dict() | {
                "collector": collector.to_dict(), "source_sequence": 1, "event_id": "unattributed-start",
                "raw_ref": {"artifact_id": artifact, "offset": 0, "length": 1},
            })
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=coverage, limitations=list(manifest.limitations),
        )
        changed = EvidenceBundle.open(root, manifest.run.experiment_id)
        changed.verify()
        self.assertEqual(changed.manifest.artifacts, manifest.artifacts)
        self.assertNotEqual(changed.manifest.sha256, manifest.sha256)
        return root, changed

    def check_cli(self, root, bundle, *, accepted):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(["evidence", "verify", str(root), bundle.manifest.run.experiment_id,
                         "--manifest-sha256", bundle.manifest.sha256])
        self.assertEqual(code, 0 if accepted else 1)
        self.assertEqual((err if accepted else out).getvalue(), "")
        self.assertIs(json.loads((out if accepted else err).getvalue())["ok"], accepted)

    def test_raw_only_collectors_cannot_add_a_process_to_a_pinned_replay(self):
        source = self.publish(_ORIGINAL)
        replay = self.publish(_REPLAY, source=source)
        self.check_cli(self.lab.root, replay, accepted=True)
        verify_replay_bundles(source, replay)
        compare_bundles((source,), (replay,))
        for collector, artifact in (
            (PAIRED_STARTUP_COLLECTOR, PAIRED_STARTUP_ARTIFACT),
            (PAIRED_ENROLLMENT_COLLECTOR, PAIRED_ENROLLMENT_ARTIFACT),
            (PAIRED_QDISC_COLLECTOR, PAIRED_QDISC_CONSOLE),
        ):
            root, changed = self.reseal(replay, collector, artifact)
            pin = changed.manifest.sha256
            with self.subTest(collector=collector.id, action="verify"):
                self.check_cli(root, changed, accepted=False)
            with self.subTest(collector=collector.id, action="inspect"):
                with self.assertRaises(ResearchAPIError) as failure:
                    ResearchAPI(root).inspect(_REPLAY, "unattributed-start", manifest_sha256=pin)
                self.assertIs(failure.exception.problem, ResearchProblem.UNAVAILABLE)
            with self.subTest(collector=collector.id, action="prepare"), self.assertRaises(EvidenceError):
                prepare_bundle_replay(changed, manifest_sha256=pin)
            with self.subTest(collector=collector.id, action="lineage"), self.assertRaises(EvidenceError):
                verify_replay_bundles(source, changed)
            with self.subTest(collector=collector.id, action="compare"), self.assertRaises(ComparisonError):
                compare_bundles((source,), (changed,))

    def test_interrupted_startup_retains_no_normalized_events_or_raw_collector_coverage(self):
        bundle = self.publish(_ORIGINAL, interrupted=True)
        self.check_cli(self.lab.root, bundle, accepted=True)
        self.assertEqual(ResearchAPI(self.lab.root).events(_ORIGINAL, manifest_sha256=bundle.manifest.sha256).events, ())
        root, changed = self.reseal(bundle, PAIRED_ENROLLMENT_COLLECTOR, PAIRED_ENROLLMENT_ARTIFACT, coverage_only=True)
        self.assertEqual(changed.verify(), ())
        with self.subTest(action="verify"):
            self.check_cli(root, changed, accepted=False)
        with self.subTest(action="events"):
            with self.assertRaises(ResearchAPIError) as failure:
                ResearchAPI(root).events(_ORIGINAL, manifest_sha256=changed.manifest.sha256)
            self.assertIs(failure.exception.problem, ResearchProblem.UNAVAILABLE)
