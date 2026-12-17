# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify qualified paired startup before returning research replay or timeline data."""

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.config import decode_json_object
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.network_smoke_evidence import network_smoke_collection_profile
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore, _MISSING_STARTUP
from chameleon.observation_verification import read_verified_timeline
from chameleon.paired_network_smoke_evidence import (
    PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR, PAIRED_STARTUP_INDEX, read_paired_host_admission,
)
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from test_network_smoke_evidence import result, transcript
from test_network_smoke_store import RUN
import test_paired_network_smoke_store as paired_fixture
from test_paired_run_journal import launch_record
import test_research_http as http_fixture


class ResearchPairedReplayTests(unittest.TestCase):
    def setUp(self):
        self.fixture = paired_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.http = http_fixture.ResearchHTTPTests()
        self.addCleanup(self.http.doCleanups)
        self.http.setUp()

        self.fixture.store.reserve(RUN, **self.fixture.reservation)
        admission = self.fixture._host_admission(qualification=launch_record(paired_fixture.HOST_BOOT))
        self.fixture.store.stage_simulator_readiness(RUN, self.fixture.prefix, host_admission=admission)
        self.fixture.store.stage_capture(RUN, result(transcript(0)[0]))
        self.bundle = self.fixture.store.publish(self.fixture.terminal())
        self.events = self.bundle.verify()
        self.assertTrue(self.events)
        profile = network_smoke_collection_profile(self.fixture.spec.fixture_sha256)
        self.assertEqual(dict(self.bundle.manifest.run.collectors), {
            collector.id: collector.version
            for collector in (*profile.collectors, PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR)
        })

    def test_qualified_default_run_can_prepare_replay_and_open_timeline(self):
        pin = self.bundle.manifest.sha256
        admission = read_paired_host_admission(self.bundle, self.fixture.provenance)
        self.assertEqual(admission.to_dict()["schema_version"], 4)
        plan = prepare_bundle_replay(self.bundle, manifest_sha256=pin)
        self.assertEqual((plan.source_experiment_id, plan.source_manifest_sha256), (RUN, pin))

        api = ResearchAPI(self.fixture.root)
        self.assertEqual(api.prepare_replay(RUN, manifest_sha256=pin), plan)
        self.http.server._api = api
        request = {"run_id": RUN, "manifest_sha256": pin}
        status, _, report = self.http.exchange("POST", http_fixture.REPLAY, body=request)
        self.assertEqual((status, report), (200, plan.to_dict()))
        self._assert_timeline_inspectable(self.fixture.root, self.bundle, self.events)

    def _reseal(self, root: Path, *, omit_paired_artifacts=False, omit_startup=False, claim_missing=False) -> EvidenceBundle:
        manifest = self.bundle.manifest
        writer = EvidenceWriter(root, manifest.run.to_dict())
        for artifact in manifest.artifacts:
            if omit_paired_artifacts and artifact.collector_id in (PAIRED_ENROLLMENT_COLLECTOR.id, PAIRED_STARTUP_COLLECTOR.id):
                continue
            if omit_startup and artifact.collector_id == PAIRED_STARTUP_COLLECTOR.id:
                continue
            with self.bundle.open_artifact(artifact.artifact_id) as stream:
                if artifact.artifact_id == PAIRED_STARTUP_INDEX and not claim_missing:
                    index = decode_json_object(stream.read())
                    qualification = index["host_admission"]["before_start"]["qualification"]
                    self.assertNotEqual(qualification["after_report_sha256"], "9" * 64)
                    qualification["after_report_sha256"] = "9" * 64
                    writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(canonical_json(index) + b"\n"))
                else:
                    writer.add_artifact(artifact.artifact_id, artifact.collector_id, stream)
        for event in self.events:
            writer.add_event(event.to_dict())
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=[item.to_dict() for item in manifest.coverage],
            limitations=list(manifest.limitations) + (
                ["No complete paired simulator startup prefix was committed for this experiment."] if claim_missing else []
            ),
        )
        return EvidenceBundle.open(root, RUN)

    def _assert_replay_refused(self, root: Path, bundle: EvidenceBundle):
        pin = bundle.manifest.sha256
        with self.subTest(boundary="replay core"), self.assertRaises(ReplayError):
            prepare_bundle_replay(bundle, manifest_sha256=pin)
        api = ResearchAPI(root)
        with self.subTest(boundary="replay API"):
            with self.assertRaises(ResearchAPIError) as caught:
                api.prepare_replay(RUN, manifest_sha256=pin)
            self.assertIs(caught.exception.problem, ResearchProblem.INCOMPATIBLE)
        self.http.server._api = api
        with self.subTest(boundary="replay HTTP"):
            request = {"run_id": RUN, "manifest_sha256": pin}
            self.http.assert_error(self.http.exchange("POST", http_fixture.REPLAY, body=request), 409, "incompatible")

    def _assert_timeline_inspectable(self, root: Path, bundle: EvidenceBundle, events):
        pin = bundle.manifest.sha256
        self.assertEqual(read_verified_timeline(bundle).events, events)
        self.http.server._api = ResearchAPI(root)
        path = f"/api/v1/runs/{RUN}/events?manifest_sha256={pin}"
        status, _, page = self.http.exchange("GET", path)
        self.assertEqual((status, page["experiment_id"], page["matching_count"]), (200, RUN, len(events)))

    def test_resealed_inconsistent_v4_qualification_refuses_every_read(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        bundle = self._reseal(root)
        pin = bundle.manifest.sha256
        self.assertNotEqual(pin, self.bundle.manifest.sha256)
        self.assertEqual(bundle.verify(), self.events)
        with self.assertRaisesRegex(EvidenceError, "readiness digest"):
            read_paired_host_admission(bundle, self.fixture.provenance)

        self._assert_replay_refused(root, bundle)
        with self.subTest(boundary="timeline core"), self.assertRaises(EvidenceError):
            read_verified_timeline(bundle)
        with self.subTest(boundary="timeline HTTP"):
            path = f"/api/v1/runs/{RUN}/events?manifest_sha256={pin}"
            self.http.assert_error(self.http.exchange("GET", path), 503, "unavailable")

    def test_complete_run_cannot_disclaim_or_omit_its_startup(self):
        for omit, claim in ((True, False), (True, True), (False, True)):
            with self.subTest(omit=omit, claim=claim):
                root = Path(self.enterContext(TemporaryDirectory())).resolve()
                bundle = self._reseal(root, omit_startup=omit, claim_missing=claim)
                self.assertEqual(bundle.verify(), self.events)
                self._assert_replay_refused(root, bundle)
                with self.assertRaises(EvidenceError):
                    read_verified_timeline(bundle)

    def test_completed_analysis_without_paired_artifacts_cannot_prepare_replay(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        bundle = self._reseal(root, omit_paired_artifacts=True)
        self.assertEqual(bundle.manifest.run.collectors, self.bundle.manifest.run.collectors)
        self.assertFalse({PAIRED_ENROLLMENT_COLLECTOR.id, PAIRED_STARTUP_COLLECTOR.id} & {
            artifact.collector_id for artifact in bundle.manifest.artifacts
        })
        self.assertEqual(bundle.manifest.outcome, Outcome.COMPLETED)
        self.assertEqual(bundle.verify(), self.events)
        self._assert_timeline_inspectable(root, bundle, self.events)
        self._assert_replay_refused(root, bundle)

    def test_partial_analysis_with_disclosed_missing_startup_remains_inspectable(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        store = NetworkSmokeEvidenceStore(root)
        store.reserve(RUN, **self.fixture.reservation)
        observed = store.stage_capture(RUN, result(transcript(0)[0]), interrupted=True)
        self.assertEqual(observed.evidence_status, EvidenceStatus.PARTIAL)
        record = self.fixture.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=observed.evidence_status)
        bundle = store.publish(record)
        self.assertIn(_MISSING_STARTUP, bundle.manifest.limitations)
        self.assertFalse(any(item.collector_id == PAIRED_STARTUP_COLLECTOR.id for item in bundle.manifest.artifacts))
        events = bundle.verify()
        self.assertTrue(events)
        self._assert_timeline_inspectable(root, bundle, events)
        self._assert_replay_refused(root, bundle)
