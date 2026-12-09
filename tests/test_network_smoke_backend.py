# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from chameleon.controller import CleanupStatus, ContainmentRejected, Controller, EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle
from chameleon.events import EventType
from chameleon.network_smoke_backend import NetworkSmokeBackend, network_smoke_replay_spec, network_smoke_run_spec
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore
from chameleon.replay import ReplayError, ReplayLab, prepare_replay
from chameleon.worlds import load_world
from test_network_smoke_evidence import result, transcript
from test_network_smoke_definition import ZERO_NIC_IMAGE
from test_smoke_admission import BINDING


_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class NetworkSmokeBackendTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.journal = directory / "controller.sqlite3"
        self.root = directory / "evidence"
        self.root.mkdir()
        self.evidence = NetworkSmokeEvidenceStore(self.root)
        self.world = load_world(_EXAMPLES / "blackout.v1.json")
        self.spec = network_smoke_run_spec(self.world)
        self.lab = SimpleNamespace(lab_id="network-test", sha256="9" * 64, binding=BINDING, image=ZERO_NIC_IMAGE)
        self.control = Mock()
        self.control.lab = self.lab
        self.control.verify_idle.return_value = True
        self.control.prepare_start.side_effect = lambda b: SimpleNamespace(run_id=b.run_id, binding_sha256=BINDING.sha256)
        self.control.wait_for_shutdown.return_value = True
        self.control.capture_admitted.return_value = result(transcript(1)[0])

    def controller(self, *, evidence=None, publisher=None, replay_of=None):
        if evidence is None:
            evidence = self.evidence
        if publisher is None:
            publisher = evidence
        backend = NetworkSmokeBackend(self.control, evidence, self.world, replay_of=replay_of)
        return Controller(self.journal, self.lab.lab_id, backend, lab_binding_sha256=self.lab.sha256, publisher=publisher)

    def test_attributed_shutdown_commits_exit_and_publishes_after_reset(self):
        def publish(record, budget):
            self.control.reset.assert_called_once()
            self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
            return self.evidence.publish_terminal(record, budget)

        record = self.controller(publisher=SimpleNamespace(publish_terminal=publish)).run(self.spec)
        self.assertEqual((record.outcome, record.exit_code, record.evidence, record.cleanup, record.pending),
                         (Outcome.COMPLETED, 1, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, False))
        order = [call[0] for call in self.control.mock_calls]
        self.assertEqual(order, ["verify_idle", "restore", "verify_idle", "prepare_start", "resume",
                                 "wait_for_shutdown", "capture_admitted", "stop", "reset", "verify_idle"])
        self.assertEqual(self.control.resume.call_args.args[1], self.control.capture_admitted.call_args.args[1])
        bundle = EvidenceBundle.open(self.root, record.run_id)
        observed_exit = next(event for event in bundle.verify() if event.event_type is EventType.FIXTURE_EXIT)
        self.assertEqual(bundle.inspect(observed_exit.raw_ref), transcript(1)[1].splitlines(keepends=True)[-1])

    def test_cancellation_after_resume_preserves_partial_process_evidence(self):
        cancellation = Event()

        def interrupted(budget):
            cancellation.set()
            budget.check()

        self.control.wait_for_shutdown.side_effect = interrupted
        record = self.controller().run(self.spec, cancellation=cancellation)
        self.assertEqual((record.outcome, record.exit_code, record.evidence, record.cleanup, record.pending),
                         (Outcome.CANCELLED, None, EvidenceStatus.PARTIAL, CleanupStatus.VERIFIED, False))
        self.control.capture_admitted.assert_called_once()
        bundle = EvidenceBundle.open(self.root, record.run_id)
        self.assertEqual(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
        self.assertIn(EventType.PROCESS_START, {event.event_type for event in bundle.verify()})

    def test_rejected_admission_never_attributes_output_or_resumes(self):
        self.control.prepare_start.side_effect = ContainmentRejected("Console attribution was unavailable")
        record = self.controller().run(self.spec)
        self.assertEqual((record.outcome, record.evidence, record.cleanup, record.pending),
                         (Outcome.REJECTED, EvidenceStatus.UNAVAILABLE, CleanupStatus.VERIFIED, False))
        self.control.resume.assert_not_called()
        self.control.capture_admitted.assert_not_called()
        self.assertEqual(EvidenceBundle.open(self.root, record.run_id).verify(), ())

    def test_failed_shutdown_retains_positive_events_with_incomplete_coverage(self):
        self.control.wait_for_shutdown.return_value = False
        record = self.controller().run(self.spec)
        self.assertEqual((record.outcome, record.exit_code, record.evidence, record.pending),
                         (Outcome.FAILED, None, EvidenceStatus.PARTIAL, False))
        bundle = EvidenceBundle.open(self.root, record.run_id)
        self.assertIsNone(bundle.manifest.exit_code)
        self.assertIn(EventType.PROCESS_EXIT, {event.event_type for event in bundle.verify()})

    def test_restart_retries_publication_without_another_provider_call(self):
        broken = Mock(side_effect=OSError("Interrupted publication"))
        run = self.controller(publisher=SimpleNamespace(publish_terminal=broken)).run(self.spec)
        self.assertTrue(run.publication_pending)
        self.assertEqual(run.cleanup, CleanupStatus.VERIFIED)
        self.control.reset_mock()
        reopened = NetworkSmokeEvidenceStore(self.root)
        recovered = self.controller(evidence=reopened).recover()
        self.assertEqual((recovered.run_id, recovered.pending, recovered.evidence),
                         (run.run_id, False, EvidenceStatus.COMPLETE))
        self.assertEqual(self.control.mock_calls, [])
        self.assertTrue(EvidenceBundle.open(self.root, run.run_id).verify())

    def test_same_deployment_replay_preserves_source_and_rejects_drift(self):
        run = self.controller().run(self.spec)
        plan = prepare_replay(self.root, run.run_id)
        lab = ReplayLab(self.lab.sha256, BINDING.domain_uuid, BINDING.snapshot_name, BINDING.snapshot_xml_sha256)
        with self.assertRaisesRegex(ReplayError, "deployment or baseline"):
            network_smoke_replay_spec(plan, replace(lab, binding_sha256="2" * 64))
        with self.assertRaisesRegex(ReplayError, "collectors or coverage"):
            network_smoke_replay_spec(replace(plan, required_coverage=()), lab)
        replay = self.controller(replay_of=plan.source_experiment_id).run(network_smoke_replay_spec(plan, lab))
        self.assertNotEqual(replay.run_id, run.run_id)
        self.assertEqual(replay.outcome, Outcome.COMPLETED)
        self.assertEqual(EvidenceBundle.open(self.root, replay.run_id).manifest.run.to_dict()["replay_of"], run.run_id)

    def test_refuses_a_connected_world_and_different_fixture(self):
        with self.assertRaisesRegex(ContainmentRejected, "canonical Blackout"):
            network_smoke_run_spec(load_world(_EXAMPLES / "broken-internet.v1.json"))
        record = self.controller().run(replace(self.spec, fixture_sha256="0" * 64))
        self.assertIs(record.outcome, Outcome.REJECTED)
        self.assertEqual(self.control.mock_calls, [])
