# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from chameleon.controller import CleanupStatus, ContainmentRejected, Controller, EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle
from chameleon.replay import ReplayError, prepare_replay
from chameleon.smoke_admission import PausedSmokeFacts
from chameleon.smoke_backend import SmokeBackend, smoke_replay_spec, smoke_run_spec
from chameleon.smoke_evidence import SmokeEvidenceStore
from chameleon.worlds import load_world
from test_smoke_admission import BINDING, BOOT, ENROLLED, LOGGER, QEMU
from test_smoke_evidence import WORLD, capture, console


class SmokeBackendTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        evidence_root = directory / "evidence"
        evidence_root.mkdir()
        self.evidence_root = evidence_root
        self.evidence = SmokeEvidenceStore(evidence_root)
        self.world = load_world(WORLD)
        self.control = Mock()
        self.control.lab = SimpleNamespace(lab_id="test-lab", sha256="7" * 64, binding=BINDING)
        self.control.verify_idle.return_value = True
        self.control.prepare_start.side_effect = lambda budget: PausedSmokeFacts(
            budget.run_id, BINDING.sha256, "9" * 64, QEMU, BOOT, LOGGER, ENROLLED.output_identity,
        )
        self.control.wait_for_shutdown.return_value = True
        self.control.capture.return_value = capture(console())
        self.publisher = Mock(wraps=self._after_cleanup)
        self.backend = SmokeBackend(self.control, self.evidence, self.world)
        self.journal = directory / "controller.sqlite3"
        self.controller = Controller(
            self.journal, self.control.lab.lab_id, self.backend,
            lab_binding_sha256=self.control.lab.sha256, publisher=SimpleNamespace(publish_terminal=self.publisher),
        )

    def _after_cleanup(self, record, budget):
        self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
        self.assertTrue(record.publication_pending)
        self.control.reset.assert_called_once()
        self.evidence.publish_terminal(record, budget)

    def test_fixed_smoke_passes_observed_exit_and_publishes_only_after_reset(self):
        record = self.controller.run(smoke_run_spec(self.world))
        self.assertEqual((record.outcome, record.exit_code, record.evidence, record.cleanup, record.pending),
                         (Outcome.COMPLETED, 0, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, False))
        self.publisher.assert_called_once()
        self.control.resume.assert_called_once()
        self.control.capture.assert_called_once()
        self.assertEqual(self.control.capture.call_args.kwargs, {"expected_log": LOGGER})
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        self.assertEqual(bundle.manifest.ended_at, record.end_utc)
        self.assertEqual(len(bundle.verify()), 8)

    def test_conflicting_guest_exit_is_published_as_partial_after_reset(self):
        self.control.capture.return_value = capture(console(wrapper_exit=1))
        record = self.controller.run(smoke_run_spec(self.world))
        self.assertEqual((record.outcome, record.exit_code, record.evidence, record.pending),
                         (Outcome.FAILED, None, EvidenceStatus.PARTIAL, False))
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        self.assertEqual((bundle.manifest.outcome, bundle.manifest.exit_code), (Outcome.FAILED, None))
        self.assertEqual(len(bundle.verify()), 8)

    def test_world_and_fixture_mismatch_are_rejected_before_libvirt(self):
        for field in ("world_sha256", "fixture_sha256"):
            with self.subTest(field=field):
                spec = replace(smoke_run_spec(self.world), **{field: "0" * 64})
                self.assertEqual(self.controller.run(spec).outcome, Outcome.REJECTED)
        self.assertEqual(self.control.mock_calls, [])
        with self.assertRaises(ContainmentRejected):
            smoke_run_spec(load_world(WORLD.with_name("ghost-internet.v1.json")))

    def test_verified_replay_allocates_distinct_run_and_preserves_source_bytes(self):
        source = self.controller.run(smoke_run_spec(self.world))
        source_path = self.evidence_root / source.run_id
        originals = {path.name: path.read_bytes() for path in source_path.iterdir()}
        plan = prepare_replay(self.evidence_root, source.run_id)
        spec = smoke_replay_spec(plan, self.control.lab)
        self.control.reset.reset_mock()
        reopened = Controller(
            self.journal, self.control.lab.lab_id,
            SmokeBackend(self.control, self.evidence, plan.world, replay_of=source.run_id),
            lab_binding_sha256=self.control.lab.sha256, publisher=SimpleNamespace(publish_terminal=self.publisher),
        )
        replay = reopened.run(spec)
        self.assertEqual((replay.outcome, replay.evidence, replay.pending),
                         (Outcome.COMPLETED, EvidenceStatus.COMPLETE, False))
        self.assertNotEqual(replay.run_id, source.run_id)
        bundle = EvidenceBundle.open(self.evidence_root, replay.run_id)
        self.assertEqual(bundle.manifest.run.to_dict()["replay_of"], source.run_id)
        self.assertEqual(len(bundle.verify()), 8)
        self.assertEqual({path.name: path.read_bytes() for path in source_path.iterdir()}, originals)

    def test_replay_requires_the_recorded_lab_fixture_collectors_and_coverage(self):
        source = self.controller.run(smoke_run_spec(self.world))
        plan = prepare_replay(self.evidence_root, source.run_id)
        for candidate, reason in (
            (replace(plan, lab=replace(plan.lab, snapshot_name="unexpected")), "deployment or baseline"),
            (replace(plan, fixture_sha256="f" * 64), "source fixture"),
            (replace(plan, collectors=plan.collectors[1:]), "collector versions or coverage"),
            (replace(plan, required_coverage=plan.required_coverage[1:]), "collector versions or coverage"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ReplayError, reason):
                smoke_replay_spec(candidate, self.control.lab)
