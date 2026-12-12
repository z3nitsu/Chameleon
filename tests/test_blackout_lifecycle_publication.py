# SPDX-License-Identifier: GPL-3.0-or-later
"""Publish and reverify Blackout lifecycle rows from a real controller journal."""

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta
from io import BytesIO
import json
import sqlite3
import unittest
from unittest.mock import patch

from chameleon import managed_evidence
from chameleon.blackout_observation_evidence import BlackoutObservationEvidenceError, verify_blackout_observations
from chameleon.controller import CleanupStatus, Controller, EvidenceStatus, Outcome, Phase, RunCancelled, TerminalLifecycleRow
from chameleon.controller_lifecycle_evidence import encode_controller_lifecycle, normalize_controller_lifecycle
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.events import EventType, RawReference
from chameleon.replay import prepare_bundle_replay
from chameleon.resource_qualification import verify_qemu_resources
from chameleon.smoke_backend import SmokeBackend, smoke_replay_lifecycle, smoke_replay_spec, smoke_run_spec
from chameleon.smoke_evidence import SmokeEvidenceStore
import test_smoke_backend as smoke


_LIFECYCLE = "controller-lifecycle"


class BlackoutLifecyclePublicationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = smoke.SmokeBackendTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def controller(self, *, enabled=True, replay_of=None, capture_resources=False):
        fixture = self.fixture
        store = SmokeEvidenceStore(
            fixture.evidence_root, lifecycle_reader=lambda record, check: controller.terminal_lifecycle(record, check),
        )
        backend = SmokeBackend(
            fixture.control, store, fixture.world, replay_of=replay_of,
            lifecycle_capture=enabled, resource_capture=capture_resources,
        )
        controller = Controller(
            fixture.journal, fixture.control.lab.lab_id, backend,
            lab_binding_sha256=fixture.control.lab.sha256, publisher=store,
        )
        return controller

    def run_fixture(self, controller):
        return controller.run(smoke_run_spec(self.fixture.world))

    def bundle(self, run_id):
        return EvidenceBundle.open(self.fixture.evidence_root, run_id)

    def lifecycle_bytes(self, bundle):
        with bundle.open_artifact(_LIFECYCLE) as stream:
            return stream.read()

    def journal_rows(self, run_id):
        uri = self.fixture.journal.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            return db.execute(
                "SELECT sequence, phase, timestamp_utc, error FROM events WHERE run_id = ? ORDER BY sequence", (run_id,),
            ).fetchall()

    def assert_lifecycle(self, bundle):
        run_id = bundle.manifest.run.experiment_id
        rows = self.journal_rows(run_id)
        cutoff = max(sequence for sequence, phase, _, _ in rows if phase == Phase.FINISH)
        expected = [
            {"schema_version": 1, "run_id": run_id, "sequence": sequence, "phase": phase, "timestamp_utc": timestamp, "error": error}
            for sequence, phase, timestamp, error in rows if sequence <= cutoff
        ]
        encoded = [json.dumps(row, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n" for row in expected]
        self.assertEqual(self.lifecycle_bytes(bundle), b"".join(encoded))
        events = [event for event in bundle.verify() if event.event_type is EventType.LIFECYCLE]
        self.assertEqual(len(events), len(expected))
        offset = 0
        for event, row, line in zip(events, expected, encoded, strict=True):
            self.assertEqual((event.event_id, event.source_sequence), (f"{_LIFECYCLE}-{row['sequence']}", row["sequence"]))
            self.assertEqual((event.payload.phase, event.payload.error), (row["phase"], row["error"]))
            self.assertEqual(event.observed_at.timestamp, row["timestamp_utc"])
            self.assertEqual(event.raw_ref, RawReference(_LIFECYCLE, offset, len(line)))
            self.assertEqual(bundle.inspect(event.raw_ref), line)
            offset += len(line)
        self.assertIn((_LIFECYCLE, "1"), bundle.manifest.run.collectors)
        self.assertNotIn(_LIFECYCLE, {scope.collector_id for scope in bundle.manifest.coverage})
        report = verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256)
        self.assertEqual(report["event_counts"][EventType.LIFECYCLE.value], len(expected))
        return expected

    def test_completed_blackout_publishes_actual_sqlite_rows_and_exact_original_locators(self):
        first = smoke.qemu_sample(pid=smoke.PROCESS.pid, start=smoke.PROCESS.start_ticks)
        self.fixture._running_polls(1)
        with (
            patch("chameleon.smoke_resource_sampling.inspect_qemu_resources", return_value=first),
            patch("chameleon.smoke_resource_sampling.monotonic_ns", side_effect=(1_000_000_000, 1_000_000_110)),
        ):
            record = self.run_fixture(self.controller(capture_resources=True))
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.exit_code, record.pending), (
            Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, 0, False,
        ))
        bundle = self.bundle(record.run_id)
        rows = self.assert_lifecycle(bundle)
        self.assertEqual([row["phase"] for row in rows], [
            Phase.VALIDATE, Phase.VERIFY_IDLE, Phase.RESTORE, Phase.APPLY_WORLD, Phase.PREPARE_COLLECTION,
            Phase.VERIFY_LIVE, Phase.EXECUTE, Phase.STOP, Phase.FINALIZE, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH,
        ])
        self.assertTrue(all(row["error"] is None for row in rows))
        self.assertEqual(sum(event.event_type is not EventType.LIFECYCLE for event in bundle.verify()), 9)
        resources = verify_qemu_resources(bundle, manifest_sha256=bundle.manifest.sha256)
        self.assertEqual(resources["resources"]["analysis"]["sample_count"], 1)

    def test_unavailable_lifecycle_export_preserves_complete_guest_observations(self):
        controller = self.controller()
        with patch.object(controller, "terminal_lifecycle", return_value=None):
            record = self.run_fixture(controller)
        self.assertEqual((record.outcome, record.evidence), (Outcome.COMPLETED, EvidenceStatus.COMPLETE))
        bundle = self.bundle(record.run_id)
        self.assertIn((_LIFECYCLE, "1"), bundle.manifest.run.collectors)
        self.assertNotIn(_LIFECYCLE, {artifact.artifact_id for artifact in bundle.manifest.artifacts})
        report = verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256)
        self.assertNotIn(EventType.LIFECYCLE.value, report["event_counts"])

    def test_lifecycle_only_promotion_survives_lost_ack_without_rewriting_or_repeating_cleanup(self):
        control = self.fixture.control
        control.wait_for_shutdown.side_effect = RunCancelled("scripted cancellation")
        control.capture.return_value = None
        promote = managed_evidence._promote

        def lose_first_ack(*args, **kwargs):
            promote(*args, **kwargs)
            raise OSError("scripted lost acknowledgement after promotion")

        with patch.object(managed_evidence, "_promote", side_effect=lose_first_ack) as attempt:
            blocked = self.run_fixture(self.controller())
        attempt.assert_called_once()
        self.assertEqual((blocked.outcome, blocked.cleanup, blocked.evidence, blocked.exit_code), (
            Outcome.CANCELLED, CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, None,
        ))
        self.assertTrue(blocked.publication_pending)
        self.assertTrue(blocked.pending)
        control.reset.assert_called_once()
        published = self.bundle(blocked.run_id)
        original_raw = self.lifecycle_bytes(published)
        original_manifest = published.manifest.sha256
        calls = control.mock_calls.copy()

        with patch.object(EvidenceWriter, "__init__", side_effect=AssertionError("retry rebuilt an already sealed bundle")):
            recovered = self.controller().recover(expected_run_id=blocked.run_id)
        self.assertIsNotNone(recovered)
        self.assertEqual((recovered.run_id, recovered.outcome, recovered.evidence, recovered.exit_code), (
            blocked.run_id, Outcome.CANCELLED, EvidenceStatus.PARTIAL, None,
        ))
        self.assertFalse(recovered.pending)
        self.assertFalse(recovered.publication_pending)
        self.assertEqual(control.mock_calls, calls)
        bundle = self.bundle(recovered.run_id)
        self.assertEqual(bundle.manifest.sha256, original_manifest)
        self.assertEqual(self.lifecycle_bytes(bundle), original_raw)
        self.assertEqual(tuple(artifact.artifact_id for artifact in bundle.manifest.artifacts), (_LIFECYCLE,))
        rows = self.assert_lifecycle(bundle)
        self.assertEqual([(row["phase"], row["error"]) for row in rows if row["error"]], [(Phase.EXECUTE, "RunCancelled")])
        self.assertIn(Phase.RECOVER, [phase for _, phase, _, _ in self.journal_rows(recovered.run_id)])

    def test_replay_preserves_selected_lifecycle_profile_without_retrofitting_legacy(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                record = self.run_fixture(self.controller(enabled=enabled))
                source = self.bundle(record.run_id)
                folder = self.fixture.evidence_root / record.run_id
                original = {file.name: file.read_bytes() for file in folder.iterdir()}
                plan = prepare_bundle_replay(source)
                self.assertIs(smoke_replay_lifecycle(plan), enabled)
                replay_controller = self.controller(enabled=smoke_replay_lifecycle(plan), replay_of=record.run_id)
                replay = self.bundle(replay_controller.run(smoke_replay_spec(plan, self.fixture.control.lab)).run_id)
                self.assertNotEqual(replay.manifest.run.experiment_id, record.run_id)
                self.assertEqual(replay.manifest.run.to_dict()["replay_of"], record.run_id)
                self.assertEqual(replay.manifest.run.collectors, source.manifest.run.collectors)
                self.assertEqual({file.name: file.read_bytes() for file in folder.iterdir()}, original)
                if enabled:
                    self.assert_lifecycle(replay)
                else:
                    self.assertNotIn((_LIFECYCLE, "1"), replay.manifest.run.collectors)
                    self.assertNotIn(_LIFECYCLE, {artifact.artifact_id for artifact in replay.manifest.artifacts})
                    self.assertNotIn(EventType.LIFECYCLE, {event.event_type for event in replay.verify()})

    def test_semantically_mismatched_lifecycle_events_fail_pinned_readback(self):
        record = self.run_fixture(self.controller())
        source = self.bundle(record.run_id)
        root = self.fixture.evidence_root / "resealed"
        root.mkdir()
        manifest = source.manifest
        writer = EvidenceWriter(root, manifest.run.to_dict())
        for artifact in manifest.artifacts:
            with source.open_artifact(artifact.artifact_id) as original:
                writer.add_artifact(artifact.artifact_id, artifact.collector_id, original)
        for event in source.verify():
            altered = event.to_dict()
            if event.event_type is EventType.LIFECYCLE and event.payload.phase == Phase.RESTORE:
                altered["raw_ref"]["offset"] += 1
            writer.add_event(altered)
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=[scope.to_dict() for scope in manifest.coverage],
            limitations=list(manifest.limitations),
        )
        resealed = EvidenceBundle.open(root, record.run_id)
        self.assertTrue(resealed.verify())
        with self.assertRaisesRegex(BlackoutObservationEvidenceError, "raw locators"):
            verify_blackout_observations(resealed, manifest_sha256=resealed.manifest.sha256)

    def reseal_lifecycle(self, source, name, rows):
        manifest = source.manifest
        run_id = manifest.run.experiment_id
        root = self.fixture.evidence_root / name
        root.mkdir()
        writer = EvidenceWriter(root, manifest.run.to_dict())
        lifecycle = encode_controller_lifecycle(rows, run_id=run_id)
        projected = normalize_controller_lifecycle(lifecycle, run_id=run_id)
        for artifact in manifest.artifacts:
            if artifact.artifact_id == _LIFECYCLE:
                writer.add_artifact(_LIFECYCLE, artifact.collector_id, BytesIO(lifecycle))
            else:
                with source.open_artifact(artifact.artifact_id) as original:
                    writer.add_artifact(artifact.artifact_id, artifact.collector_id, original)
        others = tuple(event for event in source.verify() if event.collector.id != _LIFECYCLE)
        for event in (*others, *projected):
            writer.add_event(event.to_dict())
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=[scope.to_dict() for scope in manifest.coverage],
            limitations=list(manifest.limitations),
        )
        resealed = EvidenceBundle.open(root, run_id)
        self.assertNotEqual(resealed.manifest.sha256, manifest.sha256)
        self.assertEqual(resealed.verify(), (*others, *projected))
        return resealed

    def test_coherent_lifecycle_reseal_requires_finish_consistency(self):
        record = self.run_fixture(self.controller())
        self.assertFalse(record.pending)
        source = self.bundle(record.run_id)
        export = self.assert_lifecycle(source)
        rows = tuple(
            TerminalLifecycleRow(row["sequence"], Phase(row["phase"]), row["timestamp_utc"], row["error"])
            for row in export
        )
        first_finish = next(index for index, row in enumerate(rows) if row.phase is Phase.FINISH)
        original_finish = rows[first_finish]
        altered_finish = replace(original_finish, timestamp_utc=(
            datetime.fromisoformat(original_finish.timestamp_utc) + timedelta(seconds=1)
        ).isoformat())
        for name, altered in (
            ("missing-idle", (rows[0], rows[-1])),
            ("different-finish-time", (*rows[:first_finish], altered_finish, *rows[first_finish + 1:])),
        ):
            with self.subTest(name=name):
                resealed = self.reseal_lifecycle(source, name, altered)
                with self.assertRaisesRegex(BlackoutObservationEvidenceError, "[Ff]inish|[Tt]erminal|[Cc]leanup"):
                    verify_blackout_observations(resealed, manifest_sha256=resealed.manifest.sha256)


if __name__ == "__main__":
    unittest.main()
