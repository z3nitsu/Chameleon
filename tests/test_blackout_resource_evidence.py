# SPDX-License-Identifier: GPL-3.0-or-later

from io import BytesIO
import unittest
from unittest.mock import patch

from chameleon.blackout_resource_evidence import BlackoutResourceEvidenceError, read_blackout_resource_events
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, EvidenceWriter, _raw_path
from chameleon.evidence_manifest import EvidenceError
from chameleon.events import EventType
from chameleon.qemu_resource_capture import MAX_QEMU_RESOURCE_CAPTURE_BYTES, QEMU_RESOURCE_COLLECTOR, encode_qemu_resource_capture
from chameleon.worlds import validate_world
import test_smoke_evidence as smoke


_RESOURCE = QEMU_RESOURCE_COLLECTOR.id


class BlackoutResourceEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = smoke.SmokeEvidenceTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def seal(self, *, selected=False, with_samples=False):
        fixture = self.fixture
        fixture.store.reserve(smoke.RUN, **fixture.args, resource_capture=selected)
        fixture.store.stage_capture(smoke.RUN, smoke.capture(smoke.console()))
        if with_samples:
            samples = ((25, smoke.qemu_sample()), (41, smoke.qemu_sample(user=32, system=7, rss=500)))
            fixture.store.stage_resources(smoke.RUN, encode_qemu_resource_capture(samples, experiment_id=smoke.RUN))
        return fixture.store.publish(fixture.terminal())

    def rebuild(self, bundle, name, *, metadata=None, replacements=None, extra_artifacts=(), events=None, coverage=None):
        root = self.fixture.root / name
        root.mkdir()
        manifest = bundle.manifest
        writer = EvidenceWriter(root, manifest.run.to_dict() | (metadata or {}))
        replacements = replacements or {}
        for artifact in manifest.artifacts:
            if artifact.artifact_id in replacements:
                writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(replacements[artifact.artifact_id]))
            else:
                with bundle.open_artifact(artifact.artifact_id) as stream:
                    writer.add_artifact(artifact.artifact_id, artifact.collector_id, stream)
        for artifact_id, collector_id, raw in extra_artifacts:
            writer.add_artifact(artifact_id, collector_id, BytesIO(raw))
        for event in (tuple(item.to_dict() for item in bundle.verify()) if events is None else events):
            writer.add_event(event)
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code, cleanup=manifest.cleanup.value,
            coverage=[item.to_dict() for item in manifest.coverage] if coverage is None else coverage,
            limitations=list(manifest.limitations),
        )
        return EvidenceBundle.open(root, manifest.run.experiment_id)

    def test_legacy_managed_bundle_has_no_selected_resource_profile(self):
        self.assertIsNone(read_blackout_resource_events(self.seal()))

    def test_selected_unavailable_keeps_complete_guest_observations(self):
        bundle = self.seal(selected=True)
        self.assertEqual(read_blackout_resource_events(bundle), ())
        self.assertEqual(bundle.manifest.evidence_status.value, "complete")
        self.assertTrue(bundle.verify())
        coverage = [scope.to_dict() for scope in bundle.manifest.coverage if scope.collector_id != _RESOURCE]
        omitted = self.rebuild(bundle, "missing-resource-coverage", coverage=coverage)
        with self.assertRaisesRegex(BlackoutResourceEvidenceError, "optional coverage"):
            read_blackout_resource_events(omitted)

    def test_selected_resources_match_original_records_and_declared_clock_window(self):
        bundle = self.seal(selected=True, with_samples=True)
        events = read_blackout_resource_events(bundle)
        self.assertEqual(events, tuple(event for event in bundle.verify() if event.collector == QEMU_RESOURCE_COLLECTOR))
        self.assertEqual([event.observed_at.timestamp for event in events], [25, 41])
        self.assertTrue(bundle.inspect(events[0].raw_ref).endswith(smoke.qemu_sample().raw_stat))
        self.assertEqual(events[1].payload.memory_bytes, smoke.qemu_sample(rss=500).rss_bytes)
        self.assertEqual(events[1].payload.scope, "host")
        field, = [item for item in bundle.manifest.coverage if item.collector_id == _RESOURCE]
        self.assertEqual((field.window_start.timestamp, field.window_end.timestamp, field.status.value), (25, 42, "partial"))

    def test_interrupted_bundle_can_retain_resources_without_guest_console(self):
        fixture = self.fixture
        fixture.store.reserve(smoke.RUN, **fixture.args, resource_capture=True)
        raw = encode_qemu_resource_capture(((25, smoke.qemu_sample()),), experiment_id=smoke.RUN)
        fixture.store.stage_resources(smoke.RUN, raw)
        bundle = fixture.store.publish(fixture.terminal(outcome=Outcome.INTERRUPTED, evidence=EvidenceStatus.PARTIAL, exit_code=None))
        self.assertEqual([artifact.artifact_id for artifact in bundle.manifest.artifacts], [_RESOURCE])
        event, = read_blackout_resource_events(bundle)
        self.assertEqual(event.observed_at.timestamp, 25)
        self.assertEqual(bundle.inspect(event.raw_ref), raw[event.raw_ref.offset:])

    def test_resealed_resource_payload_or_coverage_cannot_differ_from_original(self):
        bundle = self.seal(selected=True, with_samples=True)
        events = [event.to_dict() for event in bundle.verify()]
        sample = next(record for record in events if record["event_type"] == EventType.RESOURCE_SAMPLE.value)
        sample["payload"]["memory_bytes"] += 4096
        false_event = self.rebuild(bundle, "changed-sample", events=events)
        coverage = [scope.to_dict() for scope in bundle.manifest.coverage]
        host = next(scope for scope in coverage if scope["collector_id"] == _RESOURCE)
        host["window_end"]["timestamp"] += 1
        false_coverage = self.rebuild(bundle, "broader-window", coverage=coverage)
        for invalid in (false_event, false_coverage):
            with self.subTest(invalid=invalid.manifest.sha256), self.assertRaisesRegex(BlackoutResourceEvidenceError, "optional coverage"):
                read_blackout_resource_events(invalid)

    def test_legacy_rejects_unselected_artifact_and_foreign_coverage(self):
        bundle = self.seal()
        collector = next(item.collector_id for item in bundle.manifest.artifacts if item.artifact_id == "smoke-console")
        artifact = self.rebuild(bundle, "foreign-resource-artifact", extra_artifacts=((_RESOURCE, collector, b"foreign"),))
        coverage = [scope.to_dict() for scope in bundle.manifest.coverage]
        coverage.append({
            "collector_id": collector, "event_type": "resource-sample", "status": "unavailable",
            "window_start": None, "window_end": None, "artifact_id": None,
        })
        foreign_coverage = self.rebuild(bundle, "foreign-resource-coverage", coverage=coverage)
        with self.assertRaisesRegex(BlackoutResourceEvidenceError, "unexpected Blackout artifact"):
            read_blackout_resource_events(artifact)
        with self.assertRaisesRegex(BlackoutResourceEvidenceError, "optional coverage"):
            read_blackout_resource_events(foreign_coverage)

    def test_non_blackout_or_wrong_fixture_and_collector_profiles_reject(self):
        bundle = self.seal()
        ghost = validate_world({
            "version": 1, "name": "ghost-internet", "network": {"external_access": False,
                "dns": {"mode": "simulated", "response": "address"}, "http": {"enabled": True, "status_code": 200}},
            "experiment": {"restore_snapshot": True},
        })
        for name, replacements in (
            ("foreign-world", {"world": ghost.settings(), "world_sha256": ghost.sha256}),
            ("foreign-fixture-digest", {"fixture": {"id": bundle.manifest.run.fixture_id, "sha256": "f" * 64}}),
            ("foreign-resource-version", {"collectors": bundle.manifest.run.to_dict()["collectors"] + [{"id": _RESOURCE, "version": "2"}]}),
        ):
            with self.subTest(name=name):
                altered = self.rebuild(bundle, name, metadata=replacements)
                with self.assertRaisesRegex(BlackoutResourceEvidenceError, "reviewed fixture"):
                    read_blackout_resource_events(altered)

    def test_resource_extent_fails_before_raw_read_and_integrity_errors_propagate(self):
        bundle = self.seal(selected=True, with_samples=True)
        oversized = self.rebuild(bundle, "oversize-record", replacements={_RESOURCE: bytes(MAX_QEMU_RESOURCE_CAPTURE_BYTES + 1)})
        with patch.object(EvidenceBundle, "open_artifact", side_effect=AssertionError("read before verifying extent")):
            with self.assertRaisesRegex(BlackoutResourceEvidenceError, "exceeds its bound"):
                read_blackout_resource_events(oversized)

        spoofed_run = encode_qemu_resource_capture(((25, smoke.qemu_sample()), (41, smoke.qemu_sample())), experiment_id="7" * 32)
        foreign = self.rebuild(bundle, "foreign-resource-run", replacements={_RESOURCE: spoofed_run})
        with self.assertRaisesRegex(BlackoutResourceEvidenceError, "invalid framing"):
            read_blackout_resource_events(foreign)
        _raw_path(self.fixture.root / smoke.RUN, _RESOURCE).write_bytes(b"changed on disk")
        with self.assertRaises(EvidenceError):
            read_blackout_resource_events(bundle)


if __name__ == "__main__":
    unittest.main()
