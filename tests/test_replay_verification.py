# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify sealed replay lineage and distinguish it from identical behavior."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import EvidenceError
from chameleon.events import EventType
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.replay_verification import replay_source_pin, verify_replay_bundles
from chameleon.worlds import load_world
import test_evidence as fixture
from test_network_smoke_evidence import result, transcript
from test_network_smoke_files_evidence import _transcript as files_transcript
import test_paired_network_smoke_store as paired_fixture


SOURCE = fixture.RUN_ID
REPLAY = "b" * 32


def _seal(root: Path, metadata: dict, *, exit_code: int | None = 0, complete: bool = True, raw=fixture.ARTIFACT):
    root.mkdir(exist_ok=True)
    writer = EvidenceWriter(root, metadata)
    collector = metadata["collectors"][0]
    writer.add_artifact("source-log", collector["id"], BytesIO(raw))
    writer.add_event(fixture.observed() | {"experiment_id": metadata["experiment_id"], "collector": collector})
    status = "complete" if complete else "partial"
    coverage = [fixture.coverage(status, scope["event_type"]) for scope in metadata["required_coverage"]]
    manifest = fixture.seal(
        writer, coverage,
        outcome="completed" if complete else "interrupted", exit_code=exit_code,
    )
    return EvidenceBundle(root / metadata["experiment_id"], manifest)


def _cli(*args: str) -> tuple[int, dict]:
    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
        code = main(["replay", "verify", *args])
    return code, json.loads(out.getvalue() or err.getvalue())


class ReplayVerificationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source_root = self.root / "originals"
        self.replay_root = self.root / "replays"
        self.source = _seal(self.source_root, fixture.metadata())
        self.replay_metadata = fixture.metadata() | {
            "experiment_id": REPLAY, "replay_of": SOURCE,
            "replay_source_manifest_sha256": self.source.manifest.sha256,
        }

    def test_cli_verifies_two_roots_and_preserves_their_different_observed_exit_codes(self):
        successor = _seal(self.replay_root, self.replay_metadata, exit_code=7)
        before = {path.relative_to(self.root): path.read_bytes() for path in self.root.glob("*/*/*")}
        checked = verify_replay_bundles(self.source, successor)
        self.assertEqual(checked, {
            "schema_version": 1, "scope": "verified-replay-lineage",
            "source": {"experiment_id": SOURCE, "manifest_sha256": self.source.manifest.sha256, "exit_code": 0},
            "replay": {"experiment_id": REPLAY, "manifest_sha256": successor.manifest.sha256, "exit_code": 7},
            "fixture": self.replay_metadata["fixture"], "world_sha256": self.replay_metadata["world_sha256"],
            "lab_binding_sha256": self.replay_metadata["lab"]["binding_sha256"],
            "collectors": self.replay_metadata["collectors"], "required_coverage": self.replay_metadata["required_coverage"],
            "paired_enrollment_sha256": None,
        })
        self.assertEqual(_cli(str(self.replay_root), REPLAY, "--source-root", str(self.source_root),
                              "--manifest-sha256", successor.manifest.sha256), (0, {"ok": True, **checked}))
        self.assertEqual({path.relative_to(self.root): path.read_bytes() for path in self.root.glob("*/*/*")}, before)

    def test_refuses_source_and_successor_replacements_before_artifact_reads(self):
        successor = _seal(self.replay_root, self.replay_metadata)
        newer = _seal(self.root / "newer", fixture.metadata(), raw=fixture.ARTIFACT + b"extra observation\n")
        self.assertNotEqual(newer.manifest.sha256, self.source.manifest.sha256)
        newer.verify()
        with patch.object(EvidenceBundle, "verify", autospec=True) as verify:
            with self.assertRaisesRegex(ReplayError, "manifest.*digest|manifest.*SHA-256"):
                verify_replay_bundles(newer, successor)
            code, report = _cli(str(self.replay_root), REPLAY, "--source-root", str(self.root / "unavailable"),
                                "--manifest-sha256", "0" * 64)
            self.assertEqual((code, report["ok"]), (1, False))
            self.assertRegex(report["error"], "manifest.*digest|manifest.*SHA-256")
            verify.assert_not_called()

    def test_refuses_a_legacy_link_and_an_incomplete_successor(self):
        legacy = dict(self.replay_metadata)
        legacy.pop("replay_source_manifest_sha256")
        formerly = _seal(self.root / "legacy", legacy)
        with self.assertRaisesRegex(ReplayError, "recorded source.*manifest"):
            replay_source_pin(formerly)
        partial = _seal(self.replay_root, self.replay_metadata, complete=False, exit_code=None)
        partial.verify()
        with self.assertRaisesRegex(ReplayError, "completed|complete"):
            verify_replay_bundles(self.source, partial)

    def test_refuses_independently_valid_configuration_drift(self):
        world = load_world(fixture.REPOSITORY / "examples/slow-internet.v1.json")
        changes = {
            "fixture": {"fixture": self.replay_metadata["fixture"] | {"sha256": "d" * 64}},
            "world": {"world": world.settings(), "world_sha256": world.sha256},
            "lab": {"lab": self.replay_metadata["lab"] | {"baseline_sha256": "e" * 64}},
            "collectors": {"collectors": [{"id": "test-source", "version": "0.2"}]},
            "coverage": {"required_coverage": [*self.replay_metadata["required_coverage"],
                                               {"collector_id": "test-source", "event_type": "file-create"}]},
        }
        for field, override in changes.items():
            with self.subTest(field=field):
                successor = _seal(self.root / field, self.replay_metadata | override)
                prepare_bundle_replay(successor)
                with self.assertRaises(ReplayError):
                    verify_replay_bundles(self.source, successor)

    def test_refuses_changed_retained_artifact_despite_matching_manifest(self):
        successor = _seal(self.replay_root, self.replay_metadata)
        (self.replay_root / REPLAY / "artifact-source-log.raw").write_bytes(b"X" + fixture.ARTIFACT[1:])
        with self.assertRaisesRegex(EvidenceError, "integrity verification"):
            verify_replay_bundles(self.source, successor)


class PairedReplayVerificationTests(unittest.TestCase):
    def test_files_replay_checks_original_exit_events_and_coverage_after_reseal(self):
        setup = paired_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(setup.doCleanups)
        setup.setUp()
        spec = replace(setup.spec, fixture_sha256=NETWORK_SMOKE_FILES_FIXTURE_SHA256)
        provenance = replace(setup.provenance, analysis_image=replace(
            setup.provenance.analysis_image, fixture_sha256=spec.fixture_sha256,
        ))
        reservation = setup.reservation | {"spec": spec, "paired": provenance}

        def publish(run_id, exit_code, **pin):
            setup.store.reserve(run_id, **reservation, **pin)
            setup.store.stage_simulator_readiness(run_id, setup.prefix)
            setup.store.stage_capture(run_id, result(files_transcript(exit_code)[0]))
            return setup.store.publish(setup.terminal(run_id=run_id, spec=spec, exit_code=exit_code))

        source = publish(paired_fixture.RUN, 0)
        successor = publish(REPLAY, 1, replay_of=paired_fixture.RUN, replay_source_manifest_sha256=source.manifest.sha256)
        report = verify_replay_bundles(source, successor)
        self.assertEqual((report["source"]["exit_code"], report["replay"]["exit_code"]), (0, 1))

        for mutation, original, reason in (
            ("console", source, "console disagrees"),
            ("file-event", successor, "events or coverage"),
            ("coverage", successor, "events or coverage"),
        ):
            with self.subTest(mutation=mutation):
                root = setup.root / mutation
                root.mkdir()
                manifest = original.manifest
                writer = EvidenceWriter(root, manifest.run.to_dict())
                for artifact in manifest.artifacts:
                    with original.open_artifact(artifact.artifact_id) as stream:
                        raw = stream.read()
                    if mutation == "console" and artifact.artifact_id == "network-smoke-console":
                        raw = files_transcript(1)[0]
                    writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(raw))
                events = original.verify()
                for event in events:
                    if mutation != "file-event" or event.event_type is not EventType.FILE_MODIFY:
                        writer.add_event(event.to_dict())
                coverage = [item.to_dict() for item in manifest.coverage]
                if mutation == "coverage":
                    scope = next(item for item in coverage if item["event_type"] == EventType.FILE_MODIFY)
                    end = scope["window_end"]
                    end["timestamp"] = (datetime.fromisoformat(end["timestamp"]) + timedelta(microseconds=1)).isoformat()
                fixture.seal(writer, coverage, exit_code=manifest.exit_code, limitations=list(manifest.limitations))
                replacement = EvidenceBundle.open(root, manifest.run.experiment_id)
                self.assertTrue(replacement.verify())
                self.assertNotEqual(replacement.manifest.sha256, manifest.sha256)
                with self.assertRaisesRegex(ReplayError, "paired analysis") as error:
                    prepare_bundle_replay(replacement, manifest_sha256=replacement.manifest.sha256)
                self.assertRegex(str(error.exception.__cause__), reason)
                if original is successor:
                    with self.assertRaisesRegex(ReplayError, "paired analysis"):
                        verify_replay_bundles(source, replacement)

    def test_requires_the_same_typed_paired_enrollment_and_verified_readiness(self):
        setup = paired_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(setup.doCleanups)
        setup.setUp()
        setup.store.reserve(paired_fixture.RUN, **setup.reservation)
        setup.store.stage_simulator_readiness(paired_fixture.RUN, setup.prefix)
        setup.store.stage_capture(paired_fixture.RUN, result(transcript(0)[0]))
        source = setup.store.publish(setup.terminal())

        def successor(run_id, provenance):
            reservation = setup.reservation | {"paired": provenance}
            setup.store.reserve(
                run_id, **reservation, replay_of=paired_fixture.RUN, replay_source_manifest_sha256=source.manifest.sha256,
            )
            setup.store.stage_simulator_readiness(run_id, setup.prefix)
            setup.store.stage_capture(run_id, result(transcript(0)[0]))
            return setup.store.publish(setup.terminal(run_id=run_id))

        matching = successor(REPLAY, setup.provenance)
        report = verify_replay_bundles(source, matching)
        self.assertEqual(report["paired_enrollment_sha256"], setup.provenance.pair_enrollment_sha256)
        different = successor("d" * 32, replace(setup.provenance, pair_enrollment_sha256="d" * 64))
        self.assertEqual(different.manifest.run.to_dict()["lab"], matching.manifest.run.to_dict()["lab"])
        with self.assertRaisesRegex(ReplayError, "paired"):
            verify_replay_bundles(source, different)

        alternative_root = setup.root / "replacement"
        alternative_root.mkdir()
        writer = EvidenceWriter(alternative_root, matching.manifest.run.to_dict())
        for record in matching.manifest.artifacts:
            raw = (setup.root / REPLAY / f"artifact-{record.artifact_id}.raw").read_bytes()
            if record.artifact_id == paired_fixture.PAIRED_STARTUP_ARTIFACT:
                raw = b"X" + raw[1:]
            writer.add_artifact(record.artifact_id, record.collector_id, BytesIO(raw))
        for event in matching.verify():
            writer.add_event(event.to_dict())
        fixture.seal(writer, [entry.to_dict() for entry in matching.manifest.coverage])
        alternative = EvidenceBundle.open(alternative_root, REPLAY)
        alternative.verify()
        with self.assertRaisesRegex(EvidenceError, "simulator.*(readiness|index|prefix)"):
            verify_replay_bundles(source, alternative)
