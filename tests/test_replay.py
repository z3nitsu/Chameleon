# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
from hashlib import sha256
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chameleon.controller import RunSpec
from chameleon.evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from chameleon.evidence_manifest import RunMetadata, validate_replay_source_manifest
from chameleon.replay import ReplayError, prepare_bundle_replay, prepare_replay
from chameleon.worlds import load_world, validate_world


SOURCE_ID = "a" * 32
RAW = b"execute\n"
REPOSITORY = Path(__file__).resolve().parents[1]
WORLD_EXAMPLE = REPOSITORY / "examples" / "slow-internet.v1.json"
COLLECTOR = {"id": "test-replay-source", "version": "0.1"}


def clock(timestamp: str) -> dict[str, str]:
    return {"clock_domain": "test-clock", "basis": "utc", "timestamp": timestamp}


class ReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source_path = self.root / SOURCE_ID
        world = load_world(WORLD_EXAMPLE).settings()
        world["experiment"]["timeout_seconds"] = 83
        world["network"]["loss_seed"] = 49
        self.world = validate_world(world)
        self.metadata = {
            "experiment_id": SOURCE_ID,
            "fixture": {"id": "test-replay-fixture", "sha256": "1" * 64},
            "world": self.world.settings(),
            "world_sha256": self.world.sha256,
            "lab": {
                "binding_sha256": "2" * 64,
                "vm_uuid": "12345678-1234-4234-8234-123456789abc",
                "snapshot_name": "test-replay-base",
                "baseline_sha256": "3" * 64,
            },
            "started_at": "2026-12-08T15:00:00Z",
            "collectors": [{"id": "test-optional-source", "version": "2.0"}, COLLECTOR],
            "required_coverage": [{"collector_id": COLLECTOR["id"], "event_type": "lifecycle"}],
            "replay_of": "b" * 32,
        }

    def _seal(
        self, *, outcome: str = "completed", exit_code: int | None = 7,
        coverage_status: str = "complete", cleanup: str = "verified", root: Path | None = None, raw: bytes = RAW,
    ) -> None:
        writer = EvidenceWriter(self.root if root is None else root, self.metadata)
        writer.add_artifact("test-log", COLLECTOR["id"], io.BytesIO(raw))
        writer.add_event({
            "schema_version": 1,
            "experiment_id": SOURCE_ID,
            "event_id": "test-event",
            "event_type": "lifecycle",
            "collector": COLLECTOR,
            "source_sequence": 1,
            "observed_at": clock("2026-12-08T15:00:00.5Z"),
            "raw_ref": {"artifact_id": "test-log", "offset": 0, "length": len(raw)},
            "payload": {"phase": "execute"},
        })
        writer.seal(
            ended_at="2026-12-08T15:00:02Z",
            outcome=outcome,
            exit_code=exit_code,
            cleanup=cleanup,
            coverage=[{
                "collector_id": COLLECTOR["id"],
                "event_type": "lifecycle",
                "status": coverage_status,
                "window_start": clock("2026-12-08T15:00:00Z"),
                "window_end": clock("2026-12-08T15:00:01Z"),
                "artifact_id": "test-log",
            }],
            limitations=["Synthetic replay preparation integration test"],
        )

    def test_plan_preserves_exact_inputs_and_leaves_source_bytes_unchanged(self) -> None:
        self._seal()
        before = {path.name: path.read_bytes() for path in self.source_path.iterdir()}
        plan = prepare_replay(self.root, SOURCE_ID)
        report = json.loads(json.dumps(plan.to_dict()))
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["scope"], "preparation-only")
        self.assertEqual(report["source_experiment_id"], SOURCE_ID)
        self.assertEqual(report["source_manifest_sha256"], sha256(before["manifest.json"]).hexdigest())
        self.assertIsNone(EvidenceBundle.open(self.root, SOURCE_ID).manifest.run.replay_source_manifest_sha256)
        self.assertNotIn("replay_source_manifest_sha256", json.loads(before["run.json"]))
        self.assertNotIn("experiment_id", report)
        for field in ("fixture", "lab", "world", "world_sha256", "collectors", "required_coverage"):
            with self.subTest(field=field):
                self.assertEqual(report[field], self.metadata[field])
        self.assertEqual(plan.run_spec(), RunSpec("test-replay-fixture", "1" * 64, self.world.sha256, 83))
        self.assertEqual(plan.world.canonical_json, self.world.canonical_json)
        report["world"]["network"]["loss_seed"] = 7
        report["lab"]["snapshot_name"] = "different"
        self.assertEqual(plan.to_dict()["world"]["network"]["loss_seed"], 49)
        self.assertEqual(plan.lab.snapshot_name, "test-replay-base")
        self.assertEqual({path.name: path.read_bytes() for path in self.source_path.iterdir()}, before)

    def test_unsealed_source_is_rejected(self) -> None:
        EvidenceWriter(self.root, self.metadata)
        with self.assertRaisesRegex(EvidenceError, "no sealed manifest"):
            prepare_replay(self.root, SOURCE_ID)

    def test_cli_prepares_source_without_reserving_another_experiment(self) -> None:
        self._seal()
        response = subprocess.run(
            [sys.executable, "-B", "-m", "chameleon", "replay", "prepare", str(self.root), SOURCE_ID],
            cwd=REPOSITORY,
            capture_output=True,
            timeout=10,
            check=True,
        )
        report = json.loads(response.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["scope"], "preparation-only")
        self.assertEqual(report["source_experiment_id"], SOURCE_ID)
        self.assertEqual(report["source_manifest_sha256"], sha256((self.source_path / "manifest.json").read_bytes()).hexdigest())
        self.assertNotIn("experiment_id", report)
        self.assertEqual(tuple(self.root.iterdir()), (self.source_path,))

    def test_interrupted_source_with_partial_coverage_cannot_be_replayed(self) -> None:
        self._seal(outcome="interrupted", exit_code=None, coverage_status="partial", cleanup="failed")
        with self.assertRaisesRegex(ReplayError, "completed source"):
            prepare_replay(self.root, SOURCE_ID)

    def test_reported_completion_without_exit_or_verified_cleanup_is_rejected(self) -> None:
        self._seal()
        path = self.source_path / "manifest.json"
        original = json.loads(path.read_bytes())
        for change in ({"exit_code": None}, {"cleanup": "failed"}):
            with self.subTest(change=change):
                path.write_text(json.dumps(original | change), encoding="utf-8")
                with self.assertRaisesRegex(EvidenceError, "observed exit code and verified cleanup"):
                    prepare_replay(self.root, SOURCE_ID)

    def test_changed_raw_or_normalized_bytes_prevent_preparation(self) -> None:
        self._seal()
        for name in ("artifact-test-log.raw", "events.jsonl"):
            with self.subTest(name=name):
                path = self.source_path / name
                original = path.read_bytes()
                path.write_bytes(b"X" + original[1:])
                with self.assertRaisesRegex(EvidenceError, "integrity verification"):
                    prepare_replay(self.root, SOURCE_ID)
                path.write_bytes(original)

    def test_selected_manifest_refuses_a_valid_reseal_of_the_same_source_id_before_replay(self) -> None:
        self._seal()
        original = prepare_replay(self.root, SOURCE_ID)
        self.assertEqual(prepare_replay(self.root, SOURCE_ID, manifest_sha256=original.source_manifest_sha256), original)

        replacement_root = self.root / "replacement"
        replacement_root.mkdir()
        self._seal(root=replacement_root, raw=b"observe\n")
        for artifact in (replacement_root / SOURCE_ID).iterdir():
            (self.source_path / artifact.name).write_bytes(artifact.read_bytes())
        bundle = EvidenceBundle.open(self.root, SOURCE_ID)
        new_plan = prepare_replay(self.root, SOURCE_ID)
        self.assertNotEqual(new_plan.source_manifest_sha256, original.source_manifest_sha256)
        self.assertEqual(new_plan, prepare_bundle_replay(bundle, manifest_sha256=new_plan.source_manifest_sha256))

        with patch.object(EvidenceBundle, "verify", autospec=True) as verify:
            with self.assertRaisesRegex(ReplayError, "does not match the selected SHA-256"):
                prepare_replay(self.root, SOURCE_ID, manifest_sha256=original.source_manifest_sha256)
            for invalid in (True, "A" * 64, "a" * 63):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(ReplayError, "lowercase source manifest"):
                    prepare_bundle_replay(bundle, manifest_sha256=invalid)
            verify.assert_not_called()

    def test_sealed_metadata_retains_a_replay_manifest_pin_only_when_present(self) -> None:
        digest = "d" * 64
        self.metadata["replay_source_manifest_sha256"] = digest
        self._seal()
        bundle = EvidenceBundle.open(self.root, SOURCE_ID)
        self.assertEqual(bundle.manifest.run.replay_source_manifest_sha256, digest)
        self.assertEqual(bundle.manifest.run.to_dict(), self.metadata | {
            "collectors": sorted(self.metadata["collectors"], key=lambda source: source["id"]),
        })
        self.assertEqual(len(bundle.verify()), 1)

    def test_replay_source_manifest_metadata_requires_a_digest_and_a_replay_source(self) -> None:
        self.assertIsNone(validate_replay_source_manifest("b" * 32, None))
        legacy = RunMetadata.from_mapping(self.metadata)
        self.assertIsNone(legacy.replay_source_manifest_sha256)
        self.assertNotIn("replay_source_manifest_sha256", legacy.to_dict())
        for invalid in (None, True, "A" * 64, "d" * 63):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(EvidenceError, "replay source manifest digest"):
                RunMetadata.from_mapping(self.metadata | {"replay_source_manifest_sha256": invalid})
        with self.assertRaisesRegex(EvidenceError, "requires a replay source experiment"):
            RunMetadata.from_mapping(self.metadata | {"replay_of": None, "replay_source_manifest_sha256": "c" * 64})
