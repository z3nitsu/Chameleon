# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from chameleon.controller import RunSpec
from chameleon.evidence import EvidenceError, EvidenceWriter
from chameleon.replay import ReplayError, prepare_replay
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
        coverage_status: str = "complete", cleanup: str = "verified",
    ) -> None:
        writer = EvidenceWriter(self.root, self.metadata)
        writer.add_artifact("test-log", COLLECTOR["id"], io.BytesIO(RAW))
        writer.add_event({
            "schema_version": 1,
            "experiment_id": SOURCE_ID,
            "event_id": "test-event",
            "event_type": "lifecycle",
            "collector": COLLECTOR,
            "source_sequence": 1,
            "observed_at": clock("2026-12-08T15:00:00.5Z"),
            "raw_ref": {"artifact_id": "test-log", "offset": 0, "length": len(RAW)},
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
