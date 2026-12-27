# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import stat
import tempfile
import unittest
from base64 import b64decode
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.events import EventType
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.worlds import load_world

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
FIRST = "1" * 32
SECOND = "2" * 32
THIRD = "3" * 32
TRACE = {"id": "test-trace", "version": "1"}
CONTROL = {"id": "test-control", "version": "1"}
RAW_PREFIX = b"trace header\n"
RAW_FILE = b"<test-data>\r\n\xff\x00"
RAW_TRAILER = b"end of test trace\n"
START = "2026-12-08T15:00:00Z"
END = "2026-12-08T15:00:01Z"


def clock(timestamp: str) -> dict[str, str]:
    return {"clock_domain": "controller", "basis": "utc", "timestamp": timestamp}


class ResearchAPITests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.parent = Path(directory.name)
        self.root = self.parent / "ev"
        self.root.mkdir()
        self.api = ResearchAPI(self.root)

    def write_bundle(
        self, run_id: str, world_name: str = "blackout", *, sealed: bool = True, completed: bool = True,
        digest: str = "1" * 64, replay_of: str | None = None, replay_source_manifest_sha256: str | None = None,
    ) -> None:
        """Make a real evidence bundle from clearly synthetic records."""
        world = load_world(EXAMPLES / f"{world_name}.v1.json")
        writer = EvidenceWriter(self.root, {
            "experiment_id": run_id,
            "fixture": {"id": "test-research-fixture", "sha256": digest},
            "world": world.settings(),
            "world_sha256": world.sha256,
            "lab": {
                "binding_sha256": "2" * 64,
                "vm_uuid": "12345678-1234-4234-8234-123456789abc",
                "snapshot_name": "test-research-snapshot",
                "baseline_sha256": "3" * 64,
            },
            "started_at": START,
            "collectors": [TRACE, CONTROL],
            "required_coverage": [{"collector_id": TRACE["id"], "event_type": "file-create"}],
            "replay_of": replay_of,
            **({"replay_source_manifest_sha256": replay_source_manifest_sha256} if replay_source_manifest_sha256 is not None else {}),
        })
        if not sealed:
            return
        writer.add_artifact("trace", TRACE["id"], io.BytesIO(RAW_PREFIX + RAW_FILE + RAW_TRAILER))
        writer.add_artifact("control", CONTROL["id"], io.BytesIO(b"execute\n"))
        events = (
            ("event-a", "file-create", TRACE, 1, {"path": "/tmp/<test-data>"}, "trace", len(RAW_PREFIX), len(RAW_FILE)),
            ("event-b", "lifecycle", CONTROL, 1, {"phase": "execute"}, "control", 0, len(b"execute\n")),
            ("event-c", "file-create", TRACE, 2, {"path": "/tmp/test-trailer"}, "trace",
             len(RAW_PREFIX) + len(RAW_FILE), len(RAW_TRAILER)),
        )
        for identifier, kind, source, sequence, payload, artifact, offset, length in events:
            writer.add_event({
                "schema_version": 1,
                "experiment_id": run_id,
                "event_id": identifier,
                "event_type": kind,
                "collector": source,
                "source_sequence": sequence,
                "observed_at": clock("2026-12-08T15:00:00.5Z"),
                "raw_ref": {"artifact_id": artifact, "offset": offset, "length": length},
                "payload": payload,
            })
        writer.seal(
            ended_at=END,
            outcome="completed" if completed else "interrupted",
            cleanup="verified",
            exit_code=0 if completed else None,
            coverage=[{
                "collector_id": source["id"],
                "event_type": kind,
                "status": status,
                "window_start": clock(START),
                "window_end": clock(END),
                "artifact_id": artifact,
            } for source, kind, artifact, status in (
                (TRACE, "file-create", "trace", "complete" if completed else "partial"),
                (CONTROL, "lifecycle", "control", "complete"),
            )],
            limitations=["Synthetic research API test evidence"],
        )

    def assert_problem(self, problem: ResearchProblem, operation, *args, **kwargs) -> None:
        with self.assertRaises(ResearchAPIError) as raised:
            operation(*args, **kwargs)
        self.assertIs(raised.exception.problem, problem)
        message = str(raised.exception)
        self.assertNotIn(str(self.root), message)
        self.assertNotIn("artifact-trace.raw", message)

    def test_inventory_is_sorted_paged_and_manifest_only(self) -> None:
        self.write_bundle(THIRD, completed=False)
        self.write_bundle(FIRST)
        self.write_bundle(SECOND, sealed=False)
        (self.root / ("4" * 32)).write_bytes(b"ordinary file")
        spool = self.root / ".blackout-smoke"
        spool.mkdir()
        (spool / ("5" * 32)).mkdir()
        (self.root / ("A" * 32)).mkdir()
        with patch.object(EvidenceBundle, "verify", side_effect=AssertionError("inventory read the evidence payload")):
            page = self.api.list_runs(limit=2).to_dict()
            last = self.api.list_runs(after_run_id=page["next_cursor"], limit=2).to_dict()
        self.assertEqual(page["verification"], "manifest-only")
        self.assertEqual(page["next_cursor"], SECOND)
        complete, unavailable = page["runs"]
        self.assertEqual(complete["experiment_id"], FIRST)
        self.assertEqual(complete["availability"], "sealed")
        self.assertEqual(complete["world"], "blackout")
        self.assertEqual(complete["outcome"], "completed")
        self.assertEqual(complete["evidence_status"], "complete")
        self.assertEqual(complete["artifact_count"], 2)
        self.assertEqual(unavailable["experiment_id"], SECOND)
        self.assertEqual(unavailable["availability"], "unavailable")
        self.assertIsNone(unavailable["event_count"])
        self.assertEqual([row["experiment_id"] for row in last["runs"]], [THIRD])
        self.assertEqual(last["runs"][0]["evidence_status"], "partial")
        self.assertIsNone(last["next_cursor"])

    def test_event_filter_uses_stored_order_and_preserves_coverage(self) -> None:
        self.write_bundle(FIRST)
        self.assertEqual([event.event_id for event in self.api.events(FIRST).events], ["event-a", "event-b", "event-c"])
        page = self.api.events(FIRST, event_type=EventType.FILE_CREATE, collector_id=TRACE["id"], limit=1)
        self.assertEqual(page.matching_count, 2)
        self.assertEqual(page.next_cursor, 1)
        result = json.loads(json.dumps(page.to_dict()))
        self.assertEqual(result["events"][0]["payload"]["path"], "/tmp/<test-data>")
        self.assertEqual(result["coverage"][0]["collector_id"], TRACE["id"])
        self.assertEqual(result["observed_absence"], [])
        self.assertEqual(len(result["coverage"]), 1)
        self.assertEqual(result["collectors"], [CONTROL, TRACE])
        self.assertEqual((result["outcome"], result["cleanup"]), ("completed", "verified"))
        next_page = self.api.events(FIRST, event_type="file-create", collector_id=TRACE["id"], after=page.next_cursor)
        self.assertEqual([event.event_id for event in next_page.events], ["event-c"])
        self.assertIsNone(next_page.next_cursor)
        empty = self.api.events(FIRST, event_type="file-create", collector_id=CONTROL["id"])
        self.assertEqual((empty.matching_count, empty.events, empty.coverage, empty.next_cursor), (0, (), (), None))
        self.write_bundle(SECOND, completed=False)
        interrupted = self.api.events(SECOND, event_type="lifecycle").to_dict()
        self.assertEqual((interrupted["outcome"], interrupted["evidence_status"]), ("interrupted", "partial"))
        self.assertEqual(interrupted["coverage"][0]["status"], "complete")
        self.assertEqual(interrupted["observed_absence"], [])

    def test_inspection_returns_exact_verified_binary_span(self) -> None:
        self.write_bundle(FIRST)
        raw = self.api.inspect(FIRST, "event-a").to_dict()
        self.assertEqual(raw["encoding"], "base64")
        self.assertEqual(b64decode(raw["data"], validate=True), RAW_FILE)
        self.assertEqual(raw["raw_ref"], {"artifact_id": "trace", "offset": len(RAW_PREFIX), "length": len(RAW_FILE)})
        self.assertEqual(raw["experiment_id"], FIRST)
        self.assertEqual(raw["event_id"], "event-a")
        self.assert_problem(ResearchProblem.NOT_FOUND, self.api.inspect, FIRST, "missing-event")
        self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.inspect, FIRST, "../trace")

    def test_missing_unsealed_and_corrupt_sources_are_distinct(self) -> None:
        self.write_bundle(FIRST)
        self.write_bundle(SECOND, sealed=False)
        self.assert_problem(ResearchProblem.NOT_FOUND, self.api.events, THIRD)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.events, SECOND)
        (self.root / FIRST / "artifact-trace.raw").write_bytes(b"!" + (RAW_PREFIX + RAW_FILE + RAW_TRAILER)[1:])
        self.assertEqual(self.api.list_runs().runs[0].availability, "sealed")
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.events, FIRST)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.inspect, FIRST, "event-b")
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.prepare_replay, FIRST)
        (self.root / FIRST / "manifest.json").write_bytes(b'{"bad":1,"bad":2}')
        self.assertEqual([run.availability for run in self.api.list_runs().runs], ["unavailable", "unavailable"])

    def test_inventory_limit_refuses_unstable_partial_results(self) -> None:
        for run_id in (FIRST, SECOND, THIRD):
            (self.root / run_id).mkdir()
        with patch("chameleon.research_api.MAX_INVENTORY_ENTRIES", 2):
            self.assert_problem(ResearchProblem.LIMIT_EXCEEDED, self.api.list_runs, after_run_id=THIRD, limit=1)

    def test_rejects_noncanonical_identifiers_filters_and_cursors_before_lookup(self) -> None:
        for value in (str(self.root / FIRST), "../" + FIRST, "A" * 32, "/.blackout-smoke", [FIRST], "0" * 33):
            with self.subTest(value=value):
                self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.events, value)
        for parameters in ({"after": -1}, {"after": 25_001}, {"limit": True}, {"limit": 65},
                           {"event_type": ["file-create"]}, {"event_type": "invalid"}, {"collector_id": "../trace"}):
            with self.subTest(parameters=parameters):
                self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.events, FIRST, **parameters)
        self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.list_runs, limit=21)
        self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.list_runs, after_run_id="../")

    def test_linked_root_and_run_directories_are_refused(self) -> None:
        self.write_bundle(FIRST)
        run_link = self.root / SECOND
        root_link = self.parent / "linked-ev"
        try:
            run_link.symlink_to(self.root / FIRST, target_is_directory=True)
            root_link.symlink_to(self.root, target_is_directory=True)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"Native symlinks are unavailable ({type(exc).__name__}).")
        self.assert_problem(ResearchProblem.UNAVAILABLE, ResearchAPI, root_link)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.events, SECOND)
        self.assertEqual([run.experiment_id for run in self.api.list_runs().runs], [FIRST])

    def test_reparse_directory_metadata_is_refused(self) -> None:
        self.write_bundle(FIRST)
        # Windows can expand a short temporary directory name during root resolution.
        alias = self.root / ".." / self.root.name
        api = ResearchAPI(alias)
        run_path = self.root.resolve(strict=True) / FIRST
        self.assertNotEqual(alias / FIRST, run_path)
        original_lstat = Path.lstat
        intercepted = []

        def reparse_lstat(path: Path):
            if path == run_path:
                intercepted.append(path)
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
            return original_lstat(path)

        with patch.object(Path, "lstat", reparse_lstat):
            self.assert_problem(ResearchProblem.UNAVAILABLE, ResearchAPI, run_path)
            for reader in (self.api, api):
                intercepted.clear()
                self.assert_problem(ResearchProblem.UNAVAILABLE, reader.events, FIRST)
                self.assertIn(run_path, intercepted)

    def test_replaced_root_is_refused(self) -> None:
        self.root.rename(self.parent / "original")
        self.root.mkdir()
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.list_runs)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.events, FIRST)

    def test_root_replacement_during_verification_invalidates_result(self) -> None:
        self.write_bundle(FIRST)
        original_verify = EvidenceBundle.verify

        def replace_after_read(bundle: EvidenceBundle):
            events = original_verify(bundle)
            self.root.rename(self.parent / "original")
            self.root.mkdir()
            return events

        with patch.object(EvidenceBundle, "verify", replace_after_read):
            self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.events, FIRST)

    def test_comparison_and_replay_use_existing_verified_contracts(self) -> None:
        self.write_bundle(FIRST)
        self.write_bundle(SECOND, "slow-internet")
        self.write_bundle(THIRD, completed=False)
        report = self.api.compare([FIRST], (SECOND,)).to_dict()
        self.assertEqual(report["baseline"]["runs"][0]["experiment_id"], FIRST)
        self.assertEqual(report["candidate"]["world"]["name"], "slow-internet")
        before = {path.name: path.read_bytes() for path in (self.root / FIRST).iterdir()}
        plan = self.api.prepare_replay(FIRST).to_dict()
        self.assertEqual(plan["scope"], "preparation-only")
        self.assertEqual(plan["source_experiment_id"], FIRST)
        self.assertEqual(plan["source_manifest_sha256"], EvidenceBundle.open(self.root, FIRST).manifest.sha256)
        self.assertNotIn("experiment_id", plan)
        self.assertEqual(before, {path.name: path.read_bytes() for path in (self.root / FIRST).iterdir()})
        self.assertEqual({entry.name for entry in self.root.iterdir()}, {FIRST, SECOND, THIRD})
        self.assert_problem(ResearchProblem.INCOMPATIBLE, self.api.prepare_replay, THIRD)
        (self.root / SECOND / "artifact-trace.raw").write_bytes(b"corrupt")
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.compare, [FIRST], [SECOND])

    def test_inventory_exposes_each_manifest_digest_and_sealed_replay_origin(self) -> None:
        self.write_bundle(FIRST)
        source_digest = EvidenceBundle.open(self.root, FIRST).manifest.sha256
        self.write_bundle(SECOND, replay_of=FIRST, replay_source_manifest_sha256=source_digest)
        self.write_bundle(THIRD, sealed=False)
        source, successor, unavailable = self.api.list_runs().to_dict()["runs"]
        self.assertEqual((source["manifest_sha256"], source["replay_source_manifest_sha256"]), (source_digest, None))
        self.assertEqual((successor["replay_of"], successor["replay_source_manifest_sha256"]), (FIRST, source_digest))
        self.assertEqual(successor["manifest_sha256"], EvidenceBundle.open(self.root, SECOND).manifest.sha256)
        self.assertNotEqual(successor["manifest_sha256"], source_digest)
        self.assertIsNone(unavailable["manifest_sha256"])

    def test_comparison_rejects_bad_cohorts_and_budgets(self) -> None:
        self.write_bundle(FIRST)
        self.write_bundle(SECOND, digest="4" * 64)
        self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.compare, FIRST, [SECOND])
        self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.compare, [FIRST], [FIRST])
        self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.compare, [], [SECOND])
        self.assert_problem(ResearchProblem.LIMIT_EXCEEDED, self.api.compare, [FIRST] * 9, [SECOND])
        self.assert_problem(ResearchProblem.NOT_FOUND, self.api.compare, [FIRST], [THIRD])
        self.assert_problem(ResearchProblem.INCOMPATIBLE, self.api.compare, [FIRST], [SECOND])
        with patch("chameleon.comparison.MAX_COMPARISON_RAW_BYTES", 1):
            self.assert_problem(ResearchProblem.LIMIT_EXCEEDED, self.api.compare, [FIRST], [SECOND])
        self.write_bundle(THIRD)
        with patch("chameleon.comparison.MAX_REPORT_BYTES", 1):
            self.assert_problem(ResearchProblem.LIMIT_EXCEEDED, self.api.compare, [FIRST], [THIRD])
