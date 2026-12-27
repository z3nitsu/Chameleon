# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle, EvidenceError, EvidenceWriter, inspect_pending
from chameleon.events import Event, RawReference
from chameleon.worlds import load_world

REPOSITORY = Path(__file__).resolve().parents[1]
RUN_ID = "a" * 32
ARTIFACT = b"start\nexecute\nfinish\n"


class ChangedAfterEnd(io.BytesIO):
    """Change the next read of a file immediately after its digest pass reaches EOF."""

    def __init__(self, original: bytes, replacement: bytes):
        super().__init__(original)
        self.replacement = replacement

    def read(self, size=-1):
        chunk = super().read(size)
        if not chunk and self.replacement is not None:
            self.seek(0)
            self.write(self.replacement)
            self.truncate()
            self.replacement = None
        return chunk


def metadata() -> dict:
    world = load_world(REPOSITORY / "examples" / "blackout.v1.json")
    return {
        "experiment_id": RUN_ID,
        "fixture": {"id": "test-fixture", "sha256": "1" * 64},
        "world": world.settings(),
        "world_sha256": world.sha256,
        "lab": {
            "binding_sha256": "2" * 64,
            "vm_uuid": "12345678-1234-4234-8234-123456789abc",
            "snapshot_name": "blackout-baseline",
            "baseline_sha256": "3" * 64,
        },
        "started_at": "2026-12-08T15:00:00+00:00",
        "collectors": [{"id": "test-source", "version": "0.1"}],
        "required_coverage": [{"collector_id": "test-source", "event_type": "lifecycle"}],
        "replay_of": None,
    }


def clock(timestamp: str) -> dict:
    return {"clock_domain": "test-clock", "basis": "utc", "timestamp": timestamp}


def observed() -> dict:
    return {
        "schema_version": 1,
        "experiment_id": RUN_ID,
        "event_id": "first-event",
        "event_type": "lifecycle",
        "collector": {"id": "test-source", "version": "0.1"},
        "source_sequence": 1,
        "observed_at": clock("2026-12-08T15:00:00.5Z"),
        "raw_ref": {"artifact_id": "source-log", "offset": 6, "length": 8},
        "payload": {"phase": "execute"},
    }


def coverage(status: str = "complete", event_type: str = "lifecycle") -> dict:
    has_window = status in ("complete", "partial")
    return {
        "collector_id": "test-source",
        "event_type": event_type,
        "status": status,
        "window_start": clock("2026-12-08T15:00:00Z") if has_window else None,
        "window_end": clock("2026-12-08T15:00:01Z") if has_window else None,
        "artifact_id": "source-log" if has_window else None,
    }


def seal(writer: EvidenceWriter, entries: list[dict], **overrides):
    return writer.seal(**{
        "ended_at": "2026-12-08T15:00:02Z",
        "outcome": "completed",
        "exit_code": 0,
        "cleanup": "verified",
        "coverage": entries,
        "limitations": ["Synthetic storage integration test"],
        **overrides,
    })


class BundleTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.run_path = self.root / RUN_ID
        self.writer = EvidenceWriter(self.root, metadata())

    def _write_event(self) -> None:
        self.writer.add_artifact("source-log", "test-source", io.BytesIO(ARTIFACT))
        self.writer.add_event(observed())

    def test_append_preflight_checks_existing_objects_and_leaves_writer_unchanged(self) -> None:
        self._write_event()
        proposed = {"next-log": ("test-source", 3)}
        next_event = Event(observed() | {
            "event_id": "second-event", "source_sequence": 2,
            "raw_ref": {"artifact_id": "next-log", "offset": 0, "length": 3},
        })
        self.writer.check_append_budget(proposed, (next_event,))
        for artifacts, events in (
            ({"source-log": ("test-source", 9)}, ()), ({"next-log": ("unknown", 3)}, (next_event,)),
            ({"next-log": ("test-source", True)}, ()), ({"next-log": ("test-source", 2)}, (next_event,)),
            (proposed, (Event(observed()),)), (proposed, (next_event, next_event)),
            (proposed, (Event(next_event.to_dict() | {"source_sequence": 1}),)),
        ):
            with self.subTest(artifacts=artifacts, events=events), self.assertRaises(EvidenceError):
                self.writer.check_append_budget(artifacts, events)
        self.assertFalse((self.run_path / "artifact-next-log.raw").exists())
        self.writer.check_append_budget(proposed, (next_event,))
        self.writer.add_artifact("next-log", "test-source", io.BytesIO(b"new"))
        self.assertEqual(self.writer.add_event(next_event.to_dict()), next_event)

    def test_append_preflight_uses_remaining_raw_event_count_and_exact_log_budget(self) -> None:
        self._write_event()
        next_event = Event(observed() | {"event_id": "second-event", "source_sequence": 2})
        original_log = len(Event(observed()).canonical_json()) + 1
        updated_log = original_log + len(next_event.canonical_json()) + 1
        for name, cap, artifacts, events in (
            ("MAX_ARTIFACT_BYTES", 2, {"new-log": ("test-source", 3)}, ()),
            ("MAX_RAW_BYTES", len(ARTIFACT) + 2, {"new-log": ("test-source", 3)}, ()),
            ("MAX_ARTIFACTS", 1, {"new-log": ("test-source", 0)}, ()),
            ("MAX_EVENTS", 1, {}, (next_event,)),
            ("MAX_EVENT_LOG_BYTES", updated_log - 1, {}, (next_event,)),
        ):
            with self.subTest(limit=name), patch(f"chameleon.evidence.{name}", cap), self.assertRaises(EvidenceError):
                self.writer.check_append_budget(artifacts, events)
        with patch("chameleon.evidence.MAX_EVENT_LOG_BYTES", updated_log):
            self.writer.check_append_budget({}, (next_event,))

    def test_sealed_bundle_preserves_raw_bytes_typed_events_and_coverage(self) -> None:
        self._write_event()
        sealed = seal(self.writer, [coverage("complete"), coverage("unsupported", "dns-query")])
        bundle = EvidenceBundle.open(self.root, RUN_ID)
        self.assertEqual(bundle.manifest, sealed)
        self.assertEqual(bundle.manifest.evidence_status.value, "complete")
        bundle.verify()
        self.assertEqual(bundle.events()[0].to_dict(), observed())
        self.assertEqual(bundle.inspect(bundle.events()[0].raw_ref), b"execute\n")
        self.assertEqual({c.event_type.value: c.status.value for c in bundle.manifest.coverage}, {
            "lifecycle": "complete", "dns-query": "unsupported"
        })
        with self.assertRaisesRegex(EvidenceError, "sealed"):
            self.writer.add_event(observed())

    def test_pending_bundle_is_exclusive_and_never_read_as_sealed(self) -> None:
        self._write_event()
        with self.assertRaisesRegex(EvidenceError, "no sealed manifest"):
            EvidenceBundle.open(self.root, RUN_ID)
        with self.assertRaisesRegex(EvidenceError, "already exists"):
            EvidenceWriter(self.root, metadata())
        self.assertEqual((self.run_path / "artifact-source-log.raw").read_bytes(), ARTIFACT)

    def test_inspection_returns_only_the_bytes_used_for_the_digest(self) -> None:
        self._write_event()
        seal(self.writer, [coverage()])
        bundle = EvidenceBundle.open(self.root, RUN_ID)
        reference = bundle.events()[0].raw_ref

        source = ChangedAfterEnd(ARTIFACT, ARTIFACT.replace(b"execute", b"changed"))
        with patch("chameleon.evidence._read_regular", return_value=source):
            self.assertEqual(bundle.inspect(reference), b"execute\n")

    def test_event_parser_uses_only_the_verified_log(self) -> None:
        self._write_event()
        seal(self.writer, [coverage()])
        bundle = EvidenceBundle.open(self.root, RUN_ID)
        log = (self.run_path / "events.jsonl").read_bytes()
        changed = log.replace(b"first-event", b"other-event")
        self.assertNotEqual(log, changed)
        with patch("chameleon.evidence._read_regular", return_value=ChangedAfterEnd(log, changed)):
            self.assertEqual(bundle.events()[0].event_id, "first-event")

    def test_artifact_stream_returns_only_verified_content(self) -> None:
        self._write_event()
        seal(self.writer, [coverage()])
        bundle = EvidenceBundle.open(self.root, RUN_ID)
        source = ChangedAfterEnd(ARTIFACT, ARTIFACT.replace(b"execute", b"changed"))
        with patch("chameleon.evidence._read_regular", return_value=source), bundle.open_artifact("source-log") as stream:
            self.assertEqual(stream.read(6), b"start\n")
            self.assertEqual(stream.readline(), b"execute\n")
            self.assertEqual(stream.read(), b"finish\n")
            self.assertFalse(stream.writable())
            with self.assertRaises(io.UnsupportedOperation):
                stream.write(b"new")
            with self.assertRaises(io.UnsupportedOperation):
                stream.writelines([b"new"])
            with self.assertRaises(io.UnsupportedOperation):
                stream.truncate(0)
            self.assertTrue(stream.getbuffer().readonly)
            stream.seek(0)
            self.assertEqual(stream.read(), ARTIFACT)
        self.assertTrue(stream.closed)

    def test_inspection_covers_chunk_edges_and_checks_the_remaining_bytes(self) -> None:
        self._write_event()
        seal(self.writer, [coverage()])
        bundle = EvidenceBundle.open(self.root, RUN_ID)
        with patch("chameleon.evidence._CHUNK_BYTES", 4):
            for offset, length in ((0, 1), (0, 4), (4, 4), (6, 8), (0, len(ARTIFACT)), (len(ARTIFACT) - 1, 1)):
                with self.subTest(offset=offset, length=length):
                    reference = RawReference("source-log", offset, length)
                    self.assertEqual(bundle.inspect(reference), ARTIFACT[offset:offset + length])
            (self.run_path / "artifact-source-log.raw").write_bytes(ARTIFACT[:-1] + b"!")
            with self.assertRaisesRegex(EvidenceError, "integrity"):
                bundle.inspect(RawReference("source-log", 0, 1))

    def test_process_death_retains_only_indexed_artifacts_as_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = """
import io, json, os, sys
from pathlib import Path
from chameleon.evidence import EvidenceWriter
root = Path(sys.argv[1])
data = json.loads(sys.stdin.read())
writer = EvidenceWriter(root, data)
writer.add_artifact('first', 'test-source', io.BytesIO(b'known artifact'))
(root / data['experiment_id'] / 'artifact-unresolved.raw').write_bytes(b'retained bytes')
os._exit(23)
"""
            process = subprocess.run(
                [sys.executable, "-B", "-c", script, str(root)], input=json.dumps(metadata()),
                cwd=REPOSITORY, capture_output=True, timeout=10, text=True,
            )
            self.assertEqual(process.returncode, 23, process.stderr)
            with self.assertRaisesRegex(EvidenceError, "no sealed manifest"):
                EvidenceBundle.open(root, RUN_ID)
            response = subprocess.run(
                [sys.executable, "-B", "-m", "chameleon", "evidence", "pending", str(root), RUN_ID],
                cwd=REPOSITORY, capture_output=True, timeout=10, check=True,
            )
            result = json.loads(response.stdout)["pending"]
            self.assertFalse(result["sealed"])
            self.assertEqual([record["artifact_id"] for record in result["artifacts"]], ["first"])
            self.assertEqual(result["unindexed_raw_ids"], ["unresolved"])
            self.assertEqual((root / RUN_ID / "artifact-unresolved.raw").read_bytes(), b"retained bytes")

    def test_pending_index_is_checked_and_sealed_bundle_uses_terminal_inspection(self) -> None:
        self._write_event()
        self.assertEqual(inspect_pending(self.root, RUN_ID).artifacts[0].size_bytes, len(ARTIFACT))
        ledger = self.run_path / "artifact-source-log.json"
        saved = ledger.read_bytes()
        ledger.write_bytes(saved.replace(b"test-source", b"unkn-source"))
        with self.assertRaisesRegex(EvidenceError, "file or collector"):
            inspect_pending(self.root, RUN_ID)
        ledger.write_bytes(saved)
        seal(self.writer, [coverage()])
        with self.assertRaisesRegex(EvidenceError, "already has a sealed manifest"):
            inspect_pending(self.root, RUN_ID)

    def test_invalid_locator_provenance_and_sequence_are_rejected_before_append(self) -> None:
        self.writer.add_artifact("source-log", "test-source", io.BytesIO(ARTIFACT))
        cases = (
            {"experiment_id": "b" * 32},
            {"collector": {"id": "test-source", "version": "0.2"}},
            {"raw_ref": {"artifact_id": "missing", "offset": 0, "length": 1}},
            {"raw_ref": {"artifact_id": "source-log", "offset": len(ARTIFACT), "length": 1}},
        )
        for change in cases:
            with self.subTest(change=change), self.assertRaises(EvidenceError):
                self.writer.add_event(observed() | change)
        self.writer.add_event(observed())
        with self.assertRaisesRegex(EvidenceError, "Duplicate event"):
            self.writer.add_event(observed())
        with self.assertRaisesRegex(EvidenceError, "source sequence"):
            self.writer.add_event(observed() | {"event_id": "second-event"})
        manifest = seal(self.writer, [coverage()])
        self.assertEqual(manifest.event_count, 1)

    def test_inconsistent_coverage_or_outcome_cannot_be_sealed(self) -> None:
        self._write_event()
        with self.assertRaisesRegex(EvidenceError, "required scopes"):
            seal(self.writer, [])
        with self.assertRaisesRegex(EvidenceError, "contradicts"):
            seal(self.writer, [coverage("unavailable")], outcome="failed")
        with self.assertRaisesRegex(EvidenceError, "outside"):
            seal(self.writer, [coverage() | {"window_end": clock("2026-12-08T15:00:00.5Z")}])
        with self.assertRaisesRegex(EvidenceError, "verified cleanup"):
            seal(self.writer, [coverage()], cleanup="failed")
        result = seal(self.writer, [coverage("partial")], outcome="interrupted", cleanup="failed", exit_code=None)
        self.assertEqual(result.outcome.value, "interrupted")
        self.assertEqual(result.evidence_status.value, "partial")
        self.assertEqual(result.coverage[0].status.value, "partial")
        self.assertEqual(EvidenceBundle.open(self.root, RUN_ID).events()[0].to_dict(), observed())

    def test_empty_observation_windows_remain_distinguishable_from_missing_data(self) -> None:
        self.writer.add_artifact("source-log", "test-source", io.BytesIO(b""))
        manifest = seal(self.writer, [coverage(), coverage("complete", "file-create"), coverage("unavailable", "dns-query")])
        bundle = EvidenceBundle.open(self.root, RUN_ID)
        bundle.verify()
        self.assertEqual(bundle.events(), ())
        self.assertEqual({c.event_type.value: c.status.value for c in manifest.coverage}, {
            "lifecycle": "complete", "file-create": "complete", "dns-query": "unavailable"
        })

    def test_raw_quota_rolls_back_new_copy_without_losing_prior_artifacts(self) -> None:
        self.writer.add_artifact("source-log", "test-source", io.BytesIO(ARTIFACT))
        with patch("chameleon.evidence.MAX_RAW_BYTES", len(ARTIFACT) + 4):
            with self.assertRaisesRegex(EvidenceError, "size limit"):
                self.writer.add_artifact("second-log", "test-source", io.BytesIO(b"12345"))
            self.assertFalse((self.run_path / "artifact-second-log.raw").exists())
            self.writer.add_artifact("second-log", "test-source", io.BytesIO(b"1234"))
        self.assertEqual((self.run_path / "artifact-source-log.raw").read_bytes(), ARTIFACT)
        seal(self.writer, [coverage()])

    def test_conflicting_fixture_exit_is_preserved_only_with_explicit_noncompletion(self) -> None:
        self._write_event()
        event = observed() | {
            "event_id": "exit-event", "event_type": "fixture-exit", "source_sequence": 2,
            "payload": {"fixture_id": "test-fixture", "exit_code": 17},
        }
        self.writer.add_event(event)
        with self.assertRaisesRegex(EvidenceError, "contradicts the completed"):
            seal(self.writer, [coverage()])
        seal(self.writer, [coverage()], outcome="failed")
        self.assertEqual(EvidenceBundle.open(self.root, RUN_ID).events()[1].to_dict(), event)

    def test_modified_raw_and_event_log_fail_verified_reads(self) -> None:
        self._write_event()
        seal(self.writer, [coverage()])
        bundle = EvidenceBundle.open(self.root, RUN_ID)
        locator = bundle.events()[0].raw_ref
        (self.run_path / "artifact-source-log.raw").write_bytes(b"x" * len(ARTIFACT))
        with self.assertRaisesRegex(EvidenceError, "integrity verification"):
            bundle.inspect(locator)
        log = self.run_path / "events.jsonl"
        log.write_bytes(log.read_bytes().replace(b"execute", b"invalid"))
        with self.assertRaisesRegex(EvidenceError, "integrity verification"):
            bundle.events()

    def test_rejects_bad_identifiers(self) -> None:
        with self.assertRaisesRegex(EvidenceError, "artifact ID"):
            self.writer.add_artifact("../outside", "test-source", io.BytesIO(b""))
        with self.assertRaisesRegex(EvidenceError, "experiment ID"):
            EvidenceBundle.open(self.root, "../outside")

    @unittest.skipUnless(os.name == "posix", "Native hard-link test requires the Linux lab filesystem")
    def test_rejects_native_hardlinked_files(self) -> None:
        self._write_event()
        seal(self.writer, [coverage()])
        linked = self.root / "artifact-link.raw"
        os.link(self.run_path / "artifact-source-log.raw", linked)
        with self.assertRaisesRegex(EvidenceError, "linked"):
            EvidenceBundle.open(self.root, RUN_ID).verify()

    def test_rejects_linked_file_metadata(self) -> None:
        self._write_event()
        seal(self.writer, [coverage()])
        original = Path.lstat

        def linked_metadata(path: Path):
            values = list(original(path))
            if path.name == "artifact-source-log.raw":
                values[stat.ST_NLINK] = 2
            return os.stat_result(values)

        with patch.object(Path, "lstat", linked_metadata), self.assertRaisesRegex(EvidenceError, "linked"):
            EvidenceBundle.open(self.root, RUN_ID).verify()

    def test_sealed_provenance_must_match_initial_metadata(self) -> None:
        self._write_event()
        seal(self.writer, [coverage()])
        path = self.run_path / "manifest.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["run"]["fixture"]["sha256"] = "6" * 64
        path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "initial record"):
            EvidenceBundle.open(self.root, RUN_ID)

    def test_cli_verifies_and_inspects_a_real_bundle(self) -> None:
        self._write_event()
        manifest = seal(self.writer, [coverage()])
        for operation, suffix in (
            ("verify", []), ("inspect", ["first-event"]),
            ("inspect", ["first-event", "--manifest-sha256", manifest.sha256]),
        ):
            with self.subTest(operation=operation):
                response = subprocess.run(
                    [sys.executable, "-B", "-m", "chameleon", "evidence", operation, str(self.root), RUN_ID, *suffix],
                    cwd=REPOSITORY, capture_output=True, timeout=10, check=True,
                )
                report = json.loads(response.stdout)
                if operation == "verify":
                    self.assertEqual(report["manifest"]["events"]["count"], 1)
                    self.assertEqual(report["evidence_status"], "complete")
                else:
                    expected = {"ok": True, "event": observed(), "raw_base64": base64.b64encode(b"execute\n").decode("ascii")}
                    if "--manifest-sha256" in suffix:
                        expected["manifest_sha256"] = manifest.sha256
                    self.assertEqual(report, expected)

    def test_cli_inspect_refuses_resealed_same_id_before_reading_events_or_artifacts(self) -> None:
        self._write_event()
        original = seal(self.writer, [coverage()])
        self.run_path.rename(self.root / "original-bundle")
        writer = EvidenceWriter(self.root, metadata())
        writer.add_artifact("source-log", "test-source", io.BytesIO(ARTIFACT.replace(b"execute", b"discard")))
        writer.add_event(observed())
        replacement = seal(writer, [coverage()])
        self.assertNotEqual(replacement.sha256, original.sha256)
        bundle = EvidenceBundle.open(self.root, RUN_ID)
        event, = bundle.verify()
        self.assertEqual(bundle.inspect(event.raw_ref), b"discard\n")

        stdout, stderr = io.StringIO(), io.StringIO()
        args = ["evidence", "inspect", str(self.root), RUN_ID, "first-event", "--manifest-sha256", original.sha256]
        with (
            patch.object(EvidenceBundle, "events", side_effect=AssertionError("Read events before checking the manifest")),
            patch.object(EvidenceBundle, "inspect", side_effect=AssertionError("Read raw bytes before checking the manifest")),
            redirect_stdout(stdout), redirect_stderr(stderr),
        ):
            self.assertEqual(main(args), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("manifest no longer matches", json.loads(stderr.getvalue())["error"])

    def test_cli_inspect_refuses_malformed_manifest_pin_before_opening_bundle(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        args = ["evidence", "inspect", str(self.root), RUN_ID, "first-event", "--manifest-sha256", "A" * 64]
        with (
            patch.object(EvidenceBundle, "open", side_effect=AssertionError("Opened a bundle before validating the pin")),
            redirect_stdout(stdout), redirect_stderr(stderr),
        ):
            self.assertEqual(main(args), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(json.loads(stderr.getvalue()), {"ok": False, "error": "Invalid experiment manifest SHA-256"})
