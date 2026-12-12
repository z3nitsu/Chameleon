# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure real retained files in an owned local evidence directory."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from hashlib import sha256
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import evidence_allocation
from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_allocation import EvidenceAllocationError, measure_evidence_allocation
from chameleon.evidence_manifest import EvidenceManifest
from test_evidence import ARTIFACT, RUN_ID, coverage, metadata, observed, seal


RAW_NAME = "artifact-source-log.raw"
INDEX_NAME = "artifact-source-log.json"


def _sealed_bundle(root: Path, payload: bytes = ARTIFACT) -> EvidenceManifest:
    writer = EvidenceWriter(root, metadata())
    writer.add_artifact("source-log", "test-source", BytesIO(payload))
    writer.add_event(observed())
    return seal(writer, [coverage()])


def _measure_cli(root: Path, digest: str) -> tuple[int, str, str]:
    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
        code = main(["evidence", "measure-storage", str(root), RUN_ID, "--manifest-sha256", digest])
    return code, stdout.getvalue(), stderr.getvalue()


def _component(path: Path) -> dict[str, int]:
    info = path.stat()
    return {"files": 1, "logical_bytes": info.st_size, "allocated_bytes": info.st_blocks * 512}


@unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation metadata")
class EvidenceAllocationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.directory = self.root / RUN_ID

    def test_cli_measures_sealed_sparse_artifact_against_filesystem_stat(self):
        gap = 2 * 1024 * 1024
        tail = b"end of retained source\n"
        payload = ARTIFACT + bytes(gap) + tail
        manifest = _sealed_bundle(self.root, payload)
        raw_path = self.directory / RAW_NAME
        with raw_path.open("r+b") as stream:
            stream.truncate(0)
            stream.write(ARTIFACT)
            stream.seek(len(ARTIFACT) + gap)
            stream.write(tail)
            stream.flush()
            os.fsync(stream.fileno())
        EvidenceBundle.open(self.root, RUN_ID).verify()

        code, stdout, stderr = _measure_cli(self.root, manifest.sha256)
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertIs(report["ok"], True)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["scope"], "sealed-evidence-filesystem-allocation")
        self.assertEqual(report["experiment_id"], RUN_ID)
        self.assertEqual(report["manifest_sha256"], manifest.sha256)
        self.assertEqual(report["manifest_file_sha256"], sha256((self.directory / "manifest.json").read_bytes()).hexdigest())
        self.assertEqual(report["stat_block_bytes"], 512)
        self.assertEqual(datetime.fromisoformat(report["checked_at_utc"]).utcoffset(), timedelta())

        component_paths = {
            "manifest": "manifest.json",
            "run_metadata": "run.json",
            "normalized_events": "events.jsonl",
            "raw_artifacts": RAW_NAME,
            "artifact_indexes": INDEX_NAME,
        }
        expected = {kind: _component(self.directory / name) for kind, name in component_paths.items()}
        self.assertEqual(report["components"], expected)
        self.assertEqual(report["directory_allocated_bytes"], self.directory.stat().st_blocks * 512)
        self.assertEqual(report["total_allocated_bytes"], report["directory_allocated_bytes"] + sum(
            component["allocated_bytes"] for component in expected.values()
        ))
        if expected["raw_artifacts"]["allocated_bytes"] >= len(payload):
            self.skipTest("the test volume does not expose a reduced allocation for the sparse artifact")
        self.assertLess(report["components"]["raw_artifacts"]["allocated_bytes"], len(payload))

    def test_missing_legacy_index_and_distinct_original_manifest_digest(self):
        manifest = _sealed_bundle(self.root)
        (self.directory / INDEX_NAME).unlink()
        manifest_path = self.directory / "manifest.json"
        original = json.dumps(manifest.to_dict(), indent=2).encode("utf-8") + b"\n"
        manifest_path.write_bytes(original)
        report = measure_evidence_allocation(self.root, RUN_ID, manifest_sha256=manifest.sha256)
        self.assertEqual(report["manifest_sha256"], manifest.sha256)
        self.assertEqual(report["manifest_file_sha256"], sha256(original).hexdigest())
        self.assertNotEqual(report["manifest_file_sha256"], report["manifest_sha256"])
        self.assertEqual(report["components"]["manifest"], _component(manifest_path))
        self.assertEqual(report["components"]["artifact_indexes"], {
            "files": 0, "logical_bytes": 0, "allocated_bytes": 0,
        })
        self.assertFalse((self.directory / INDEX_NAME).exists())
        self.assertEqual(manifest_path.read_bytes(), original)

    def test_cli_refuses_a_stale_pin_for_a_valid_same_run_reseal(self):
        manifest = _sealed_bundle(self.root)
        manifest_path = self.directory / "manifest.json"
        revised = manifest.to_dict()
        revised["limitations"] = ["Different reviewed limitation"]
        manifest_path.write_text(json.dumps(revised), encoding="utf-8")
        resealed = EvidenceBundle.open(self.root, RUN_ID)
        resealed.verify()
        self.assertNotEqual(resealed.manifest.sha256, manifest.sha256)
        with patch.object(evidence_allocation, "_verify_file_content", side_effect=AssertionError("stale pin read sources")):
            code, stdout, stderr = _measure_cli(self.root, manifest.sha256)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)
        measured = measure_evidence_allocation(self.root, RUN_ID, manifest_sha256=resealed.manifest.sha256)
        self.assertEqual(measured["manifest_sha256"], resealed.manifest.sha256)

    def test_refuses_hardlinked_source_even_when_alias_is_outside_bundle(self):
        manifest = _sealed_bundle(self.root)
        raw_path = self.directory / RAW_NAME
        alias = self.root / "external-alias"
        os.link(raw_path, alias)
        with self.assertRaises(EvidenceAllocationError):
            measure_evidence_allocation(self.root, RUN_ID, manifest_sha256=manifest.sha256)
        self.assertEqual(alias.read_bytes(), ARTIFACT)
        self.assertEqual(raw_path.stat().st_nlink, 2)

    def test_refuses_missing_required_file_extra_entry_or_mismatched_index(self):
        manifest = _sealed_bundle(self.root)
        raw_path = self.directory / RAW_NAME
        detached = self.root / "detached"
        raw_path.rename(detached)
        with self.assertRaises(EvidenceAllocationError):
            measure_evidence_allocation(self.root, RUN_ID, manifest_sha256=manifest.sha256)
        detached.rename(raw_path)

        unexpected = self.directory / "artifact-unlisted.json"
        unexpected.write_bytes(b"{}\n")
        with self.assertRaises(EvidenceAllocationError):
            measure_evidence_allocation(self.root, RUN_ID, manifest_sha256=manifest.sha256)
        self.assertEqual(unexpected.read_bytes(), b"{}\n")
        unexpected.unlink()

        index = self.directory / INDEX_NAME
        changed = json.loads(index.read_bytes())
        changed["sha256"] = "0" * 64
        index.write_text(json.dumps(changed, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
        with self.assertRaises(EvidenceAllocationError):
            measure_evidence_allocation(self.root, RUN_ID, manifest_sha256=manifest.sha256)
        self.assertEqual(raw_path.read_bytes(), ARTIFACT)

    def test_refuses_matching_file_identity_on_a_foreign_device(self):
        manifest = _sealed_bundle(self.root)
        info = (self.directory / RAW_NAME).stat()
        real_stat, real_fstat = os.stat, os.fstat
        foreign = SimpleNamespace(**{
            name: getattr(info, name) for name in dir(info) if name.startswith("st_")
        })
        foreign.st_dev = info.st_dev + 1

        def observe_file(observed):
            if (observed.st_dev, observed.st_ino) == (info.st_dev, info.st_ino):
                return foreign
            return observed

        with (
            patch.object(os, "stat", side_effect=lambda *args, **kwargs: observe_file(real_stat(*args, **kwargs))),
            patch.object(os, "fstat", side_effect=lambda fd: observe_file(real_fstat(fd))),
            self.assertRaisesRegex(EvidenceAllocationError, "different filesystem device"),
        ):
            measure_evidence_allocation(self.root, RUN_ID, manifest_sha256=manifest.sha256)
        self.assertEqual((self.directory / RAW_NAME).read_bytes(), ARTIFACT)

    def test_detects_timestamp_change_after_verifying_unchanged_source_bytes(self):
        manifest = _sealed_bundle(self.root)
        raw_path = self.directory / RAW_NAME
        verify_file_content = evidence_allocation._verify_file_content

        def verify_then_change_timestamp(stream, record):
            verify_file_content(stream, record)
            if record.artifact_id == "source-log":
                info = raw_path.stat()
                os.utime(raw_path, ns=(info.st_atime_ns, info.st_mtime_ns - 2_000_000_000))

        with (
            patch.object(evidence_allocation, "_verify_file_content", side_effect=verify_then_change_timestamp),
            self.assertRaisesRegex(EvidenceAllocationError, "changed during allocation measurement"),
        ):
            measure_evidence_allocation(self.root, RUN_ID, manifest_sha256=manifest.sha256)
        self.assertEqual(raw_path.read_bytes(), ARTIFACT)
        EvidenceBundle.open(self.root, RUN_ID).verify()

    def test_cli_refuses_a_retargeted_root_even_when_the_original_directory_is_unchanged(self):
        manifest = _sealed_bundle(self.root)
        other = self.root / "replacement"
        other.mkdir()
        selected = self.root / "selected"
        selected.symlink_to(self.root, target_is_directory=True)
        verify = evidence_allocation._verify_file_content

        def verify_then_retarget(stream, record):
            verify(stream, record)
            if record.artifact_id == "source-log":
                selected.unlink()
                selected.symlink_to(other, target_is_directory=True)

        with patch.object(evidence_allocation, "_verify_file_content", side_effect=verify_then_retarget):
            code, out, err = _measure_cli(selected, manifest.sha256)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("changed during measurement", json.loads(err)["error"])


class EvidenceAllocationPlatformTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "linux", "Linux measures the actual allocation")
    def test_cli_refuses_to_infer_allocation_on_an_unsupported_platform(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = _sealed_bundle(root)
            code, stdout, stderr = _measure_cli(root, manifest.sha256)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)


if __name__ == "__main__":
    unittest.main()
