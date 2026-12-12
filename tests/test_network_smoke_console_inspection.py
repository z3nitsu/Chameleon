# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only CLI inspection of sealed synthetic network smoke consoles."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle, EvidenceWriter, _raw_path
from chameleon.evidence_manifest import MAX_EVENT_BYTES
from chameleon.smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from test_network_smoke_evidence import metadata, transcript


CONSOLE = "network-smoke-console"


class NetworkSmokeConsoleInspectionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def seal(self, raw, *, character="a", collector=CONSOLE, change=None):
        run_id = character * 32
        run = metadata(run_id, "blackout")
        if change is not None:
            change(run)
        writer = EvidenceWriter(self.root, run)
        if raw is not None:
            writer.add_artifact(CONSOLE, collector, BytesIO(raw))
        writer.seal(ended_at="2026-12-08T00:00:02Z", outcome="failed", exit_code=None, cleanup="verified",
                    coverage=[], limitations=["Synthetic interrupted capture."])
        return EvidenceBundle.open(self.root, run_id)

    def invoke(self, bundle, *args, pin=None, success=True):
        command = ["evidence", "inspect-network-smoke-console", str(self.root), bundle.manifest.run.experiment_id,
                   "--manifest-sha256", bundle.manifest.sha256 if pin is None else pin, *args]
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            status = main(command)
        if not success:
            self.assertEqual((status, stdout.getvalue()), (1, ""))
            self.assertIs(json.loads(stderr.getvalue())["ok"], False)
            return
        self.assertEqual((status, stderr.getvalue()), (0, ""))
        report = json.loads(stdout.getvalue())
        self.assertIs(report["ok"], True)
        self.assertEqual(report["manifest_sha256"], bundle.manifest.sha256)
        return report

    def test_eventless_console_is_paginated_as_exact_inert_bytes(self):
        raw = b"\x1b[31m\x00\xff" * 700 + b"guest text"
        bundle = self.seal(raw)
        first = self.invoke(bundle)
        self.assertEqual(first["artifact"], {
            "artifact_id": CONSOLE, "collector_id": CONSOLE, "size_bytes": len(raw), "sha256": sha256(raw).hexdigest(),
        })
        self.assertEqual(first["raw_ref"], {"artifact_id": CONSOLE, "offset": 0, "length": 4096})
        self.assertEqual(first["next_offset"], 4096)
        second = self.invoke(bundle, "--offset", str(first["next_offset"]), "--limit", str(MAX_EVENT_BYTES))
        self.assertEqual(second["raw_ref"], {"artifact_id": CONSOLE, "offset": 4096, "length": len(raw) - 4096})
        self.assertIsNone(second["next_offset"])
        self.assertEqual(b"".join(b64decode(page["raw_base64"], validate=True) for page in (first, second)), raw)
        self.assertEqual(first["framing"], {"problem": "missing-end", "frames": []})

    def test_frame_listing_uses_full_capture_and_leaves_recorded_exit_and_coverage_unchanged(self):
        raw = transcript(0)[0]
        report = self.invoke(self.seal(raw), "--limit", "1")
        self.assertEqual(report["next_offset"], 1)
        self.assertIsNone(report["framing"]["problem"])
        frames = report["framing"]["frames"]
        self.assertEqual([frame["stream"] for frame in frames], ["stdout", "trace", "wait"])
        for frame in frames:
            ref = frame["raw_ref"]
            line = raw[ref["offset"]:ref["offset"] + ref["length"]]
            self.assertTrue(line.startswith(b"CHAMELEON_NETWORK_SMOKE_V1 " + frame["stream"].upper().encode() + b" "))
        self.assertEqual(report["recorded"], {
            "outcome": "failed", "cleanup": "verified", "evidence_status": "unavailable", "exit_code": None,
        })

    def test_empty_capture_is_distinct_from_missing_capture(self):
        report = self.invoke(self.seal(b""))
        self.assertEqual((report["raw_base64"], report["raw_ref"], report["next_offset"]), ("", None, None))
        self.invoke(self.seal(None, character="b"), success=False)

    def test_requires_exact_pin_valid_byte_range_and_verified_contents(self):
        bundle = self.seal(b"raw")
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as refused:
            main(["evidence", "inspect-network-smoke-console", str(self.root), "a" * 32])
        self.assertEqual(refused.exception.code, 2)
        for pin in ("0" * 64, "bad"):
            self.invoke(bundle, pin=pin, success=False)
        for flag, value in (("--offset", -1), ("--offset", 3), ("--limit", 0), ("--limit", MAX_EVENT_BYTES + 1)):
            with self.subTest(flag=flag, value=value):
                self.invoke(bundle, flag, str(value), success=False)
        _raw_path(self.root / ("a" * 32), CONSOLE).write_bytes(b"rax")
        self.invoke(bundle, "--limit", "1", success=False)

    def test_rejects_oversized_misattributed_or_wrong_profile_console(self):
        self.invoke(self.seal(b"x" * (MAX_SMOKE_CONSOLE_BYTES + 1)), success=False)
        self.invoke(self.seal(b"x", character="b", collector="fixture-stdout"), success=False)
        self.invoke(self.seal(b"x", character="c", change=lambda run: run["fixture"].update(sha256="0" * 64)), success=False)
        self.invoke(self.seal(b"x", character="d", change=lambda run: run["collectors"][0].update(version="2")), success=False)
