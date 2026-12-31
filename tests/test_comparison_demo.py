# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end checks for the portable, synthetic evidence tutorial."""

import base64
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import chameleon
from chameleon.__main__ import main
from chameleon.comparison_demo import create_comparison_demo
from chameleon.config import ConfigurationError
from chameleon.evidence import EvidenceBundle
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.worlds import load_world


class ComparisonDemoTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.destination = self.parent / "example"
        self.root = self.destination / "evidence"
        self.report = self.destination / "comparison.json"

    def invoke(self, *args, success=True):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = main(list(map(str, args)))
        self.assertEqual(result, 0 if success else 1, err.getvalue())
        self.assertFalse((err if success else out).getvalue())
        response = json.loads((out if success else err).getvalue())
        self.assertIs(response["ok"], success)
        return response

    def test_reproduces_all_bytes_and_verifies_with_the_ordinary_commands(self):
        first = self.invoke("demo", "comparison", self.destination)
        second = self.parent / "different name"
        self.assertEqual(first, self.invoke("demo", "comparison", second))
        self.assertEqual(first["scope"], "synthetic-comparison-demo")
        self.assertIn("No application or VM ran", first["notice"])
        self.assertEqual(first["report_sha256"], sha256(self.report.read_bytes()).hexdigest())

        def contents(root):
            return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}

        self.assertEqual(contents(self.destination), contents(second))
        verified = self.invoke("verify-report", self.report, self.root)
        for key in ("baseline", "candidate", "report_sha256", "kind"):
            self.assertEqual(first[key], verified[key])
        baseline = [item["experiment_id"] for item in first["baseline"]]
        candidate = [item["experiment_id"] for item in first["candidate"]]
        self.assertEqual((len(baseline), len(candidate), len(set(baseline + candidate))), (3, 2, 5))
        compared = self.invoke("compare", self.root, "--baseline", *baseline, "--candidate", *candidate)
        self.assertEqual(compared, {"ok": True, **json.loads(self.report.read_bytes())})
        self.assertEqual(compared["limitations"][0], first["notice"])
        for role, name in (("baseline", "ghost-internet"), ("candidate", "broken-internet")):
            world = load_world(Path(__file__).resolve().parents[1] / "examples" / f"{name}.v1.json")
            self.assertEqual(compared[role]["world_sha256"], world.sha256)

    def test_verify_report_does_not_import_research_api_or_network_studies(self):
        receipt = create_comparison_demo(self.destination)
        script = """
import sys
sys.path.insert(0, sys.argv[1])
from chameleon.__main__ import main
status = main(["verify-report", *sys.argv[2:]])
unexpected = {"chameleon.research_api", "chameleon.dns_frontend_study_packet"}.intersection(sys.modules)
if unexpected:
    raise SystemExit(f"Unexpected imports: {sorted(unexpected)}")
raise SystemExit(status)
"""
        package_root = Path(chameleon.__file__).resolve().parents[1]
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", script, package_root, self.report, self.root],
            cwd=self.parent, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        verified = json.loads(result.stdout)
        self.assertIs(verified["ok"], True)
        self.assertEqual(verified["report_sha256"], receipt["report_sha256"])

    def test_variation_and_incomplete_deletion_coverage_are_visible(self):
        create_comparison_demo(self.destination)
        findings = json.loads(self.report.read_bytes())["findings"]
        files = {f["normalized"]["path"]: f for f in findings if f["event_type"] == "file-create"}
        self.assertEqual(files["/demo/request.tmp"]["classification"], "observed-in-both")
        cache = files["/demo/cache.tmp"]["baseline"]
        self.assertEqual((cache["observed_runs"], cache["observed_absence_runs"]), (1, 2))
        self.assertTrue(cache["observed_count_variability"])
        retry = files["/demo/retry.flag"]
        self.assertEqual(retry["normalized"]["process"]["lineage"], ["/demo/client", "/demo/retry"])
        self.assertEqual((retry["classification"], retry["candidate"]["observed_runs"]), ("candidate-only", 2))
        deletion, = [f for f in findings if f["event_type"] == "file-delete"]
        self.assertEqual(deletion["classification"], "indeterminate")
        self.assertEqual(deletion["candidate"]["indeterminate_runs"], 1)
        self.assertEqual(deletion["candidate"]["observed_absence_runs"], 1)

    def test_ordinary_raw_inspection_and_replay_refusal(self):
        receipt = create_comparison_demo(self.destination)
        api = ResearchAPI(self.root)
        for item in receipt["baseline"] + receipt["candidate"]:
            run_id = item["experiment_id"]
            bundle = EvidenceBundle.open(self.root, run_id)
            self.assertIn(receipt["notice"], bundle.manifest.limitations)
            for event in bundle.verify():
                raw = json.loads(bundle.inspect(event.raw_ref))
                self.assertIs(raw["synthetic"], True)
                for field in ("event_type", "event_id", "payload", "observed_at"):
                    self.assertEqual(raw[field], event.to_dict()[field])
            with self.assertRaises(ResearchAPIError) as failure:
                api.prepare_replay(run_id, manifest_sha256=item["manifest_sha256"])
            self.assertEqual(failure.exception.problem, ResearchProblem.INCOMPATIBLE)
        selected = receipt["inspect"]
        self.assertIn({key: selected[key] for key in ("experiment_id", "manifest_sha256")}, receipt["candidate"])
        result = self.invoke("evidence", "inspect", self.root, selected["experiment_id"], selected["event_id"],
                             "--manifest-sha256", selected["manifest_sha256"])
        self.assertEqual(json.loads(base64.b64decode(result["raw_base64"]))["payload"]["status_code"], 503)
        failure = self.invoke("replay", "prepare", self.root, selected["experiment_id"], success=False)
        self.assertIn("Synthetic", failure["error"])

    def test_corruption_outside_the_selected_event_invalidates_the_comparison(self):
        receipt = create_comparison_demo(self.destination)
        raw = self.root / receipt["baseline"][0]["experiment_id"] / "artifact-synthetic-events.raw"
        before = raw.read_bytes()
        raw.write_bytes(before.replace(b'"status_code":200', b'"status_code":201'))
        self.assertNotEqual(raw.read_bytes(), before)
        self.invoke("verify-report", self.report, self.root, success=False)

    def test_removing_the_notice_invalidates_the_saved_report(self):
        create_comparison_demo(self.destination)
        document = json.loads(self.report.read_bytes())
        document["limitations"].pop(0)
        self.report.write_text(json.dumps(document), encoding="utf-8")
        self.invoke("verify-report", self.report, self.root, success=False)

    def test_no_overwrite_or_reuse_after_interrupted_creation(self):
        with patch("chameleon.comparison_demo._write_new", side_effect=OSError("full volume")):
            with self.assertRaisesRegex(ConfigurationError, "partial directory"):
                create_comparison_demo(self.destination)
        self.assertFalse(self.report.exists())
        self.assertEqual(len(list(self.root.iterdir())), 5)
        sentinel = self.destination / "existing"
        sentinel.write_bytes(b"retained")
        self.invoke("demo", "comparison", self.destination, success=False)
        self.assertEqual(sentinel.read_bytes(), b"retained")
        self.assertFalse(self.report.exists())
        self.invoke("demo", "comparison", sentinel, success=False)
        self.assertEqual(sentinel.read_bytes(), b"retained")
