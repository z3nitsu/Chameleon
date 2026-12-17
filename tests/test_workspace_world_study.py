# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the portable browser seed against the public world study command."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import CoverageStatus, canonical_json
from chameleon.events import RawReference
from chameleon.worlds import WORLD_NAMES
import test_world_repeatability_integration as integration
import workspace_world_study as seed


class WorkspaceWorldStudyTests(unittest.TestCase):
    def setUp(self):
        windows_base = Path(__file__).resolve().parents[1] if os.name == "nt" else None
        self.root = Path(self.enterContext(TemporaryDirectory(prefix=".evidence-test-", dir=windows_base))).resolve()
        self.primary, self.candidate = self.root / "primary", self.root / "candidate"
        self.primary.mkdir()
        self.candidate.mkdir()

    def test_existing_last_run_prevents_copying_any_study_bundles(self):
        occupied = self.candidate / f"{0x100b:032x}"
        occupied.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            seed.seed_studies(self.primary, self.candidate)
        self.assertEqual(list(self.primary.iterdir()), [])
        self.assertEqual(list(self.candidate.iterdir()), [occupied])
        self.assertEqual(occupied.read_bytes(), b"existing")

    def test_seeded_plans_reproduce_cli_reports_and_evidence_locators(self):
        completed = subprocess.run(
            [sys.executable, "-B", seed.__file__, self.primary, self.candidate],
            cwd=self.root, env={key: value for key, value in os.environ.items() if key != "PYTHONPATH"},
            capture_output=True, timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        seeded = json.loads(completed.stdout)
        for root, indexes in ((self.primary, range(1, 4)), (self.candidate, range(4, 12))):
            self.assertEqual({path.name for path in root.iterdir()}, {f"{0x1000 + i:032x}" for i in indexes})
        roots = {name: self.primary if name == "blackout" else self.candidate for name in WORLD_NAMES}
        cli = integration.WorldRepeatabilityIntegrationTests
        for prefix, failed in (
            ("", []), ("measured_", []), ("unmet_", ["slow-internet"]), ("partial_", ["ghost-internet", "slow-internet"]),
        ):
            met = not failed
            with self.subTest(prefix=prefix):
                plan_path = self.root / "plan.json"
                plan_path.write_bytes(canonical_json(seeded[prefix + "plan"]) + b"\n")
                code, stdout, stderr = cli._cli(
                    "verify-world-repeatability", str(plan_path), *cli._root_args(roots),
                    "--plan-sha256", seeded[prefix + "plan_sha256"], "--include-timing", "--canonical",
                    "--require-resource-intervals" if prefix == "measured_" else "--include-resources",
                )
                self.assertEqual((code, stderr), (0 if met else 1, ""))
                report = json.loads(stdout)
                self.assertIs(report["ok"], met)
                self.assertEqual(sha256(stdout.encode()).hexdigest(), seeded[prefix + "report_sha256"])
                self.assertEqual(report["timing_summary"]["run_count"], 7)
                worlds = {world["name"]: world for world in report["worlds"]}
                self.assertEqual([name for name, world in worlds.items() if not world["recorded_outcomes_met"]],
                                 failed)
                slow, = worlds["slow-internet"]["runs"]
                if prefix == "partial_":
                    ghost, = worlds["ghost-internet"]["runs"]
                    self.assertEqual((ghost["dns"]["status"], ghost["dns"]["corroboration_status"]), ("not-met", "corroborated"))
                    self.assertEqual((slow["outcome"], slow["evidence_status"]), ("interrupted", "partial"))
                    self.assertIsNone(slow["supervisor_wait"])
                    continue
                self.assertEqual(slow["dns"]["status"], "corroborated" if met else "recorded-timeout")
                self.assertEqual(slow["http"]["status"], "corroborated")
                for world in worlds.values():
                    for run in world["runs"]:
                        self.assertIs(run["matches"], True)
                        self.assertEqual(run["supervisor_wait"]["exit_code"], run["recorded_exit_code"])
                if met:
                    self._check_slow_evidence(slow, worlds["slow-internet"]["required_coverage"])

    def _check_slow_evidence(self, run, required):
        bundle = EvidenceBundle.open(self.candidate, run["experiment_id"])
        events = {event.event_id: event for event in bundle.verify()}
        complete = {(row.collector_id, row.event_type.value) for row in bundle.manifest.coverage
                    if row.status == CoverageStatus.COMPLETE}
        for scope in required:
            self.assertIn((scope["collector_id"], scope["event_type"]), complete)
        self.assertTrue(bundle.inspect(RawReference.from_mapping(run["supervisor_wait"]["raw_ref"])))
        for protocol in ("dns", "http"):
            pair, = run[protocol]["independent"]["pairs"]
            for side in ("request", "response"):
                reference = RawReference.from_mapping(pair[side]["raw_ref"])
                self.assertEqual(events[pair[side]["event_id"]].raw_ref, reference)
                self.assertTrue(bundle.inspect(reference))
