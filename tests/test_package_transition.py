# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in side-by-side upgrade from the published v0.7.0 workspace to a fresh core wheel."""

from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from chameleon.evidence_manifest import canonical_json
from tools.build_package import build_package
from tools.verify_package_install import _ROOT, _read_wheel, _subprocess_env, verify_package_install
from test_windows_observation_study import CHANGE, FIRST, SECOND, SID_PIN, study_inputs, study_receipt


_PREVIOUS = "chameleon_research-0.7.0-py3-none-any.whl"
_PREVIOUS_SHA256 = "2471299c66e8bae254a220aaee19b3f74d846b5900042173e6c28b98ce8fc1c7"
_SCRIPTS = "Scripts" if os.name == "nt" else "bin"
_SUFFIX = ".exe" if os.name == "nt" else ""


def _inventory(root: Path) -> dict[str, str]:
    return {item.relative_to(root).as_posix(): sha256(item.read_bytes()).hexdigest()
            for item in root.rglob("*") if item.is_file()}


@unittest.skipUnless(os.environ.get("CHAMELEON_V070_WHEEL"), "Requires the pinned 0.7.0 workspace wheel")
class PackageTransitionTests(unittest.TestCase):
    def run_command(self, *args, refusal=False):
        completed = subprocess.run(
            args, cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=120,
        )
        self.assertEqual(completed.returncode, 1 if refusal else 0, completed.stderr[-512:])
        if refusal:
            self.assertFalse(completed.stdout)
            self.assertIs(json.loads(completed.stderr)["ok"], False)
        return completed.stdout

    def test_select_upgrade_rollback_and_reselect_without_modifying_the_study(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="upgrade-"))).resolve()
        self.assertFalse(self.root.is_relative_to(_ROOT))
        self.environment = _subprocess_env(self.root)
        previous, current = self.root / "previous", self.root / "current"
        # Install only a private snapshot of the exact published release.
        release = _read_wheel(Path(os.environ["CHAMELEON_V070_WHEEL"]).absolute())
        self.assertEqual(sha256(release).hexdigest(), _PREVIOUS_SHA256)
        archive = self.root / _PREVIOUS
        archive.write_bytes(release)
        self.run_command(sys.executable, "-I", "-B", "-m", "venv", previous)
        pip = ("-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir")
        self.run_command(previous / _SCRIPTS / f"python{_SUFFIX}", *pip, "install", "--no-index", "--no-deps",
                         "--no-compile", archive)
        old = previous / _SCRIPTS / f"chameleon{_SUFFIX}"
        old_launcher = sha256(old.read_bytes()).hexdigest()
        study = self.root / "study"
        created = json.loads(self.run_command(old, "demo", "comparison", study))
        original = _inventory(study)
        self.assertEqual(created["report_sha256"], original["comparison.json"])
        self.assertEqual((len(created["baseline"]), len(created["candidate"])), (3, 2))
        report = study / "comparison.json"
        altered = self.root / "altered.json"
        data = json.loads(report.read_bytes())
        deletion, = [row for row in data["findings"] if row["event_type"] == "file-delete"]
        self.assertEqual(deletion["classification"], "indeterminate")
        deletion["classification"] = "baseline-only"
        altered.write_bytes(canonical_json(data) + b"\n")

        wheel = build_package(self.root)
        pin = sha256(wheel.read_bytes()).hexdigest()
        version = wheel.name.split("-")[1]
        core = self.root / f"chameleon-{version}-core.zip"
        with ZipFile(core, "x") as container:
            container.write(wheel, wheel.name)
        outer = sha256(core.read_bytes()).hexdigest()
        receipt = verify_package_install(core, core_zip_sha256=outer, install_venv=current)
        self.assertEqual(receipt["core_zip_sha256"], outer)
        self.assertEqual(receipt["wheel_sha256"], pin)
        self.assertIs(receipt["wheel_sha256_pinned"], False)
        self.assertIs(receipt["runtime_verified"], True)
        new = current / _SCRIPTS / f"chameleon{_SUFFIX}"
        for environment in (previous, current):
            self.run_command(environment / _SCRIPTS / f"python{_SUFFIX}", *pip, "check")
        self.run_command(new, "check-install", "--venv", previous, "--wheel-sha256", pin, refusal=True)
        self.run_command(new, "check-install", "--venv", current, "--wheel-sha256", _PREVIOUS_SHA256, refusal=True)
        self.run_command(new, "check-install", "--venv", current, "--wheel-sha256", outer, refusal=True)

        for launcher in (old, new, old, new):
            self.assertEqual(sha256(old.read_bytes()).hexdigest(), old_launcher)
            if launcher == new:
                result = json.loads(self.run_command(new, "check-install", "--venv", current, "--wheel-sha256", pin))
                self.assertEqual(result["version"], receipt["version"])
                self.assertEqual(result["wheel_sha256"], pin)
            verified = json.loads(self.run_command(launcher, "verify-report", report, study / "evidence"))
            self.assertIs(verified["ok"], True)
            for key in ("report_sha256", "baseline", "candidate", "kind"):
                self.assertEqual(verified[key], created[key])
            self.run_command(launcher, "verify-report", altered, study / "evidence", refusal=True)
            self.assertEqual(_inventory(study), original)

        self.check_windows_study(old, new)
        self.assertEqual(_inventory(study), original)

    def check_windows_study(self, old, new):
        """Import with the new console, then switch versions with the sealed files in place."""
        source, evidence = self.root / "sources", self.root / "windows"
        source.mkdir(mode=0o700)
        evidence.mkdir(mode=0o700)
        gap = "44" * 16
        controls, changes = [FIRST, SECOND], [CHANGE, gap]
        receipt = study_receipt(changed_ids=changes)
        plan = source / "study.json"
        plan.write_bytes(canonical_json(receipt))
        application, launches, records = study_inputs(
            source, controls=controls, candidates=changes, edits={gap: {8: None}}, lab=receipt["plan"]["lab"],
        )
        options = ("--study-plan", plan, receipt["plan_sha256"], "--windows-application", *application)
        pins = {}
        for run, (condition, context, trace) in records.items():
            description, xml = source / f"{run}.json", source / f"{run}.xml"
            description.write_bytes(context)
            xml.write_bytes(trace)
            args = (description, xml, "--context-sha256", sha256(context).hexdigest(),
                    *options, "--windows-invocation", *launches[condition])
            imported = json.loads(self.run_command(new, "evidence", "import-windows-trace", evidence, *args))
            self.assertEqual(imported["study_check"], {"plan_sha256": receipt["plan_sha256"], "condition": condition})
            self.assertEqual(imported["experiment_id"], run)
            self.assertEqual(imported["evidence_status"], "partial")
            pins[run] = imported["manifest_sha256"]

        report = source / "comparison.json"
        report.write_bytes(self.run_command(new, "compare", evidence, "--baseline", *controls, "--candidate", *changes))
        findings = json.loads(report.read_bytes())["findings"]
        deletion, = [row for row in findings if row["event_type"] == "file-delete"
                     and row["normalized"]["path"].endswith("\\chameleon-changed.tmp")]
        self.assertEqual(deletion["classification"], "indeterminate")
        self.assertEqual(deletion["candidate"]["observed_runs"], 1)
        self.assertEqual(deletion["candidate"]["indeterminate_runs"], 1)
        before = _inventory(source), _inventory(evidence)
        review = (new, "evidence", "review-windows-study", evidence, *options,
                  "--comparison", report, sha256(report.read_bytes()).hexdigest(),
                  "--control-invocation", *launches["control"], "--changed-invocation", *launches["changed"],
                  "--user-sid-sha256", SID_PIN)
        original = self.run_command(*review)
        result = json.loads(original)
        self.assertEqual(result["profile_status"], "incomplete")
        self.assertEqual(result["plan_sha256"], receipt["plan_sha256"])
        self.assertIs(result["execution_allowed"], False)
        cohorts = result["cohorts"]
        self.assertEqual(cohorts["control"]["observed_runs"]["changed-delete"], 0)
        self.assertEqual(cohorts["changed"]["observed_runs"]["changed-delete"], 1)
        complete, partial = cohorts["changed"]["trials"]
        self.assertEqual((complete["profile_status"], partial["missing"]), ("matching", ["changed-delete"]))
        self.assertEqual({trial["experiment_id"]: trial["manifest_sha256"]
                          for group in cohorts.values() for trial in group["trials"]}, pins)
        observed, = [row for row in complete["observations"] if row["operation"] == "changed-delete"]
        reference, = deletion["candidate"]["runs"][0]["references"]
        self.assertEqual((reference["experiment_id"], reference["event_id"]), (CHANGE, "windows-8"))
        self.assertEqual(observed["event_id"], reference["event_id"])
        self.assertEqual(observed["raw_ref"], reference["raw_ref"])
        raw = json.loads(self.run_command(new, "evidence", "inspect", evidence, CHANGE, observed["event_id"],
                                          "--manifest-sha256", pins[CHANGE]))
        ref = observed["raw_ref"]
        expected = records[CHANGE][2][ref["offset"]:ref["offset"] + ref["length"]]
        self.assertIn(b"<EventID>23</EventID><EventRecordID>8</EventRecordID>", expected)
        self.assertIn(b"chameleon-changed.tmp", expected)
        self.assertEqual(b64decode(raw["raw_base64"], validate=True), expected)

        self.run_command(old, "verify-report", report, evidence, refusal=True)
        self.assertEqual((_inventory(source), _inventory(evidence)), before)
        self.assertEqual(self.run_command(*review), original)
        self.assertEqual((_inventory(source), _inventory(evidence)), before)
