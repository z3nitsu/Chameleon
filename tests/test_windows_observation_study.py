# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline study review with repeated synthetic Sysmon controls and a known change."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence_manifest import canonical_json
from chameleon.research_api import ResearchAPI
from chameleon.windows_bundle import import_windows_trace
from chameleon.windows_observation import review_observation
from chameleon.worlds import load_world
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_observation import CHANGED, CONTROL, FOLDER, SID
from test_windows_observation_review import IMAGE, KEY, UDP, event
from test_windows_sysmon import GUID, sysmon_context, sysmon_trace
from test_windows_trace import line


ROOT = Path(__file__).resolve().parents[1]
FIRST, SECOND, CHANGE = "11" * 16, "22" * 16, "33" * 16
SID_PIN = digest(SID.encode("ascii"))


def prepare_study(root, *, controls=(SECOND, FIRST), candidates=(CHANGE,), edits=None, computer="lab.EXAMPLE",
                  control_computer="LAB.example", other_world=False, quoted=True, drive="C"):
    """Seal distinct launches, save a strict comparison and retain independent review receipts."""
    app = root / "private-app.exe"
    app.write_bytes(pe_image(3))
    pin = digest(app.read_bytes())
    report = root / "private-report.json"
    args = ["evidence", "review-windows-study", str(root), "--windows-application", str(app), pin]
    receipts = {}
    for condition, ids in (("control", controls), ("changed", candidates)):
        changed = condition == "changed"
        image = drive + IMAGE[1:] if changed else IMAGE
        directory = image.rsplit("\\", 1)[0] + "\\"
        command = f'"{image}" --{condition}' if quoted or not changed else f"{image} --{condition}"
        invocation = root / f"private-{condition}.json"
        invocation.write_bytes(line(dict(schema_version=1, application_sha256=pin, image=image,
                                         command_line=command, current_directory=directory)))
        launch_pin = digest(invocation.read_bytes())
        args.extend([f"--{condition}-invocation", str(invocation), launch_pin])
        receipts[condition] = []
        for run in sorted(ids):
            guid = GUID.replace("0123", run[:4])
            rows = {
                1: event(1, 1, Hashes="SHA256=" + pin, CommandLine=command, CurrentDirectory=directory),
                2: event(11, 2, TargetFilename=CONTROL), 3: event(26, 3, TargetFilename=CONTROL),
                4: event(12, 4, TargetObject=KEY), 5: event(3, 5, **UDP), 9: event(5, 9),
            }
            if changed:
                rows.update({7: event(11, 7, TargetFilename=CHANGED), 8: event(23, 8, TargetFilename=CHANGED)})
            rows.update((edits or {}).get(run, {}))
            trace = sysmon_trace(*(rows[n] for n in sorted(rows) if rows[n] is not None))
            machine = computer if changed else control_computer
            trace = trace.replace(GUID.encode(), guid.encode()).replace(b"LAB.example", machine.encode())
            if changed:
                trace = trace.replace(FOLDER.encode(), (drive + FOLDER[1:]).encode())
            data = sysmon_context(trace, experiment_id=run, application_sha256=pin, computer=machine,
                                  root_process_guid=guid, registry_views={"4": "64-bit"} if rows[4] else {})
            if changed and other_world:
                data["world"] = load_world(ROOT / "examples/ghost-internet.v1.json").settings()
            context = line(data)
            sealed = import_windows_trace(root, context, trace, context_sha256=digest(context))
            receipts[condition].append(review_observation(
                root, run, manifest_sha256=sealed.sha256, application=app, application_sha256=pin,
                invocation=invocation, invocation_sha256=launch_pin, condition=condition, user_sid_sha256=SID_PIN,
            ))
    comparison = ResearchAPI(root).compare(list(controls), list(candidates)).to_dict()
    report.write_bytes(canonical_json({"ok": True, **comparison}) + b"\n")
    args.extend(["--comparison", str(report), digest(report.read_bytes()), "--user-sid-sha256", SID_PIN])
    return args, receipts


class WindowsObservationStudyTests(unittest.TestCase):
    def prepare(self, **options):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-study-"))).resolve()
        self.args, self.receipts = prepare_study(self.root, **options)

    def review(self, status=0, *, args=None):
        def snapshot():
            return {p: p.read_bytes() if p.is_file() else None for p in self.root.rglob("*")}

        before = snapshot()
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args or self.args)
        self.assertEqual(snapshot(), before)
        self.assertEqual(code, status, err.getvalue())
        self.assertEqual((out if status else err).getvalue(), "")
        raw = (err if status else out).getvalue()
        for private in ("private-", "ChameleonFixture", SID, "LAB.example", "11114567-89ab"):
            self.assertNotIn(private.casefold(), raw.casefold())
        result = json.loads(raw)
        self.assertIs(result["ok"], status == 0)
        if not status:
            self.assertEqual(raw.encode(), canonical_json(result) + b"\n")
            self.assertEqual(result["mode"], "offline-windows-study")
            self.assertEqual(result["report_sha256"], self.args[self.args.index("--comparison") + 2])
            self.assertIs(result["execution_allowed"], False)
            self.assertEqual(result["evidence_status"], "partial")
            for field in ("containment", "outcome", "cleanup"):
                self.assertEqual(result[field], "unverified")
            for condition, trials in self.receipts.items():
                cohort = result["cohorts"][condition]
                if args is None:
                    self.assertEqual(cohort["trials"], trials)
                for operation in ("changed-create-or-overwrite", "changed-delete", "loopback-attempt",
                                  "registry-key-create", "process-exit"):
                    count = sum(any(row["operation"] == operation for row in trial["observations"])
                                for trial in cohort["trials"])
                    self.assertEqual(cohort["observed_runs"][operation], count)
        return result

    def test_matching_study_keeps_individual_receipts_and_portable_cli_bytes(self):
        self.prepare()
        result = self.review()
        self.assertEqual(result["profile_status"], "matching")
        response = subprocess.run([sys.executable, "-B", "-m", "chameleon", *self.args], cwd=ROOT,
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        self.assertEqual((response.returncode, response.stderr), (0, b""))
        self.assertEqual(response.stdout, canonical_json(result) + b"\n")

    def test_missing_events_and_duplicate_records_count_at_most_once_per_trial(self):
        edits = {CHANGE: {4: None, 7: None, 8: None, 9: None}}
        self.prepare(edits=edits)
        self.assertEqual(self.review()["profile_status"], "incomplete")
        edits[SECOND] = {6: event(3, 6, **UDP)}
        self.prepare(edits=edits)
        self.assertEqual(self.review()["profile_status"], "divergent")

    def test_repeated_changes_preserve_gaps_and_keep_the_exact_receipt_budget(self):
        last = "44" * 16
        self.prepare(candidates=(last, CHANGE), edits={last: {8: None}})
        result = self.review()
        self.assertEqual(result["profile_status"], "incomplete")
        changed = result["cohorts"]["changed"]
        self.assertEqual([trial["experiment_id"] for trial in changed["trials"]], [CHANGE, last])
        self.assertEqual(changed["observed_runs"]["changed-create-or-overwrite"], 2)
        self.assertEqual(changed["observed_runs"]["changed-delete"], 1)
        limit = len(canonical_json(result)) + 1
        with patch("chameleon.windows_observation_study.MAX_REPORT_BYTES", limit):
            self.assertEqual(self.review(), result)
        for budget in (limit - 1, 1):
            with patch("chameleon.windows_observation_study.MAX_REPORT_BYTES", budget):
                self.review(1)

    def test_wrong_account_digest_marks_the_registry_observations_as_conflicting(self):
        self.prepare()
        result = self.review(args=[*self.args[:-1], "0" * 64])
        self.assertEqual(result["profile_status"], "divergent")
        for cohort in result["cohorts"].values():
            self.assertEqual(cohort["observed_runs"]["registry-key-create"], 0)
            for trial in cohort["trials"]:
                self.assertIn("registry-key-create", trial["missing"])
                self.assertEqual(trial["unexpected"], ["windows-4"])

    def test_individually_valid_trials_can_still_be_incompatible(self):
        for options in ({"controls": (FIRST,)}, {"computer": "private-other"}, {"other_world": True},
                        {"control_computer": "Straße.example", "computer": "STRASSE.example"},
                        {"drive": "D"}, {"quoted": False}):
            with self.subTest(options=options):
                self.prepare(**options)
                self.assertTrue(all(t["profile_status"] == "matching" for group in self.receipts.values() for t in group))
                self.review(1)

    def test_wrong_pins_swapped_launches_and_tampered_evidence(self):
        self.prepare()
        for option in ("--comparison", "--windows-application", "--control-invocation", "--changed-invocation"):
            with self.subTest(option=option):
                args = self.args.copy()
                args[args.index(option) + 2] = "0" * 64
                self.review(1, args=args)
        self.review(1, args=[*self.args[:-1], "private-invalid-digest"])
        args = self.args.copy()
        a, b = args.index("--control-invocation") + 1, args.index("--changed-invocation") + 1
        args[a:a + 2], args[b:b + 2] = args[b:b + 2], args[a:a + 2]
        self.review(1, args=args)
        report = Path(self.args[self.args.index("--comparison") + 1])
        original = report.read_bytes()
        report.write_bytes(canonical_json(json.loads(original) | {"findings": []}))
        args = self.args.copy()
        args[args.index("--comparison") + 2] = digest(report.read_bytes())
        self.review(1, args=args)
        report.write_bytes(original)
        trace = self.root / CHANGE / "artifact-windows-trace.raw"
        trace.write_bytes(trace.read_bytes().replace(b"54321", b"54322"))
        self.review(1)

    def test_syntax_errors_do_not_echo_private_values(self):
        self.prepare()
        for extra in (["--user-sid-sha256", SID], ["--user-sid", SID], ["--comparison", "private-file"]):
            with self.subTest(extra=extra):
                err = StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                    main(self.args + extra)
                self.assertEqual(caught.exception.code, 2)
                self.assertNotIn(SID, err.getvalue())
                self.assertNotIn("private-", err.getvalue())
