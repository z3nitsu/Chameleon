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
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.research_api import ResearchAPI
from chameleon.windows_bundle import import_windows_trace
from chameleon.windows_observation import review_observation
from chameleon.windows_observation_plan import _receipt, read_observation_plan
from chameleon.worlds import load_world
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_deployment import VM_UUID
from test_windows_observation import CHANGED, CONTROL, FOLDER, SID
from test_windows_observation_review import IMAGE, KEY, UDP, event
from test_windows_sysmon import GUID, sysmon_context, sysmon_trace
from test_windows_trace import line


ROOT = Path(__file__).resolve().parents[1]
FIRST, SECOND, CHANGE = "11" * 16, "22" * 16, "33" * 16
SID_PIN = digest(SID.encode("ascii"))


def study_receipt(**changes):
    """Use only portable synthetic inputs to test the reader on both platforms."""
    pin = digest(pe_image(3))
    inputs = {
        "deployment_sha256": "ab" * 32, "provider_sha256": "cd" * 32, "collector_sha256": "ef" * 32,
        "collector_config_sha256": "12" * 32, "application_sha256": pin, "user_sid_sha256": SID_PIN,
        "computer_sha256": digest(b"lab.example"),
    }
    for condition in ("control", "changed"):
        raw = line(dict(schema_version=1, application_sha256=pin, image=IMAGE,
                        command_line=f'"{IMAGE}" --{condition}', current_directory=FOLDER + "\\"))
        inputs[condition + "_invocation_sha256"] = digest(raw)
    values = dict(vm_uuid=VM_UUID, snapshot_name="frozen", snapshot_sha256="af" * 32, inputs=inputs,
                  world=load_world(ROOT / "examples/blackout.v1.json").settings(),
                  control_ids=[FIRST, SECOND], changed_ids=[CHANGE])
    return _receipt(**(values | changes))


def study_inputs(root, *, controls, candidates, edits=None, computer="lab.EXAMPLE", control_computer="LAB.example",
                 other_world=False, quoted=True, drive="C", lab=None, world=None, users=None, levels=None):
    """Prepare the same synthetic sources for library and installed CLI imports."""
    app = root / "private-app.exe"
    app.write_bytes(pe_image(3))
    pin = digest(app.read_bytes())
    invocations, records = {}, {}
    for condition, ids in (("control", controls), ("changed", candidates)):
        changed = condition == "changed"
        image = drive + IMAGE[1:] if changed else IMAGE
        directory = image.rsplit("\\", 1)[0] + "\\"
        command = f'"{image}" --{condition}' if quoted or not changed else f"{image} --{condition}"
        invocation = root / f"private-{condition}.json"
        invocation.write_bytes(line(dict(schema_version=1, application_sha256=pin, image=image,
                                         command_line=command, current_directory=directory)))
        invocations[condition] = invocation, digest(invocation.read_bytes())
        for run in sorted(ids):
            guid = GUID.replace("0123", run[:4])
            rows = {
                1: event(1, 1, Hashes="SHA256=" + pin, CommandLine=command, CurrentDirectory=directory,
                         User=(users or {}).get(run), IntegrityLevel=(levels or {}).get(run)),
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
            if lab is not None:
                data["lab"] = lab
            if world is not None:
                data["world"] = world
            if changed and other_world:
                data["world"] = load_world(ROOT / "examples/ghost-internet.v1.json").settings()
            records[run] = condition, line(data), trace
    return (app, pin), invocations, records


def prepare_study(root, *, controls=(SECOND, FIRST), candidates=(CHANGE,), **options):
    """Seal distinct launches, save a strict comparison and retain independent review receipts."""
    (app, pin), invocations, records = study_inputs(root, controls=controls, candidates=candidates, **options)
    report = root / "private-report.json"
    args = ["evidence", "review-windows-study", str(root), "--windows-application", str(app), pin]
    receipts = {"control": [], "changed": []}
    for condition, (invocation, launch_pin) in invocations.items():
        args.extend([f"--{condition}-invocation", str(invocation), launch_pin])
    for run, (condition, context, trace) in records.items():
        invocation, launch_pin = invocations[condition]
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

    def planned(self, receipt, *, pin=None, raw=None):
        path = self.root / "private-plan.json"
        path.write_bytes(canonical_json(receipt) if raw is None else raw)
        return [*self.args, "--study-plan", str(path), pin or receipt["plan_sha256"]]

    def test_collector_profile_plan_preserves_legacy_bytes_and_binds_the_policy(self):
        path = Path(self.enterContext(TemporaryDirectory(prefix="private-study-"))).resolve() / "plan.json"
        legacy = study_receipt()
        self.assertEqual(digest(canonical_json(legacy)),
                         "04365bb4065cd6e0d89501ced3bf7595add37985560c3c02a446e8a7ad715d87")
        self.assertEqual(legacy, study_receipt(require_collector_profile=False))
        receipt = study_receipt(require_collector_profile=True)
        plan = receipt["plan"]
        self.assertEqual((plan["schema_version"], plan["collector_window"]), (2, "sysmon-v2"))
        self.assertEqual(plan["inputs"], legacy["plan"]["inputs"])
        self.assertNotEqual(plan["lab"]["binding_sha256"], legacy["plan"]["lab"]["binding_sha256"])
        for saved in (legacy, receipt):
            self.assertEqual(saved["plan_sha256"], digest(canonical_json(saved["plan"])))
            path.write_bytes(canonical_json(saved))
            self.assertEqual(read_observation_plan(path, saved["plan_sha256"]), saved["plan"])
        path.write_bytes(canonical_json(legacy))
        with self.assertRaises(EvidenceError):
            read_observation_plan(path, receipt["plan_sha256"])

    def test_rehashed_profile_plan_cannot_omit_or_replace_the_required_policy(self):
        path = Path(self.enterContext(TemporaryDirectory(prefix="private-study-"))).resolve() / "plan.json"
        receipt = study_receipt(require_collector_profile=True)
        plan = receipt["plan"]
        legacy = study_receipt()["plan"]
        strict = study_receipt(require_collector_profile=True, require_prelaunch=True)["plan"]
        for altered in (
            {key: value for key, value in plan.items() if key != "collector_window"},
            plan | {"collector_window": "sysmon-v1"}, plan | {"collector_window": None},
            plan | {"schema_version": 1}, plan | {"lab": legacy["lab"]},
            legacy | {"collector_window": "sysmon-v2"},
            {key: value for key, value in strict.items() if key != "require_prelaunch"},
            strict | {"require_prelaunch": 1}, strict | {"require_prelaunch": False},
            strict | {"collector_window": "sysmon-v3"}, strict | {"lab": plan["lab"]},
            plan | {"require_prelaunch": True},
        ):
            pin = digest(canonical_json(altered))
            path.write_bytes(canonical_json(receipt | {"plan": altered, "plan_sha256": pin}))
            with self.subTest(pin=pin), self.assertRaises(EvidenceError):
                read_observation_plan(path, pin)

    def test_matching_plan_preserves_partial_trials_and_legacy_output(self):
        receipt = study_receipt()
        self.prepare(lab=receipt["plan"]["lab"], edits={CHANGE: {8: None}})
        previous = self.review()
        self.assertEqual(previous["schema_version"], 1)
        self.assertNotIn("plan_sha256", previous)
        result = self.review(args=self.planned(receipt))
        self.assertEqual(result["profile_status"], "incomplete")
        self.assertIn("Collector windows remain unverified", " ".join(result["limitations"]))
        self.assertEqual(result, previous | {"schema_version": 2, "plan_sha256": receipt["plan_sha256"]})

    def test_changed_file_conflict_outweighs_gaps_without_losing_deletion_count(self):
        for kind, fields in (
            (26, {"Hashes": "SHA256=" + digest(b"Chameleon\r\n")}),
            (23, {"IsExecutable": "true", "Hashes": "SHA256=" + digest(b"Chameleon\n")}),
        ):
            with self.subTest(kind=kind):
                deletion = event(kind, 8, TargetFilename=CHANGED, **fields)
                self.prepare(edits={SECOND: {9: None}, CHANGE: {8: deletion}})
                result = self.review()
                self.assertEqual(result["profile_status"], "divergent")
                cohort = result["cohorts"]["changed"]
                self.assertEqual(cohort["observed_runs"]["changed-delete"], 1)
                self.assertEqual(cohort["trials"][0]["unexpected"], ["windows-8"])

    def test_rebuilt_plan_must_match_each_condition_and_the_entire_lab(self):
        receipt = study_receipt()
        plan = receipt["plan"]
        self.prepare(lab=plan["lab"])
        self.review(1, args=self.planned(receipt, pin="0" * 64))
        for edits in (
            {"control_ids": [FIRST, CHANGE], "changed_ids": [SECOND]}, {"changed_ids": [CHANGE, "44" * 16]},
            {"snapshot_sha256": "1" * 64}, {"snapshot_name": "other"}, {"vm_uuid": "33333333-1111-2222-3333-123456789012"},
            {"world": plan["world"] | {"experiment": {"restore_snapshot": True, "timeout_seconds": 59}}},
            *({"inputs": plan["inputs"] | {name: "99" * 32}} for name in plan["inputs"]),
        ):
            with self.subTest(fields=tuple(edits)):
                self.review(1, args=self.planned(study_receipt(**edits)))
        self.prepare(lab=plan["lab"], computer="private-other", control_computer="private-other")
        self.review(1, args=self.planned(receipt))

    def test_a_plan_pins_the_supplied_sid_and_exact_invocation_bytes(self):
        receipt = study_receipt()
        self.prepare(lab=receipt["plan"]["lab"])
        args = self.planned(receipt)
        args[args.index("--user-sid-sha256") + 1] = "9" * 64
        self.review(1, args=args)
        for option in ("--control-invocation", "--changed-invocation"):
            args = self.planned(receipt)
            index = args.index(option) + 1
            alternate = self.root / "private-variant.json"
            alternate.write_bytes(b" " + Path(args[index]).read_bytes())
            args[index:index + 2] = [str(alternate), digest(alternate.read_bytes())]
            self.review(args=args[:-3])
            self.review(1, args=args)

    def test_modified_envelope_or_rehashed_inconsistent_plan_never_falls_back_to_unplanned(self):
        receipt = study_receipt()
        plan = receipt["plan"]
        self.prepare(lab=plan["lab"])
        for edits in ({"execution_allowed": True}, {"live_verified": 0}, {"ok": 1}, {"extra": "private-key"}):
            self.review(1, args=self.planned(receipt | edits))
        for edits in ({"schema_version": True}, {"world_sha256": "0" * 64}, {"control_ids": [SECOND, FIRST]},
                      {"lab": plan["lab"] | {"binding_sha256": "0" * 64}}):
            altered = plan | edits
            self.review(1, args=self.planned(receipt | {"plan": altered, "plan_sha256": digest(canonical_json(altered))}))
        for raw in (b'{"private-key":1,"private-key":2}', b'{"plan":[]}', b" " * 65537):
            self.review(1, args=self.planned(receipt, raw=raw))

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

    def test_start_user_consistency_is_independent_of_the_registry_target(self):
        alice, bob = r"LAB\private-alice", r"LAB\private-bob"
        receipt = study_receipt()
        for users, status in (
            ((alice, alice, bob), 1), ((alice, bob, alice), 1), ((None, alice, alice), 1),
            ((alice, alice, "-"), 1), ((None, "-", None), 0), ((alice, alice.lower(), alice.upper()), 0),
            ((alice, " ", alice), 1),
            ((alice + "ß", alice + "ss", alice + "ß"), 1),
        ):
            self.prepare(users=dict(zip((FIRST, SECOND, CHANGE), users, strict=True)), lab=receipt["plan"]["lab"])
            for args in (None, self.planned(receipt)):
                with self.subTest(users=users, planned=args is not None):
                    result = self.review(status, args=args)
                    if not status:
                        self.assertEqual(result["profile_status"], "matching")
                    output = json.dumps(result).lower()
                    for user in (alice, bob, alice.lower(), alice.upper(), bob.lower(), bob.upper()):
                        self.assertNotIn(digest(user.encode()), output)

    def test_start_user_case_variant_cannot_hide_a_mixed_account_study(self):
        start = event(1, 1, Hashes="SHA256=" + digest(pe_image(3)), CommandLine=f'"{IMAGE}" --changed',
                      CurrentDirectory=FOLDER + "\\", user=r"LAB\private-account")
        self.prepare(edits={CHANGE: {1: start}})
        self.assertIn("recorded launch user", self.review(1)["error"])

    def test_same_recorded_user_cannot_mask_a_change_in_launch_integrity(self):
        receipt = study_receipt()
        ids = (FIRST, SECOND, CHANGE)
        for levels, status in (
            (("Medium", "Medium", "High"), 1), (("Low", "Medium", "Medium"), 1),
            (("Medium", None, "Medium"), 1), (("Medium", "Medium", "-"), 1),
            ((None, " ", "-"), 0), (("Medium", "medium", "MEDIUM"), 0),
            (("private-level",) * 3, 0),
        ):
            self.prepare(users=dict.fromkeys(ids, r"LAB\private-alice"), levels=dict(zip(ids, levels, strict=True)),
                         lab=receipt["plan"]["lab"])
            for args in (None, self.planned(receipt)):
                with self.subTest(levels=levels, planned=args is not None):
                    result = self.review(status, args=args)
                    if status:
                        self.assertIn("integrity level", result["error"])
                    else:
                        self.assertEqual(result["profile_status"], "matching")
                        self.assertNotIn("integritylevel", json.dumps(result).lower())

    def test_integrity_field_alias_cannot_hide_a_different_launch(self):
        start = event(1, 1, Hashes="SHA256=" + digest(pe_image(3)), CommandLine=f'"{IMAGE}" --changed',
                      CurrentDirectory=FOLDER + "\\", integrityLevel="private-other")
        self.prepare(edits={CHANGE: {1: start}})
        self.assertIn("integrity level", self.review(1)["error"])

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
        for extra in (["--user-sid-sha256", SID], ["--user-sid", SID], ["--comparison", "private-file"],
                      ["--study-plan", "private-path"], ["--study-plan", "private-path", "private-pin"] * 2):
            with self.subTest(extra=extra):
                err = StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                    main(self.args + extra)
                self.assertEqual(caught.exception.code, 2)
                self.assertNotIn(SID, err.getvalue())
                self.assertNotIn("private-", err.getvalue())
