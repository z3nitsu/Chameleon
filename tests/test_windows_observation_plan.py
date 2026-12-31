# SPDX-License-Identifier: GPL-3.0-or-later
"""Plan offline Windows observation trials against a synthetic cold snapshot."""

import json
import os
import sys
import unittest

from chameleon.evidence_manifest import canonical_json
from chameleon.windows_observation_plan import read_observation_plan
from chameleon.worlds import load_world
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_deployment import VM_UUID, invoke, replace
from test_windows_gpt import disk, entries
from test_windows_observation import FOLDER, SID
from test_windows_observation_review import IMAGE
from test_windows_observation_study import CHANGE, FIRST, ROOT, SECOND, SID_PIN
import test_windows_restored_files as restored
from test_windows_trace import line


WORLD = ROOT / "examples/blackout.v1.json"
PROVIDER, COLLECTOR, CONFIG = "ab" * 32, "cd" * 32, "ef" * 32


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsObservationPlanTests(unittest.TestCase):
    def setUp(self):
        self.fixture = f = restored.WindowsRestoredFileTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.base = [
            "plan-observation-study", f.cold, *f.binding, "--snapshot-sha256", f.snapshot,
            "--snapshot-name", "windows-control", "--provider-sha256", PROVIDER,
            "--collector-sha256", COLLECTOR, "--collector-config-sha256", CONFIG,
            "--computer", "LAB.example", "--user-sid-sha256", SID_PIN, "--world", WORLD,
        ]
        self.ids = ["--control-ids", SECOND, FIRST, "--changed-ids", CHANGE]
        self.launch = self.invocations()

    def invocations(self, *, subsystem=3, reverse=False, quoted=True, drive="C"):
        image = restored.write(self.fixture.root / "private-app.exe", pe_image(subsystem))
        pin = digest(image.read_bytes())
        args = ["--windows-application", image, pin]
        for condition in ("control", "changed"):
            changed = condition == "changed"
            path = drive + IMAGE[1:] if changed else IMAGE
            flag = "changed" if changed != reverse else "control"
            command = f'"{path}" --{flag}' if quoted or not changed else f"{path} --{flag}"
            raw = line(dict(schema_version=1, application_sha256=pin, image=path, command_line=command,
                            current_directory=path.rsplit("\\", 1)[0] + "\\"))
            file = restored.write(self.fixture.root / f"private-{condition}.json", raw)
            args.extend([f"--{condition}-invocation", file, digest(raw)])
        return args

    def snapshot(self):
        return {p: (p.stat().st_ino, p.stat().st_mode, p.stat().st_mtime_ns,
                    digest(p.read_bytes()) if p.is_file() else None)
                for p in self.fixture.root.rglob("*")}

    def test_reproducible_sorted_plan_binds_verified_inputs_without_disclosing_paths(self):
        before = self.snapshot()
        result = invoke(*self.base, *self.launch, *self.ids)
        ordered = ["--control-ids", FIRST, SECOND, "--changed-ids", CHANGE]
        self.assertEqual(result, invoke(*self.base, *self.launch, *ordered))
        self.assertEqual(before, self.snapshot())
        plan = result["plan"]
        self.assertEqual(result["plan_sha256"], digest(canonical_json(plan)))
        self.assertEqual((plan["control_ids"], plan["changed_ids"]), ([FIRST, SECOND], [CHANGE]))
        world = load_world(WORLD)
        self.assertEqual((plan["world"], plan["world_sha256"]), (world.settings(), world.sha256))
        lab, inputs = plan["lab"], plan["inputs"]
        self.assertEqual((lab["vm_uuid"], lab["snapshot_name"], lab["baseline_sha256"]),
                         (VM_UUID, "windows-control", self.fixture.snapshot))
        self.assertEqual((inputs["provider_sha256"], inputs["collector_config_sha256"]), (PROVIDER, CONFIG))
        self.assertEqual((inputs["deployment_sha256"], inputs["application_sha256"]), (self.fixture.pin, self.launch[2]))
        self.assertRegex(inputs["computer_sha256"], r"^[0-9a-f]{64}$")
        for private in ("LAB.example", FOLDER, SID, "windows_observation.exe", "--control", "--changed"):
            self.assertNotIn(json.dumps(private)[1:-1].casefold(), json.dumps(result).casefold())

    def test_require_collector_profile_is_an_explicit_single_plan_option(self):
        args = self.base + self.launch + self.ids
        flag = "--require-collector-profile"
        before = self.snapshot()
        legacy = invoke(*args)["plan"]
        receipt = invoke(*args, flag)
        invoke(*args, flag, flag, expected=2)
        self.assertEqual(before, self.snapshot())
        plan = receipt["plan"]
        self.assertEqual(legacy["schema_version"], 1)
        self.assertNotIn("collector_window", legacy)
        self.assertEqual(plan, legacy | {"schema_version": 2, "collector_window": "sysmon-v2", "lab": plan["lab"]})
        self.assertNotEqual(plan["lab"]["binding_sha256"], legacy["lab"]["binding_sha256"])
        path = restored.write(self.fixture.root / "private-plan.json", canonical_json(receipt))
        self.assertEqual(read_observation_plan(path, receipt["plan_sha256"]), plan)

    def test_initial_pair_is_bound_separately_and_requires_the_profile_option(self):
        args = self.base + self.launch + self.ids
        flag = "--accept-initial-collector-pair"
        invoke(*args, flag, expected=1)
        args.append("--require-collector-profile")
        invoke(*args, flag, flag, expected=2)
        previous = invoke(*args)["plan"]
        receipt = invoke(*args, flag)
        path = restored.write(self.fixture.root / "private-plan.json", canonical_json(receipt))
        current = read_observation_plan(path, receipt["plan_sha256"])
        self.assertEqual((current["schema_version"], current["collector_window"]), (3, "sysmon-v3"))
        self.assertNotEqual(previous["lab"]["binding_sha256"], current["lab"]["binding_sha256"])

    def test_prelaunch_is_bound_for_both_profile_policies(self):
        args = self.base + self.launch + self.ids
        flag = "--require-prelaunch"
        invoke(*args, flag, expected=1)
        args.append("--require-collector-profile")
        invoke(*args, flag, flag, expected=2)
        bindings = set()
        for policy, extra in (("sysmon-v2", []), ("sysmon-v3", ["--accept-initial-collector-pair"])):
            previous = invoke(*args, *extra)
            receipt = invoke(*args, *extra, flag)
            path = restored.write(self.fixture.root / f"{policy}.json", canonical_json(receipt))
            plan = read_observation_plan(path, receipt["plan_sha256"])
            self.assertEqual((plan["schema_version"], plan["collector_window"]), (4, policy))
            self.assertIs(plan["require_prelaunch"], True)
            self.assertNotIn("require_prelaunch", previous["plan"])
            self.assertNotEqual(receipt["plan_sha256"], previous["plan_sha256"])
            bindings.update((plan["lab"]["binding_sha256"], previous["plan"]["lab"]["binding_sha256"]))
        self.assertEqual(len(bindings), 4)

    def test_check_staged_collector_against_the_cold_snapshot_plan(self):
        root = self.fixture.root
        binary = pe_image(3) + b"collector"
        profile = (ROOT / "fixtures/windows_observation_sysmon.xml").read_bytes()
        collector = restored.write(root / "private-collector.exe", binary)
        config = restored.write(root / "private-config.xml", profile)
        base = replace(self.base, "--collector-sha256", digest(binary))
        receipt = invoke(*replace(base, "--collector-config-sha256", digest(profile)), *self.launch, *self.ids)
        plan = restored.write(root / "private-plan.json", canonical_json(receipt))
        args = ["verify-study-collector", "--study-plan", plan, receipt["plan_sha256"],
                "--collector", collector, "--collector-config", config, *self.launch[3:]]
        before = self.snapshot()
        self.assertEqual(invoke(*args)["plan_sha256"], receipt["plan_sha256"])
        self.assertEqual(before, self.snapshot())
        alias = root / "private-alias"
        alias.hardlink_to(config)
        invoke(*args, expected=1)

    def test_independent_enrollment_changes_alter_the_binding(self):
        original = invoke(*self.base, *self.launch, *self.ids)["plan"]["lab"]["binding_sha256"]
        for flag in ("--provider-sha256", "--collector-sha256", "--collector-config-sha256", "--user-sid-sha256",
                     "--computer"):
            with self.subTest(flag=flag):
                value = "OTHER.example" if flag == "--computer" else "f1" * 32
                result = invoke(*replace(self.base, flag, value), *self.launch, *self.ids)
                self.assertNotEqual(result["plan"]["lab"]["binding_sha256"], original)

    def test_cohort_cardinality_and_ids_are_checked_across_both_conditions(self):
        args = self.base + self.launch
        for controls, changed in (
            ([FIRST], [CHANGE]), ([FIRST, FIRST], [CHANGE]), ([FIRST, SECOND], [FIRST]),
            ([FIRST, SECOND], [CHANGE, CHANGE]), ([FIRST, SECOND], ["A" * 32]),
            ([FIRST, SECOND], [CHANGE[:-1]]), ([f"{n:032x}" for n in range(1, 10)], [CHANGE]),
        ):
            with self.subTest(controls=controls, changed=changed):
                invoke(*args, "--control-ids", *controls, "--changed-ids", *changed, expected=1)
        invoke(*args, "--control-ids", FIRST, SECOND, expected=2)
        invoke(*args, *self.ids, "--control-ids", FIRST, SECOND, expected=2)

    def test_both_pinned_launches_must_use_the_same_console_fixture_and_blackout(self):
        invoke(*self.base, *self.launch[:-3], *self.ids, expected=2)
        for index in (2, 5, 8):
            changed = self.launch.copy()
            changed[index] = "0" * 64
            invoke(*self.base, *changed, *self.ids, expected=1)
        other = replace(self.base, "--world", ROOT / "examples/ghost-internet.v1.json")
        invoke(*other, *self.launch, *self.ids, expected=1)
        for options in ({"subsystem": 2}, {"reverse": True}, {"quoted": False}, {"drive": "D"}):
            with self.subTest(options=options):
                invoke(*self.base, *self.invocations(**options), *self.ids, expected=1)

    def test_valid_snapshot_digest_does_not_replace_required_partition_types(self):
        f = self.fixture
        for slot in (0, 127):
            with self.subTest(slot=slot):
                table = entries()
                table[slot * 128:(slot + 1) * 128] = bytes(128)
                source, cold = f.root / "source", f.root / f"missing-{slot}"
                restored.write(source / "disk.raw", disk(table))
                pin = invoke("capture-snapshot", source, cold, *f.binding)["snapshot_sha256"]
                args = replace(self.base, "--snapshot-sha256", pin)
                args[1] = cold
                invoke(*args, *self.launch, *self.ids, expected=1)

    def test_wrong_pins_writable_restore_and_corrupt_cold_state_are_never_repaired(self):
        args = self.base + self.launch + self.ids
        before = self.snapshot()
        for flag in ("--deployment-sha256", "--snapshot-sha256"):
            invoke(*replace(args, flag, "0" * 64), expected=1)
        invoke(args[0], self.fixture.state, *args[2:], expected=1)
        self.assertEqual(before, self.snapshot())
        tpm = self.fixture.cold / "tpm2-00.permall"
        tpm.chmod(0o600)
        writable = self.snapshot()
        invoke(*args, expected=1)
        self.assertEqual(writable, self.snapshot())
        tpm.write_bytes(b"x" * tpm.stat().st_size)
        tpm.chmod(0o400)
        damaged = self.snapshot()
        invoke(*args, expected=1)
        self.assertEqual(damaged, self.snapshot())

    def test_study_review_binds_the_saved_comparison_to_the_planned_provider(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO

        from chameleon.__main__ import main
        from test_windows_observation_study import prepare_study

        receipt = invoke(*self.base, *self.launch, *self.ids)
        plan = receipt["plan"]
        path = restored.write(self.fixture.root / "private-plan.json", canonical_json(receipt) + b"\n")
        evidence = self.fixture.root / "private-evidence"
        evidence.mkdir(mode=0o700)
        args, _ = prepare_study(evidence, lab=plan["lab"], world=plan["world"])
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([*args, "--study-plan", str(path), receipt["plan_sha256"]])
        self.assertEqual((code, err.getvalue()), (0, ""))
        result = json.loads(out.getvalue())
        self.assertIs(result["ok"], True)
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["plan_sha256"], receipt["plan_sha256"])
        self.assertEqual((result["evidence_status"], result["profile_status"]), ("partial", "matching"))

        other = invoke(*replace(self.base, "--provider-sha256", "f1" * 32), *self.launch, *self.ids)
        self.assertNotEqual(other["plan"]["lab"]["binding_sha256"], plan["lab"]["binding_sha256"])
        alternate = restored.write(self.fixture.root / "private-other.json", canonical_json(other) + b"\n")
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([*args, "--study-plan", str(alternate), other["plan_sha256"]])
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertIs(json.loads(err.getvalue())["ok"], False)
