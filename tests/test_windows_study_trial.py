# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare and recheck one planned Windows trial without starting a guest."""

import json
import os
from pathlib import Path
from stat import S_IMODE
import sys
import time
import unittest
from unittest.mock import patch

from chameleon.evidence_manifest import canonical_json
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_deployment import invoke, replace
from test_windows_gpt import disk, entries
import test_windows_observation_plan as plans
from test_windows_observation_study import CHANGE, FIRST, ROOT, SECOND
from test_windows_restored_files import STATE, write


class TrialCommandTests(unittest.TestCase):
    def test_prepare_and_verify_require_distinct_arguments_and_never_launch(self):
        args = ["private-trials", "--study-plan", "private-plan", "b" * 64, "--deployment", "private-deployment",
                "--experiment-id", FIRST, "--trial-files", "private-image", "private-control", "private-changed",
                "--collector", "private-sysmon", "--collector-config", "private-profile"]
        pin = ["--trial-sha256", "c" * 64]
        receipt = {"ok": True, "guest_started": False, "execution_allowed": False}
        with patch("chameleon.windows_study_trial.study_trial", autospec=True, return_value=receipt) as check:
            invoke("prepare-study-trial", "private-cold", *args)
            invoke("verify-study-trial", *args, *pin)
            self.assertEqual(check.call_count, 2)
            for call, cold, digest_pin in zip(check.call_args_list, ("private-cold", None), (None, pin[1]), strict=True):
                self.assertEqual(call.args, ("private-trials",))
                self.assertEqual(call.kwargs, {
                    "cold": cold, "trial_sha256": digest_pin, "study_plan": (Path("private-plan"), "b" * 64),
                    "deployment": Path("private-deployment"), "experiment_id": FIRST,
                    "application": Path("private-image"), "control": Path("private-control"),
                    "changed": Path("private-changed"), "collector": Path("private-sysmon"),
                    "collector_config": Path("private-profile"),
                })
            invoke("prepare-study-trial", "private-cold", *args, *pin, expected=2)
            invoke("verify-study-trial", *args, expected=2)
            invoke("verify-study-trial", *args, *pin, *pin, expected=2)
            for command in (["prepare-study-trial", "private-cold", *args], ["verify-study-trial", *args, *pin]):
                invoke(*command, "--experiment-id", SECOND, expected=2)
                invoke(*command, "--authorize-guests", expected=2)
            self.assertEqual(check.call_count, 2)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsStudyTrialTests(unittest.TestCase):
    def setUp(self, provider=plans.PROVIDER):
        self.study = study = plans.WindowsObservationPlanTests()
        self.addCleanup(study.doCleanups)
        study.setUp()
        self.fixture = f = study.fixture
        self.trials = f.root / "private-trials"
        self.trials.mkdir(mode=0o700)
        collector = write(f.root / "private-collector.exe", pe_image(3) + b"collector")
        profile = (ROOT / "fixtures/windows_observation_sysmon.xml").read_bytes()
        config = write(f.root / "private-config.xml", profile)
        base = replace(study.base, "--provider-sha256", provider)
        base = replace(base, "--collector-sha256", digest(collector.read_bytes()))
        base = replace(base, "--collector-config-sha256", digest(profile))
        receipt = invoke(*base, *study.launch, *study.ids)
        plan = write(f.root / "private-plan.json", canonical_json(receipt))
        self.pin = receipt["plan_sha256"]
        app, control, changed = study.launch[1::3]
        self.inputs = (app, control, changed, collector, config, f.plan)
        self.options = ["--study-plan", plan, self.pin, "--deployment", f.plan, "--trial-files", app, control,
                        changed, "--collector", collector, "--collector-config", config]

    def inspection_pin(self, run, digest_pin):
        from chameleon.windows_study_trial import StudyTrialPin

        app, control, changed, collector, config, _ = self.inputs
        return StudyTrialPin(
            study_plan=(self.options[1], self.pin), experiment_id=run, trial_sha256=digest_pin,
            application=app, control=control, changed=changed, collector=collector, collector_config=config,
        )

    def test_claim_requires_matching_assignment_provider_and_separate_inspection_id(self):
        from chameleon.config import ConfigurationError

        f = self.fixture
        f.state = self.trials / FIRST
        pin = self.inspection_pin(FIRST, self.prepare(FIRST)["trial_sha256"])
        args = [str(f.state), f.pin, f.snapshot, plans.PROVIDER, "restore-test"]
        for index, bad in enumerate((str(self.trials / SECOND), "0" * 64, "0" * 64, "0" * 64, SECOND)):
            with self.subTest(index=index), self.assertRaises(ConfigurationError):
                pin.prepare_claim(*args[:index], bad, *args[index + 1:])
        expected = pin.prepare_claim(*args)
        f.reject_unclaimed(trial=pin.prepare_claim(*args[:-1], "another-run"))
        self.inputs[1].write_bytes(b"changed")
        with self.assertRaises(ConfigurationError):
            pin.prepare_claim(*args)
        # Replace the checked path with byte-identical state before acquisition.
        f.state.rename(f.root / "private-preserved")
        f.restore(f.state)
        f.reject_unclaimed(trial=expected)
        self.assert_copy(f.state)

    def prepare(self, run, *, expected=0):
        return invoke("prepare-study-trial", self.fixture.cold, self.trials, "--experiment-id", run,
                      *self.options, expected=expected)

    def verify(self, run, pin, *, expected=0):
        return invoke("verify-study-trial", self.trials, "--experiment-id", run, *self.options,
                      "--trial-sha256", pin, expected=expected)

    def assert_copy(self, path):
        self.assertEqual(S_IMODE(path.stat().st_mode), 0o700)
        self.assertEqual({p.name: p.read_bytes() for p in path.iterdir()}, STATE)
        for name in STATE:
            item = path / name
            self.assertEqual(S_IMODE(item.stat().st_mode), 0o600)
            self.assertEqual(item.stat().st_nlink, 1)
            self.assertFalse(item.samefile(self.fixture.cold / name))

    def test_each_condition_gets_a_private_pinned_copy_without_overwrite(self):
        pins = set()
        for run, condition, invocation in ((FIRST, "control", self.inputs[1]), (CHANGE, "changed", self.inputs[2])):
            with self.subTest(condition=condition):
                prepared = self.prepare(run)
                self.assert_copy(self.trials / run)
                pin = prepared["trial_sha256"]
                self.assertRegex(pin, r"^[0-9a-f]{64}$")
                self.assertNotIn(pin, pins)
                pins.add(pin)
                before = self.study.snapshot()
                _, assignment = self.inspection_pin(run, pin).verify_inputs_for_copy(prepared["copy_sha256"])
                self.assertEqual(assignment, {key: prepared[key] for key in assignment})
                verified = self.verify(run, pin)
                for result, action in ((prepared, "prepare-study-trial"), (verified, "verify-study-trial")):
                    self.assertEqual(result["action"], action)
                    self.assertIs(result["live_verified"], False)
                    self.assertEqual((result["plan_sha256"], result["trial_sha256"]), (self.pin, pin))
                    self.assertEqual((result["experiment_id"], result["condition"]), (run, condition))
                    self.assertEqual(result["invocation_sha256"], digest(invocation.read_bytes()))
                    self.assertEqual(result["snapshot_sha256"], self.fixture.snapshot)
                self.prepare(run, expected=1)
                self.assertEqual(self.study.snapshot(), before)

    def test_unknown_id_wrong_pins_and_changed_staged_inputs_never_publish(self):
        self.prepare("77" * 16, expected=1)
        self.prepare("../private-other", expected=1)
        prepared = self.prepare(FIRST)
        pin = prepared["trial_sha256"]
        self.verify(FIRST, "0" * 64, expected=1)
        self.verify(SECOND, pin, expected=1)
        self.options[2] = "0" * 64
        self.prepare(SECOND, expected=1)
        self.verify(FIRST, pin, expected=1)
        self.options[2] = self.pin
        for path in self.inputs:
            with self.subTest(name=path.name):
                original = path.read_bytes()
                changed = original + b"\n"
                if path == self.fixture.plan:
                    changed = original.replace(self.fixture.pin.encode(), b"0" * 64)
                self.assertNotEqual(original, changed)
                path.write_bytes(changed)
                self.prepare(SECOND, expected=1)
                self.verify(FIRST, pin, expected=1)
                path.write_bytes(original)
        self.assertEqual(list(self.trials.iterdir()), [self.trials / FIRST])
        self.verify(FIRST, pin)

    def test_rehashed_plan_requires_the_same_machine_and_windows_partition_layout(self):
        plan = self.options[1]
        receipt = json.loads(plan.read_bytes())
        lab = receipt["plan"]["lab"]
        original = lab["vm_uuid"]

        def reject():
            self.options[2] = receipt["plan_sha256"] = digest(canonical_json(receipt["plan"]))
            plan.write_bytes(canonical_json(receipt))
            self.prepare(FIRST, expected=1)
            self.assertEqual(list(self.trials.iterdir()), [])

        lab["vm_uuid"] = "23456789-1234-4234-8234-123456789abc"
        reject()
        lab["vm_uuid"] = original
        table = entries()
        table[:128] = bytes(128)
        f = self.fixture
        write(f.root / "source" / "disk.raw", disk(table))
        f.cold = f.root / "private-wrong-layout"
        lab["baseline_sha256"] = invoke("capture-snapshot", f.root / "source", f.cold, *f.binding)["snapshot_sha256"]
        reject()

    def test_private_parent_and_undisturbed_directory_required_on_recheck(self):
        pin = self.prepare(FIRST)["trial_sha256"]
        self.trials.chmod(0o750)
        self.verify(FIRST, pin, expected=1)
        self.prepare(SECOND, expected=1)
        self.trials.chmod(0o700)
        self.verify(FIRST, pin)
        trial = self.trials / FIRST
        time.sleep(0.02)  # Allow a filesystem timestamp tick before changing the directory.
        marker = write(trial / ".chameleon-restore.json", b"claimed")
        self.verify(FIRST, pin, expected=1)
        marker.unlink()
        self.assert_copy(trial)
        self.verify(FIRST, pin, expected=1)

    def test_changed_state_and_fresh_identical_restore_cannot_reuse_trial_pin(self):
        pin = self.prepare(CHANGE)["trial_sha256"]
        trial = self.trials / CHANGE
        tpm = trial / "tpm2-00.permall"
        tpm.write_bytes(b"x" * tpm.stat().st_size)
        self.verify(CHANGE, pin, expected=1)
        tpm.write_bytes(STATE[tpm.name])
        trial.rename(self.fixture.root / "private-original")
        invoke("restore-snapshot", self.fixture.cold, trial, *self.fixture.binding,
               "--snapshot-sha256", self.fixture.snapshot)
        self.assert_copy(trial)
        before = self.study.snapshot()
        self.verify(CHANGE, pin, expected=1)
        self.assertEqual(self.study.snapshot(), before)
