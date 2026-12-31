# SPDX-License-Identifier: GPL-3.0-or-later
"""Check planned guest account observations with synthetic tokens and local inputs."""

from contextlib import contextmanager, nullcontext
import json
import unittest
from unittest.mock import patch

from chameleon import windows_guest_account as account
from chameleon.evidence_manifest import EvidenceError
from test_windows_guest_prelaunch import GuestChannelInputs
from test_windows_observation import SID
from test_windows_observation_review import IMAGE
from test_windows_observation_study import CHANGE, FIRST, SID_PIN


class GuestAccountTests(GuestChannelInputs, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.local = self.enterContext(patch.object(account, "_computer", return_value="lab.EXAMPLE"))
        self.current = self.enterContext(patch.object(account, "current_account", return_value=nullcontext()))
        self.live.side_effect = self.saved.side_effect = AssertionError("Unexpected guest channel or archive read")
        for name in ("observe_collector", "require_sysmon_channel"):
            self.enterContext(patch("chameleon.windows_guest_prelaunch." + name,
                                    side_effect=AssertionError("Unexpected service access")))
        self.addCleanup(self.live.assert_not_called)
        self.addCleanup(self.saved.assert_not_called)

    def command(self, run=FIRST, *, require=True):
        args = self.arguments(run, require=require)
        args[1] = "check-guest-account"
        for option, width in (("--prelaunch-archive", 3), ("--computer", 2)):
            index = args.index(option)
            del args[index:index + width]
        return args

    def check_result(self, args, expected=0):
        result = self.invoke(args, expected)
        text = json.dumps(result).lower()
        for secret in (SID.lower(), "other.example", "plan.json", "config.xml", '"pid"', '"username"', '"path"'):
            self.assertNotIn(secret, text)
        if expected:
            self.assertIsNot(result.get("account_matches"), True)
        return result

    def test_control_and_changed_trials_observe_only_the_planned_account(self):
        for run, condition in ((FIRST, "control"), (CHANGE, "changed")):
            with self.subTest(condition=condition):
                self.current.reset_mock()
                args = self.command(run)
                before = {p: p.read_bytes() for p in self.root.iterdir()}
                result = self.check_result(args)
                self.assertEqual(before, {p: p.read_bytes() for p in self.root.iterdir()})
                self.current.assert_called_once_with(SID_PIN, check_registry_access=False)
                self.assertEqual(result["schema_version"], 1)
                self.assertEqual(result["mode"], "windows-guest-account")
                self.assertEqual(result["action"], "check-guest-account")
                self.assertEqual(result["plan_sha256"], self.study[1])
                self.assertEqual(result["experiment_id"], run)
                self.assertEqual(result["condition"], condition)
                self.assertEqual(result["trial_sha256"], self.pin)
                self.assertEqual(result["copy_sha256"], self.copy)
                self.assertIs(result["account_matches"], True)
                self.assertIs(result["medium_integrity"], True)
                for key in ("execution_allowed", "guest_started", "live_verified"):
                    self.assertIs(result[key], False)

    def test_authorization_plan_pins_and_computer_are_checked_before_token_access(self):
        args = self.command()
        self.invoke([part for part in args if part != "--operator-authorized"], 2)
        self.invoke(args + ["--operator-authorized"], 2)
        for pin in (self.copy, self.pin, self.study[1]):
            self.check_result(["cb" * 32 if part == pin else part for part in args], 1)
        self.check_result(self.command(require=False), 1)
        self.local.return_value = "other.example"
        self.check_result(self.command(), 1)
        self.current.assert_not_called()

    def test_requested_access_check_uses_the_enrolled_image_inside_the_account_check(self):
        stages = []

        @contextmanager
        def observe(name):
            stages.append(name)
            yield
            stages.append("closed " + name)

        args = self.command(CHANGE)
        with patch.object(account, "fixture_access") as fixture:
            self.check_result(args)
            fixture.assert_not_called()
            self.current.return_value = observe("account")
            fixture.return_value = observe("fixture")
            result = self.check_result(args + ["--check-fixture-access"])
            self.assertEqual(stages, ["account", "fixture", "closed fixture", "closed account"])
            pin = json.loads(self.study[0].read_bytes())["plan"]["inputs"]["application_sha256"]
            fixture.assert_called_once_with(self.app, IMAGE, pin, SID_PIN)
            self.assertEqual(result["schema_version"], 2)
            self.assertIs(result["fixture_access_checked"], True)
            self.assertIs(result["execution_allowed"], False)

    def test_fixture_refusal_or_drift_withholds_all_checks(self):
        @contextmanager
        def drift():
            yield
            raise EvidenceError("Changed fixture")

        args = self.command() + ["--check-fixture-access"]
        self.invoke(args + ["--check-fixture-access"], 2)
        with patch.object(account, "fixture_access", side_effect=[EvidenceError("Access denied"), drift()]):
            for _ in range(2):
                self.assertNotIn("fixture_access_checked", self.check_result(args, 1))

    def test_registry_access_is_independent_and_explicit(self):
        args = self.command() + ["--check-registry-access"]
        self.invoke(args + ["--check-registry-access"], 2)
        with patch.object(account, "fixture_access", return_value=nullcontext()) as fixture:
            result = self.check_result(args)
            self.current.assert_called_once_with(SID_PIN, check_registry_access=True)
            fixture.assert_not_called()
            self.assertEqual(result["schema_version"], 3)
            self.assertIs(result["registry_access_checked"], True)
            self.assertIs(result["fixture_access_checked"], False)
            combined = self.check_result(args + ["--check-fixture-access"])
            self.assertIs(combined["registry_access_checked"], True)
            self.assertIs(combined["fixture_access_checked"], True)
            self.assertIs(combined["execution_allowed"], False)
            self.assertIs(combined["live_verified"], False)
            fixture.assert_called_once()
            self.current.side_effect = EvidenceError("Registry unavailable")
            self.assertNotIn("registry_access_checked", self.check_result(args, 1))

    def test_rejected_or_lost_token_withholds_account_receipt(self):
        @contextmanager
        def lost():
            yield
            raise EvidenceError("Account changed")

        args = self.command()
        self.current.side_effect = [EvidenceError("Token refused"), lost()]
        self.check_result(args, 1)
        self.check_result(args, 1)
        self.assertEqual(self.current.call_count, 2)

    def test_computer_identity_must_remain_stable_during_observation(self):
        self.local.side_effect = ["lab.EXAMPLE", "other.example"]
        self.check_result(self.command(), 1)
        self.current.assert_called_once_with(SID_PIN, check_registry_access=False)

    def test_changed_launch_file_during_account_observation_is_rechecked(self):
        @contextmanager
        def drift(expected_sid, *, check_registry_access):
            self.assertEqual(expected_sid, SID_PIN)
            self.assertIs(check_registry_access, False)
            self.changed.write_bytes(self.control.read_bytes())
            yield

        self.current.side_effect = drift
        self.check_result(self.command(CHANGE), 1)
        self.current.assert_called_once_with(SID_PIN, check_registry_access=False)
