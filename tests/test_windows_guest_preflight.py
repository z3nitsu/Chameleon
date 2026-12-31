# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce two synthetic guest CLI receipts without querying a live guest."""

from contextlib import nullcontext
import json
import unittest
from unittest.mock import patch

from chameleon import windows_guest_account as account
from chameleon import windows_guest_prelaunch as guest
from chameleon.evidence_manifest import canonical_json
from test_windows_bundle import digest
from test_windows_guest_prelaunch import GuestChannelInputs
from test_windows_observation import SID
from test_windows_observation_study import CHANGE, FIRST


class GuestPreflightTests(GuestChannelInputs, unittest.TestCase):
    def prepare(self, run=FIRST, *, fixture=True, running=True):
        args = self.arguments(run)
        instance = guest.CollectorInstance("Sysmon", 8173, 133000000000000000, digest(self.exe.read_bytes()))
        observations = [
            self.machine, self.live,
            self.enterContext(patch.object(account, "_computer", return_value="lab.EXAMPLE")),
            self.enterContext(patch.object(account, "current_account", return_value=nullcontext())),
            self.enterContext(patch.object(account, "fixture_access", return_value=nullcontext())),
            self.enterContext(patch.object(guest, "observe_collector", return_value=nullcontext(instance))),
            self.enterContext(patch.object(guest, "require_sysmon_channel")),
            self.enterContext(patch.object(guest, "time_ns", return_value=1_900_000_000_000_000_000)),
        ]
        check = args[:args.index("--prelaunch-archive")] + args[args.index("--trial-files"):]
        check[1] = "check-guest-account"
        check.append("--check-registry-access")
        self.account = self.invoke(check + (["--check-fixture-access"] if fixture else []))
        self.before = self.invoke(args + (["--running-collector", "Sysmon", self.exe] if running else []))
        self.assertEqual(self.account["schema_version"], 3)
        self.assertEqual(self.before["schema_version"], 2 if running else 1)
        for mock in observations:
            mock.reset_mock()
            mock.side_effect = AssertionError("Offline verification attempted a guest observation")
            self.addCleanup(mock.assert_not_called)
        self.saved.reset_mock()
        args[1] = "verify-guest-preflight"
        args.remove("--operator-authorized")
        for name, result in (("account", self.account), ("prelaunch", self.before)):
            path = self.root / f"private-{name}.json"
            path.write_bytes(canonical_json(result) + b"\n")
            args.extend([f"--{name}-receipt", path, digest(path.read_bytes())])
        return args

    def check_assignment(self, run, condition, invocation):
        args = self.prepare(run)
        snapshot = {path: path.read_bytes() for path in self.root.iterdir()}
        result = self.invoke(args)
        self.assertEqual(snapshot, {path: path.read_bytes() for path in self.root.iterdir()})
        archive_pin = digest(self.export.read_bytes())
        self.saved.assert_called_once_with(self.export, sha256_pin=archive_pin, include_registry_values=False,
                                           include_collector_events=True)
        self.assertEqual(result["mode"], "offline-windows-guest-preflight")
        self.assertEqual(result["action"], "verify-guest-preflight")
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["experiment_id"], run)
        self.assertEqual(result["condition"], condition)
        self.assertEqual(result["trial_sha256"], self.pin)
        self.assertEqual(result["copy_sha256"], self.copy)
        self.assertEqual(result["plan_sha256"], self.study[1])
        self.assertEqual(result["invocation_sha256"], digest(invocation.read_bytes()))
        self.assertEqual(result["prelaunch_archive_sha256"], archive_pin)
        for name in ("account", "prelaunch"):
            self.assertEqual(result[f"{name}_receipt_sha256"], args[args.index(f"--{name}-receipt") + 2])
        for key in ("archive_policy", "prelaunch", "collector_errors"):
            self.assertEqual(result[key], self.before[key])
        self.assertEqual(result["coverage_status"], "partial")
        for key in ("guest_started", "live_verified", "execution_allowed"):
            self.assertIs(result[key], False)
        for private in (SID, self.before["running_collector"]["instance_sha256"], '"pid"'):
            self.assertNotIn(private, json.dumps(result))

    def test_control_reproduces_receipts_and_archive_offline(self):
        self.check_assignment(FIRST, "control", self.control)

    def test_changed_trial_selects_its_own_invocation(self):
        self.check_assignment(CHANGE, "changed", self.changed)

    def test_wrong_independent_pins_and_missing_receipts_are_rejected(self):
        args = self.prepare()
        self.invoke(args + ["--operator-authorized"], 2)
        for flag in ("--trial-sha256", "--copy-sha256", "--account-receipt", "--prelaunch-receipt"):
            with self.subTest(flag=flag):
                index = args.index(flag)
                width = 3 if flag.endswith("-receipt") else 2
                self.invoke(args[:index] + args[index + width:], 2)
                changed = args.copy()
                changed[index + width - 1] = "cb" * 32
                self.invoke(changed, 1)

    def test_registry_only_v3_receipt_does_not_verify_fixture_access(self):
        self.invoke(self.prepare(fixture=False), 1)

    def test_prelaunch_receipt_without_a_service_observation_is_rejected(self):
        self.invoke(self.prepare(running=False), 1)

    def test_rehashed_receipts_must_match_the_complete_checks_and_collector(self):
        args = self.prepare()
        wrong_image = self.before["running_collector"] | {"image_sha256": "cd" * 32}
        for name, receipt, changes in (
            ("account", self.account, (dict(medium_integrity=False), dict(registry_access_checked=False),
                                       dict(extra="private-account"), dict(experiment_id=CHANGE))),
            ("prelaunch", self.before, (dict(running_collector=wrong_image), dict(extra="private-service"),
                                        dict(channel_enabled_at_both_checks=False))),
        ):
            index = args.index(f"--{name}-receipt") + 1
            path = args[index]
            path.write_bytes(canonical_json(receipt))
            args[index + 1] = digest(path.read_bytes())
            self.invoke(args, 1)
            for fields in changes:
                with self.subTest(name=name, fields=list(fields)):
                    path.write_bytes(canonical_json(receipt | fields) + b"\n")
                    args[index + 1] = digest(path.read_bytes())
                    self.invoke(args, 1)
            path.write_bytes(canonical_json(receipt) + b"\n")
            args[index + 1] = digest(path.read_bytes())

    def test_changed_prelaunch_export_cannot_replace_the_recorded_boundary(self):
        args = self.prepare()
        self.saved.return_value = self.saved.return_value.replace(b"LAB.example", b"lab.EXAMPLE")
        self.invoke(args, 1)
        self.saved.assert_called_once()
