# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare synthetic channel records with the same trial's independent export."""

from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import call, patch

from chameleon import windows_guest_prelaunch as guest
from chameleon.__main__ import main
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_study_trial import _assignment, _trial_digest
from test_windows_bundle import digest
from test_windows_collector_profile import ARCHIVE, configuration
from test_windows_observation_study import CHANGE, FIRST, study_inputs, study_receipt
from test_windows_prelaunch import boundary, rendered
from test_windows_source_link import collector_event
from test_windows_study_collector import COLLECTOR, PROFILE


class GuestChannelInputs:
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-guest-"))).resolve()
        self.machine = self.enterContext(patch.object(guest, "_computer", return_value="lab.EXAMPLE"))
        self.live = self.enterContext(patch.object(guest, "read_guest_sysmon_xml"))
        self.saved = self.enterContext(patch("chameleon.windows_evtx.render_archive"))
        self.copy = "a1" * 32
        (self.app, _), inputs, _ = study_inputs(self.root, controls=(), candidates=())
        self.control, self.changed = inputs["control"][0], inputs["changed"][0]
        self.exe, self.config = self.root / "collector.exe", self.root / "config.xml"
        self.exe.write_bytes(COLLECTOR)
        self.config.write_bytes(PROFILE.read_bytes())
        self.export = self.root / "private.evtx"
        self.export.write_bytes(ARCHIVE)

    def arguments(self, run=FIRST, require=True):
        inputs = study_receipt()["plan"]["inputs"]
        self.profile = digest(self.config.read_bytes())
        inputs.update(collector_sha256=digest(COLLECTOR), collector_config_sha256=self.profile)
        receipt = study_receipt(inputs=inputs, require_collector_profile=True, require_prelaunch=require)
        plan = self.root / "plan.json"
        plan.write_bytes(canonical_json(receipt))
        files = self.app, self.control, self.changed, self.exe, self.config
        self.study = plan, receipt["plan_sha256"]
        _, assignment = _assignment(self.study, run, *files)
        self.pin = _trial_digest(assignment, self.copy)
        self.records = collector_event(4, 1), configuration(2, "SHA256=" + self.profile)
        self.saved.return_value = self.live.return_value = rendered(*self.records)
        return [
            "windows", "compare-guest-prelaunch", "--operator-authorized", "--study-plan", *self.study,
            "--experiment-id", run, "--copy-sha256", self.copy, "--trial-sha256", self.pin,
            "--prelaunch-archive", self.export, digest(ARCHIVE), "--computer", "LAB.example",
            "--trial-files", self.app, self.control, self.changed, "--collector", self.exe,
            "--collector-config", self.config,
        ]

    def invoke(self, args, expected=0):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            try:
                status = main(list(map(str, args)))
            except SystemExit as exc:
                status = exc.code
        self.assertEqual(status, expected, err.getvalue())
        self.assertFalse((out if status else err).getvalue())
        text = (err if status else out).getvalue()
        for private in ("private-", "lab.example", "chameleonfixture", "<event", "collector.exe"):
            self.assertNotIn(private, text.lower())
        if status == 2:
            return
        data = json.loads(text)
        self.assertIs(data["ok"], not status)
        if status:
            self.assertNotIn("prelaunch", data)
        else:
            self.assertEqual(text.encode(), canonical_json(data) + b"\n")
        return data


class GuestPrelaunchTests(GuestChannelInputs, unittest.TestCase):
    def test_control_and_change_reproduce_the_exact_archive_boundary(self):
        for values, run, condition in ((False, FIRST, "control"), (True, CHANGE, "changed")):
            args = self.arguments(run)
            before = {p: p.read_bytes() for p in self.root.iterdir()}
            result = self.invoke(args + (["--include-registry-values"] if values else []))
            self.assertEqual(before, {p: p.read_bytes() for p in self.root.iterdir()})
            self.assertEqual(result["prelaunch"], boundary(*self.records))
            self.assertEqual(result["trial_sha256"], self.pin)
            self.assertEqual(result["copy_sha256"], self.copy)
            self.assertEqual(result["condition"], condition)
            self.assertIs(result["channel_matches_archive"], True)
            self.assertIs(result["execution_allowed"], False)
            self.assertIs(result["live_verified"], False)
            self.assertIs(result["guest_started"], False)
            self.saved.assert_called_with(self.export, sha256_pin=digest(ARCHIVE),
                                          include_registry_values=values, include_collector_events=True)
            self.live.assert_called_with(operator_authorized=True, include_registry_values=values)

    def test_authorization_pins_and_guest_identity_precede_channel_access(self):
        self.invoke(self.arguments(require=False), 1)
        args = self.arguments()
        self.invoke(args[:2] + args[3:], 2)
        self.invoke(args + ["--operator-authorized"], 2)
        self.invoke(args + ["--prelaunch-archive", self.export, self.pin], 2)
        self.invoke(args + ["--include-registry"], 2)
        self.invoke(args + ["--channel", "private-channel"], 2)
        for pin in (self.copy, self.pin, self.study[1], FIRST):
            self.invoke(["cb" * 32 if value == pin else value for value in args], 1)
        self.machine.assert_not_called()
        self.machine.return_value = "other.example"
        self.invoke(args, 1)
        self.saved.assert_not_called()
        self.live.assert_not_called()
        with self.assertRaises(EvidenceError):
            guest.compare_guest_prelaunch(trial=None, copy_sha256="", archive=(), computer="", operator_authorized=1)

    def test_unusable_or_divergent_queries_never_return_a_boundary(self):
        args = self.arguments()
        self.saved.return_value = rendered(*self.records, collector_event(255, 3))
        self.invoke(args, 1)
        self.live.assert_not_called()
        self.saved.return_value = rendered(*self.records)
        for raw in (rendered(self.records[0]), rendered(*self.records, collector_event(255, 3)),
                    rendered(*self.records).replace(b"LAB.example", b"lab.example")):
            self.live.return_value = raw
            self.invoke(args, 1)
        self.live.side_effect = EvidenceError("Cannot query the Windows Sysmon channel")
        self.invoke(args, 1)

    def test_historical_errors_remain_visible_after_recorded_recovery(self):
        args = self.arguments()
        self.saved.return_value = self.live.return_value = rendered(
            collector_event(255, 1), collector_event(4, 2), configuration(3, "SHA256=" + self.profile),
        )
        result = self.invoke(args)
        self.assertEqual(result["collector_errors"], {"count": 1, "first_sequence": 1, "last_sequence": 1})
        self.assertIs(result["execution_allowed"], False)

    def test_service_observation_brackets_the_same_pinned_channel_without_disclosing_process_identity(self):
        path = self.root / "private-running.exe"
        options = ["--running-collector", "Sysmon", path]
        args = self.arguments() + options
        pin = digest(COLLECTOR)
        launch = guest.CollectorInstance("Sysmon", 8173, 133000000000000000, pin)
        order = []

        @contextmanager
        def observe(*args, **kwargs):
            order.append("held")
            yield launch
            order.append("closed")

        def channel(**kwargs):
            order.append("read")
            return self.saved.return_value

        self.live.side_effect = channel
        with (
            patch.object(guest, "observe_collector", side_effect=observe) as hold,
            patch.object(guest, "require_sysmon_channel", side_effect=lambda **kw: order.append("enabled")) as enabled,
            patch.object(guest, "time_ns", return_value=1_900_000_000_000_000_000),
        ):
            result = self.invoke(args)
            self.invoke(args + options, 2)
        self.assertEqual(order, ["held", "enabled", "read", "enabled", "closed"])
        hold.assert_called_once_with("Sysmon", path, pin, operator_authorized=True)
        self.assertEqual(enabled.call_args_list, [call(operator_authorized=True)] * 2)
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["running_collector"], launch.summary())
        self.assertIs(result["channel_enabled_at_both_checks"], True)
        self.assertIs(result["execution_allowed"], False)
        self.assertIs(result["live_verified"], False)

    def test_running_check_withholds_the_receipt_on_disabled_channel_or_lost_process(self):
        args = self.arguments() + ["--running-collector", "Sysmon64", self.exe]
        instance = guest.CollectorInstance("Sysmon64", 8173, 133000000000000000, digest(COLLECTOR))

        @contextmanager
        def lost():
            yield instance
            raise EvidenceError("Collector exited")

        with (
            patch.object(guest, "observe_collector", return_value=nullcontext(instance)) as hold,
            patch.object(guest, "require_sysmon_channel") as enabled,
            patch.object(guest, "time_ns", return_value=1_900_000_000_000_000_000),
        ):
            enabled.side_effect = EvidenceError("Disabled")
            self.invoke(args, 1)
            self.live.assert_not_called()
            enabled.side_effect = [None, EvidenceError("Disabled")]
            self.invoke(args, 1)
            self.live.assert_called_once()
            enabled.side_effect = None
            hold.return_value = lost()
            self.invoke(args, 1)
            self.assertEqual(self.live.call_count, 2)

    def test_recorded_start_must_be_inside_the_current_service_lifetime_at_millisecond_precision(self):
        args = self.arguments() + ["--running-collector", "Sysmon", self.exe]
        recorded = datetime(2026, 12, 8, 15, 0, 0, 125000)
        utc = (recorded - datetime(1970, 1, 1)) // timedelta(milliseconds=1)
        filetime = (recorded - datetime(1601, 1, 1)) // timedelta(milliseconds=1) * 10000
        for delta, elapsed, status in ((9999, 0, 0), (10000, 1, 1), (-10000, -1, 1)):
            instance = guest.CollectorInstance("Sysmon", 8173, filetime + delta, digest(COLLECTOR))
            with (
                self.subTest(delta=delta, elapsed=elapsed),
                patch.object(guest, "observe_collector", return_value=nullcontext(instance)),
                patch.object(guest, "require_sysmon_channel"),
                patch.object(guest, "time_ns", return_value=(utc + elapsed) * 1000000),
            ):
                self.invoke(args, status)

    def test_time_spent_rechecking_inputs_cannot_legitimize_a_future_service_start(self):
        args = self.arguments() + ["--running-collector", "Sysmon", self.exe]
        instance = guest.CollectorInstance("Sysmon", 8173, 133000000000000000, digest(COLLECTOR))
        with (
            patch.object(guest, "observe_collector", return_value=nullcontext(instance)),
            patch.object(guest, "require_sysmon_channel"),
            patch.object(guest, "time_ns", return_value=1_700_000_000_000_000_000) as clock,
        ):
            def machine():
                if self.live.called:
                    clock.return_value = 1_900_000_000_000_000_000
                return "LAB.example"

            self.machine.side_effect = machine
            self.invoke(args, 1)
            self.assertTrue(self.live.called)

    def test_drift_during_query_or_exhausted_budget_prevents_publication(self):
        args = self.arguments()
        with patch.object(guest, "monotonic", side_effect=(0, 91)):
            self.invoke(args, 1)
            self.live.assert_not_called()
        with patch.object(guest, "monotonic", side_effect=(0, 1, 2, 91)):
            self.invoke(args, 1)
            self.machine.assert_called_once()
        with patch.object(guest, "monotonic", side_effect=(0, 1, 2, 3, 91)):
            self.invoke(args, 1)
        self.machine.side_effect = ("LAB.example", "another.example")
        self.invoke(args, 1)
        self.machine.side_effect = None

        def mutate(**kwargs):
            self.config.write_bytes(self.config.read_bytes() + b" ")
            return self.saved.return_value

        self.live.side_effect = mutate
        self.invoke(args, 1)


class LocalComputerTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows computer name API")
    def test_native_name_is_stable_without_opening_the_channel(self):
        with patch.object(guest, "read_guest_sysmon_xml") as read:
            self.assertTrue(guest._computer() == guest._computer())
            read.assert_not_called()

    def test_other_platforms_are_refused(self):
        with patch.object(guest.sys, "platform", "linux"), self.assertRaises(EvidenceError):
            guest._computer()
