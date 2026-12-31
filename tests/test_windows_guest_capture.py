# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare pinned synthetic trial archives against a simulated guest channel."""

from contextlib import nullcontext
from dataclasses import replace
import json
import unittest
from unittest.mock import patch

from chameleon import windows_guest_prelaunch as guest
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_bundle import select_saved_archive
from test_windows_bundle import digest
from test_windows_guest_prelaunch import GuestChannelInputs
from test_windows_observation_study import CHANGE, FIRST, SECOND, study_inputs
from test_windows_prelaunch import rendered
from test_windows_source_link import collector_event


class GuestCaptureTests(GuestChannelInputs, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.instance = guest.CollectorInstance("Sysmon", 8173, 133000000000000000, digest(self.exe.read_bytes()))
        self.hold = self.enterContext(patch.object(guest, "observe_collector"))
        self.hold.return_value = nullcontext(self.instance)
        self.enabled = self.enterContext(patch.object(guest, "require_sysmon_channel"))
        self.enterContext(patch.object(guest, "time_ns", return_value=1_900_000_000_000_000_000))

    def prepare(self, run=FIRST, *, edits=None, values=False):
        args = self.arguments(run) + ["--running-collector", "Sysmon", self.exe]
        if values:
            args.append("--include-registry-values")
        before = self.invoke(args)
        self.receipt_pin = digest(canonical_json(before) + b"\n")
        plan = json.loads(self.study[0].read_bytes())["plan"]
        _, _, rows = study_inputs(
            self.root, controls=(FIRST,), candidates=(CHANGE,), computer="LAB.example",
            lab=plan["lab"], world=plan["world"], edits={run: edits or {}},
        )
        self.condition, raw, trace = rows[run]
        self.post = self.root / "private-trial.evtx"
        self.post.write_bytes(b"synthetic trial archive")
        self.context = self.root / "private-trial.json"
        data = json.loads(raw)
        data.update(source_format="sysmon-evtx", trace_sha256=digest(self.post.read_bytes()),
                    collector_window=plan["collector_window"], collector_config_sha256=self.profile,
                    registry_views={"2" + k: v for k, v in data["registry_views"].items()},
                    prelaunch=before["prelaunch"])
        if values:
            data["registry_value_names"] = {}
        self.context.write_bytes(canonical_json(data))
        trace = trace.replace(b"<EventRecordID>", b"<EventRecordID>2").replace(b"\r\n", b"")
        self.trace = trace.replace(b"<Events>", b"<Events>" + b"".join(self.records))
        self.saved.side_effect = self.render
        self.live.return_value = self.trace
        for mock in (self.hold, self.enabled, self.live):
            mock.reset_mock()
        args[1] = "compare-guest-capture"
        return args + ["--prelaunch-receipt-sha256", self.receipt_pin,
                       "--trial-context", self.context, digest(self.context.read_bytes()),
                       "--trial-archive", self.post, data["trace_sha256"]]

    def render(self, path, *, sha256_pin, include_registry_values, include_collector_events):
        self.assertEqual(sha256_pin, digest(path.read_bytes()))
        self.assertTrue(include_collector_events)
        return {self.export: rendered(*self.records), self.post: self.trace}[path]

    def check_capture(self, run, *, exited, values=False):
        args = self.prepare(run, edits={} if exited else {9: None}, values=values)
        raw = self.context.read_bytes()
        selected = select_saved_archive(raw, self.post, context_sha256=digest(raw), planned_trial=run)
        result = self.invoke(args)
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["action"], "compare-guest-capture")
        self.assertEqual(result["mode"], "windows-guest-capture")
        self.assertEqual(result["selection"], selected.receipt(None)["selection"])
        self.assertEqual(result["condition"], self.condition)
        self.assertEqual(result["prelaunch_receipt_sha256"], self.receipt_pin)
        self.assertEqual(result["coverage_status"], "partial")
        self.assertIs(result["exit_recorded"], exited)
        self.assertIs(result["channel_matches_archive"], True)
        self.assertEqual(result["running_collector"], self.instance.summary())
        for key in ("live_verified", "guest_started", "execution_allowed"):
            self.assertIs(result[key], False)
        self.hold.assert_called_once()
        self.assertEqual(self.enabled.call_count, 2)
        self.live.assert_called_once_with(operator_authorized=True, include_registry_values=values)

    def test_matching_control_reproduces_the_archive_selection(self):
        self.check_capture(FIRST, exited=True)

    def test_changed_trial_without_exit_preserves_partial_coverage(self):
        self.check_capture(CHANGE, exited=False, values=True)

    def test_requires_each_independent_pin_and_the_original_service_instance(self):
        args = self.prepare()
        for flag, width in (("--running-collector", 3), ("--prelaunch-receipt-sha256", 2),
                            ("--trial-context", 3), ("--trial-archive", 3)):
            with self.subTest(flag=flag):
                i = args.index(flag)
                self.invoke(args[:i] + args[i + width:], 2)
                if flag != "--running-collector":
                    self.invoke(args[:i + width - 1] + ["cd" * 32] + args[i + width:], 1)
        self.hold.return_value = nullcontext(replace(self.instance, created=self.instance.created + 1))
        self.invoke(args, 1)
        self.live.assert_not_called()

    def test_rehashed_context_cannot_switch_control_trial_query_or_boundary(self):
        args = self.prepare()
        self.saved.reset_mock()
        data = json.loads(self.context.read_bytes())
        for changes in (dict(experiment_id=SECOND), dict(registry_value_names={}),
                        dict(prelaunch=data["prelaunch"] | {"rendered_xml_sha256": "cd" * 32})):
            with self.subTest(fields=list(changes)):
                raw = canonical_json(data | changes)
                self.context.write_bytes(raw)
                amended = args.copy()
                amended[args.index(self.context) + 1] = digest(raw)
                self.invoke(amended, 1)
        self.assertTrue(all(call.args[0] == self.export for call in self.saved.call_args_list))
        self.live.assert_not_called()

    def test_matching_channel_cannot_rescue_an_altered_prefix_or_wrong_launch(self):
        args = self.prepare()
        original = self.trace
        for old, new in ((b"LAB.example", b"lab.example"), (b"--control", b"--changed")):
            self.trace = self.live.return_value = original.replace(old, new, 1)
            self.assertNotEqual(self.trace, original)
            self.invoke(args, 1)

    def test_channel_must_match_even_when_the_selected_process_is_unchanged(self):
        args = self.prepare()
        self.live.return_value = self.trace.replace(b"</Events>", collector_event(4, 40) + b"</Events>")
        self.invoke(args, 1)
        self.live.assert_called_once()

    def test_collector_error_after_launch_blocks_capture(self):
        self.invoke(self.prepare(edits={6: collector_event(255, 6)}), 1)

    def test_channel_loss_or_deadline_withholds_a_matching_capture(self):
        args = self.prepare()
        with patch.object(guest, "monotonic", side_effect=(0, 1, 2, 3, 91)):
            self.invoke(args, 1)
            self.live.assert_not_called()
        self.enabled.side_effect = [None, EvidenceError("Disabled")]
        self.invoke(args, 1)
        self.live.assert_called_once()
