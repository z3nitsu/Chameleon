# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify prelaunch export ordering and receipts without querying a Windows channel."""

from contextlib import contextmanager, nullcontext
import unittest
from unittest.mock import call, patch

from chameleon import windows_guest_export as export
from chameleon import windows_guest_prelaunch as guest
from chameleon.evidence_manifest import EvidenceError
from chameleon.windows_event_reader import _query
from test_windows_bundle import digest
from test_windows_collector_profile import configuration
from test_windows_guest_prelaunch import GuestChannelInputs
from test_windows_observation_study import CHANGE, FIRST
from test_windows_prelaunch import rendered


_ARCHIVE = b"synthetic private-export bytes"


class GuestExportTests(GuestChannelInputs, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.directory = self.root / "private-output"
        self.directory.mkdir()
        self.path = self.directory / "before.evtx"
        self.instance = guest.CollectorInstance("Sysmon", 8173, 133000000000000000, digest(self.exe.read_bytes()))
        self.hold = self.enterContext(patch.object(guest, "observe_collector"))
        self.hold.return_value = nullcontext(self.instance)
        self.enabled = self.enterContext(patch.object(guest, "require_sysmon_channel"))
        self.enterContext(patch.object(guest, "time_ns", return_value=1_900_000_000_000_000_000))
        self.opened = self.enterContext(patch.object(export, "export_directory", side_effect=self.destination))
        self.enterContext(patch.object(export, "_output_access", return_value=nullcontext()))
        self.write = self.enterContext(patch.object(export, "_export_file", side_effect=self.publish))
        self.order = []
        self.live.side_effect = self.sample

    @contextmanager
    def destination(self, directory, name):
        self.assertEqual(directory / name, self.path)
        self.assertEqual(list(directory.iterdir()), [])
        yield self.path

    def sample(self, **kwargs):
        self.order.append("channel")
        return self.live.return_value

    def publish(self, path, query):
        self.order.append("export")
        with path.open("xb") as stream:
            stream.write(_ARCHIVE)

    def command(self, run=FIRST, *, values=False):
        args = self.arguments(run) + ["--running-collector", "Sysmon", self.exe]
        if values:
            args.append("--include-registry-values")
        index = args.index("--prelaunch-archive")
        args[index + 1:index + 3] = [self.path, digest(_ARCHIVE)]
        self.compare = args.copy()
        args[1] = "export-guest-prelaunch"
        args[index:index + 3] = ["--archive-directory", self.directory]
        return args

    def check_export(self, run, values):
        result = self.invoke(self.command(run, values=values))
        self.assertEqual(self.order, ["channel", "export", "channel"])
        self.live.assert_has_calls([call(operator_authorized=True, include_registry_values=values)] * 2)
        self.opened.assert_called_once_with(self.directory, "before.evtx")
        self.write.assert_called_once_with(self.path, _query(values, True, last_record=2))
        self.saved.assert_called_with(self.path, sha256_pin=digest(_ARCHIVE), include_registry_values=values,
                                      include_collector_events=True)
        self.hold.assert_called_once_with("Sysmon", self.exe, self.instance.image_sha256, operator_authorized=True)
        self.enabled.assert_has_calls([call(operator_authorized=True)] * 2)
        self.assertEqual(self.path.read_bytes(), _ARCHIVE)
        self.assertEqual(result["source_trace_sha256"], digest(_ARCHIVE))
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["running_collector"], self.instance.summary())
        for key in ("execution_allowed", "guest_started", "live_verified"):
            self.assertIs(result[key], False)
        self.assertEqual(result, self.invoke(self.compare))
        self.write.assert_called_once()

    def test_control_export_reproduces_the_original_comparison_receipt(self):
        self.check_export(FIRST, False)

    def test_changed_trial_uses_the_same_extended_query_for_all_samples(self):
        self.check_export(CHANGE, True)

    def test_query_uses_last_record_id_instead_of_selected_event_count(self):
        args = self.command()
        self.live.return_value = self.saved.return_value = rendered(
            self.records[0], configuration(42, "SHA256=" + self.profile),
        )
        result = self.invoke(args)
        self.assertEqual(result["prelaunch"]["source_records"], 2)
        self.write.assert_called_once_with(self.path, _query(False, True, last_record=42))

    def test_authorization_service_and_pins_precede_export(self):
        args = self.command()
        self.invoke([part for part in args if part != "--operator-authorized"], 2)
        self.invoke(args[:args.index("--running-collector")], 2)
        self.invoke(args + ["--archive-directory", self.directory], 2)
        for pin in (self.copy, self.pin, self.study[1]):
            self.invoke(["cb" * 32 if part == pin else part for part in args], 1)
        self.hold.assert_not_called()
        self.live.assert_not_called()
        self.write.assert_not_called()
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_matching_guest_and_cli_names_cannot_replace_the_planned_computer(self):
        args = self.command()
        self.machine.return_value = args[args.index("--computer") + 1] = "other.example"
        result = self.invoke(args, 1)
        self.assertNotIn("other.example", str(result).lower())
        self.live.assert_not_called()
        self.write.assert_not_called()

    def test_disabled_channel_prevents_export(self):
        self.enabled.side_effect = EvidenceError("Channel unavailable")
        self.invoke(self.command(), 1)
        self.write.assert_not_called()
        self.live.assert_not_called()

    def test_expired_budget_after_destination_checks_blocks_the_write(self):
        with patch.object(export, "monotonic", return_value=float("inf")):
            self.invoke(self.command(), 1)
        self.opened.assert_called_once()
        self.write.assert_not_called()

    def test_a_later_matching_sample_cannot_replace_the_initial_sample(self):
        args = self.command()
        original = self.live.return_value
        self.live.side_effect = [original.replace(b"LAB.example", b"lab.EXAMPLE"), original]
        self.invoke(args, 1)

    def test_final_channel_drift_blocks_the_receipt(self):
        args = self.command()
        original = self.live.return_value
        altered = original.replace(b"LAB.example", b"lab.EXAMPLE")
        self.assertNotEqual(original, altered)
        self.live.side_effect = [original, altered]
        self.invoke(args, 1)
        self.assertEqual(self.path.read_bytes(), _ARCHIVE)

    def test_exported_rendering_must_match_the_channel(self):
        args = self.command()
        self.saved.return_value = self.saved.return_value.replace(b"LAB.example", b"lab.EXAMPLE")
        self.invoke(args, 1)
        self.assertEqual(self.path.read_bytes(), _ARCHIVE)

    def test_archive_bytes_changed_after_hashing_withhold_the_receipt(self):
        def changed(path, **kwargs):
            path.write_bytes(b"changed after hashing")
            return self.live.return_value

        self.saved.side_effect = changed
        self.invoke(self.command(), 1)
        self.assertEqual(self.path.read_bytes(), b"changed after hashing")

    def test_changed_trial_inputs_invalidate_an_otherwise_matching_export(self):
        def change(path, query):
            self.publish(path, query)
            self.control.write_bytes(self.changed.read_bytes())

        self.write.side_effect = change
        self.invoke(self.command(), 1)
        self.assertEqual(self.path.read_bytes(), _ARCHIVE)

    def test_failed_export_preserves_partial_output_and_withholds_receipt(self):
        def interrupted(path, query):
            path.write_bytes(b"partial")
            raise EvidenceError("Incomplete export")

        self.write.side_effect = interrupted
        self.invoke(self.command(), 1)
        self.assertEqual(self.path.read_bytes(), b"partial")
        self.saved.assert_not_called()
