# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise saved trial exports with synthetic channel samples and no live Windows calls."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
from functools import partial
import json
import unittest
from unittest.mock import call, patch

from chameleon import windows_guest_export as export
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_bundle import select_saved_archive
from chameleon.windows_event_reader import _query
from chameleon.windows_guest_account import account_receipt
from chameleon.windows_guest_preflight import preflight_receipt
from chameleon.windows_guest_prelaunch import prelaunch_receipt
from chameleon.windows_observation_plan import check_prelaunch_archive
from chameleon.windows_study_trial import StudyTrialPin
import test_windows_guest_capture as capture
from test_windows_bundle import digest
from test_windows_observation import CONTROL, SID
from test_windows_observation_review import event
from test_windows_observation_study import CHANGE, FIRST, study_inputs
from test_windows_source_link import collector_event


class WindowsTrialExportTests(unittest.TestCase):
    def setUp(self):
        self.case = capture.GuestCaptureTests()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.directory = self.case.root / "private-output"
        self.directory.mkdir()
        self.path = self.directory / "trial.evtx"
        self.opened = self.enterContext(patch.object(export, "export_directory", side_effect=self.destination))
        self.enterContext(patch.object(export, "_output_access", return_value=nullcontext()))
        self.write = self.enterContext(patch.object(export, "_export_file", side_effect=self.publish))
        self.order = []

    @contextmanager
    def destination(self, directory, name):
        self.assertEqual(directory / name, self.path)
        self.assertEqual(list(directory.iterdir()), [])
        yield self.path

    def publish(self, path, query):
        self.order.append("export")
        with path.open("xb") as stream:
            stream.write(self.archive)

    def sample(self, **kwargs):
        self.order.append("channel")
        return self.case.trace

    def command(self, run=FIRST, *, edits=None, values=False):
        inputs = partial(study_inputs, users={run: r"LAB\private-user"}, levels={run: "Medium"})
        with patch.object(capture, "study_inputs", inputs):
            args = self.case.prepare(run, edits=edits, values=values)
        self.archive = self.case.post.read_bytes()
        self.case.post = self.path
        self.case.live.side_effect = self.sample
        self.case.saved.reset_mock()
        args[1] = "export-guest-trial"
        return args[:args.index("--trial-context")] + ["--archive-directory", self.directory]

    def check_export(self, run, *, exited, values=False):
        args = self.command(run, edits={} if exited else {9: None}, values=values)
        result = self.case.invoke(args)
        self.assertEqual(self.order, ["channel", "export", "channel"])
        self.assertEqual(self.case.live.call_args_list, [
            call(operator_authorized=True, include_registry_values=values),
        ] * 2)
        self.opened.assert_called_once_with(self.directory, "trial.evtx")
        self.write.assert_called_once_with(self.path, _query(values, True, last_record=29 if exited else 28))
        self.assertEqual(self.path.read_bytes(), self.archive)
        context = self.case.context.read_bytes()
        selected = select_saved_archive(context, self.path, context_sha256=digest(context), planned_trial=run)
        launch = self.case.control if run == FIRST else self.case.changed
        self.assertEqual(result["schema_version"], 1)
        self.assertNotIn("dispatch", result)
        self.assertNotIn("dispatch_sha256", result)
        self.assertEqual(result["mode"], "windows-guest-trial-export")
        self.assertEqual(result["condition"], self.case.condition)
        self.assertEqual(result["experiment_id"], run)
        self.assertEqual(result["invocation_sha256"], digest(launch.read_bytes()))
        self.assertEqual(result["prelaunch_receipt_sha256"], self.case.receipt_pin)
        self.assertEqual(result["source_trace_sha256"], digest(self.archive))
        self.assertEqual(result["rendered_xml_sha256"], digest(self.case.trace))
        self.assertEqual(result["source_records"], selected.source_records)
        self.assertEqual(result["collector_window"], selected.collector_window)
        self.assertIs(result["exit_recorded"], exited)
        self.assertEqual(result["coverage_status"], "partial")
        for key in ("live_verified", "execution_allowed", "guest_started"):
            self.assertIs(result[key], False)
        text = json.dumps(result).lower()
        private = (json.loads(context)["root_process_guid"], SID, '"pid"', '"process_id"', '"computer"', '"user"')
        for secret in private:
            self.assertNotIn(secret.lower(), text)

    def test_control_reproduces_the_saved_collector_window(self):
        self.check_export(FIRST, exited=True)

    def test_changed_trial_missing_exit_stays_partial(self):
        self.check_export(CHANGE, exited=False, values=True)

    def dispatch_command(self, *, run=FIRST, exited=True):
        args = self.command(run, edits={} if exited else {9: None}, values=True)
        case = self.case
        trial = StudyTrialPin(
            study_plan=case.study, experiment_id=run, trial_sha256=case.pin, application=case.app,
            control=case.control, changed=case.changed, collector=case.exe, collector_config=case.config,
        )
        _, assignment = trial.verify_inputs_for_copy(case.copy)
        saved = check_prelaunch_archive(
            case.export, digest(case.export.read_bytes()), "LAB.example", study_plan=case.study, experiment_id=run,
            application=(case.app, assignment["application_sha256"]), include_registry_values=True,
        )
        before = prelaunch_receipt(saved, case.copy, case.pin, case.instance.summary())
        self.assertEqual(digest(canonical_json(before) + b"\n"), case.receipt_pin)
        account = account_receipt(trial, assignment, case.copy, check_fixture_access=True, check_registry_access=True)
        review = preflight_receipt(assignment, before, digest(canonical_json(account) + b"\n"), case.receipt_pin)
        receipt = {
            "ok": True, "schema_version": 1, "action": "dispatch-windows-observation",
            "experiment_id": run, "condition": case.condition, "pid": 42, "exit_code": 0,
            "created_filetime": "134412156001259999", "plan_sha256": case.study[1],
            "trial_sha256": case.pin, "copy_sha256": case.copy, "prelaunch_receipt_sha256": case.receipt_pin,
            "preflight_sha256": digest(canonical_json(review) + b"\n"),
            "invocation_sha256": assignment["invocation_sha256"], "application_sha256": assignment["application_sha256"],
            "live_verified": False, "execution_allowed": False,
        }
        return args, case.root / "private-dispatch.json", receipt

    def check_dispatch_export(self, run, *, exited):
        args, path, receipt = self.dispatch_command(run=run, exited=exited)
        line = canonical_json(receipt) + b"\n"
        path.write_bytes(line)
        result = self.case.invoke(args + ["--dispatch-receipt", path, digest(line)])
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["dispatch"], receipt)
        self.assertEqual(result["dispatch_sha256"], digest(line))
        self.assertIs(result["exit_recorded"], exited)
        self.assertEqual(result["coverage_status"], "partial")
        for key in ("guest_started", "execution_allowed", "live_verified"):
            self.assertIs(result[key], False)
        self.assertEqual(path.read_bytes(), line)

    def test_dispatch_export_preserves_the_exact_control_receipt(self):
        self.check_dispatch_export(FIRST, exited=True)

    def test_changed_dispatch_success_does_not_imply_a_recorded_exit(self):
        self.check_dispatch_export(CHANGE, exited=False)

    def test_missing_changed_or_duplicate_dispatch_input_prevents_export(self):
        args, path, receipt = self.dispatch_command()
        line = canonical_json(receipt) + b"\n"
        option = ["--dispatch-receipt", path, digest(line)]
        self.case.invoke(args + option, 1)
        path.write_bytes(canonical_json(dict(receipt, pid=43)) + b"\n")
        error = self.case.invoke(args + option, 1)
        self.assertNotIn(digest(line), json.dumps(error))
        path.write_bytes(line)
        self.case.invoke(args + option + option, 2)
        self.write.assert_not_called()
        self.assertFalse(self.path.exists())

    def reject_dispatch(self, *, suffix=b"\n", **changes):
        args, path, receipt = self.dispatch_command()
        line = canonical_json(receipt | changes) + suffix
        path.write_bytes(line)
        error = self.case.invoke(args + ["--dispatch-receipt", path, digest(line)], 1)
        for private in (digest(line), receipt["created_filetime"], receipt["preflight_sha256"], '"pid"'):
            self.assertNotIn(private, json.dumps(error))
        self.assertEqual(self.path.read_bytes(), self.archive)
        self.assertEqual(path.read_bytes(), line)

    def test_rehashed_dispatch_must_be_one_canonical_line(self):
        self.reject_dispatch(suffix=b"\r\n")

    def test_rehashed_dispatch_must_reproduce_the_preflight(self):
        self.reject_dispatch(preflight_sha256="a" * 64)

    def test_rehashed_dispatch_must_match_the_sysmon_pid(self):
        self.reject_dispatch(pid=43)

    def test_rehashed_dispatch_must_match_the_sysmon_start_millisecond(self):
        self.reject_dispatch(created_filetime="134412156001260000")

    def test_receipt_and_collector_instance_are_checked_before_sampling_or_writing(self):
        args = self.command()
        for flag, width in (
            ("--operator-authorized", 1), ("--running-collector", 3), ("--prelaunch-receipt-sha256", 2),
            ("--prelaunch-archive", 3), ("--archive-directory", 2),
        ):
            index = args.index(flag)
            self.case.invoke(args[:index] + args[index + width:], 2)
        bad = args.copy()
        bad[bad.index("--prelaunch-receipt-sha256") + 1] = "cb" * 32
        self.case.invoke(bad, 1)
        instance = self.case.instance
        self.case.hold.return_value = nullcontext(replace(instance, created=instance.created + 1))
        self.case.invoke(args, 1)
        self.case.live.assert_not_called()
        self.write.assert_not_called()
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_changed_prelaunch_prefix_is_rejected_even_if_archive_and_live_samples_agree(self):
        args = self.command()
        self.case.trace = self.case.trace.replace(b"LAB.example", b"lab.EXAMPLE", 1)
        self.case.invoke(args, 1)

    def test_wrong_invocation_is_rejected(self):
        args = self.command()
        self.case.trace = self.case.trace.replace(b"--control", b"--changed")
        self.case.invoke(args, 1)

    def test_incomplete_file_observation_cannot_support_a_trial_receipt(self):
        args = self.command()
        self.case.trace = self.case.trace.replace(b"TargetFilename", b"UnknownField")
        self.case.invoke(args, 1)
        self.assertEqual(self.path.read_bytes(), self.archive)

    def test_unknown_registry_hive_does_not_pass_without_a_view(self):
        args = self.command()
        self.case.trace = self.case.trace.replace(b"HKU\\", b"BAD\\")
        self.case.invoke(args, 1)
        self.assertEqual(self.path.read_bytes(), self.archive)

    def test_multiple_matching_starts_cannot_identify_one_trial(self):
        args = self.command()
        guid = json.loads(self.case.context.read_bytes())["root_process_guid"].encode()
        start = self.case.trace.split(b"</Event>")[2] + b"</Event>"
        self.assertIn(guid, start)
        other = start.replace(guid, guid.replace(b"1111", b"4444", 1))
        self.assertNotIn(guid, other)
        other = other.replace(b">21</EventRecordID>", b">30</EventRecordID>")
        self.case.trace = self.case.trace.replace(b"</Events>", other + b"</Events>")
        self.case.invoke(args, 1)

    def test_in_window_collector_error_blocks_an_export_receipt(self):
        self.case.invoke(self.command(edits={6: collector_event(255, 6)}), 1)

    def test_same_process_guid_cannot_switch_pid_during_the_trial(self):
        changed = event(11, 2, ProcessId="43", TargetFilename=CONTROL)
        self.case.invoke(self.command(edits={2: changed}), 1)
        self.assertEqual(self.path.read_bytes(), self.archive)

    def test_same_process_cannot_write_after_its_exit(self):
        late = event(11, 10, TargetFilename=CONTROL)
        self.case.invoke(self.command(edits={10: late}), 1)
        self.assertEqual(self.path.read_bytes(), self.archive)

    def test_late_channel_drift_preserves_the_failed_archive(self):
        args = self.command()
        trace = self.case.trace
        self.case.live.side_effect = [trace, trace.replace(b"</Events>", collector_event(4, 40) + b"</Events>")]
        self.case.invoke(args, 1)
        self.assertEqual(self.path.read_bytes(), self.archive)

    def test_export_interruption_preserves_partial_bytes(self):
        def interrupted(path, query):
            path.write_bytes(b"partial")
            raise EvidenceError("Incomplete archive")

        self.write.side_effect = interrupted
        self.case.invoke(self.command(), 1)
        self.assertEqual(self.path.read_bytes(), b"partial")
