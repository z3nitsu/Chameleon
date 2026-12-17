# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise controller measurements at the managed command boundary."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from unittest.mock import Mock, patch

from chameleon import controller_usage
from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle, EvidenceError
from test_paired_controller_cli import QUALIFICATION, QUALIFICATION_FLAGS


_SOURCE = "1" * 32
_REPLAY = (_SOURCE, "--manifest-sha256", "a" * 64)
_WORLD = ("--world", "blackout.json")
_COMMANDS = (
    ("blackout", "run", *_WORLD),
    ("replay", "execute", *_REPLAY),
    ("network-smoke", "run", *_WORLD, "--operator-authorized", "--capture-resources"),
    ("network-smoke", "replay", *_REPLAY, "--operator-authorized"),
    ("paired", "run", *QUALIFICATION_FLAGS, "--capture-dns", "--capture-resources"),
    ("paired", "replay", *_REPLAY, *QUALIFICATION_FLAGS, "--capture-http"),
)


def _result(command):
    output = {
        "ok": True, "status": "completed",
        "record": {
            "run_id": "2" * 32, "pending": False, "publication_pending": False,
            "outcome": "completed", "evidence": "complete", "cleanup": "verified",
            "exit_code": 0 if command[0] in ("blackout", "replay") else 1,
        },
    }
    if _SOURCE in command:
        output["replay_of"] = _SOURCE
        if command[0] == "replay":
            output["replay_source_manifest_sha256"] = _REPLAY[-1]
    return output


class ControllerUsageCliTests(unittest.TestCase):
    def setUp(self):
        self.calls = Mock()
        self.sample = self.enterContext(patch.object(controller_usage, "_sample"))
        self.calls.attach_mock(self.sample, "sample")
        self.before = controller_usage.Sample(100, 20, 1024, 110)
        self.after = controller_usage.Sample(200, 60, 1056, 210)
        self.open_bundle = self.enterContext(patch.object(
            EvidenceBundle, "open", side_effect=EvidenceError("No sealed evidence"),
        ))
        self.commands = {}
        for name, target in (
            ("blackout", "chameleon.smoke_cli.run_blackout_command"),
            ("network-smoke", "chameleon.network_smoke_cli.run_network_smoke_command"),
            ("paired", "chameleon.paired_cli.run_paired_command"),
        ):
            dispatch = self.enterContext(patch(target, autospec=True))
            self.commands[name] = dispatch
            self.calls.attach_mock(dispatch.mock, name)
        self.commands["replay"] = self.commands["blackout"]

    def invoke(self, command, *, measure=True):
        self.calls.reset_mock()
        args = [*command, "--lab", "lab.json"]
        if command[1] != "preflight":
            args.extend(("--state", "private-state"))
        if measure:
            args.append("--measure-controller")
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            try:
                code = main(args)
            except SystemExit as exc:
                code = exc.code
        return code, output.getvalue(), errors.getvalue()

    def test_measurement_is_opt_in_and_brackets_only_the_selected_command(self):
        for command in _COMMANDS:
            with self.subTest(command=command):
                dispatch = self.commands[command[0]]
                original = _result(command)
                dispatch.return_value = (0, deepcopy(original))
                self.sample.side_effect = (self.before, self.after)
                self.assertEqual(
                    self.invoke(command, measure=False),
                    (0, json.dumps(original, sort_keys=True, indent=2) + "\n", ""),
                )
                self.sample.assert_not_called()
                self.open_bundle.assert_not_called()
                dispatch.assert_called_once()
                arguments = dispatch.call_args
                if command[0] == "paired":
                    self.assertEqual(arguments.kwargs["qualification"], QUALIFICATION)
                code, output, errors = self.invoke(command)
                self.assertEqual((code, errors), (0, ""))
                report = json.loads(output)
                usage = report.pop("controller_usage")
                self.assertEqual(usage["status"], "unbound")
                self.assertEqual(usage["elapsed_ns"], 90)
                self.assertEqual(usage["cpu_delta_ns"], 40)
                self.assertEqual(usage["lifetime_peak_rss_bytes"], 1056 * 1024)
                self.assertNotIn("manifest_sha256", usage)
                self.assertEqual(report, original)
                dispatch.assert_called_once_with(*arguments.args, **arguments.kwargs)
                name = "blackout" if command[0] == "replay" else command[0]
                self.assertEqual([call[0] for call in self.calls.mock_calls], ["sample", name, "sample"])
                self.open_bundle.assert_not_called()

    def test_incomplete_paired_qualification_cannot_start_measurement(self):
        for command in (("paired", "run"), ("paired", "replay", *_REPLAY)):
            with self.subTest(command=command):
                code, output, errors = self.invoke(command)
                self.assertEqual((code, output), (2, ""))
                self.assertIn("--qualification", errors)
                self.assertEqual(self.calls.mock_calls, [])

    def test_recovery_preflight_and_paused_qualification_reject_the_option(self):
        preflight = self.enterContext(patch("chameleon.paired_cli.run_paired_preflight"))
        for command in (
            ("blackout", "recover", *_WORLD),
            ("network-smoke", "recover", *_WORLD, "--operator-authorized"),
            ("network-smoke", "preflight", "--operator-authorized"),
            ("paired", "recover"),
            ("paired", "preflight"),
            ("paired", "qualify-paused", "--operator-authorized"),
        ):
            with self.subTest(command=command):
                code, output, errors = self.invoke(command)
                self.assertEqual((code, output), (2, ""))
                self.assertIn("--measure-controller", errors)
                self.assertEqual(self.calls.mock_calls, [])
                preflight.assert_not_called()
                self.open_bundle.assert_not_called()

    def test_failed_initial_sample_prevents_dispatch(self):
        self.sample.side_effect = OSError("private measurement failure")
        for command in _COMMANDS:
            with self.subTest(command=command):
                code, output, errors = self.invoke(command)
                self.assertEqual((code, output), (1, ""))
                failure = json.loads(errors)
                self.assertIs(failure["ok"], False)
                self.assertTrue(failure["error"])
                self.assertNotIn("private measurement failure", errors)
                self.assertEqual([call[0] for call in self.calls.mock_calls], ["sample"])
                self.open_bundle.assert_not_called()

    def test_failed_final_sample_preserves_success_and_failure(self):
        for command in _COMMANDS:
            for status in (0, 1):
                with self.subTest(command=command, status=status):
                    original = _result(command)
                    if status:
                        diagnostic = {"code": "storage-capacity-exhausted", "phase": "finalize"}
                        original.update(ok=False, status="failed", diagnostic=diagnostic)
                        original["record"].update(outcome="failed", exit_code=None, evidence="partial")
                    dispatch = self.commands[command[0]]
                    dispatch.return_value = (status, deepcopy(original))
                    self.sample.side_effect = (self.before, OSError("private measurement failure"))
                    code, output, errors = self.invoke(command)
                    self.assertEqual((code, errors), (status, ""))
                    self.assertNotIn("private measurement failure", output)
                    report = json.loads(output)
                    self.assertEqual(report.pop("controller_usage")["status"], "unavailable")
                    self.assertEqual(report, original)
                    dispatch.assert_called_once()
                    self.assertEqual(self.sample.call_count, 2)
                    self.open_bundle.assert_not_called()

    def test_pending_publication_never_opens_evidence(self):
        for command in _COMMANDS:
            with self.subTest(command=command):
                original = _result(command)
                original.update(ok=False, status="pending")
                original["record"].update(pending=True, publication_pending=True)
                self.commands[command[0]].return_value = (1, deepcopy(original))
                self.sample.side_effect = (self.before, self.after)
                code, output, errors = self.invoke(command)
                self.assertEqual((code, errors), (1, ""))
                report = json.loads(output)
                self.assertEqual(report.pop("controller_usage")["status"], "unbound")
                self.assertEqual(report, original)
                self.assertEqual(self.sample.call_count, 2)
                self.open_bundle.assert_not_called()
