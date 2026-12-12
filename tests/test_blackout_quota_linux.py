# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep the disposable Linux filesystem check separate from normal test discovery."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import blackout_quota_linux as trial
from chameleon import controller_status


_ARGS = ["--scratch", "scratch", "--mount-policy", "policy", "--authorize-scripted-quota"]


class QuotaLinuxCommandTests(unittest.TestCase):
    def test_preparation_and_consent_are_explicit(self):
        for argv in (_ARGS[:2] + _ARGS[-1:], _ARGS[2:], _ARGS[:-1], _ARGS[:-1] + ["--authorize-scripted"]):
            with (
                self.subTest(argv=argv), redirect_stderr(StringIO()), patch.object(trial, "_trial") as run,
                self.assertRaises(SystemExit) as error,
            ):
                trial.main(argv)
            self.assertEqual(error.exception.code, 2)
            run.assert_not_called()

    def test_rejects_unsupported_operator_before_touching_scratch_or_mount(self):
        for platform, uid in (("win32", 1000), ("linux", 0)):
            with (
                self.subTest(platform=platform), patch.object(sys, "platform", platform),
                patch.object(os, "geteuid", return_value=uid, create=True),
                patch.object(trial, "_load_mount_policy") as load,
                patch.object(tempfile, "TemporaryDirectory") as create,
                redirect_stdout(StringIO()) as output,
            ):
                self.assertEqual(trial.main(_ARGS), 1)
            report = json.loads(output.getvalue())
            self.assertFalse(report["ok"])
            self.assertFalse(report["live_containment_verified"])
            self.assertEqual(report["scope"], "scripted-blackout-tmpfs")
            load.assert_not_called()
            create.assert_not_called()

    def test_refused_volume_leaves_scratch_and_evidence_untouched(self):
        with (
            patch.object(sys, "platform", "linux"), patch.object(os, "geteuid", return_value=1000, create=True),
            patch.object(trial, "_load_mount_policy"), patch.object(trial.smoke_cli, "_blackout_state_identity"),
            patch.object(trial, "EvidenceStoragePolicy"),
            patch.object(trial, "enrolled_qualification_volume", side_effect=PermissionError("private path")),
            patch.object(tempfile, "TemporaryDirectory") as create,
            patch.object(trial.smoke_cli, "run_blackout_command") as control,
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(trial.main(_ARGS), 1)
        self.assertNotIn("private path", output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["error"], "PermissionError")
        create.assert_not_called()
        control.assert_not_called()

    def test_only_the_original_controller_header_helper_can_start(self):
        state = Path("scratch") / "state"
        reader = (sys.executable, "-I", "-S", "-B", "-c", controller_status._HEADER_READER)
        approved = (*reader, str(state / "controller.sqlite3"), "1", "2", "3", "4", "5")
        with patch.object(trial.subprocess, "Popen") as start, trial._journal_process(state):
            for args in (("provider",), (*reader, "elsewhere"), (*reader[:-1], "other", approved[6])):
                with self.assertRaises(AssertionError):
                    trial.subprocess.Popen(args)
            for options in ({"shell": True}, {"executable": "other"}):
                with self.assertRaises(AssertionError):
                    trial.subprocess.Popen(approved, **options)
            start.assert_not_called()
            trial.subprocess.Popen(approved)
            start.assert_called_once_with(approved)
