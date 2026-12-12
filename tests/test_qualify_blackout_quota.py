# SPDX-License-Identifier: GPL-3.0-or-later
"""Authorization and output boundaries for the native quota command."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import qualify_blackout_quota as quota, qualify_blackout_recovery as recovery


_ARGUMENTS = [
    "--lab", "lab", "--state", "state", "--world", "world", "--mount-policy", "policy",
    "--baseline", "1" * 32, "--manifest-sha256", "2" * 64,
]
_CONSENT = "--authorize-publication-quota"


class BlackoutQuotaCommandTests(unittest.TestCase):
    def test_requires_explicit_unabbreviated_authorization(self):
        with patch.object(quota, "qualify") as dispatch, redirect_stderr(StringIO()):
            for extra in ([], ["--authorize-publication"], ["--authorize"]):
                with self.subTest(extra=extra), self.assertRaises(SystemExit) as error:
                    quota.main(_ARGUMENTS + extra)
                self.assertEqual(error.exception.code, 2)
            dispatch.assert_not_called()

    def test_refuses_ambiguous_pins_and_unauthorized_calls_before_loading_state(self):
        options = dict(
            mount_policy_path=Path("policy"), baseline_run_id="1" * 32, manifest_sha256="2" * 64,
            operator_authorized=True,
        )
        with patch.object(quota, "_prepare_job") as prepare, patch.object(quota, "_load_mount_policy") as policy:
            for bad in (
                {"operator_authorized": 1}, {"operator_authorized": False}, {"baseline_run_id": "invalid"},
                {"manifest_sha256": "A" * 64}, {"manifest_sha256": "f" * 63}, {"manifest_sha256": None},
            ):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    quota.qualify(Path("lab"), Path("state"), Path("world"), **(options | bad))
            prepare.assert_not_called()
            policy.assert_not_called()

    def test_root_and_other_platforms_cannot_open_a_lab_or_a_volume(self):
        for platform, uid in (("linux", 0), ("win32", 1000)):
            with (
                self.subTest(platform=platform), patch("sys.platform", platform),
                patch("os.geteuid", return_value=uid, create=True), patch.object(recovery, "load_smoke_lab") as load,
                patch.object(quota, "_load_mount_policy") as policy, redirect_stdout(StringIO()),
            ):
                self.assertEqual(quota.main([*_ARGUMENTS, _CONSENT]), 1)
                load.assert_not_called()
                policy.assert_not_called()

    def test_private_error_details_stay_out_of_the_command_result(self):
        with (
            patch.object(quota, "qualify", side_effect=OSError("private marker")) as dispatch,
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(quota.main([*_ARGUMENTS, _CONSENT]), 1)
        dispatch.assert_called_once_with(
            Path("lab"), Path("state"), Path("world"), mount_policy_path=Path("policy"),
            baseline_run_id="1" * 32, manifest_sha256="2" * 64, operator_authorized=True,
        )
        self.assertEqual(json.loads(output.getvalue()), {
            "ok": False, "scope": "native-blackout-evidence-quota", "error": "OSError",
        })
