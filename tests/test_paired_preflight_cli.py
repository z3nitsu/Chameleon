# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

from chameleon import paired_cli
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.controller import Budget
from chameleon.virtualization import PreflightError


LAB_PATH = Path.cwd() / "private-operator-enrollment.json"
DEPLOYMENT_DIGEST = "a" * 64
WORLD_DIGEST = "b" * 64


class PairedPreflightCliTests(unittest.TestCase):
    def setUp(self):
        self.lab = SimpleNamespace(
            sha256=DEPLOYMENT_DIGEST,
            enrollment=SimpleNamespace(deployment_sha256=DEPLOYMENT_DIGEST),
            world=SimpleNamespace(sha256=WORLD_DIGEST),
        )
        self.load = self.enterContext(patch.object(paired_cli, "load_paired_lab", return_value=self.lab))
        self.inspect = self.enterContext(patch.object(
            paired_cli, "inspect_idle_paired_lab", return_value=SimpleNamespace(deployment_sha256=DEPLOYMENT_DIGEST),
        ))
        for target in (
            "chameleon.paired_network_smoke_session.PairedNetworkSmokeSession",
            "chameleon.paired_network_smoke_session.register_paired_state",
            "chameleon.paired_state.register_paired_state",
            "chameleon.libvirt_control.subprocess.Popen",
            "sqlite3.connect",
        ):
            self.enterContext(patch(target, side_effect=AssertionError(f"Unexpected preflight action {target}")))

    def invoke(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_dispatches_one_idle_observation_with_an_explicit_bounded_budget(self):
        before = monotonic()
        code, stdout, stderr = self.invoke("paired", "preflight", "--lab", str(LAB_PATH))
        after = monotonic()

        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), {
            "ok": True,
            "scope": "idle-paired-preflight",
            "deployment_sha256": DEPLOYMENT_DIGEST,
            "world_sha256": WORLD_DIGEST,
            "live_containment_verified": False,
        })
        self.load.assert_called_once_with(LAB_PATH)
        self.inspect.assert_called_once()
        observed_lab, budget = self.inspect.call_args.args
        self.assertIs(observed_lab, self.lab)
        self.assertIsInstance(budget, Budget)
        self.assertRegex(budget.run_id, r"^[0-9a-f]{32}$")
        self.assertEqual(UUID(hex=budget.run_id).version, 4)
        self.assertLessEqual(before + 60, budget.deadline)
        self.assertLessEqual(budget.deadline, after + 60)
        self.assertIs(self.inspect.call_args.kwargs["operator_authorized"], True)

    def test_reports_configuration_rejection_without_calling_the_observer(self):
        self.load.side_effect = ConfigurationError("Operator enrollment is unavailable")
        self.assert_json_error("Operator enrollment is unavailable")
        self.inspect.assert_not_called()

    def test_includes_the_requested_storage_only_after_a_successful_observation(self):
        report = {"schema_version": 1, "scope": "idle-guest-storage", "total_allocated_bytes": 4096}
        self.inspect.return_value.allocation = SimpleNamespace(to_dict=lambda: report)
        command = ("paired", "preflight", "--lab", str(LAB_PATH), "--include-storage")
        code, stdout, stderr = self.invoke(*command)
        self.assertEqual((code, stderr), (0, ""))
        self.assertIs(self.inspect.call_args.kwargs["include_storage"], True)
        self.assertEqual(json.loads(stdout)["storage"], report)
        self.inspect.return_value.allocation = None
        code, stdout, stderr = self.invoke(*command)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("storage observation is missing", json.loads(stderr)["error"])

    def test_reports_typed_preflight_rejection_and_timeout_on_stderr(self):
        for error, message in (
            (PreflightError("The enrolled pair is not idle"), "The enrolled pair is not idle"),
            (TimeoutError("stage deadline elapsed"), "preflight deadline elapsed"),
            (OSError("private system details"), "Could not complete the paired idle preflight"),
        ):
            with self.subTest(error=type(error).__name__):
                self.inspect.side_effect = error
                self.assert_json_error(message)

    def test_preflight_has_no_state_argument_and_unknown_actions_fail(self):
        for args in (
            ("paired", "preflight"),
            ("paired", "preflight", "--lab", str(LAB_PATH), "--state", "unowned-state"),
            ("paired", "start", "--lab", str(LAB_PATH)),
        ):
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                main(list(args))
            self.assertEqual(raised.exception.code, 2)
        self.load.assert_not_called()
        self.inspect.assert_not_called()

    def assert_json_error(self, message):
        code, stdout, stderr = self.invoke("paired", "preflight", "--lab", str(LAB_PATH))
        self.assertEqual((code, stdout), (1, ""))
        error = json.loads(stderr)
        self.assertIs(error["ok"], False)
        self.assertIn(message, error["error"])
        self.assertNotIn("private system details", error["error"])


if __name__ == "__main__":
    unittest.main()
