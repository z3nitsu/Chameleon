# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise campaign argument handling and JSON dispatch without starting guests."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.application_deadline import RecoveryTimeout, WriteTimeout
from chameleon.config import ConfigurationError

_APP, _PLAN, _CAMPAIGN = "a" * 64, "b" * 64, "c" * 64
_WORLDS = ("ghost-internet", "blackout", "broken-internet")
_SCHEDULE = {
    "--profile": "private-profile", "--store": "private-store", "--sha256": _APP,
    "--worlds": ",".join(_WORLDS), "--repeat": "3",
}
_ROOTS = {"--output": "private-report", "--evidence": "private-bundles"}
_OPTIONS = {
    "plan": _SCHEDULE,
    "run": {**_SCHEDULE, **_ROOTS, "--plan-sha256": _PLAN, "--authorize-guests": None},
    "verify": {**_ROOTS, "--campaign-sha256": _CAMPAIGN},
}


def _args(options):
    return [part for pair in options.items() for part in pair if part is not None]


class CampaignCliTests(unittest.TestCase):
    def setUp(self):
        self.backends = {
            name: self.enterContext(patch(f"chameleon.application_campaign.{name}_campaign", autospec=True))
            for name in _OPTIONS
        }

    def invoke(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["campaign", *args])
            except SystemExit as exc:
                code = exc.code
        self.assertNotIn("private-", out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def check_result(self, action, result, expected_code=0):
        self.backends[action].return_value = result
        code, out, err = self.invoke(action, *_args(_OPTIONS[action]))
        self.assertEqual((code, err), (expected_code, ""))
        self.assertEqual(json.loads(out), result)
        for name, backend in self.backends.items():
            if name != action:
                backend.assert_not_called()

    def test_plan_preserves_baseline_order_without_authorization(self):
        self.check_result("plan", {"ok": True, "execution_allowed": False, "plan_sha256": _PLAN})
        self.backends["plan"].assert_called_once_with(
            Path("private-profile"), Path("private-store"), _APP, worlds=_WORLDS, repeat=3,
        )

    def test_run_forwards_reviewed_schedule_and_private_roots(self):
        self.check_result("run", {"ok": True, "campaign_sha256": _CAMPAIGN})
        self.backends["run"].assert_called_once_with(
            Path("private-profile"), Path("private-store"), _APP, worlds=_WORLDS, repeat=3,
            plan_sha256=_PLAN, authorized=True, output=Path("private-report"), evidence=Path("private-bundles"),
        )

    def test_optional_records_receipt_is_only_forwarded_once(self):
        self.backends["run"].return_value = {"ok": True}
        args = ["run", *_args(_OPTIONS["run"]), "--records-receipt", "private-receipt"]
        self.assertEqual(self.invoke(*args)[0], 0)
        self.assertEqual(self.backends["run"].call_args.kwargs["records_receipt"], Path("private-receipt"))
        self.assertEqual(self.invoke(*args, "--records-receipt", "other")[0], 2)
        self.assertEqual(self.backends["run"].call_count, 1)

    def test_rebuild_requires_exactly_one_independent_pin_and_no_launch_options(self):
        args = ["rebuild", *_args(_ROOTS), "--plan-sha256", _PLAN, "--destination", "private-new"]
        with patch("chameleon.campaign_rebuild.rebuild_campaign", return_value={"ok": True}) as rebuild:
            self.assertEqual(self.invoke(*args, "--records-sha256", _CAMPAIGN, "--timeout", "90")[0], 0)
            rebuild.assert_called_once_with(Path("private-report"), Path("private-bundles"), Path("private-new"), _PLAN,
                                            records_sha256=_CAMPAIGN, campaign_sha256=None, destination_mount=None,
                                            timeout=90)
            pin = ["--campaign-sha256", _CAMPAIGN]
            self.assertEqual(self.invoke(*args, *pin, "--destination-mount", "replacement")[0], 0)
            self.assertEqual(rebuild.call_args.kwargs["destination_mount"], Path("replacement"))
            self.assertEqual(self.invoke(*args)[0], 2)
            for flags in (pin, ["--destination-mount", "a", "--destination-mount", "b"],
                          ["--records-sha256", _PLAN], ["--authorize-guests"], ["--private-key", "private-key"],
                          ["--journal", "alpha", "private-root"], ["--destination", "private-other"]):
                self.assertEqual(self.invoke(*args, *pin, *flags)[0], 2)
            self.assertEqual(self.invoke(*args, *pin, "--timeout", "1", "--timeout", "1")[0], 1)
            self.assertEqual(rebuild.call_count, 2)
        for backend in self.backends.values():
            backend.assert_not_called()

    def test_rebuild_timeout_reports_publication_and_worker_exit_separately(self):
        args = ["rebuild", *_args(_ROOTS), "--plan-sha256", _PLAN, "--destination", "private-new",
                "--campaign-sha256", _CAMPAIGN]
        for error, publication in ((RecoveryTimeout, "not_authorized"), (WriteTimeout, "unconfirmed")):
            for pending in (False, True):
                with self.subTest(publication=publication, pending=pending):
                    with patch("chameleon.campaign_rebuild.rebuild_campaign",
                               side_effect=error("Timeout", cleanup_pending=pending)):
                        code, out, err = self.invoke(*args)
                    self.assertEqual((code, out), (1, ""))
                    self.assertEqual(json.loads(err), {"ok": False, "error": "Timeout", "timed_out": True,
                                                       "cleanup_pending": pending, "publication": publication})

    def test_interruption_preserves_partial_result_and_returns_failure(self):
        self.check_result("run", {
            "ok": False, "reason": "cancelled", "runs": [{"run_id": "f" * 32}], "recovered": [], "comparisons": [],
        }, expected_code=1)

    def test_verification_only_uses_retained_artifacts_and_digest(self):
        self.check_result("verify", {"ok": True, "campaign_sha256": _CAMPAIGN})
        self.backends["verify"].assert_called_once_with(Path("private-report"), Path("private-bundles"), _CAMPAIGN)

    def test_configuration_failure_is_json_on_stderr(self):
        self.backends["run"].side_effect = ConfigurationError("The reviewed campaign plan does not match")
        code, out, err = self.invoke("run", *_args(_OPTIONS["run"]))
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(json.loads(err), {"ok": False, "error": "The reviewed campaign plan does not match"})

    def assert_syntax_error(self, *args):
        code, out, err = self.invoke(*args)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("Invalid arguments", err)
        for pin in (_APP, _PLAN, _CAMPAIGN):
            self.assertNotIn(pin, err)
        for backend in self.backends.values():
            backend.assert_not_called()

    def test_each_required_option_must_appear_exactly_once(self):
        for action, options in _OPTIONS.items():
            for option, value in options.items():
                with self.subTest(action=action, option=option):
                    remaining = options.copy()
                    del remaining[option]
                    self.assert_syntax_error(action, *_args(remaining))
                    self.assert_syntax_error(action, *_args(options), *_args({option: value}))

    def test_abbreviations_invalid_values_and_unexpected_arguments_are_private(self):
        for action, option in (("plan", "--worlds"), ("run", "--authorize-guests"), ("verify", "--campaign-sha256")):
            shortened = _OPTIONS[action].copy()
            shortened[option[:-1]] = shortened.pop(option)
            with self.subTest(action=action):
                self.assert_syntax_error(action, *_args(shortened))
        self.assert_syntax_error("plan", *_args({**_SCHEDULE, "--repeat": "private-invalid"}))
        self.assert_syntax_error("run", *_args(_OPTIONS["run"]), "--private-unknown", "private-value")
        self.assert_syntax_error("verify", *_args(_OPTIONS["verify"]), "private-extra")
        self.assert_syntax_error("private-action")
