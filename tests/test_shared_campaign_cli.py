# SPDX-License-Identifier: GPL-3.0-or-later
"""Check shared campaign argument handling without opening enrollments or launching guests."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json

_PLAN, _CAMPAIGN = "b" * 64, "c" * 64
_GROUPS = ("sensitive-z.json", "sensitive-a.json", "sensitive-b.json")
_SCHEDULE = (("--store", "sensitive-store"), ("--repeat", "3"))
_ROOTS = (("--output", "sensitive-report"), ("--evidence", "sensitive-bundles"))
_READ_ONLY = ("verify-shared", "summarize-shared")
_OPTIONS = {
    "plan-shared": _SCHEDULE,
    "run-shared": (*_SCHEDULE, *_ROOTS, ("--private-key", "sensitive-key.pem"),
                   ("--plan-sha256", _PLAN), ("--authorize-guests",)),
    **dict.fromkeys(_READ_ONLY, (*_ROOTS, ("--campaign-sha256", _CAMPAIGN))),
}


def _args(action, options, groups=_GROUPS):
    if action not in _READ_ONLY:
        options = (*options, *(("--group", group) for group in groups))
    return [action, *(part for option in options for part in option)]


class SharedCampaignCliTests(unittest.TestCase):
    def setUp(self):
        self.backends = {
            action: self.enterContext(patch(f"chameleon.shared_campaign.{action.replace('-', '_')}_campaign", autospec=True))
            for action in _OPTIONS
        }

    def invoke(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["campaign", *args])
            except SystemExit as exc:
                code = exc.code
        self.assertNotIn("sensitive-", out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def check_result(self, action, result, expected_code=0):
        self.backends[action].return_value = result
        code, out, err = self.invoke(*_args(action, _OPTIONS[action]))
        self.assertEqual((code, err), (expected_code, ""))
        self.assertEqual(json.loads(out), result)
        if action == "summarize-shared":
            self.assertEqual(out.encode(), canonical_json(result) + b"\n")
        for name, backend in self.backends.items():
            if name != action:
                backend.assert_not_called()

    def test_plan_preserves_baseline_and_candidate_order(self):
        self.check_result("plan-shared", {"ok": True, "execution_allowed": False, "plan_sha256": _PLAN})
        self.backends["plan-shared"].assert_called_once_with(tuple(map(Path, _GROUPS)), Path("sensitive-store"), repeat=3)

    def test_run_forwards_reviewed_groups_and_key(self):
        self.check_result("run-shared", {"ok": True, "campaign_sha256": _CAMPAIGN})
        self.backends["run-shared"].assert_called_once_with(
            tuple(map(Path, _GROUPS)), Path("sensitive-store"), repeat=3, key=Path("sensitive-key.pem"),
            plan_sha256=_PLAN, authorized=True, output=Path("sensitive-report"), evidence=Path("sensitive-bundles"),
        )

    def test_receipt_option_is_scoped_to_launch(self):
        self.backends["run-shared"].return_value = {"ok": True}
        for command in _OPTIONS:
            args = _args(command, _OPTIONS[command])
            self.assertEqual(self.invoke(*args, "--records-receipt", "sensitive-receipt")[0],
                             0 if command == "run-shared" else 2)
        self.assertEqual(self.backends["run-shared"].call_args.kwargs["records_receipt"], Path("sensitive-receipt"))

    def test_interrupted_run_preserves_partial_json(self):
        self.check_result("run-shared", {"ok": False, "reason": "cancelled", "sessions": [{"session": "f" * 32}]}, 1)

    def test_verify_only_uses_retained_roots_and_pin(self):
        self.check_result("verify-shared", {"ok": True, "campaign_sha256": _CAMPAIGN})
        self.backends["verify-shared"].assert_called_once_with(Path("sensitive-report"), Path("sensitive-bundles"), _CAMPAIGN)

    def test_summary_only_uses_retained_roots_and_pin_and_prints_canonical_json(self):
        self.check_result("summarize-shared", {"ok": True, "campaign_sha256": _CAMPAIGN, "execution_allowed": False})
        self.backends["summarize-shared"].assert_called_once_with(
            Path("sensitive-report"), Path("sensitive-bundles"), _CAMPAIGN,
        )

    def test_failed_summary_reports_only_the_safe_error_on_stderr(self):
        def refuse(*args):
            raise ConfigurationError("Shared campaign verification failed") from OSError("sensitive-report")

        self.backends["summarize-shared"].side_effect = refuse
        code, out, err = self.invoke(*_args("summarize-shared", _OPTIONS["summarize-shared"]))
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(json.loads(err), {"ok": False, "error": "Shared campaign verification failed"})
        self.backends["run-shared"].assert_not_called()

    def test_group_count_is_checked_by_backend(self):
        self.backends["plan-shared"].side_effect = ConfigurationError("Invalid group count")
        code, out, err = self.invoke(*_args("plan-shared", _SCHEDULE, _GROUPS[:1]))
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(json.loads(err), {"ok": False, "error": "Invalid group count"})

    def assert_syntax_error(self, *args):
        code, out, err = self.invoke(*args)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("Invalid arguments", err)
        self.assertNotIn(_PLAN, err)
        self.assertNotIn(_CAMPAIGN, err)
        for backend in self.backends.values():
            backend.assert_not_called()

    def test_required_singletons_and_groups(self):
        for action, options in _OPTIONS.items():
            if action not in _READ_ONLY:
                self.assert_syntax_error(*_args(action, options, ()))
            for index, option in enumerate(options):
                with self.subTest(action=action, option=option[0]):
                    self.assert_syntax_error(*_args(action, options[:index] + options[index + 1:]))
                    self.assert_syntax_error(*_args(action, options), *option)

    def test_abbreviations_and_unexpected_private_values_are_rejected(self):
        for action, flag in (("plan-shared", "--group"), ("run-shared", "--authorize-guests"),
                             ("verify-shared", "--campaign-sha256"), ("summarize-shared", "--campaign-sha256")):
            args = _args(action, _OPTIONS[action])
            self.assert_syntax_error(*(flag[:-1] if value == flag else value for value in args))
        self.assert_syntax_error(*_args("plan-shared", (("--store", "sensitive-store"), ("--repeat", "sensitive-bad"))))
        self.assert_syntax_error(*_args("run-shared", _OPTIONS["run-shared"]), "--profile", "sensitive-profile")
        for action in _READ_ONLY:
            args = _args(action, _OPTIONS[action])
            self.assert_syntax_error(*args, "--group", "sensitive-extra")
            self.assert_syntax_error(*args, "--private-key", "sensitive-key")
            self.assert_syntax_error(*args, "--authorize-guests")
