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

_APP, _PLAN, _CAMPAIGN, _VOLUME = "a" * 64, "b" * 64, "c" * 64, "d" * 64
_WORLDS = ("ghost-internet", "blackout", "broken-internet")
_SCHEDULE = {
    "--profile": "private-profile", "--store": "private-store", "--sha256": _APP,
    "--worlds": ",".join(_WORLDS), "--repeat": "3",
}
_ROOTS = {"--output": "private-report", "--evidence": "private-bundles"}
_INSPECT = {
    **_ROOTS, "--plan-sha256": _PLAN, "--destination": "private-returned",
    "--destination-mount": "private-mount", "--destination-volume-sha256": _VOLUME,
}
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

    def test_identify_volume_requires_both_paths_and_forwards_timeout(self):
        mount = ["--destination-mount", "private-mount"]
        destination = ["--destination", "private-new"]
        args = ["identify-volume", *mount, *destination]
        result = {"ok": True, "destination_volume_sha256": _VOLUME}
        with patch("chameleon.campaign_rebuild.identify_volume", return_value=result) as identify:
            code, out, err = self.invoke(*args, "--timeout", "12")
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(json.loads(out), result)
            identify.assert_called_once_with(Path("private-new"), Path("private-mount"), timeout=12)
            for paths in (mount, destination):
                self.assert_syntax_error("identify-volume", *paths)
                self.assert_syntax_error(*args, *paths)
            self.assert_syntax_error(*args, "--destination-volume-sha256", _VOLUME)
            self.assert_syntax_error(*args, "--timeout", "private-invalid")
            self.assertEqual(self.invoke(*args, "--timeout", "1", "--timeout", "2")[0], 1)
            identify.assert_called_once()
            identify.side_effect = ConfigurationError("Volume identity unavailable")
            code, out, err = self.invoke(*args)
            self.assertEqual((code, out), (1, ""))
            self.assertEqual(json.loads(err), {"ok": False, "error": "Volume identity unavailable"})

    def test_rebuild_requires_exactly_one_independent_pin_and_no_launch_options(self):
        args = ["rebuild", *_args(_ROOTS), "--plan-sha256", _PLAN, "--destination", "private-new"]
        with patch("chameleon.campaign_rebuild.rebuild_campaign", return_value={"ok": True}) as rebuild:
            self.assertEqual(self.invoke(*args, "--records-sha256", _CAMPAIGN, "--timeout", "90")[0], 0)
            rebuild.assert_called_once_with(Path("private-report"), Path("private-bundles"), Path("private-new"), _PLAN,
                                            records_sha256=_CAMPAIGN, campaign_sha256=None, destination_mount=None,
                                            destination_volume_sha256=None, timeout=90)
            pin = ["--campaign-sha256", _CAMPAIGN]
            self.assertEqual(self.invoke(*args, *pin, "--destination-mount", "replacement")[0], 0)
            self.assertEqual(rebuild.call_args.kwargs["destination_mount"], Path("replacement"))
            self.assertIsNone(rebuild.call_args.kwargs["destination_volume_sha256"])
            self.assertEqual(self.invoke(*args)[0], 2)
            for flags in (pin, ["--destination-mount", "a", "--destination-mount", "b"],
                          ["--records-sha256", _PLAN], ["--authorize-guests"], ["--private-key", "private-key"],
                          ["--journal", "alpha", "private-root"], ["--destination", "private-other"]):
                self.assertEqual(self.invoke(*args, *pin, *flags)[0], 2)
            self.assertEqual(self.invoke(*args, *pin, "--timeout", "1", "--timeout", "1")[0], 1)
            self.assertEqual(rebuild.call_count, 2)
        for backend in self.backends.values():
            backend.assert_not_called()

    def test_rebuild_forwards_one_volume_digest_alongside_mount_and_campaign_pin(self):
        args = ["rebuild", *_args(_ROOTS), "--plan-sha256", _PLAN, "--destination", "private-new",
                "--campaign-sha256", _CAMPAIGN, "--destination-mount", "private-mount"]
        volume = ["--destination-volume-sha256", _VOLUME]
        with patch("chameleon.campaign_rebuild.rebuild_campaign", return_value={"ok": True}) as rebuild:
            self.assertEqual(self.invoke(*args, *volume)[0], 0)
            self.assert_syntax_error(*args, *volume, *volume)
            self.assert_syntax_error(*args, "--destination-volume-sha256")
            self.assert_syntax_error(*args, "--destination-volume-sha", _VOLUME)
            rebuild.assert_called_once_with(Path("private-report"), Path("private-bundles"), Path("private-new"),
                                            _PLAN, records_sha256=None, campaign_sha256=_CAMPAIGN,
                                            destination_mount=Path("private-mount"), destination_volume_sha256=_VOLUME)

    def test_rebuild_invalid_volume_options_keep_paths_and_digests_private(self):
        args = ["rebuild", *_args(_ROOTS), "--plan-sha256", _PLAN, "--destination", "private-new",
                "--campaign-sha256", _CAMPAIGN, "--destination-volume-sha256"]
        for options in ([_VOLUME], [_VOLUME.upper(), "--destination-mount", "private-mount"]):
            code, out, err = self.invoke(*args, *options)
            self.assertEqual((code, out), (1, ""))
            self.assertFalse(json.loads(err)["ok"])
            for pin in (_PLAN, _CAMPAIGN, options[0]):
                self.assertNotIn(pin, err)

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

    def test_inspect_rebuild_dispatches_both_pin_types_without_publication_or_launch(self):
        result = {"ok": True, "execution_allowed": False}
        rebuild = self.enterContext(patch("chameleon.campaign_rebuild.rebuild_campaign"))
        for option, records, campaign in (("--records-sha256", _CAMPAIGN, None), ("--campaign-sha256", None, _CAMPAIGN)):
            with self.subTest(option=option), patch("chameleon.campaign_rebuild.inspect_rebuild") as inspect:
                inspect.return_value = result
                code, out, err = self.invoke("inspect-rebuild", *_args(_INSPECT), option, _CAMPAIGN, "--timeout", "12")
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(json.loads(out), result)
                inspect.assert_called_once_with(
                    Path("private-report"), Path("private-bundles"), Path("private-returned"), _PLAN,
                    records_sha256=records, campaign_sha256=campaign,
                    destination_mount=Path("private-mount"), destination_volume_sha256=_VOLUME,
                    inventory_sha256=None, report_set_sha256=None, timeout=12,
                )
        rebuild.assert_not_called()
        for backend in self.backends.values():
            backend.assert_not_called()

    def test_only_inspection_accepts_retained_inventory_and_report_set_pins(self):
        args = [*_args(_INSPECT), "--records-sha256", _CAMPAIGN]
        inventory = ["--inventory-sha256", "f" * 64]
        reports = ["--report-set-sha256", "e" * 64]
        with patch("chameleon.campaign_rebuild.inspect_rebuild", return_value={"ok": True}) as inspect:
            self.assertEqual(self.invoke("inspect-rebuild", *args, *inventory, *reports)[0], 0)
            self.assertEqual(inspect.call_args.kwargs["inventory_sha256"], inventory[1])
            self.assertEqual(inspect.call_args.kwargs["report_set_sha256"], reports[1])
            for pin in (inventory, reports):
                self.assert_syntax_error("inspect-rebuild", *args, *pin, *pin)
                self.assert_syntax_error("rebuild", *args, *pin)
            inspect.assert_called_once()

    def test_inspect_rebuild_requires_unique_pins_and_rejects_launch_options(self):
        options = {**_INSPECT, "--campaign-sha256": _CAMPAIGN}
        args = ["inspect-rebuild", *_args(options)]
        with patch("chameleon.campaign_rebuild.inspect_rebuild") as inspect:
            for option, value in options.items():
                with self.subTest(option=option):
                    remaining = options.copy()
                    del remaining[option]
                    self.assert_syntax_error("inspect-rebuild", *_args(remaining))
                    self.assert_syntax_error(*args, option, value)
            self.assert_syntax_error(*args, "--records-sha256", _CAMPAIGN)
            self.assert_syntax_error(*args, "--authorize-guests")
            self.assert_syntax_error(*args, "--timeout", "private-invalid")
            self.assertEqual(self.invoke(*args, "--timeout", "1", "--timeout", "2")[0], 1)
            inspect.assert_not_called()

    def test_inspect_rebuild_errors_keep_pins_private_and_timeout_never_authorizes_writes(self):
        args = ["inspect-rebuild", *_args(_INSPECT), "--campaign-sha256", _CAMPAIGN]
        with patch("chameleon.campaign_rebuild.inspect_rebuild") as inspect:
            inspect.side_effect = ConfigurationError("Volume identity unavailable")
            code, out, err = self.invoke(*args)
            self.assertEqual((code, out), (1, ""))
            self.assertEqual(json.loads(err), {"ok": False, "error": "Volume identity unavailable"})
            inspect.side_effect = RecoveryTimeout("Timeout", cleanup_pending=True)
            code, out, err = self.invoke(*args)
            self.assertEqual((code, out), (1, ""))
            self.assertEqual(json.loads(err), {"ok": False, "error": "Timeout", "timed_out": True,
                                               "cleanup_pending": True, "publication": "not_authorized"})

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
        for pin in (_APP, _PLAN, _CAMPAIGN, _VOLUME):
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
