# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise a single-use site approval with synthetic, independently pinned trial evidence."""

from dataclasses import replace
from hashlib import sha256
from multiprocessing import get_context
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon.config import ConfigurationError
from chameleon.controller import Budget, ContainmentRejected, RunCancelled
from chameleon.windows_dispatch_approval import hold_dispatch_approval
from chameleon.windows_guest_account import account_receipt
from chameleon.windows_guest_dispatch import DispatchRequest
from chameleon.windows_guest_preflight import preflight_receipt
from test_windows_dispatch_receipt import digest
from test_windows_export_frame import transfer


def _stop_before_reply(options, request):
    def stop(digest, budget):
        os._exit(37)

    with hold_dispatch_approval(**options, retain=stop) as claim:
        claim(request)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class DispatchApprovalTests(unittest.TestCase):
    def setUp(self):
        binding, *_ = self.enterContext(transfer(after=True))
        common, _, before = binding.expected()
        trial = binding.trial
        _, assignment = trial.verify_inputs_for_copy(binding.copy_sha256)
        account = account_receipt(trial, assignment, binding.copy_sha256,
                                  check_fixture_access=True, check_registry_access=True)
        start = binding.prelaunch[1]
        pin = digest(preflight_receipt(assignment, before, digest(account), start))
        self.request = DispatchRequest(
            experiment_id=trial.experiment_id, condition=common["condition"], plan_sha256=trial.study_plan[1],
            trial_sha256=trial.trial_sha256, copy_sha256=binding.copy_sha256, preflight_sha256=pin,
            prelaunch_receipt_sha256=start, application_sha256=assignment["application_sha256"],
            invocation_sha256=assignment["invocation_sha256"],
        )
        self.directory = Path(self.enterContext(TemporaryDirectory(prefix="private-approval-"))).resolve()
        self.approval = self.directory / "approval.json"
        self.consumed = self.directory / "consumed.json"
        self.budget = Budget(trial.experiment_id, monotonic() + 30)
        self.retain = Mock(return_value=True)
        self.options = dict(
            directory=self.directory, binding=binding, preflight_sha256=pin, budget=self.budget,
            reviewed_application_sha256=self.request.application_sha256, handoff_sha256="a" * 64,
            operator_authorized=True, retain=self.retain,
        )

    def reject_open(self, **changes):
        before = {p: p.read_bytes() for p in self.directory.iterdir()}
        with self.assertRaises((ContainmentRejected, ConfigurationError)):
            with hold_dispatch_approval(**(self.options | changes)):
                self.fail("unexpected approval")
        self.assertEqual({p: p.read_bytes() for p in self.directory.iterdir()}, before)

    def test_consumed_pin_retained_before_return_and_records_are_private(self):
        def retain(pin, budget):
            self.assertEqual(pin, sha256(self.consumed.read_bytes()).hexdigest())
            self.assertIs(budget, self.budget)
            return True

        self.retain.side_effect = retain
        with hold_dispatch_approval(**self.options) as claim:
            self.assertEqual(list(self.directory.iterdir()), [self.approval])
            self.assertIs(claim(self.request), True)
            raw = self.consumed.read_bytes()
            self.retain.assert_called_once_with(sha256(raw).hexdigest(), self.budget)
            with self.assertRaises(ContainmentRejected):
                claim(self.request)
            self.assertEqual(self.consumed.read_bytes(), raw)
        self.retain.assert_called_once()
        self.assertEqual(set(self.directory.iterdir()), {self.approval, self.consumed})
        for path in (self.approval, self.consumed):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            for secret in (b"private-", b"lab.example", b"s-1-5-", b".exe", b"command_line"):
                self.assertNotIn(secret, path.read_bytes().lower())
        self.reject_open()

    def test_wrong_request_prevents_consumption_and_retry(self):
        with hold_dispatch_approval(**self.options) as claim:
            with self.assertRaises(ContainmentRejected):
                claim(replace(self.request, copy_sha256="e" * 64))
            with self.assertRaises(ContainmentRejected):
                claim(self.request)
        self.assertTrue(self.approval.exists())
        self.assertFalse(self.consumed.exists())
        self.retain.assert_not_called()
        self.reject_open()

    def test_truthy_retention_failure_leaves_consumption_final(self):
        self.retain.return_value = 1
        with hold_dispatch_approval(**self.options) as claim:
            with self.assertRaises(ContainmentRejected):
                claim(self.request)
            raw = self.consumed.read_bytes()
            self.retain.return_value = True
            with self.assertRaises(ContainmentRejected):
                claim(self.request)
        self.retain.assert_called_once_with(sha256(raw).hexdigest(), self.budget)
        self.assertEqual(self.consumed.read_bytes(), raw)
        self.reject_open()

    def test_consumed_record_survives_process_exit_before_reply(self):
        options = {k: v for k, v in self.options.items() if k != "retain"}
        child = get_context("spawn").Process(target=_stop_before_reply, args=(options, self.request))
        child.start()
        try:
            child.join(timeout=10)
            self.assertEqual(child.exitcode, 37)
        finally:
            if child.is_alive():
                child.kill()
                child.join(timeout=3)
            child.close()
        self.assertTrue(self.approval.is_file())
        self.assertIn(sha256(self.approval.read_bytes()).hexdigest().encode(), self.consumed.read_bytes())
        self.reject_open()

    def test_changed_consumption_during_retention_blocks_reply(self):
        def change(*args):
            self.consumed.write_bytes(b"changed")
            return True

        self.retain.side_effect = change
        with hold_dispatch_approval(**self.options) as claim:
            with self.assertRaises(ContainmentRejected):
                claim(self.request)
            self.assertEqual(self.consumed.read_bytes(), b"changed")
            with self.assertRaises(ContainmentRejected):
                claim(self.request)
        self.reject_open()

    def test_retention_errors_hide_private_data_and_preserve_outcome(self):
        for i, error in enumerate((TimeoutError, RunCancelled, RuntimeError)):
            with self.subTest(error=error):
                directory = self.directory / str(i)
                directory.mkdir(mode=0o700)
                self.retain.side_effect = error("private detail")
                expected = ContainmentRejected if error is RuntimeError else error
                with hold_dispatch_approval(**(self.options | {"directory": directory})) as claim:
                    with self.assertRaises(expected) as caught:
                        claim(self.request)
                    self.assertNotIn("private detail", str(caught.exception))
                    self.assertTrue((directory / "consumed.json").is_file())
                    with self.assertRaises(ContainmentRejected):
                        claim(self.request)

    def test_unused_claim_expires_at_context_exit(self):
        with hold_dispatch_approval(**self.options) as claim:
            pass
        with self.assertRaises(ContainmentRejected):
            claim(self.request)
        self.assertFalse(self.consumed.exists())
        self.retain.assert_not_called()
        self.reject_open()

    def test_deadline_checked_again_before_consumption(self):
        with hold_dispatch_approval(**self.options) as claim:
            with patch("chameleon.controller.monotonic", return_value=self.budget.deadline):
                with self.assertRaises((TimeoutError, ContainmentRejected)):
                    claim(self.request)
        self.assertFalse(self.consumed.exists())
        self.retain.assert_not_called()

    def test_checks_precede_publication_and_stale_files_are_preserved(self):
        self.reject_open(operator_authorized=False)
        self.reject_open(operator_authorized=1)
        self.reject_open(budget=replace(self.budget, run_id="other"))
        (self.directory / "stale").write_bytes(b"preserve")
        self.reject_open()
        self.retain.assert_not_called()
