# SPDX-License-Identifier: GPL-3.0-or-later
"""Review private Windows dispatch lines without starting an application."""

from dataclasses import replace
from hashlib import sha256
import unittest

from chameleon.config import MAX_CONFIG_BYTES
from chameleon.events import MAX_PID
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_dispatch_receipt import check_dispatch
from chameleon.windows_guest_account import account_receipt
from chameleon.windows_guest_preflight import preflight_receipt
from test_windows_export_frame import transfer


def line(receipt):
    return canonical_json(receipt) + b"\n"


def digest(receipt):
    return sha256(line(receipt)).hexdigest()


class DispatchReceiptTests(unittest.TestCase):
    def setUp(self):
        binding, *_ = self.enterContext(transfer(after=True))
        common, _, self.before = binding.expected()
        self.trial = binding.trial
        self.options = dict(trial=self.trial, before=self.before, prelaunch_sha256=binding.prelaunch[1])
        _, assignment = self.trial.verify_inputs_for_copy(binding.copy_sha256)
        account = account_receipt(self.trial, assignment, binding.copy_sha256,
                                  check_fixture_access=True, check_registry_access=True)
        review = preflight_receipt(assignment, self.before, digest(account), binding.prelaunch[1])
        self.receipt = {
            "ok": True, "schema_version": 1, "action": "dispatch-windows-observation",
            "experiment_id": self.trial.experiment_id, "condition": common["condition"],
            "pid": 8174, "exit_code": 0, "created_filetime": "133485408009999999",
            "plan_sha256": common["plan_sha256"], "trial_sha256": self.trial.trial_sha256,
            "copy_sha256": binding.copy_sha256, "preflight_sha256": digest(review),
            "prelaunch_receipt_sha256": binding.prelaunch[1], "invocation_sha256": assignment["invocation_sha256"],
            "application_sha256": assignment["application_sha256"], "live_verified": False, "execution_allowed": False,
        }

    def reject(self, raw, **overrides):
        with self.assertRaises(EvidenceError) as error:
            check_dispatch(raw, **(self.options | overrides))
        self.assertNotIn("private", str(error.exception))
        self.assertNotIn(str(self.trial.application), str(error.exception))

    def test_exact_line_and_integer_filetime_truncation(self):
        for ticks, pid, stamp in (
            ("1", 5, "1601-01-01 00:00:00.000"),
            ("116444736000000000", MAX_PID, "1970-01-01 00:00:00.000"),
            ("133485407999999999", 8174, "2023-12-31 23:59:59.999"),
            ("133485408009999999", 8174, "2024-01-01 00:00:00.999"),
            ("133485408010000000", 8174, "2024-01-01 00:00:01.000"),
            ("2650467743999999999", 8174, "9999-12-31 23:59:59.999"),
        ):
            receipt = dict(self.receipt, pid=pid, created_filetime=ticks)
            self.assertEqual(check_dispatch(line(receipt), **self.options), (receipt, stamp))

    def test_system_pid_noncanonical_ticks_and_overflow(self):
        for pid in (True, 4, MAX_PID + 1, 0xffffffff, 8174.0, "8174"):
            self.reject(line(dict(self.receipt, pid=pid)))
        for value in (1, False, "0", "01", "+1", " 1", "1\n", "１", "1.5", "2650467744000000000", "9" * 100):
            self.reject(line(dict(self.receipt, created_filetime=value)))

    def test_only_an_exact_bounded_success_line_is_accepted(self):
        raw = line(self.receipt)
        for bad in (
            raw[:-1], raw + b"\n", raw[:-1] + b"\r\n", b" " + raw, raw + raw, bytearray(raw),
            b'{"private":1,"private":2}\n', b"\xff", b" " * (MAX_CONFIG_BYTES + 1),
        ):
            self.reject(bad)
        for key, value in (
            ("ok", 1), ("schema_version", True), ("exit_code", False), ("exit_code", 1),
            ("live_verified", 0), ("execution_allowed", True), ("action", "other"), ("private", True),
            ("experiment_id", "other"), ("condition", "changed"),
        ):
            self.reject(line(self.receipt | {key: value}))
        self.reject(line({key: value for key, value in self.receipt.items() if key != "exit_code"}))

    def test_independent_pins_verified_before_and_staged_inputs(self):
        raw = line(self.receipt)
        for key in self.receipt:
            if key.endswith("_sha256"):
                with self.subTest(key=key):
                    self.reject(line(self.receipt | {key: "9" * 64}))
        self.reject(raw, prelaunch_sha256="4" * 64)
        self.reject(raw, before=dict(self.before, source_trace_sha256="6" * 64))
        self.reject(raw, trial=replace(self.trial, trial_sha256="7" * 64))
        self.trial.application.write_bytes(b"private")
        self.reject(raw)
