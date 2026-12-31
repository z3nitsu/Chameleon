# SPDX-License-Identifier: GPL-3.0-or-later
"""Review surviving inspection records without certifying a result or releasing a machine."""

import json
import os
import sys
import unittest

from chameleon.evidence_manifest import canonical_json
from test_windows_deployment import invoke, replace
import test_windows_inspection_review as review


ACTION = "diagnose-paused-inspection"
ORDER = ["claim.json", "swtpm.json", "qemu.json", "result.json"]


class DiagnosisSyntaxTests(unittest.TestCase):
    def test_diagnosis_requires_unique_input_pins_and_forbids_result_pin(self):
        args = [ACTION, "private-journal", "--deployment", "private-plan", "--run-id", "private-run",
                "--deployment-sha256", "a" * 64, "--snapshot-sha256", "b" * 64, "--claim-sha256", "c" * 64]
        for index in range(2, len(args), 2):
            with self.subTest(flag=args[index]):
                invoke(*args[:index], *args[index + 2:], expected=2)
                invoke(*args, *args[index:index + 2], expected=2)
        invoke(*args, "--result-sha256", "d" * 64, expected=2)
        invoke(*args, "--provider-sha256", "e" * 64, "--provider-sha256", "f" * 64, expected=2)
        invoke(*args, "--trial-sha256", "e" * 64, "--trial-sha256", "f" * 64, expected=2)
        invoke(*args, "--inspection-policy-sha256", "e" * 64, "--inspection-policy-sha256", "f" * 64, expected=2)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsInspectionDiagnosisTests(unittest.TestCase):
    def setUp(self):
        self.case = review.WindowsInspectionReviewTests()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.journal = self.case.journal
        self.args = [ACTION, *self.case.args[1:self.case.args.index("--result-sha256")]]

    def diagnose(self, count, *, provider=None, trial=None, policy=None):
        before = self.case.snapshot()
        flags = [] if provider is None else ["--provider-sha256", provider]
        if trial is not None:
            flags.extend(["--trial-sha256", trial])
        if policy is not None:
            flags.extend(["--inspection-policy-sha256", policy])
        result = invoke(*self.args, *flags)
        self.assertEqual(self.case.snapshot(), before)
        expected = {
            "schema_version": 1, "ok": True, "action": ACTION, "observed_records": ORDER[:count],
            "provider_kind": "scripted" if provider is None else "supervised",
            "outcome": "unconfirmed", "requires_investigation": True, "records_verified": False,
            "containment_verified": False, "retirement_verified": False, "reusable": False,
            "execution_allowed": False, "guest_started": False,
        }
        self.assertEqual(canonical_json(result), canonical_json(expected))

    def test_each_nonempty_prefix_remains_unconfirmed_even_with_a_terminal_record(self):
        for count in range(4, 0, -1):
            with self.subTest(count=count):
                self.diagnose(count)
                invoke(*self.case.args, expected=0 if count == 4 else 1)
            (self.journal / ORDER[count - 1]).unlink()
        invoke(*self.args, expected=1)

    def test_gaps_and_invalid_tail_cannot_fall_back_to_a_shorter_prefix(self):
        for name in ORDER[:-1]:
            with self.subTest(gap=name):
                path = self.journal / name
                saved = path.rename(self.journal.parent / name)
                invoke(*self.args, expected=1)
                saved.rename(path)
        for name, changes in (("result.json", {"resumed": True}), ("qemu.json", {"role": "swtpm"}),
                              ("swtpm.json", None)):
            with self.subTest(tail=name):
                path = self.journal / name
                raw = path.read_bytes()
                path.write_bytes(raw + b"\n" if changes is None else canonical_json(json.loads(raw) | changes))
                invoke(*self.args, expected=1)
                path.unlink()

    def test_claim_only_still_requires_external_pins_and_an_idle_writer(self):
        import fcntl

        for name in ORDER[1:]:
            (self.journal / name).unlink()
        before = self.case.snapshot()
        for flag in ("--deployment-sha256", "--snapshot-sha256", "--claim-sha256", "--run-id"):
            with self.subTest(flag=flag):
                invoke(*replace(self.args, flag, "other-run" if flag == "--run-id" else "0" * 64), expected=1)
        fd = os.open(self.journal, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            invoke(*self.args, expected=1)
        finally:
            os.close(fd)
        self.assertEqual(self.case.snapshot(), before)
        self.diagnose(1)

    def test_supervised_v2_requires_the_reviewed_provider_even_without_a_result(self):
        provider = "b" * 64
        (self.journal / "result.json").unlink()
        invoke(*self.args, "--provider-sha256", provider, expected=1)
        path = self.journal / "claim.json"
        claim = json.loads(path.read_bytes())
        claim.update(schema_version=2, provider_kind="supervised", provider_sha256=provider)
        path.write_bytes(canonical_json(claim))
        invoke(*self.args, expected=1)
        invoke(*self.args, "--provider-sha256", "a" * 64, expected=1)
        self.diagnose(3, provider=provider)
        invoke(*self.args, "--provider-sha256", provider, "--trial-sha256", "c" * 64, expected=1)

    def test_supervised_v3_claim_only_requires_both_pins_and_remains_unconfirmed(self):
        provider, trial = "b" * 64, "c" * 64
        flags = ["--provider-sha256", provider, "--trial-sha256", trial]
        invoke(*self.args, *flags[2:], expected=1)
        strict = self.case.bind_journal(schema_version=3, provider_kind="supervised",
                                        provider_sha256=provider, trial_sha256=trial)
        self.diagnose(4, provider=provider, trial=trial)
        invoke(*self.args, *flags, "--inspection-policy-sha256", "d" * 64, expected=1)
        for name in ORDER[1:]:
            (self.journal / name).unlink()
        before = self.case.snapshot()
        invoke(*strict, *flags, expected=1)
        for invalid in ([], flags[:2], flags[2:], replace(flags, "--provider-sha256", "0" * 64),
                        replace(flags, "--trial-sha256", "0" * 64)):
            invoke(*self.args, *invalid, expected=1)
        self.assertEqual(self.case.snapshot(), before)
        self.diagnose(1, provider=provider, trial=trial)

    def test_v4_checks_the_policy_on_every_prefix_without_certifying_retirement(self):
        provider, policy, trial = "b" * 64, "d" * 64, "c" * 64
        option = "--inspection-policy-sha256"
        flags = ["--provider-sha256", provider, option, policy]
        binding = dict(schema_version=4, provider_sha256=provider, inspection_policy_sha256=policy)
        self.case.bind_journal(provider_kind="scripted", **binding)
        invoke(*self.args, *flags, expected=1)
        self.case.bind_journal(provider_kind="supervised", **binding)
        self.diagnose(4, provider=provider, policy=policy)
        self.case.bind_journal(provider_kind="supervised", trial_sha256=trial, **binding)
        flags.extend(["--trial-sha256", trial])
        self.diagnose(4, provider=provider, trial=trial, policy=policy)
        path = self.journal / "result.json"
        path.write_bytes(canonical_json(json.loads(path.read_bytes()) | {"inspection_policy_sha256": "0" * 64}))
        invoke(*self.args, *flags, expected=1)
        for count in (3, 2, 1):
            (self.journal / ORDER[count]).unlink()
            self.diagnose(count, provider=provider, trial=trial, policy=policy)
        for invalid in (flags[2:], flags[:2] + flags[4:], flags[:4], replace(flags, option, "0" * 64)):
            invoke(*self.args, *invalid, expected=1)
