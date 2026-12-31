# SPDX-License-Identifier: GPL-3.0-or-later
"""Historical Windows supervision review through the public command parser."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
import os
import sys
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence_manifest import canonical_json
from chameleon.config import ConfigurationError
from chameleon.controller import ContainmentRejected
from chameleon.windows_inspection_policy import ControllerImage
from chameleon.windows_supervision import SupervisorEnrollment
from chameleon.windows_supervisor_inputs import _decode, supervised_inputs
from test_windows_deployment import invoke
import test_windows_supervised_evidence as evidence


ACTION = "verify-supervised-inspection"
IMAGE = ControllerImage("/usr/local/libexec/inspection/python3", "e" * 64)


class SupervisedInspectionSyntaxTests(unittest.TestCase):
    def test_reconstructs_the_pinned_policy_and_all_independent_inputs(self):
        pins = {stage: sha256(stage.encode()).hexdigest() for stage in evidence.review.STAGES}
        policy, _ = evidence.observations({"run_id": "test", "provider_sha256": "e" * 64}, pins, 1001)
        enrollment = SupervisorEnrollment("test", "a" * 64, "b" * 64, policy.inspection_policy_sha256,
                                          100, 30, policy.namespace.boot_id)
        inputs = dict(enrollment=enrollment, policy=policy, sent=pins, received=pins.copy(), observations=pins,
                      site=pins, trial_sha256="c" * 64, deployment_sha256="d" * 64, result_sha256="e" * 64,
                      snapshot_sha256="f" * 64)
        raw = supervised_inputs(**inputs)
        self.assertEqual(_decode(raw), inputs)
        self.assertNotIn("controller_image", json.loads(raw)["policy"])
        pinned = replace(policy, controller_image=IMAGE)
        updated = inputs | {"policy": pinned, "enrollment": replace(
            enrollment, inspection_policy_sha256=pinned.inspection_policy_sha256)}
        encoded = supervised_inputs(**updated)
        self.assertEqual(_decode(encoded), updated)
        for field, value in (("path", "/usr/bin/other"), ("sha256", "a" * 64), ("path", "/usr/../bin/python3"),
                             ("sha256", "D" * 64)):
            data = json.loads(encoded)
            data["policy"]["controller_image"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises((ConfigurationError, ContainmentRejected)):
                _decode(canonical_json(data))
        with self.assertRaises(ConfigurationError):
            supervised_inputs(**(inputs | {"received": pins | {"retired": "f" * 64}}))
        for path, value in (
            ("schema_version", True), ("trial_sha256", ""), ("observations", {}),
            ("site", pins | {"other": "a" * 64}), ("policy.capacity.uid", True),
            ("policy.namespace.inode", 0), ("policy.controller_profile", policy.swtpm_profile),
            ("policy.capacity.overhead_bytes", policy.capacity.overhead_bytes + 1), ("enrollment.controller_pid", 1),
        ):
            data = json.loads(raw)
            target = data
            *keys, field = path.split(".")
            for key in keys:
                target = target[key]
            target[field] = value
            with self.subTest(path=path), self.assertRaises((ValueError, ContainmentRejected)):
                _decode(canonical_json(data))
        for invalid in (raw + b"\n", b'{"schema_version":1,' + raw[1:]):
            with self.assertRaises(ConfigurationError):
                _decode(invalid)

    def test_each_private_option_is_required_unique_and_unabbreviated(self):
        args = [ACTION, "private-controller", "--supervisor-journal", "private-supervisor",
                "--observation-journal", "private-observations", "--deployment", "private-deployment",
                "--pins", "private-pins", "a" * 64]
        for start, end in ((2, 4), (4, 6), (6, 8), (8, 11)):
            with self.subTest(option=args[start]):
                invoke(*args[:start], *args[end:], expected=2)
                invoke(*args, *args[start:end], expected=2)
                invoke(*args[:start], args[start][:-1], *args[start + 1:], expected=2)
        invoke(ACTION, *args[2:], expected=2)
        invoke(*args[:-1], expected=2)
        invoke(*args, "private-extra", expected=2)
        with patch.object(sys, "platform", "win32"):
            invoke(*args, expected=1)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsSupervisedCliTests(unittest.TestCase):
    def prepare(self, run_id):
        case = evidence.WindowsSupervisedEvidenceTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.review.binding["run_id"] = run_id
        case.policy = replace(case.policy, controller_image=IMAGE)
        case.review.binding["inspection_policy_sha256"] = case.policy.inspection_policy_sha256
        for record in case.records.values():
            record["sample"]["run_id"] = run_id
            record["sample"]["inspection_policy_sha256"] = case.policy.inspection_policy_sha256
        inputs = case.inputs(case.records)
        raw = supervised_inputs(
            policy=case.policy, site=case.site, **{key: inputs[key] for key in (
                "enrollment", "deployment_sha256", "snapshot_sha256", "result_sha256",
                "sent", "received", "observations", "trial_sha256",
            )},
        )
        directory = case.review.root / "private-inputs"
        directory.mkdir(mode=0o700)
        pins = directory / "pins.json"
        pins.write_bytes(raw)
        pins.chmod(0o600)
        args = [ACTION, case.review.controller, "--supervisor-journal", case.review.supervisor,
                "--observation-journal", case.journal, "--deployment", case.review.deployment,
                "--pins", pins, sha256(raw).hexdigest()]
        return case, args

    def setUp(self):
        self.case, self.args = self.prepare("review-first")

    def check(self, args, expected=1):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["windows", *map(str, args)])
        self.assertEqual(code, expected)
        self.assertEqual((out if expected else err).getvalue(), "")
        text = (err if expected else out).getvalue()
        for private in ("private-", "controller_pid", "start_ticks", "boot_id", evidence.review.BOOT,
                        "memory.events.local", "threads", "chameleon-guard", "chameleon-emulator",
                        "chameleon-tpm", *self.case.site.values()):
            self.assertNotIn(private, text)
        result = json.loads(text)
        self.assertIs(result["ok"], expected == 0)
        if expected:
            self.assertNotIn(args[-1], text)
        return result

    def test_valid_review_is_read_only_and_never_claims_live_authority(self):
        before = self.case.review.snapshot()
        result = self.check(self.args, expected=0)
        self.assertEqual(result["action"], ACTION)
        self.assertEqual(result["inputs_sha256"], self.args[-1])
        self.assertEqual(result["run_id"], "review-first")
        for key in ("linux_observations_verified", "decisions_verified", "records_verified"):
            self.assertIs(result[key], True)
        for key in ("execution_allowed", "guest_started", "containment_verified", "retirement_verified", "reusable"):
            self.assertIs(result[key], False)
        self.assertEqual(self.case.review.snapshot(), before)

    def test_independent_digest_and_exact_schema_are_both_required(self):
        self.check([*self.args[:-1], "0" * 64])
        path = self.args[-2]
        changed = canonical_json(json.loads(path.read_bytes()) | {"private-unknown": "private-value"})
        path.write_bytes(changed)
        self.check([*self.args[:-1], sha256(changed).hexdigest()])

    def test_valid_pins_from_another_run_cannot_be_substituted(self):
        _, other = self.prepare("review-second")
        self.check(other, expected=0)
        self.check([*self.args[:-2], *other[-2:]])

    def test_permissions_and_links_must_preserve_private_single_file_custody(self):
        path = self.args[-2]
        for item, unsafe, original in ((path, 0o640, 0o600), (path.parent, 0o750, 0o700)):
            with self.subTest(item=item.name):
                item.chmod(unsafe)
                self.check(self.args)
                item.chmod(original)
        link = path.with_name("linked.json")
        link.symlink_to(path)
        self.check([*self.args[:-2], link, self.args[-1]])
        self.check(self.args, expected=0)
        os.link(path, path.with_name("alias.json"))
        self.check(self.args)
