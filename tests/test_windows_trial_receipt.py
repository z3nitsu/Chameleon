# SPDX-License-Identifier: GPL-3.0-or-later
"""Recheck a synthetic outside observer's canonical Windows trial handoff."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from chameleon.controller import ContainmentRejected
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_export_observer import observe_trial_handoff
from chameleon.windows_inspection_policy import LinuxInspectionPolicy
from chameleon.windows_supervision import _Process
from chameleon.windows_trial_receipt import _LIMIT, verify_trial_handoff
import test_windows_supervisor_roles as roles


def trial_observation(test, *, extra_threads=(), assigned=False):
    fixture = roles.SupervisorRolesTests()
    test.addCleanup(fixture.doCleanups)
    fixture.setUp()
    fixture.threads[19].observe_enrolled.return_value += extra_threads
    with fixture.resource_case(assigned=assigned) as (check, options, seen, context, _), context as resources:
        # These synthetic generations and guard pins come from the launch fixture, before the receipt exists.
        pins = dict(
            enrollment=fixture.base.enrollment, policy=fixture.policy, binding=fixture.binding,
            qemu=_Process(19, 61, 49, 310), swtpm=_Process(2, 62, 32, 305),
            handoff=seen.pipe.return_value, qemu_arguments_sha256=options["qemu_arguments_sha256"],
            swtpm_arguments_sha256=options["swtpm_arguments_sha256"],
        )
        if assigned:
            pins["assignment"] = fixture.assignment
        record = observe_trial_handoff(check, resources=resources, **options)
        fixture.phase(check, 3)
        return pins, record, seen.layout


class TrialReceiptTests(unittest.TestCase):
    def setUp(self):
        self.pins, self.record, _ = trial_observation(self)
        self.raw = canonical_json(self.record)
        self.digest = sha256(self.raw).hexdigest()

    def test_assignment_handoff_requires_an_independent_exact_enrollment(self):
        pins, record, layout = trial_observation(self, assigned=True)
        source = pins["assignment"]
        self.assertEqual(layout.profile.assignment, source)
        self.assertEqual(record["schema_version"], 3)
        self.assertEqual(record["assignment"], source.as_record())
        raw = canonical_json(record)
        digest = sha256(raw).hexdigest()
        receipt = verify_trial_handoff(raw, observed_sha256=digest, **pins)
        self.assertEqual(receipt.resources_sha256, record["resources_sha256"])
        for change in (None, replace(source, fd=60), replace(source, sha256="a" * 64),
                       replace(source, identity=(2, *source.identity[1:]))):
            with self.assertRaises(ContainmentRejected):
                verify_trial_handoff(raw, observed_sha256=digest, **(pins | {"assignment": change}))
        for changed in (dict(record, schema_version=2), dict(record, assignment=None),
                        dict(record, assignment=replace(source, fd=60).as_record())):
            other = canonical_json(changed)
            with self.assertRaises(ContainmentRejected):
                verify_trial_handoff(other, observed_sha256=sha256(other).hexdigest(), **pins)
        with self.assertRaises(ContainmentRejected):
            verify_trial_handoff(self.raw, observed_sha256=self.digest, assignment=source, **self.pins)

    def test_round_trip_recovers_digests_and_ordered_provider_threads(self):
        self.assertIs(type(self.pins["policy"]), LinuxInspectionPolicy)
        self.assertIsNotNone(self.pins["policy"].controller_image)
        receipt = verify_trial_handoff(self.raw, observed_sha256=self.digest, **self.pins)
        self.assertEqual(receipt.handoff_sha256, self.pins["handoff"].handoff_sha256)
        self.assertEqual(receipt.resources_sha256, "a" * 64)
        self.assertEqual(receipt.threads, (((19, 310), (20, 315)), ((2, 305),)))

    def test_matching_bytes_cannot_replace_independent_pins(self):
        pins = self.pins | {"observed_sha256": self.digest}
        for field, value in (
            ("observed_sha256", "0" * 64),
            ("enrollment", replace(pins["enrollment"], controller_start_ticks=301)),
            ("policy", replace(pins["policy"], controller_image=None)),
            ("binding", replace(pins["binding"], include_registry_values=True)),
            ("qemu", replace(pins["qemu"], ticks=311)),
            ("swtpm", replace(pins["swtpm"], ticks=306)),
            ("handoff", replace(pins["handoff"], reader=13)),
            ("qemu_arguments_sha256", pins["swtpm_arguments_sha256"]),
        ):
            with self.subTest(field=field), self.assertRaises(ContainmentRejected):
                verify_trial_handoff(self.raw, **(pins | {field: value}))

    def test_rehashed_bytes_still_require_the_exact_trial_and_observed_rosters(self):
        for path, value in (
            ("schema_version", 1), ("execution_allowed", True), ("sender_verified", 0), ("live_verified", True),
            ("trial_sha256", "0" * 64), ("claim_record_sha256", "0" * 64), ("resources_sha256", "invalid"),
            ("arguments_sha256.swtpm", self.pins["qemu_arguments_sha256"]),
            ("preflight.stage", "before"), ("after.inspection_policy_sha256", "0" * 64),
            ("preflight.threads.controller", [[27, 301]]),
            ("before.workload.membership.after", "2\n18\n27\n"),
            ("after.workload", self.record["before"]["workload"]),
            ("before.threads.qemu", [[19, 310], [20, 316]]),
            ("after.threads.swtpm", [[2, 306]]),
        ):
            with self.subTest(path=path):
                record = deepcopy(self.record)
                *parents, field = path.split(".")
                target = record
                for parent in parents:
                    target = target[parent]
                self.assertNotEqual(canonical_json(target[field]), canonical_json(value))
                target[field] = value
                raw = canonical_json(record)
                with self.assertRaises(ContainmentRejected):
                    verify_trial_handoff(raw, observed_sha256=sha256(raw).hexdigest(), **self.pins)

    def test_agreeing_live_rosters_cannot_share_a_thread_or_replace_the_leader(self):
        for roster in ([[19, 310], [27, 300]], [[19, 310], [19, 310]], [[19, 311], [20, 315]]):
            with self.subTest(roster=roster):
                record = deepcopy(self.record)
                for stage in ("before", "after"):
                    record[stage]["threads"]["qemu"] = roster
                raw = canonical_json(record)
                with self.assertRaises(ContainmentRejected):
                    verify_trial_handoff(raw, observed_sha256=sha256(raw).hexdigest(), **self.pins)

    def test_rehashed_noncanonical_or_ambiguous_bytes_are_rejected(self):
        for raw in (self.raw + b"\n", b'{"schema_version":2,' + self.raw[1:], self.raw[:-1]):
            with self.subTest(size=len(raw)), self.assertRaises(ContainmentRejected):
                verify_trial_handoff(raw, observed_sha256=sha256(raw).hexdigest(), **self.pins)

    def test_identical_provider_intents_are_impossible_even_when_every_pin_matches(self):
        shared = self.pins["qemu_arguments_sha256"]
        self.record["arguments_sha256"]["swtpm"] = shared
        raw = canonical_json(self.record)
        pins = self.pins | {"swtpm_arguments_sha256": shared}
        with self.assertRaises(ContainmentRejected):
            verify_trial_handoff(raw, observed_sha256=sha256(raw).hexdigest(), **pins)

    def test_oversized_pinned_record_is_rejected_before_decoding(self):
        raw = self.raw.ljust(_LIMIT + 1)
        with patch("chameleon.windows_trial_receipt.decode_json_object") as decode:
            with self.assertRaises(ContainmentRejected):
                verify_trial_handoff(raw, observed_sha256=sha256(raw).hexdigest(), **self.pins)
            decode.assert_not_called()
