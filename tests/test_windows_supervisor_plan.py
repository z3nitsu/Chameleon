# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare read-only supervisor planning with claims on synthetic Windows restores."""

from dataclasses import replace
from hashlib import sha256
import os
import sys
from time import monotonic
import unittest
from uuid import UUID

from chameleon.config import ConfigurationError
from chameleon.controller import Budget
from chameleon.evidence_manifest import canonical_json
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.windows_inspection_capacity import InspectionCapacity
from chameleon.windows_inspection_policy import LinuxInspectionPolicy
from chameleon.windows_supervision import SupervisorEnrollment
from chameleon.windows_supervisor_plan import plan_supervision
from test_windows_deployment import VM_UUID
from test_windows_observation_plan import PROVIDER
from test_windows_observation_study import FIRST, SECOND
import test_windows_study_trial as trials


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class SupervisorPlanTests(unittest.TestCase):
    def setUp(self):
        self.study = trials.WindowsStudyTrialTests()
        self.addCleanup(self.study.doCleanups)
        self.study.setUp()
        self.fixture = self.study.fixture
        self.snapshot = self.study.study.snapshot
        self.policy = LinuxInspectionPolicy(
            InspectionCapacity(os.geteuid(), 6 * 2**30, 512 * 2**20, "e" * 64),
            NetworkNamespaceIdentity(boot_id=VM_UUID, device=3, inode=700), PROVIDER,
            "chameleon-guard", "chameleon-emulator", "chameleon-tpm",
        )

    def trial(self):
        self.fixture.state = self.study.trials / FIRST
        return self.study.inspection_pin(FIRST, self.study.prepare(FIRST)["trial_sha256"])

    def plan(self, **changes):
        f = self.fixture
        args = dict(snapshot_sha256=f.snapshot, budget=Budget("restore-test", monotonic() + 30),
                    expected_version=(10, 2, 0), inspection_policy=self.policy)
        return plan_supervision(str(f.state), f.plan, f.pin, **(args | changes))

    def check_claim(self, trial=None):
        f = self.fixture
        before = self.snapshot()
        plan = self.plan(trial=trial)
        self.assertEqual(self.snapshot(), before)
        claim = None if trial is None else trial.prepare_claim(str(f.state), f.pin, f.snapshot, PROVIDER, "restore-test")
        with f.claim(trial=claim) as actual:
            self.assertEqual(plan.claim_sha256, actual.claim_sha256)
            record = {
                "kind": "windows-paused-claim", "schema_version": 4, "run_id": "restore-test",
                "claim_sha256": actual.claim_sha256, "vm_uuid": actual.profile.vm_uuid,
                "deployment_sha256": f.pin, "snapshot_sha256": f.snapshot, "qemu_version": [10, 2, 0],
                "provider_kind": "supervised", "provider_sha256": PROVIDER,
                "inspection_policy_sha256": self.policy.inspection_policy_sha256,
            }
            if trial is not None:
                record["trial_sha256"] = trial.trial_sha256
            digest = sha256(canonical_json(record)).hexdigest()
            self.assertEqual(plan.claim_record_sha256, digest)
            self.assertEqual(plan.run_id, "restore-test")
            self.assertEqual(plan.inspection_policy_sha256, self.policy.inspection_policy_sha256)
            with self.assertRaises(ConfigurationError):
                plan.bind_controller(controller_pid=82101, controller_start_ticks=100,
                                     boot_id=str(UUID(int=UUID(VM_UUID).int ^ 1)))
            self.assertEqual(
                plan.bind_controller(controller_pid=82101, controller_start_ticks=100, boot_id=VM_UUID),
                SupervisorEnrollment("restore-test", actual.claim_sha256, digest,
                                     self.policy.inspection_policy_sha256, 82101, 100, VM_UUID),
            )

    def test_planning_preserves_copy_and_matches_claim_before_consumption(self):
        self.check_claim()
        before = self.snapshot()
        with self.assertRaises(ConfigurationError):
            self.plan()
        self.assertEqual(self.snapshot(), before)

    def test_trial_planning_matches_claim_with_independent_assignment(self):
        self.check_claim(self.trial())

    def test_mismatched_trial_or_identical_replacement_copy_is_rejected(self):
        trial = self.trial()
        before = self.snapshot()
        for changes in (dict(trial=replace(trial, experiment_id=SECOND)),
                        dict(trial=trial, budget=Budget(FIRST, monotonic() + 30)),
                        dict(trial=trial, inspection_policy=replace(self.policy, provider_sha256="0" * 64))):
            with self.subTest(fields=tuple(changes)), self.assertRaises(ConfigurationError):
                self.plan(**changes)
        self.assertEqual(self.snapshot(), before)
        f = self.fixture
        f.state.rename(f.root / "original")
        f.restore(f.state)
        self.study.assert_copy(f.state)
        with self.assertRaises(ConfigurationError):
            self.plan(trial=trial)

    def test_locked_disk_or_changed_tpm_bytes_are_rejected(self):
        import fcntl

        disk = self.fixture.state / "disk.raw"
        with disk.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(ConfigurationError):
                self.plan()
        self.plan()
        tpm = self.fixture.state / "tpm2-00.permall"
        tpm.write_bytes(bytes(tpm.stat().st_size))
        with self.assertRaises(ConfigurationError):
            self.plan()

    def test_invalid_inputs_and_expired_budget_leave_state_unclaimed(self):
        before = self.snapshot()
        foreign = replace(self.policy.capacity, uid=os.geteuid() + 1)
        for changes in (dict(expected_version=(10, 2, False)), dict(expected_version=(10, 2)),
                        dict(inspection_policy=replace(self.policy, capacity=foreign)),
                        dict(snapshot_sha256="0" * 64), dict(inspection_policy=None)):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                self.plan(**changes)
        with self.assertRaises(TimeoutError):
            self.plan(budget=Budget("restore-test", monotonic() - 1))
        self.assertEqual(self.snapshot(), before)
