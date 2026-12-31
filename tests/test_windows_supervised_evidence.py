# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile synthetic Linux observations with both private inspection journals."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import os
import sys
import unittest
from unittest.mock import patch

from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_supervisor_evidence import LinuxObservations
from chameleon.windows_supervisor_review import verify_supervised_inspection
import test_windows_supervisor_review as review
import test_windows_supervisor_scope as scope


def observations(binding, site, uid):
    source = scope.WindowsSupervisorScopeTests()
    source.setUp()
    try:
        source.fixture.group = replace(source.fixture.group, pid=82101, tid=82101, boot_id=review.BOOT)
        capacity = replace(source.policy.capacity, uid=uid, memory_limit_bytes=6 * 2**30, overhead_bytes=512 * 2**20)
        source.fixture.entries["memory.max"].read.return_value = f"{capacity.memory_limit_bytes}\n".encode()
        policy = replace(source.policy, capacity=capacity, provider_sha256=binding["provider_sha256"],
                         namespace=replace(source.policy.namespace, boot_id=review.BOOT))
        records = {}
        for stage in review.STAGES:
            threads = {"controller": [[82101, 100]]}
            if stage in ("before", "after"):
                threads.update(qemu=[[82103, 101], [82104, 102]], swtpm=[[82102, 100]])
            roster = frozenset(tasks[0][0] for tasks in threads.values())
            sample = {
                "kind": "windows-supervised-processes", "schema_version": 1, "run_id": binding["run_id"],
                "stage": stage, "inspection_policy_sha256": policy.inspection_policy_sha256,
                "threads": threads, "workload": source.sample(roster),
            }
            records[stage] = {
                "kind": "windows-linux-supervision", "schema_version": 1,
                "site_sha256": site[stage], "approved": True, "sample": sample,
            }
        return policy, records
    finally:
        source.doCleanups()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsSupervisedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.review = review.SupervisorReviewTests()
        self.addCleanup(self.review.doCleanups)
        self.review.setUp()
        self.journal = self.review.root / "observations"
        self.journal.mkdir(mode=0o700)
        self.site = {stage: sha256(f"site-{stage}".encode()).hexdigest() for stage in review.STAGES}
        self.policy, self.records = observations(self.review.binding, self.site, os.geteuid())
        self.review.binding["inspection_policy_sha256"] = self.policy.inspection_policy_sha256
        self.linux = LinuxObservations(str(self.journal), self.policy, self.site)

    def inputs(self, records):
        pins = {stage: review.write(self.journal / f"{stage}.json", record) for stage, record in records.items()}
        return self.review.inputs(observed=pins)

    def reject_resealed(self, records):
        # Rebuild the complete chain so only the Linux observations contradict the other evidence.
        args = self.inputs(records)
        self.assertTrue(verify_supervised_inspection(**args)["decisions_verified"])
        with self.assertRaises(ConfigurationError):
            verify_supervised_inspection(**args, linux=self.linux)

    def test_large_private_samples_verify_without_authorizing_execution(self):
        for stage in ("before", "after"):
            sample = self.records[stage]["sample"]
            for role, base in (("qemu", 2000000), ("swtpm", 3000000)):
                sample["threads"][role][1:] = [[base + i, 110000000000 + i] for i in range(63)]
            self.assertGreater(len(canonical_json(self.records[stage])), 4096)
        args = self.inputs(self.records)
        before = self.review.snapshot()
        result = verify_supervised_inspection(**args, linux=self.linux)
        for key in ("ok", "records_verified", "decisions_verified", "linux_observations_verified"):
            self.assertIs(result[key], True)
        for key in ("containment_verified", "retirement_verified", "reusable", "execution_allowed", "guest_started"):
            self.assertIs(result[key], False)
        self.assertEqual(self.review.snapshot(), before)
        for private in (b"private-review-", b"threads", b"memory.events.local", b":82101", b":82102", b":82103"):
            self.assertNotIn(private, canonical_json(result))

    def test_generations_must_match_the_enrollment_and_both_live_observations(self):
        for role, index, stages, replacement in (
            ("controller", 0, review.STAGES, [82101, 99]),
            ("swtpm", 0, ("before", "after"), [82102, 101]),
            ("qemu", 0, ("before", "after"), [82103, 102]),
            ("qemu", 1, ("after",), [82105, 102]),
            ("qemu", 1, ("after",), [82104, 103]),
        ):
            with self.subTest(role=role, replacement=replacement):
                records = deepcopy(self.records)
                for stage in stages:
                    records[stage]["sample"]["threads"][role][index] = replacement
                self.reject_resealed(records)

    def test_consistent_wrong_limit_and_retained_local_counters_are_rejected(self):
        changed = deepcopy(self.records)
        for record in changed.values():
            raw = record["sample"]["workload"]["raw"]
            raw["memory.max.before"] = raw["memory.max.after"] = f"{self.policy.capacity.memory_limit_bytes + 4096}\n"
        self.reject_resealed(changed)
        self.records["before"]["sample"]["workload"]["scope"] = "current-cgroup-v2-counters"
        self.reject_resealed(self.records)

    def test_site_pins_and_exact_private_directory_inventory_are_required(self):
        args = self.inputs(self.records)
        stale = LinuxObservations(str(self.journal), self.policy, self.site | {"after": self.site["before"]})
        with self.assertRaises(ConfigurationError):
            verify_supervised_inspection(**args, linux=stale)
        review.write(self.journal / "unexpected.json", self.records["retired"])
        with self.assertRaises(ConfigurationError):
            verify_supervised_inspection(**args, linux=self.linux)

    def test_controller_result_remains_pinned_through_linux_verification(self):
        args = self.inputs(self.records)
        original = LinuxObservations.verify

        def substitute(*values):
            original(*values)
            result = self.review.controller / "result.json"
            copy = self.review.root / "replacement"
            copy.write_bytes(result.read_bytes())
            copy.chmod(0o600)
            copy.replace(result)

        with patch.object(LinuxObservations, "verify", substitute), self.assertRaises(ConfigurationError):
            verify_supervised_inspection(**args, linux=self.linux)
