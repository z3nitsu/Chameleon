# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic resource boundaries for one paused Windows inspection."""

from dataclasses import FrozenInstanceError, replace
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_cgroup_resources as cgroups
from chameleon.controller import ContainmentRejected
from chameleon.windows_inspection_capacity import InspectionCapacity, InspectionResources
from test_windows_restored_monitor import restored


PIN = "ab" * 32
OVERHEAD = 256 * 2**20
CURRENT = 17 * 2**20
NEEDED = 4096 * 2**20 + OVERHEAD
LIMIT = CURRENT + NEEDED


class WindowsInspectionFileLimitTests(unittest.TestCase):
    def test_soft_limit_must_cover_both_provider_extents_without_raising_it(self):
        resource = SimpleNamespace(RLIMIT_FSIZE=1, RLIM_INFINITY=-1, getrlimit=Mock(), setrlimit=Mock())
        self.enterContext(patch.dict(sys.modules, {"resource": resource}))
        sample = dict(host_available_bytes=NEEDED, cgroup_remaining_bytes=NEEDED,
                      cgroup_remaining_tasks=128, cpu_guest_limit=2)
        self.enterContext(patch("chameleon.windows_inspection_capacity.shared_capacity", return_value=sample))
        policy = InspectionCapacity(1001, LIMIT, OVERHEAD, PIN)
        for profile, extent in ((restored(), 64 * 2**30), (replace(restored(), disk_bytes=512), 16 * 2**20)):
            with self.subTest(extent=extent):
                for soft in (resource.RLIM_INFINITY, extent):
                    resource.getrlimit.return_value = soft, resource.RLIM_INFINITY
                    policy.require_headroom(profile, CURRENT)
                    resource.getrlimit.assert_called_with(resource.RLIMIT_FSIZE)
                resource.getrlimit.return_value = extent - 1, extent
                with self.assertRaises(ContainmentRejected):
                    policy.require_headroom(profile, CURRENT)
        resource.getrlimit.side_effect = OSError("limit unavailable")
        with self.assertRaises(ContainmentRejected):
            policy.require_headroom(restored(), CURRENT)
        resource.setrlimit.assert_not_called()


class WindowsInspectionCapacityTests(unittest.TestCase):
    def setUp(self):
        self.profile = restored()
        self.policy = InspectionCapacity(1001, LIMIT, OVERHEAD, PIN)
        self.enterContext(patch("chameleon.windows_inspection_capacity._file_size_limit", return_value=None))
        self.capacity = self.enterContext(patch("chameleon.windows_inspection_capacity.shared_capacity"))
        self.sample = {
            "ok": True, "execution_allowed": False, "version": 1,
            "host_available_bytes": NEEDED, "cgroup_remaining_bytes": NEEDED,
            "cgroup_remaining_tasks": 128, "cpu_guest_limit": 2,
        }
        self.capacity.return_value = self.sample

    def test_frozen_policy_requires_bounded_plain_integers_and_lowercase_digest(self):
        with self.assertRaises(FrozenInstanceError):
            self.policy.uid = 5
        InspectionCapacity(2**32 - 2, 2**64 - 1, 2**64 - 2, PIN)
        for field, invalid in (
            ("uid", (0, -1, True, 1001.0, 2**32 - 1)),
            ("memory_limit_bytes", (0, -1, True, float(LIMIT), 2**64)),
            ("overhead_bytes", (0, -1, True, float(OVERHEAD), LIMIT, LIMIT + 1)),
            ("cgroup_sha256", (None, PIN.encode(), PIN.upper(), PIN[:-1], PIN + "\n", "g" * 64)),
        ):
            for value in invalid:
                with self.subTest(field=field, value=value), self.assertRaises(ContainmentRejected):
                    replace(self.policy, **{field: value})

    def test_exact_limits_fit_and_optional_cgroup_limits_can_be_unbounded(self):
        self.policy.require_headroom(self.profile, CURRENT)
        self.capacity.assert_called_once_with()
        self.capacity.return_value = dict(self.sample, cgroup_remaining_bytes=None, cgroup_remaining_tasks=None)
        self.policy.require_headroom(self.profile, CURRENT)
        with self.assertRaises(ContainmentRejected):
            self.policy.require_headroom(self.profile, CURRENT + 1)

    def test_a_single_byte_cpu_or_task_shortfall_blocks_admission(self):
        for field, minimum in (("host_available_bytes", NEEDED), ("cgroup_remaining_bytes", NEEDED),
                               ("cpu_guest_limit", 2), ("cgroup_remaining_tasks", 128)):
            with self.subTest(field=field), self.assertRaises(ContainmentRejected):
                self.capacity.return_value = self.sample | {field: minimum - 1}
                self.policy.require_headroom(self.profile, CURRENT)

    def test_resources_follow_the_selected_profile(self):
        for change in ({"vcpus": 4}, {"memory_mib": 8192}):
            with self.subTest(change=change), self.assertRaises(ContainmentRejected):
                self.policy.require_headroom(replace(self.profile, **change), CURRENT)

    def test_malformed_usage_or_sample_cannot_supply_headroom(self):
        for value in (-1, True, float(CURRENT), str(CURRENT), None):
            with self.subTest(current=value), self.assertRaises(ContainmentRejected):
                self.policy.require_headroom(self.profile, value)
        for field in ("host_available_bytes", "cgroup_remaining_bytes", "cpu_guest_limit", "cgroup_remaining_tasks"):
            with self.subTest(field=field), self.assertRaises(ContainmentRejected):
                self.capacity.return_value = self.sample | {field: float(self.sample[field])}
                self.policy.require_headroom(self.profile, CURRENT)


class WindowsInspectionResourceTests(unittest.TestCase):
    def setUp(self):
        fixture = cgroups.CgroupMembershipSnapshotTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.budget = fixture.budget
        self.entries = fixture.entries
        self.entries["memory.max"].read.return_value = f"{LIMIT}\n".encode()
        self.processes = fixture.processes
        self.processes.side_effect = None
        self.processes.return_value = b"27\n"
        identity = SimpleNamespace(boot_id=fixture.group.boot_id, device=4, inode=3)
        self.namespace = Mock(identity=identity)
        policy = InspectionCapacity(1001, LIMIT, OVERHEAD, fixture.group.scope_sha256)
        self.resources = InspectionResources(policy, fixture.group, self.namespace)
        system = self.enterContext(patch("chameleon.windows_inspection_capacity.os"))
        system.getpid.return_value = 27
        system.getresuid.return_value = (1001,) * 3

    def test_controller_then_tpm_then_qemu_and_back_to_controller_only(self):
        sample = dict(host_available_bytes=NEEDED, cgroup_remaining_bytes=NEEDED,
                      cgroup_remaining_tasks=128, cpu_guest_limit=2)
        with (
            patch("chameleon.windows_inspection_capacity._file_size_limit", return_value=None),
            patch("chameleon.windows_inspection_capacity.shared_capacity", return_value=sample) as capacity,
            patch("chameleon.windows_inspection_capacity.require_descriptor_headroom") as descriptors,
        ):
            self.resources.observe(self.budget, admit=restored())
            self.processes.return_value = b"2\n27\n"
            self.resources.observe(self.budget, 2)
            self.processes.return_value = b"19\n27\n2\n"
            self.resources.observe(self.budget, 2, 19)
            self.processes.return_value = b"27\n"
            self.resources.observe(self.budget)
            capacity.assert_called_once_with()
            descriptors.assert_called_once()
        self.assertEqual(self.processes.call_count, 8)
        self.assertEqual(self.namespace.recheck.call_count, 8)

    def test_unexpected_member_missing_child_or_mid_sample_change_is_rejected(self):
        self.resources.observe(self.budget)
        for roster in (b"27\n", b"27\n19\n", b"27\n2\n19\n"):
            with self.subTest(roster=roster), self.assertRaises(ContainmentRejected):
                self.processes.return_value = roster
                self.resources.observe(self.budget, 2)
        self.processes.side_effect = (b"27\n2\n", b"27\n")
        with self.assertRaises(ContainmentRejected):
            self.resources.observe(self.budget, 2)

    def test_memory_limit_must_match_at_admission_and_remain_stable(self):
        limit = self.entries["memory.max"].read
        original = limit.return_value
        larger = f"{LIMIT + 4096}\n".encode()
        limit.return_value = larger
        with self.assertRaises(ContainmentRejected):
            self.resources.observe(self.budget)
        limit.return_value = original
        self.resources.observe(self.budget)
        for first in (original, larger):
            with self.subTest(first=first), self.assertRaises(ContainmentRejected):
                limit.side_effect = (first, larger)
                self.resources.observe(self.budget)

    def test_existing_counts_allowed_but_new_memory_events_or_descendants_block_inspection(self):
        self.resources.observe(self.budget)
        for name, changes in (
            ("memory.events.local", ((b"high 2", b"high 3"), (b"oom_kill 1", b"oom_kill 2"))),
            ("cgroup.stat", ((b"nr_descendants 0", b"nr_descendants 1"),
                             (b"nr_dying_descendants 0", b"nr_dying_descendants 1"))),
        ):
            entry = self.entries[name].read
            original = entry.return_value
            for old, new in changes:
                with self.subTest(counter=old), self.assertRaises(ContainmentRejected):
                    entry.return_value = original.replace(old, new)
                    self.resources.observe(self.budget)
            entry.return_value = original
