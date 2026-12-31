# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent Windows inspection scope decisions over synthetic kernel samples."""

from contextlib import ExitStack
from dataclasses import replace
import os
import subprocess
import sys
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon.cgroup_resources import CgroupResourceError, open_current_cgroup
from chameleon.cgroup_workload_evidence import verify_workload_sample
from chameleon.controller import Budget, ContainmentRejected
from chameleon.evidence_manifest import EvidenceError
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.windows_inspection_capacity import InspectionCapacity
from chameleon.windows_inspection_policy import LinuxInspectionPolicy
from chameleon.windows_supervision import SupervisorEnrollment, _Process
from chameleon.windows_supervisor_scope import SupervisorScope, _ControllerGroup, _controller_mount
import test_cgroup_resources as cgroups


_CONTROLLER = frozenset({27})
_LIVE = frozenset({27, 19, 2})
_PHASES = (
    ("preflight", None, None, _CONTROLLER),
    ("before", 19, 2, _LIVE),
    ("after", 19, 2, _LIVE),
    ("retired", None, None, _CONTROLLER),
)


class ControllerDomainTests(unittest.TestCase):
    def test_only_a_unique_full_hierarchy_on_the_enrolled_device_is_comparable(self):
        record = b"39 18 0:34 / /sys/fs/cgroup ro - cgroup2 cgroup rw\n"
        with (
            patch("os.major", return_value=0, create=True),
            patch("os.minor", return_value=34, create=True),
        ):
            self.assertEqual(_controller_mount(record, 34), 39)
            self.assertEqual(_controller_mount(record.replace(b"39 ", b"62 "), 34), 62)
            for corrupt in (
                record[:-1], record + record, record.replace(b"0:34", b"0:31"),
                record.replace(b" / /sys", b" /tenant /sys"), record.replace(b"cgroup2", b"tmpfs"),
                record + record.replace(b"cgroup ro", b"cgroup/work ro"),
            ):
                with self.subTest(record=corrupt), self.assertRaises((ContainmentRejected, CgroupResourceError)):
                    _controller_mount(corrupt, 34)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
    def test_controller_in_observers_own_group_cannot_supply_independent_measurements(self):
        budget = Budget("separate-controller", monotonic() + 10)
        with ExitStack() as stack:
            try:
                caller = stack.enter_context(open_current_cgroup(budget=budget, workload_controls=True))
            except CgroupResourceError:
                self.skipTest("No supported calling cgroup v2 domain")
            child = subprocess.Popen([sys.executable, "-I", "-c", "import select; select.select([0], [], [], 15)"],
                                     stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
            stack.callback(child.wait, timeout=4)
            stack.callback(child.stdin.close)
            controller = _Process.hold(stack, caller.proc, child.pid)
            with patch("chameleon.cgroup_resources._open_domain") as opening, self.assertRaises(ContainmentRejected):
                _ControllerGroup(stack, caller, controller, budget)
            opening.assert_not_called()


class WindowsSupervisorScopeTests(unittest.TestCase):
    def setUp(self):
        # An isolated test runner can itself be PID 2, 19 or 27.
        self.enterContext(patch("chameleon.windows_supervisor_scope.os")).getpid.return_value = 103
        fixture = self.fixture = cgroups.CgroupMembershipSnapshotTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.processes.side_effect = None
        self.budget = fixture.budget
        source = fixture.group
        self.group = SimpleNamespace(pid=source.pid, boot_id=source.boot_id, uid=1001, controller=SimpleNamespace(ticks=300),
                                     scope_sha256=source.scope_sha256, observe=Mock())
        self.policy = LinuxInspectionPolicy(
            InspectionCapacity(1001, 1048576, 4096, source.scope_sha256),
            NetworkNamespaceIdentity(boot_id=source.boot_id, device=4, inode=3),
            "a" * 64, "chameleon-guard", "chameleon-emulator", "chameleon-tpm",
        )
        self.enrollment = SupervisorEnrollment(
            self.budget.run_id, "b" * 64, "c" * 64, self.policy.inspection_policy_sha256,
            source.pid, 300, source.boot_id,
        )

    def sample(self, roster):
        self.fixture.processes.return_value = "".join(f"{pid}\n" for pid in sorted(roster)).encode()
        row = self.fixture.group.observe(self.budget, expected_pids=roster, retain_membership=True)
        return row | {"scope": "supervised-cgroup-v2-counters"}

    def start(self, count=0):
        scope = SupervisorScope(self.enrollment, self.policy, self.group)
        for phase in _PHASES[:count]:
            self.check_phase(scope, phase)
        return scope

    def check_phase(self, scope, phase):
        stage, qemu, tpm, roster = phase
        self.group.observe.return_value = row = self.sample(roster)
        result = scope.observe(stage, qemu, tpm, self.budget)
        self.group.observe.assert_called_with(self.budget, expected_pids=roster)
        self.assertEqual(result, row)
        result["raw"]["memory.events.local"] = "invalid\n"
        self.assertNotEqual(result["raw"], row["raw"])

    def test_exact_rosters_and_detached_evidence_even_on_early_retirement(self):
        for count in (1, 2, 3):
            with self.subTest(count=count):
                scope = self.start(count)
                self.check_phase(scope, _PHASES[-1])
                with self.assertRaises(ContainmentRejected):
                    scope.observe("retired", None, None, self.budget)

    def test_order_and_distinct_provider_roles_cannot_change(self):
        for count, stage, qemu, tpm in (
            (0, "before", 19, 2), (0, "retired", None, None), (0, "preflight", 19, 2),
            (1, "preflight", None, None), (1, "after", 19, 2), (1, "before", 19, 19),
            (1, "before", 27, 2), (1, "retired", 19, 2), (2, "before", 19, 2),
            (2, "after", 2, 19), (2, "after", 19, 3), (3, "after", 19, 2),
        ):
            with self.subTest(count=count, stage=stage, pair=(qemu, tpm)):
                scope = self.start(count)
                roster = _CONTROLLER if stage in ("preflight", "retired") else frozenset({27, qemu, tpm})
                self.group.observe.return_value = self.sample(roster)
                with self.assertRaises(ContainmentRejected):
                    scope.observe(stage, qemu, tpm, self.budget)

    def test_enrollment_binds_the_policy_boot_controller_group_and_run(self):
        other = "22222222-aaaa-4444-bbbb-333333333333"
        self.group.observe.return_value = self.sample(_CONTROLLER)
        for change in (dict(inspection_policy_sha256="e" * 64), dict(controller_pid=28),
                       dict(controller_start_ticks=301), dict(boot_id=other)):
            with self.subTest(change=change), self.assertRaises(ContainmentRejected):
                scope = SupervisorScope(replace(self.enrollment, **change), self.policy, self.group)
                scope.observe("preflight", None, None, self.budget)
        with self.assertRaises(ContainmentRejected):
            self.start().observe("preflight", None, None, Budget("other-run", self.budget.deadline))
        policy = replace(self.policy, namespace=replace(self.policy.namespace, boot_id=other))
        pins = replace(self.enrollment, inspection_policy_sha256=policy.inspection_policy_sha256)
        with self.assertRaises(ContainmentRejected):
            SupervisorScope(pins, policy, self.group).observe("preflight", None, None, self.budget)
        self.group.scope_sha256 = "e" * 64
        with self.assertRaises(ContainmentRejected):
            self.start().observe("preflight", None, None, self.budget)

    def test_current_and_supervised_samples_are_not_interchangeable(self):
        supervised = self.sample(_CONTROLLER)
        local = supervised | {"scope": "current-cgroup-v2-counters"}
        verify_workload_sample(local, _CONTROLLER, previous=None)
        with self.assertRaises(EvidenceError):
            verify_workload_sample(supervised, _CONTROLLER, previous=None)
        for row in (local, supervised | {"scope_sha256": "e" * 64}):
            self.group.observe.return_value = row
            with self.assertRaises(ContainmentRejected):
                self.start().observe("preflight", None, None, self.budget)

    def test_both_membership_and_limit_reads_must_match_the_enrolled_leaf(self):
        for before, after in (("max\n", "max\n"), ("2097152\n", "2097152\n"), ("1048576\n", "2097152\n")):
            row = self.group.observe.return_value = self.sample(_CONTROLLER)
            row["raw"]["memory.max.before"], row["raw"]["memory.max.after"] = before, after
            with self.subTest(before=before, after=after), self.assertRaises(ContainmentRejected):
                self.start().observe("preflight", None, None, self.budget)
        for boundary in ("before", "after"):
            scope = self.start(1)
            row = self.group.observe.return_value = self.sample(_LIVE)
            row["membership"][boundary] = "27\n19\n8\n"
            with self.subTest(boundary=boundary), self.assertRaises(ContainmentRejected):
                scope.observe("before", 19, 2, self.budget)
        for field in ("descendants", "dying_descendants"):
            row = self.group.observe.return_value = self.sample(_CONTROLLER)
            row[field] = 1
            row["raw"]["cgroup.stat"] = row["raw"]["cgroup.stat"].replace(f"nr_{field} 0", f"nr_{field} 1")
            with self.subTest(field=field), self.assertRaises(ContainmentRejected):
                self.start().observe("preflight", None, None, self.budget)

    def test_counter_regression_and_any_new_memory_event_block_retirement(self):
        for key, old, new in (
            ("memory.peak", "18", "17"),
            ("memory.events.local", "high 2", "high 3"),
            ("memory.events.local", "oom_kill 1", "oom_kill 2"),
            ("memory.events.local", "oom_group_kill 0", "oom_group_kill 1"),
        ):
            scope = self.start(3)
            row = self.group.observe.return_value = self.sample(_CONTROLLER)
            row["raw"][key] = row["raw"][key].replace(old, new)
            if key == "memory.peak":
                row["lifetime_memory_peak_bytes"] = 17
            with self.subTest(counter=old), self.assertRaises(ContainmentRejected):
                scope.observe("retired", None, None, self.budget)
