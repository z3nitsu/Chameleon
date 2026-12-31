# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspection supervision with synthetic policy observations and no VM."""

from contextlib import nullcontext
from dataclasses import replace
import os
from pathlib import Path
import select
import subprocess
import sys
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import windows_inspection_host as host
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired
from chameleon.host_link_identity import pin_network_namespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.qemu_descriptor_capacity import InsufficientDescriptorHeadroom
from chameleon.windows_exec_guard import _provider_for
from chameleon.windows_inspection_capacity import InspectionCapacity
from chameleon.windows_provider import WindowsProviderPins
from test_windows_exec_guard import plan_for
from test_windows_installer import VM_UUID
from test_windows_provider import QEMU, TPM


class LinuxHostTests(unittest.TestCase):
    def setUp(self):
        self.plan = plan_for(range(3, 12))
        self.policy = host.LinuxInspectionPolicy(
            InspectionCapacity(1001, 6 * 2**30, 512 * 2**20, "e" * 64),
            NetworkNamespaceIdentity(boot_id=VM_UUID, device=3, inode=700), _provider_for(self.plan).provider_sha256,
            "chameleon-guard", "chameleon-emulator", "chameleon-tpm",
        )
        self.plan = replace(self.plan, inspection_policy_sha256=self.policy.inspection_policy_sha256)
        self.budget = Budget(self.plan.run_id, monotonic() + 12)
        self.checks = Mock()
        self.checks.preflight.return_value = True
        self.checks.verify_live.return_value = True
        self.checks.verify_retired.return_value = True
        self.resources = Mock()
        self.subject = host._LinuxHost(self.policy, self.checks, self.resources)
        self.network = self.enterContext(patch.object(host, "_check_network"))
        self.controller = self.enterContext(patch.object(host, "_require_controller_apparmor"))
        self.process = self.enterContext(patch.object(host, "_check_process"))
        self.tpm, self.qemu = Mock(pid=40, returncode=None), Mock(pid=41, returncode=None)
        self.spawn = self.enterContext(patch.object(host, "_spawn_guard", side_effect=[self.tpm, self.qemu]))

    def waiting(self, spec, child):
        self.assertIs(self.subject.start_guarded(spec, 30, self.budget), child)
        self.assertIs(self.subject.verify_waiting(spec, child.pid, self.budget), True)

    def test_exact_rosters_and_labels_follow_the_handoffs_through_retirement(self):
        self.assertTrue(self.subject.preflight(self.plan, self.budget))
        self.waiting(self.plan.tpm, self.tpm)
        self.waiting(self.plan.qemu, self.qemu)
        for _ in range(2):
            self.assertTrue(self.subject.verify_live(self.plan, 41, 40, self.budget))
        self.tpm.returncode = self.qemu.returncode = 0
        self.assertTrue(self.subject.verify_retired(self.plan, self.budget))
        labels = [(c.args[1], c.args[2]) for c in self.process.call_args_list]
        self.assertEqual(labels, [
            (40, "chameleon-guard"), (40, "chameleon-tpm"), (41, "chameleon-guard"),
            (40, "chameleon-tpm"), (41, "chameleon-emulator"),
            (40, "chameleon-tpm"), (41, "chameleon-emulator"),
        ])
        rosters = []
        for observation in self.resources.observe.call_args_list:
            pids = observation.args[1:]
            if not rosters or rosters[-1] != pids:
                rosters.append(pids)
        self.assertEqual(rosters, [(), (40,), (40, 41), ()])
        self.assertEqual(self.spawn.call_count, 2)
        self.assertEqual(self.checks.verify_live.call_count, 2)
        self.checks.verify_retired.assert_called_once_with(self.plan, self.budget)
        for action in (lambda: self.subject.preflight(self.plan, self.budget),
                       lambda: self.subject.verify_retired(self.plan, self.budget),
                       lambda: self.subject.verify_live(self.plan, 41, 40, self.budget)):
            with self.assertRaises(ContainmentRejected):
                action()

    def test_missing_or_truthy_deployment_decision_cannot_arm_a_guard(self):
        for value in (None, 1, False, "yes"):
            with self.subTest(value=value):
                subject = host._LinuxHost(self.policy, self.checks, self.resources)
                self.checks.preflight.return_value = value
                with self.assertRaises(ContainmentRejected):
                    subject.preflight(self.plan, self.budget)
                with self.assertRaises(ContainmentRejected):
                    subject.start_guarded(self.plan.tpm, 30, self.budget)
                self.assertTrue(subject.verify_retired(self.plan, self.budget))
        self.assertEqual(self.checks.verify_retired.call_count, 4)
        self.spawn.assert_not_called()

    def test_lost_capacity_after_external_preflight_aborts_before_spawn(self):
        self.resources.observe.side_effect = [None, ContainmentRejected("capacity changed"), None]
        with self.assertRaisesRegex(ContainmentRejected, "capacity changed"):
            self.subject.preflight(self.plan, self.budget)
        self.checks.preflight.assert_called_once()
        with self.assertRaises(ContainmentRejected):
            self.subject.start_guarded(self.plan.tpm, 30, self.budget)
        self.assertTrue(self.subject.verify_retired(self.plan, self.budget))
        self.checks.verify_retired.assert_called_once_with(self.plan, self.budget)
        self.resources.observe.assert_called_with(self.budget)
        self.spawn.assert_not_called()

    def test_local_failure_does_not_retire_an_uncontacted_supervisor(self):
        self.resources.observe.side_effect = ContainmentRejected("capacity unavailable")
        with self.assertRaisesRegex(ContainmentRejected, "capacity unavailable"):
            self.subject.preflight(self.plan, self.budget)
        self.assertTrue(self.subject.verify_retired(self.plan, self.budget))
        self.checks.preflight.assert_not_called()
        self.checks.verify_retired.assert_not_called()
        with self.assertRaises(ContainmentRejected):
            self.subject.start_guarded(self.plan.tpm, 30, self.budget)
        self.spawn.assert_not_called()

    def test_policy_digest_binds_scope_resource_limits_provider_and_ordered_roles(self):
        policy, capacity, namespace = self.policy, self.policy.capacity, self.policy.namespace
        pin = "376c5f6a0e2792439664a05b6c284ce0ceb9f01b9ae2f4de943a302d79fbb157"
        self.assertEqual(policy.inspection_policy_sha256, pin)
        self.assertEqual(replace(policy).inspection_policy_sha256, pin)
        for other in (
            replace(policy, capacity=replace(capacity, uid=1002)),
            replace(policy, capacity=replace(capacity, memory_limit_bytes=capacity.memory_limit_bytes + 1)),
            replace(policy, capacity=replace(capacity, overhead_bytes=capacity.overhead_bytes + 1)),
            replace(policy, capacity=replace(capacity, cgroup_sha256="0" * 64)),
            replace(policy, namespace=replace(namespace, boot_id="22345678-1234-4234-8234-123456789abc")),
            replace(policy, namespace=replace(namespace, device=4)),
            replace(policy, namespace=replace(namespace, inode=701)),
            replace(policy, provider_sha256="0" * 64),
            replace(policy, controller_profile="chameleon-new"),
            replace(policy, qemu_profile=policy.swtpm_profile, swtpm_profile=policy.qemu_profile),
        ):
            self.assertNotEqual(other.inspection_policy_sha256, pin)

    def test_missing_or_changed_plan_policy_prevents_supervisor_admission(self):
        for digest in (None, "a" * 64):
            subject = host._LinuxHost(self.policy, self.checks, self.resources)
            plan = replace(self.plan, inspection_policy_sha256=digest)
            with self.assertRaises(ContainmentRejected):
                subject.preflight(plan, self.budget)
            self.assertTrue(subject.verify_retired(plan, self.budget))
        self.checks.preflight.assert_not_called()
        self.checks.verify_retired.assert_not_called()
        self.resources.observe.assert_not_called()
        self.spawn.assert_not_called()

    def test_bad_profile_or_provider_binding_never_reaches_checks(self):
        for name, value in (("capacity", None), ("namespace", "default"), ("provider_sha256", "bad"),
                            ("controller_profile", "unconfined"), ("qemu_profile", "chameleon-a (complain)"),
                            ("swtpm_profile", "chameleon-*")):
            with self.subTest(name=name), self.assertRaises(ContainmentRejected):
                replace(self.policy, **{name: value})
        policy = replace(self.policy, provider_sha256="0" * 64)
        rejected = host._LinuxHost(policy, self.checks, self.resources)
        plan = replace(self.plan, inspection_policy_sha256=policy.inspection_policy_sha256)
        with self.assertRaises(ContainmentRejected):
            rejected.preflight(plan, self.budget)
        self.assertTrue(rejected.verify_retired(plan, self.budget))
        self.checks.preflight.assert_not_called()
        self.checks.verify_retired.assert_not_called()

    def test_controller_and_both_providers_require_distinct_profiles(self):
        for changes in (
            {"qemu_profile": self.policy.controller_profile},
            {"swtpm_profile": self.policy.controller_profile},
            {"swtpm_profile": self.policy.qemu_profile},
        ):
            with self.subTest(changes=changes), self.assertRaises(ContainmentRejected):
                replace(self.policy, **changes)

    def test_handoffs_reject_reordered_children_wrong_identity_and_unconfirmed_retirement(self):
        self.subject.preflight(self.plan, self.budget)
        for spec in (self.plan.qemu, replace(self.plan.tpm)):
            with self.assertRaises(ContainmentRejected):
                self.subject.start_guarded(spec, 30, self.budget)
        with self.assertRaises(ContainmentRejected):
            self.subject.start_guarded(self.plan.tpm, 30, replace(self.budget, run_id="other"))
        self.spawn.assert_not_called()
        self.subject.start_guarded(self.plan.tpm, 30, self.budget)
        with self.assertRaises(ContainmentRejected):
            self.subject.start_guarded(self.plan.qemu, 30, self.budget)
        with self.assertRaises(ContainmentRejected):
            self.subject.verify_waiting(self.plan.tpm, 42, self.budget)
        with self.assertRaises(ContainmentRejected):
            self.subject.verify_retired(self.plan, self.budget)
        self.checks.verify_retired.assert_called_once()

    def test_missing_provider_or_failed_retirement_observation_blocks_success(self):
        self.subject.preflight(self.plan, self.budget)
        self.waiting(self.plan.tpm, self.tpm)
        self.waiting(self.plan.qemu, self.qemu)
        with self.assertRaises(ContainmentRejected):
            self.subject.verify_live(self.plan, 40, 41, self.budget)
        self.qemu.returncode = 0
        with self.assertRaises(ContainmentRejected):
            self.subject.verify_live(self.plan, 41, 40, self.budget)
        self.checks.verify_live.assert_not_called()
        self.tpm.returncode = 0
        self.resources.observe.side_effect = ContainmentRejected("leftover process")
        with self.assertRaisesRegex(ContainmentRejected, "leftover process"):
            self.subject.verify_retired(self.plan, self.budget)

    def invoke(self, **override):
        args = dict(
            registry=Path("registry"), journal=Path("journal"), code_fd=5, expected_version=(10, 2, 0),
            budget=self.budget, policy=self.policy, provider_pins=WindowsProviderPins(QEMU, TPM),
            checks=self.checks, operator_authorized=True,
        )
        return host.inspect_linux_restore("state", Path("plan"), "a" * 64, "b" * 64, **(args | override))

    def test_entry_requires_explicit_authority_and_pinned_scope_before_claim(self):
        operator = self.enterContext(patch.object(host, "require_operator"))
        with self.assertRaises(ContainmentRejected):
            self.invoke(operator_authorized=1)
        operator.assert_not_called()
        self.enterContext(patch.object(host, "_require_platform", return_value=(1001, 1002)))
        self.enterContext(patch.object(host, "require_inspection_groups"))
        self.enterContext(patch.object(host, "get_native_id", return_value=host.os.getpid()))
        self.enterContext(patch.object(host, "InspectionResources", return_value=self.resources))
        pinned = Mock()
        namespace = self.enterContext(patch.object(host, "pin_network_namespace", side_effect=lambda **kw: nullcontext(pinned)))
        cgroup = self.enterContext(patch.object(host, "open_current_cgroup", side_effect=lambda **kw: nullcontext(Mock())))
        access = self.enterContext(patch.object(host, "require_native_transport_access"))
        guard = self.enterContext(patch.object(host, "require_guard_startup"))
        inspect = self.enterContext(patch.object(host, "inspect_paused_restore"))
        slots = self.enterContext(patch.object(host, "require_inspection_descriptors"))
        with patch.object(os, "supports_fd", set()), self.assertRaises(ContainmentRejected):
            self.invoke()
        namespace.assert_not_called()
        self.enterContext(patch.object(os, "supports_fd", {os.execve}))
        slots.side_effect = InsufficientDescriptorHeadroom("descriptor shortage")
        with self.assertRaises(InsufficientDescriptorHeadroom):
            self.invoke()
        slots.assert_called_once_with(pinned, self.budget)
        access.assert_not_called()
        inspect.assert_not_called()
        self.checks.preflight.assert_not_called()
        self.spawn.assert_not_called()
        namespace.reset_mock()
        cgroup.reset_mock()
        self.resources.observe.reset_mock()
        slots.side_effect = None
        access.side_effect = ContainmentRejected("no private transport")
        with self.assertRaisesRegex(ContainmentRejected, "no private transport"):
            self.invoke()
        access.assert_called_once_with(pinned, self.budget, source_uid=self.policy.capacity.uid,
                                       apparmor_profile=self.policy.controller_profile, require_shared_files=True)
        inspect.assert_not_called()
        namespace.assert_called_once_with(expected=self.policy.namespace)
        cgroup.assert_called_once_with(budget=self.budget, workload_controls=True)
        access.side_effect = TimeoutError("shared files deadline")
        with self.assertRaisesRegex(TimeoutError, "shared files deadline"):
            self.invoke()
        self.assertEqual(self.resources.observe.call_count, 4)
        cleanup, = self.resources.observe.call_args.args
        self.assertEqual(cleanup.run_id, self.budget.run_id)
        self.assertIsNone(cleanup.cancellation)
        self.assertLessEqual(cleanup.deadline, monotonic() + 5)
        inspect.assert_not_called()
        self.checks.preflight.assert_not_called()
        access.side_effect = None
        self.resources.observe.side_effect = (None, ContainmentRejected("unexpected process"))
        with self.assertRaisesRegex(ContainmentRejected, "unexpected process"):
            self.invoke(budget=Budget(self.budget.run_id, monotonic() + 600))
        self.assertLessEqual(access.call_args.args[1].deadline, monotonic() + 60)
        inspect.assert_not_called()
        guard.assert_not_called()
        self.resources.observe.side_effect = None
        guard.side_effect = ContainmentRejected("guard could not load filter")
        with self.assertRaisesRegex(ContainmentRejected, "guard could not load filter"):
            self.invoke()
        guard.assert_called_once_with(pinned, self.budget, profile=self.policy.controller_profile, operator_authorized=True)
        self.assertIsNone(self.resources.observe.call_args.args[0].cancellation)
        self.checks.preflight.assert_not_called()
        inspect.assert_not_called()
        guard.side_effect = RecoveryRequired("unconfirmed guard")
        self.resources.observe.side_effect = (None, None, ContainmentRejected("uncertain roster"))
        with self.assertRaisesRegex(RecoveryRequired, "retirement and controller scope"):
            self.invoke()
        inspect.assert_not_called()
        guard.side_effect = None
        self.resources.observe.side_effect = (None, None, ContainmentRejected("guard left a process"))
        with self.assertRaisesRegex(ContainmentRejected, "guard left a process"):
            self.invoke()
        inspect.assert_not_called()
        self.resources.observe.side_effect = None
        inspect.side_effect = ValueError("deployment mismatch")
        trial = Mock(spec=host.StudyTrialPin)
        with self.assertRaisesRegex(ValueError, "deployment mismatch"):
            self.invoke(trial=trial)
        options = inspect.call_args.kwargs
        self.assertIs(options["trial"], trial)
        self.assertIsInstance(options["host"], host._LinuxHost)
        self.assertEqual(options["expected_provider_sha256"], self.policy.provider_sha256)
        self.assertIs(options["inspection_policy"], self.policy)
        self.assertIs(options["expected_namespace"], self.policy.namespace)
        self.assertEqual(options["profiles"], (self.policy.qemu_profile, self.policy.swtpm_profile))
        self.assertIs(options["resources"], self.resources)
        self.spawn.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and hasattr(os, "pidfd_open"),
                     "Requires unprivileged Linux pidfds")
class InertProviderExitTests(unittest.TestCase):
    def test_provider_that_exits_before_handoff_cannot_consume_the_full_wait_budget(self):
        plan = plan_for(range(3, 12))
        with pin_network_namespace() as ns, subprocess.Popen(
            [sys.executable, "-I", "-B", "-S", "-c", "pass"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as process:
            # Leave the PID reserved and waitable until the supervisor sees the exit.
            pidfd = os.pidfd_open(process.pid)
            try:
                self.assertTrue(select.select([pidfd], [], [], 5)[0])
            finally:
                os.close(pidfd)
            with self.assertRaises(ContainmentRejected):
                host._check_process(ns, process.pid, "chameleon-tpm", Budget("exit", monotonic() + 5), image=plan.tpm)
            self.assertEqual(process.wait(timeout=2), 0)
