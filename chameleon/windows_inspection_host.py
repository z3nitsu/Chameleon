# SPDX-License-Identifier: GPL-3.0-or-later
"""One paused Windows inspection in an enrolled Linux cgroup and network namespace."""

from contextlib import ExitStack, closing
from dataclasses import dataclass
import os
from pathlib import Path
from subprocess import Popen
from threading import get_native_id
from time import monotonic, sleep

from .boot_artifacts import _SHA256
from .cgroup_resources import open_current_cgroup
from .controller import Budget, ContainmentRejected
from .host_link_identity import PinnedNetworkNamespace, _open_directory, _read_entry, pin_network_namespace
from .link_topology import NetworkNamespaceIdentity
from .qemu_executable import _recheck_qemu_executable
from .qemu_native_launcher import _APPARMOR_NAME
from .qemu_runtime import _MAX_ARGV
from .qemu_transport_preflight import _require_controller_apparmor, _require_platform, require_native_transport_access
from .windows_deployment import require_operator
from .windows_exec_guard import _provider_for, _spawn_guard
from .windows_inspection_capacity import InspectionCapacity, InspectionResources, require_inspection_descriptors
from .windows_inspection_channels import require_provider_profiles
from .windows_inspection_threads import InspectionThreads, require_inspection_groups
from .windows_installer_files import _check_budget
from .windows_paused_inspection import (
    InspectionChecks, InspectionChild, InspectionPlan, _check_network, _require, _waitable, inspect_paused_restore,
)
from .windows_provider import WindowsProviderPins
from .windows_study_trial import StudyTrialPin


@dataclass(frozen=True, slots=True)
class LinuxInspectionPolicy:
    """Independent operator enrollment. Do not derive these pins from the candidate guest."""

    capacity: InspectionCapacity
    namespace: NetworkNamespaceIdentity
    provider_sha256: str
    controller_profile: str
    qemu_profile: str
    swtpm_profile: str

    def __post_init__(self) -> None:
        _require(type(self.capacity) is InspectionCapacity and type(self.namespace) is NetworkNamespaceIdentity)
        _require(type(self.provider_sha256) is str and _SHA256.fullmatch(self.provider_sha256) is not None)
        providers = self.qemu_profile, self.swtpm_profile
        require_provider_profiles(providers)
        _require(type(self.controller_profile) is str and _APPARMOR_NAME.fullmatch(self.controller_profile) is not None
                 and self.controller_profile not in providers)


def _check_process(
    namespace: PinnedNetworkNamespace, pid: int, label: str, budget: Budget, *, image: InspectionChild | None = None,
) -> None:
    """An unreaped direct child remains under controller pidfd ownership throughout."""
    budget.check()
    with ExitStack() as stack:
        pidfd = os.pidfd_open(pid, 0)
        stack.callback(os.close, pidfd)
        _require(_waitable(pidfd))
        process = _open_directory(stack, str(pid), parent=namespace._proc_fd)
        if image is not None:
            executable = image.executable
            _require(executable is not None)
            expected = b"".join(arg.encode("ascii") + b"\0" for arg in (executable.facts.path, *image.arguments))
            # The TPM can still be between reading its gate and descriptor exec.
            while _read_entry(process, "cmdline", _MAX_ARGV) != expected:
                budget.check()
                _require(_waitable(pidfd))
                sleep(min(0.01, max(0, budget.deadline - monotonic())))
            executable.recheck()
            _recheck_qemu_executable(process, executable.facts, budget)
        threads = InspectionThreads.hold(stack, process, pid, budget)
        generations = threads.observe(namespace, budget, apparmor_profile=label)
        if image is None:
            _require(len(generations) == 1)
        else:
            _require(_read_entry(process, "cmdline", _MAX_ARGV) == expected)
        _require(_waitable(pidfd))
        budget.check()


class _LinuxHost:
    """One controller, one plan and two ordered handoffs. The controller owns reaping."""

    kind = "supervised"

    def __init__(
        self, policy: LinuxInspectionPolicy, checks: InspectionChecks, resources: InspectionResources,
    ) -> None:
        self.policy = policy
        self.checks = checks
        self.resources = resources
        self.namespace = resources.namespace
        self.plan: InspectionPlan | None = None
        self.checks_started = False
        self.admitted = False
        self.guards: list[Popen[bytes]] = []
        self.approved = 0
        self.retired = False

    def _observe(self, budget: Budget, *, admit: bool = False) -> None:
        _require(not self.retired and self.plan is not None and budget.run_id == self.plan.run_id)
        _require_controller_apparmor(self.namespace, self.policy.controller_profile, budget)
        _check_network(self.namespace, budget)
        _require(all(child.returncode is None for child in self.guards))
        self.resources.observe(
            budget, *(child.pid for child in self.guards), admit=self.plan.profile if admit else None,
        )

    def preflight(self, plan: InspectionPlan, budget: Budget) -> bool:
        _require(self.plan is None and not self.retired)
        self.plan = plan
        provider = _provider_for(plan)
        _require(provider.provider_sha256 == self.policy.provider_sha256)
        provider.recheck()
        self._observe(budget, admit=True)
        self.checks_started = True
        _require(self.checks.preflight(plan, budget))
        self._observe(budget, admit=True)
        self.admitted = True
        return True

    def start_guarded(self, child: InspectionChild, release_fd: int, budget: Budget) -> Popen[bytes]:
        plan = self.plan
        _require(self.admitted and plan is not None and len(self.guards) == self.approved < 2)
        _require(child is (plan.tpm, plan.qemu)[self.approved])
        self._observe(budget)
        guard = _spawn_guard(plan, child, release_fd, self.namespace, budget)
        self.guards.append(guard)
        return guard

    def verify_waiting(self, child: InspectionChild, pid: int, budget: Budget) -> bool:
        plan = self.plan
        _require(plan is not None and self.approved < 2 and len(self.guards) == self.approved + 1)
        _require(child is (plan.tpm, plan.qemu)[self.approved] and self.guards[-1].pid == pid)
        self._observe(budget)
        if child is plan.qemu:
            _check_process(self.namespace, self.guards[0].pid, self.policy.swtpm_profile, budget, image=plan.tpm)
        _check_process(self.namespace, pid, self.policy.controller_profile, budget)
        self._observe(budget)
        self.approved += 1
        return True

    def verify_live(self, plan: InspectionPlan, qemu_pid: int, tpm_pid: int, budget: Budget) -> bool:
        _require(plan is self.plan and self.approved == 2)
        _require([c.pid for c in self.guards] == [tpm_pid, qemu_pid])
        self._observe(budget)
        _require(self.checks.verify_live(plan, qemu_pid, tpm_pid, budget))
        _check_process(self.namespace, tpm_pid, self.policy.swtpm_profile, budget, image=plan.tpm)
        _check_process(self.namespace, qemu_pid, self.policy.qemu_profile, budget, image=plan.qemu)
        self._observe(budget)
        return True

    def verify_retired(self, plan: InspectionPlan, budget: Budget) -> bool:
        _require(not self.retired and self.plan is plan and budget.run_id == plan.run_id)
        self.retired = True
        if not self.checks_started:
            # Local checks failed before the independent supervisor acquired anything.
            _require(not self.admitted and not self.guards)
            return True
        # Even if a child failed to reap, notify the independent supervisor.
        _require(self.checks.verify_retired(plan, budget))
        _require(all(child.returncode is not None for child in self.guards))
        self.resources.observe(budget)
        _require_controller_apparmor(self.namespace, self.policy.controller_profile, budget)
        return True


def inspect_linux_restore(
    state: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, *,
    registry: Path, journal: Path, code_fd: int, expected_version: tuple[int, int, int], budget: Budget,
    policy: LinuxInspectionPolicy, provider_pins: WindowsProviderPins, checks: InspectionChecks,
    operator_authorized: bool, trial: StudyTrialPin | None = None,
) -> dict[str, object]:
    """Inspect a disk-only restore under independent deployment controls. Never resume it."""
    _require(operator_authorized)
    require_operator()
    _check_budget(budget)
    _require(type(policy) is LinuxInspectionPolicy and type(provider_pins) is WindowsProviderPins)
    _require(all(callable(getattr(checks, name, None)) for name in ("preflight", "verify_live", "verify_retired")))
    uid, _ = _require_platform()
    require_inspection_groups()
    _require(uid == policy.capacity.uid and get_native_id() == os.getpid() and os.execve in os.supports_fd)
    # Keep errors in deployment checks out of cgroup acquisition diagnostics.
    with closing(ExitStack()) as stack:
        namespace = stack.enter_context(pin_network_namespace(expected=policy.namespace))
        _check_network(namespace, budget)
        group = stack.enter_context(open_current_cgroup(budget=budget, workload_controls=True))
        resources = InspectionResources(policy.capacity, group, namespace)
        resources.observe(budget)
        require_inspection_descriptors(namespace, budget)
        probe = Budget(budget.run_id, min(budget.deadline, monotonic() + 60), budget.cancellation)
        try:
            require_native_transport_access(
                namespace, probe, source_uid=uid, apparmor_profile=policy.controller_profile, require_shared_files=True,
            )
        finally:
            # Check the controller is alone again even on denial, cancellation or timeout.
            resources.observe(Budget(budget.run_id, monotonic() + 5))
        probe.check()
        host = _LinuxHost(policy, checks, resources)
        return inspect_paused_restore(
            state, deployment, deployment_sha256, snapshot_sha256, registry=registry, journal=journal,
            code_fd=code_fd, expected_version=expected_version, budget=budget, host=host,
            operator_authorized=True, provider_pins=provider_pins, expected_namespace=policy.namespace,
            expected_provider_sha256=policy.provider_sha256, trial=trial,
            profiles=(policy.qemu_profile, policy.swtpm_profile), resources=resources,
        )
