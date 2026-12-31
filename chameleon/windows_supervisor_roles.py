# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect the controller and paused Windows providers from outside their Linux workload."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import os

from .controller import Budget, ContainmentRejected
from .host_link_identity import _namespace_fd_identity_at, _open_proc_namespace, pin_network_namespace
from .qemu_executable import PinnedQemuExecutable, _recheck_qemu_executable, open_inspection_interpreter
from .windows_inspection_policy import LinuxInspectionPolicy
from .windows_inspection_threads import InspectionThreads, ThreadGenerations, require_inspection_groups
from .windows_provider import PinnedWindowsProvider, WindowsProviderPins, open_windows_provider
from .windows_supervision import SupervisorEnrollment, _Process
from .windows_supervisor_scope import SupervisorScope, open_supervisor_scope


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected("The independent observer could not verify Windows process confinement")


@dataclass(frozen=True, slots=True)
class _Role:
    process: _Process
    threads: InspectionThreads
    profile: str
    image: PinnedQemuExecutable
    controller: bool = False

    def observe(
        self, scope: SupervisorScope, account: tuple[int, tuple[int, ...]], budget: Budget,
    ) -> ThreadGenerations:
        proc, policy = scope.group.caller.proc, scope.policy
        parent = None if self.controller else scope.enrollment.controller_pid
        self.process.check(proc, parent=parent)
        _recheck_qemu_executable(self.process.directory, self.image.facts, budget)
        gid, groups = account
        generations = self.threads.observe_enrolled(
            proc, policy.namespace, budget, uid=policy.capacity.uid, gid=gid, groups=groups,
            apparmor_profile=self.profile, controller=self.controller,
        )
        _require((self.process.pid, self.process.ticks) in generations)
        _recheck_qemu_executable(self.process.directory, self.image.facts, budget)
        self.process.check(proc, parent=parent)
        return generations


class SupervisorRoles:
    """Keep the controller, its network namespace and both live task rosters pinned."""

    def __init__(
        self, stack: ExitStack, scope: SupervisorScope, provider: PinnedWindowsProvider, budget: Budget,
    ):
        self.stack, self.scope, self.provider = stack, scope, provider
        self.account = require_inspection_groups()
        self.failed = False
        self.trial_resources: object | None = None
        self.live: dict[str, _Role] = {}
        self.first: dict[str, ThreadGenerations] = {}
        group, policy = scope.group, scope.policy
        _require(provider.provider_sha256 == policy.provider_sha256)
        pin = policy.controller_image
        _require(pin is not None)
        interpreter = stack.enter_context(open_inspection_interpreter(pin.sha256, budget, executable_path=pin.path))
        facts = interpreter.facts
        for other in (provider.qemu.facts, provider.swtpm.facts):
            _require(facts.sha256 != other.sha256 and (facts.device, facts.inode) != (other.device, other.inode))
        self.observer = stack.enter_context(pin_network_namespace())
        _require(self.observer.identity.boot_id == group.boot_id and self.observer.identity != policy.namespace)
        self.network, identity = _open_proc_namespace(group.caller.proc, group.controller.directory, "net", stack)
        _require(identity == (policy.namespace.device, policy.namespace.inode))
        controller = group.controller
        controller.check(group.caller.proc)
        _recheck_qemu_executable(controller.directory, facts, budget)
        self.controller = _Role(
            controller, InspectionThreads.hold(stack, controller.directory, controller.pid, budget),
            policy.controller_profile, interpreter, controller=True,
        )

    def _check(self, budget: Budget) -> None:
        group, policy = self.scope.group, self.scope.policy
        _require(self.account == require_inspection_groups() and os.geteuid() == policy.capacity.uid)
        self.observer.recheck()
        caller = group.caller
        _require(_namespace_fd_identity_at(caller.fdinfo, caller.descriptors, self.network, "net")
                 == (policy.namespace.device, policy.namespace.inode))
        self.controller.image.recheck()
        self.provider.recheck()
        group._recheck(budget)

    def _hold(self, qemu: int, swtpm: int, budget: Budget) -> None:
        policy, group = self.scope.policy, self.scope.group
        for name, pid, profile, image in (
            ("qemu", qemu, policy.qemu_profile, self.provider.qemu),
            ("swtpm", swtpm, policy.swtpm_profile, self.provider.swtpm),
        ):
            process = _Process.hold(self.stack, group.caller.proc, pid)
            process.check(group.caller.proc, parent=group.pid)
            tasks = InspectionThreads.hold(self.stack, process.directory, pid, budget)
            self.live[name] = _Role(process, tasks, profile, image)

    def observe(self, stage: str, qemu_pid: int | None, swtpm_pid: int | None, budget: Budget) -> dict:
        """Call after negotiation and before sealing the site's evidence for this stage."""
        _require(not self.failed or stage == "retired")
        self.failed = True
        sample = self.scope.observe(stage, qemu_pid, swtpm_pid, budget)
        self._check(budget)
        controller = self.controller.observe(self.scope, self.account, budget)
        roles = {"controller": controller}
        if stage == "before":
            _require(qemu_pid is not None and swtpm_pid is not None)
            self._hold(qemu_pid, swtpm_pid, budget)
        if stage in ("before", "after"):
            _require(tuple(role.process.pid for role in self.live.values()) == (qemu_pid, swtpm_pid))
            for name, role in self.live.items():
                roles[name] = role.observe(self.scope, self.account, budget)
            if stage == "before":
                self.first = roles.copy()
            else:
                _require(roles == self.first)
        if stage == "retired":
            for role in self.live.values():
                role.process.check(self.scope.group.caller.proc, exited=True)
        _require(self.controller.observe(self.scope, self.account, budget) == controller)
        self._check(budget)
        budget.check()
        self.failed = False
        return {
            "kind": "windows-supervised-processes", "schema_version": 1,
            "run_id": self.scope.enrollment.run_id, "stage": stage,
            "inspection_policy_sha256": self.scope.enrollment.inspection_policy_sha256,
            "threads": {name: [list(item) for item in tasks] for name, tasks in roles.items()},
            "workload": sample,
        }


@contextmanager
def open_supervisor_roles(
    enrollment: SupervisorEnrollment, policy: LinuxInspectionPolicy, provider_pins: WindowsProviderPins,
    budget: Budget,
) -> Iterator[SupervisorRoles]:
    """Hold external process observations across a single supervised inspection. Never enter the target namespace."""
    with ExitStack() as stack:
        scope = stack.enter_context(open_supervisor_scope(enrollment, policy, budget))
        provider = stack.enter_context(open_windows_provider(provider_pins, budget))
        yield SupervisorRoles(stack, scope, provider, budget)
