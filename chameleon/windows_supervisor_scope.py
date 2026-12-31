# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the enrolled inspection controller's cgroup from a separate Linux process."""

from collections.abc import Iterator
from contextlib import ExitStack, closing, contextmanager
from copy import deepcopy
import os

from . import cgroup_resources as cg
from .boot_artifacts import _linux_flags
from .cgroup_counters import MAX_CGROUP_MEMBERSHIP_BYTES, parse_cgroup_membership, parse_memory_control
from .cgroup_workload_evidence import SUPERVISED_SCOPE, verify_supervised_sample
from .connected_qemu_runtime import _require_caller_pid_namespace
from .controller import Budget, ContainmentRejected
from .direct_log_storage import _read_mountinfo
from .host_link_identity import _identity, _namespace_fd_identity_at, _open_proc_namespace, _read_entry
from .qemu_runtime import _MAX_STATUS
from .windows_deployment import require_operator
from .windows_inspection_policy import LinuxInspectionPolicy
from .windows_installer_files import _check_budget
from .windows_supervision import SupervisorEnrollment, _Process


_ERROR = "The Windows supervisor could not verify the controller workload"


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected(_ERROR)


def _controller_mount(raw: bytes, device: int) -> int:
    """A private mount namespace may use a different ID for the same unified hierarchy."""
    _require(raw.endswith(b"\n") and b"\0" not in raw)
    point = cg._MOUNT.encode("ascii")
    mount = None
    for row in raw.splitlines():
        fields = row.split()
        _require(len(fields) >= 10 and not fields[4].startswith(point + b"/"))
        if fields[4] == point:
            _require(mount is None and fields[0].isdigit() and len(fields[0]) <= 10)
            mount = int(fields[0])
    _require(mount is not None and 0 < mount < 2**31)
    cg._require_mount(raw, mount, device)
    return mount


class _ControllerGroup:
    """Resolve the target membership through the supervisor's independently pinned mount."""

    def __init__(self, stack: ExitStack, caller: cg._CurrentCgroup, controller: _Process, budget: Budget):
        self.caller, self.controller = caller, controller
        self.pid, self.boot_id = controller.pid, caller.boot_id
        self.uid = os.geteuid()
        _require(self.pid != caller.pid)
        controller.check(caller.proc)
        self._check_owner()
        self.namespaces = {
            name: _open_proc_namespace(caller.proc, controller.directory, name, stack)
            for name in caller.namespaces
        }
        for name in ("cgroup", "pid", "time"):
            _require(self.namespaces[name][1] == caller.namespaces[name][1])
        _require(len({identity for _, identity in self.namespaces.values()}) == len(self.namespaces))
        self.mount = self._mount(budget)
        self.membership = cg._open_entry(
            stack, controller.directory, "cgroup", MAX_CGROUP_MEMBERSHIP_BYTES, caller.fdinfo, caller.proc_mount,
        )
        self.parts = parse_cgroup_membership(self.membership.read(budget))
        _require(self.parts != caller.parts)
        self.chain, self.entries = cg._open_domain(
            stack, caller.chain[0], self.parts, caller.fdinfo, caller.mount, budget, workload_controls=True,
        )
        _require(not os.path.samestat(os.fstat(self.chain[-1]), os.fstat(caller.chain[-1])))
        self.scope_sha256 = cg._scope_digest(self.boot_id, self.mount, self.namespaces, self.chain[-1], self.parts)
        self._recheck(budget)

    def _check_owner(self) -> None:
        _require(os.getresuid() == (self.uid,) * 3 and os.fstat(self.controller.directory).st_uid == self.uid)
        status = _read_entry(self.controller.directory, "status", _MAX_STATUS)
        uids = [line.split()[1:] for line in status.splitlines() if line.startswith(b"Uid:")]
        _require(uids == [[str(self.uid).encode("ascii")] * 4])

    def _mount(self, budget: Budget) -> int:
        caller = self.caller
        _, flags = _linux_flags()
        raw = _read_mountinfo(self.controller.directory, caller.fdinfo, caller.proc_mount, flags, budget)
        mount = _controller_mount(raw, os.fstat(caller.chain[0]).st_dev)
        if self.namespaces["mnt"][1] == caller.namespaces["mnt"][1]:
            _require(mount == caller.mount)
        return mount

    def _recheck(self, budget: Budget) -> None:
        caller = self.caller
        caller._recheck(budget)
        self.controller.check(caller.proc)
        self._check_owner()
        with ExitStack() as current:
            for name, (fd, identity) in self.namespaces.items():
                _, observed = _open_proc_namespace(caller.proc, self.controller.directory, name, current)
                _require(observed == identity == _namespace_fd_identity_at(caller.fdinfo, caller.descriptors, fd, name))
        _require(self._mount(budget) == self.mount)
        for parent, name, child in zip(self.chain[:-1], self.parts, self.chain[1:], strict=True):
            _require(_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == _identity(os.fstat(child)))
        _require(parse_cgroup_membership(self.membership.read(budget)) == self.parts)
        self.controller.check(caller.proc)
        budget.check()

    def observe(self, budget: Budget, *, expected_pids: frozenset[int]) -> dict:
        return cg._DomainCounters(
            self.pid, self.entries, SUPERVISED_SCOPE, self.scope_sha256,
            self._recheck, lambda: self.caller.observer_namespaces,
        ).observe(budget, expected_pids=expected_pids, retain_membership=True)


class SupervisorScope:
    """Check the controller roster, the same two live providers and controller-only retirement."""

    def __init__(self, enrollment: SupervisorEnrollment, policy: LinuxInspectionPolicy, group: _ControllerGroup):
        _require(type(enrollment) is SupervisorEnrollment and type(policy) is LinuxInspectionPolicy)
        _require(policy.inspection_policy_sha256 == enrollment.inspection_policy_sha256)
        _require(group.boot_id == enrollment.boot_id == policy.namespace.boot_id)
        _require(group.controller.ticks == enrollment.controller_start_ticks and group.uid == policy.capacity.uid)
        _require(group.pid == enrollment.controller_pid and group.scope_sha256 == policy.capacity.cgroup_sha256)
        self.enrollment, self.policy, self.group = enrollment, policy, group
        self._next = "preflight"
        self._previous = None
        self._providers = None

    def observe(self, stage: str, qemu_pid: int | None, swtpm_pid: int | None, budget: Budget) -> dict:
        """Return a private sample for the site observer to retain alongside its other evidence."""
        _require(self._next != "closed" and (stage == self._next or (
            stage == "retired" and self._next in ("before", "after")
        )))
        self._next = "closed" if stage == "retired" else "retired"
        _check_budget(budget)
        _require(budget.run_id == self.enrollment.run_id)
        roster = frozenset({self.enrollment.controller_pid})
        if stage in ("before", "after"):
            pair = (qemu_pid, swtpm_pid)
            _require(all(type(pid) is int and 1 < pid < 2**31 for pid in pair))
            _require(stage == "before" or self._providers == pair)
            roster = roster.union(pair)
            _require(len(roster) == 3)
            self._providers = pair
        else:
            _require(qemu_pid is None and swtpm_pid is None)
        _require(os.getpid() not in roster)
        try:
            sample = self.group.observe(budget, expected_pids=roster)
            control = verify_supervised_sample(sample, roster, previous=self._previous)
            _require(sample["scope_sha256"] == self.policy.capacity.cgroup_sha256)
            _require(control.limit_bytes == self.policy.capacity.memory_limit_bytes)
            if self._previous is not None:
                _require(control.events == parse_memory_control(self._previous["raw"]).events)
        except TimeoutError:
            raise
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise ContainmentRejected(_ERROR) from exc
        budget.check()
        self._previous = deepcopy(sample)
        self._next = {"preflight": "before", "before": "after", "after": "retired", "retired": "closed"}[stage]
        return deepcopy(sample)


@contextmanager
def open_supervisor_scope(
    enrollment: SupervisorEnrollment, policy: LinuxInspectionPolicy, budget: Budget,
) -> Iterator[SupervisorScope]:
    """Pin an independently enrolled same-account controller without joining or changing its cgroup."""
    require_operator()
    _check_budget(budget)
    _require(type(enrollment) is SupervisorEnrollment and type(policy) is LinuxInspectionPolicy)
    _require(budget.run_id == enrollment.run_id and os.geteuid() == policy.capacity.uid)
    _require(policy.inspection_policy_sha256 == enrollment.inspection_policy_sha256)
    with closing(ExitStack()) as stack:
        try:
            caller = stack.enter_context(cg.open_current_cgroup(budget=budget, workload_controls=True))
            _require_caller_pid_namespace(caller.proc)
            _require(caller.boot_id == enrollment.boot_id)
            controller = _Process.hold(stack, caller.proc, enrollment.controller_pid)
            _require(controller.ticks == enrollment.controller_start_ticks)
            group = _ControllerGroup(stack, caller, controller, budget)
            scope = SupervisorScope(enrollment, policy, group)
        except TimeoutError:
            raise
        except (OSError, ValueError, AttributeError, OverflowError) as exc:
            raise ContainmentRejected(_ERROR) from exc
        yield scope
