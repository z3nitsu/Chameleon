# SPDX-License-Identifier: GPL-3.0-or-later
"""Resource and process membership checks for one paused Windows inspection."""

from dataclasses import dataclass
import os

from .application_capacity import shared_capacity
from .boot_artifacts import _SHA256
from .cgroup_counters import CgroupResourceError, parse_memory_control
from .cgroup_resources import _CurrentCgroup, observe_workload_cgroup
from .connected_qemu_runtime import _MAX_THREADS
from .controller import Budget, ContainmentRejected
from .host_link_identity import PinnedNetworkNamespace
from .qemu_descriptor_capacity import require_descriptor_headroom
from .windows_installer import RestoredProfile
from .windows_snapshot import _LIMITS


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected("The Windows inspection exceeds its enrolled capacity or process scope")


def _number(value: object, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value < 2**64


def require_inspection_descriptors(namespace: PinnedNetworkNamespace, budget: Budget) -> None:
    # Both task directories remain open through socket inspection.
    # Include the child pidfds, process and fd directories and five samples.
    require_descriptor_headroom(namespace, retained=2 * _MAX_THREADS + 24, budget=budget)


def provider_file_extent(profile: RestoredProfile, role: str) -> int:
    """Return the file size the guard must be able to set for this role."""
    if role == "qemu":
        return max(profile.disk_bytes, profile.vars_bytes)
    _require(role == "swtpm")
    return _LIMITS["tpm2-00.permall"]


def _file_size_limit() -> int | None:
    try:
        import resource

        soft, _ = resource.getrlimit(resource.RLIMIT_FSIZE)
        if type(soft) is int and soft == resource.RLIM_INFINITY:
            return None
    except (ImportError, AttributeError, OSError, TypeError, ValueError) as exc:
        raise ContainmentRejected("The inspection file size limit is unavailable") from exc
    _require(_number(soft))
    return soft


@dataclass(frozen=True, slots=True)
class InspectionCapacity:
    """The dedicated Linux account, exact cgroup limit and measured host overhead."""

    uid: int
    memory_limit_bytes: int
    overhead_bytes: int
    cgroup_sha256: str

    def __post_init__(self) -> None:
        _require(_number(self.uid, 1) and self.uid < 2**32 - 1)
        _require(_number(self.memory_limit_bytes, 1) and _number(self.overhead_bytes, 1)
                 and self.overhead_bytes < self.memory_limit_bytes)
        _require(type(self.cgroup_sha256) is str and _SHA256.fullmatch(self.cgroup_sha256) is not None)

    def require_headroom(self, profile: RestoredProfile, current_bytes: int) -> None:
        _require(type(profile) is RestoredProfile and _number(current_bytes))
        # Neither guard raises its inherited soft limit. Refuse a shortfall before
        # hashing and again before spending the one-use restore.
        limit = _file_size_limit()
        if limit is not None:
            _require(limit >= max(provider_file_extent(profile, role) for role in ("qemu", "swtpm")))
        required = profile.memory_mib * 2**20 + self.overhead_bytes
        _require(current_bytes + required <= self.memory_limit_bytes)
        try:
            sample = shared_capacity()
            available = sample["host_available_bytes"]
            memory = sample["cgroup_remaining_bytes"]
            tasks = sample["cgroup_remaining_tasks"]
            cpus = sample["cpu_guest_limit"]
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ContainmentRejected("The Windows inspection resource limits are unavailable") from exc
        _require(_number(available, required) and _number(cpus, profile.vcpus))
        _require(memory is None or _number(memory, required))
        _require(tasks is None or _number(tasks, 2 * _MAX_THREADS))


class InspectionResources:
    """Keep successive observations bound to the original cgroup and exact roster."""

    def __init__(self, capacity: InspectionCapacity, group: _CurrentCgroup, namespace: PinnedNetworkNamespace):
        self.capacity = capacity
        self.group = group
        self.namespace = namespace
        self._previous = None

    def observe(self, budget: Budget, *children: int, admit: RestoredProfile | None = None) -> None:
        budget.check()
        _require(self.group.scope_sha256 == self.capacity.cgroup_sha256)
        _require(self.group.pid == os.getpid() and os.getresuid() == (self.capacity.uid,) * 3)
        _require(len(children) <= 2 and all(type(pid) is int and pid > 1 for pid in children))
        roster = frozenset((self.group.pid, *children))
        _require(len(roster) == len(children) + 1)
        self.namespace.recheck()
        try:
            sample = observe_workload_cgroup(
                self.group, self.namespace, budget, roster, previous=self._previous,
                required_leaf_memory_bytes=self.capacity.memory_limit_bytes,
            )
            if self._previous is not None:
                old = parse_memory_control(self._previous["raw"])
                current = parse_memory_control(sample["raw"])
                _require(all(delta == 0 for delta in old.summary_through(current)["events_delta"].values()))
        except CgroupResourceError as exc:
            raise ContainmentRejected("Windows inspection cgroup counters or membership changed unexpectedly") from exc
        if admit is not None:
            _require(not children)
            self.capacity.require_headroom(admit, sample["memory_current_bytes"])
            require_inspection_descriptors(self.namespace, budget)
        self.namespace.recheck()
        budget.check()
        self._previous = sample
