# SPDX-License-Identifier: GPL-3.0-or-later
"""Read resource counters from pinned Linux cgroup v2 domains."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import os
import stat
import sys
from threading import get_native_id
from time import monotonic, monotonic_ns

from .boot_artifacts import _linux_flags
from .cgroup_counters import (
    MAX_CGROUP_COUNTER_BYTES, MAX_CGROUP_MEMBERSHIP_BYTES, MAX_CGROUP_PROCESSES_BYTES, MAX_CGROUP_STATS_BYTES,
    CgroupResourceError, _MAX_COUNTER, _MAX_PID, parse_cgroup_counter, parse_cgroup_membership, parse_cgroup_processes,
    parse_cgroup_stats, parse_memory_control,
)
from .cgroup_workload_evidence import WORKLOAD_SAMPLE_VERSION, verify_workload_sample
from .controller import Budget, ContainmentRejected
from .direct_log_storage import _read_mountinfo
from .evidence_manifest import EvidenceError, canonical_json
from .host_link_identity import (
    PinnedNetworkNamespace, _boot_id, _descend, _identity, _namespace_fd_identity_at, _open_directory,
    _open_namespace_entry, _require_procfs,
)
from .link_upper_state import _mount_id
from .network_environment import MAX_MACHINES


_MOUNT = "/sys/fs/cgroup"
_CGROUP2_SUPER_MAGIC = 0x63677270
_NAMESPACES = ("mnt", "cgroup")
_WORKLOAD_NAMESPACES = ("pid", "time")
_CPU_FIELDS = ("usage_usec", "user_usec", "system_usec")
_TREE_FIELDS = ("nr_descendants", "nr_dying_descendants")
_COUNTER_LIMITS = {
    "memory.current": MAX_CGROUP_COUNTER_BYTES, "memory.peak": MAX_CGROUP_COUNTER_BYTES,
    "cpu.stat": MAX_CGROUP_STATS_BYTES, "cgroup.stat": MAX_CGROUP_STATS_BYTES,
    "cgroup.procs": MAX_CGROUP_PROCESSES_BYTES, "cgroup.type": 64,
}
_WORKLOAD_LIMITS = {"memory.max": MAX_CGROUP_COUNTER_BYTES, "memory.events.local": MAX_CGROUP_STATS_BYTES}


def _require_cgroup2(directory: int) -> None:
    if ctypes.sizeof(ctypes.c_long) != 8:
        raise CgroupResourceError("Cgroup inspection requires the native 64-bit Linux statfs ABI")
    result = (ctypes.c_long * 32)()
    fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
    fstatfs.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_long))
    fstatfs.restype = ctypes.c_int
    if fstatfs(directory, result) != 0 or result[0] != _CGROUP2_SUPER_MAGIC:
        raise CgroupResourceError("The fixed cgroup directory is not a cgroup v2 filesystem")


def _require_mount(raw: bytes, mount_id: int, device: int) -> None:
    point = _MOUNT.encode("ascii")
    records = []
    for line in raw.splitlines():
        left, sep, right = line.partition(b" - ")
        fields = left.split()
        filesystem = right.split()
        if len(fields) >= 5 and fields[4] == point:
            records.append((fields, sep, filesystem))
    expected_id = str(mount_id).encode("ascii")
    expected_device = f"{os.major(device)}:{os.minor(device)}".encode("ascii")
    if len(records) != 1:
        raise CgroupResourceError("The canonical cgroup v2 mount point is absent or ambiguous")
    fields, separator, filesystem = records[0]
    if (
        not separator or len(fields) < 6 or len(filesystem) != 3 or fields[0] != expected_id
        or fields[2:4] != [expected_device, b"/"] or filesystem[0] != b"cgroup2"
    ):
        raise CgroupResourceError("Cgroup inspection requires a full unified hierarchy at the canonical mount point")


@dataclass(frozen=True, slots=True)
class _Entry:
    parent: int
    name: str
    fd: int
    identity: tuple[int, int]
    limit: int

    def read(self, budget: Budget) -> bytes:
        if _identity(os.fstat(self.fd)) != self.identity:
            raise CgroupResourceError("A kernel accounting descriptor changed before sampling")
        os.lseek(self.fd, 0, os.SEEK_SET)
        data = bytearray()
        while len(data) <= self.limit:
            budget.check()
            chunk = os.read(self.fd, self.limit + 1 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        if (
            len(data) > self.limit
            or _identity(os.fstat(self.fd)) != self.identity
            or _identity(os.stat(self.name, dir_fd=self.parent, follow_symlinks=False)) != self.identity
        ):
            raise CgroupResourceError("A kernel accounting entry changed or exceeded its read bound")
        return bytes(data)


def _open_entry(stack: ExitStack, parent: int, name: str, limit: int, fdinfo: int, mount: int) -> _Entry:
    _, flags = _linux_flags()
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_dev != os.fstat(parent).st_dev or _mount_id(fdinfo, fd, info.st_ino) != mount:
        raise CgroupResourceError("A kernel accounting entry is outside its pinned filesystem mount")
    return _Entry(parent, name, fd, _identity(info), limit)


def _open_domain(
    stack: ExitStack, root: int, parts: tuple[str, ...], fdinfo: int, mount: int, budget: Budget, *,
    workload_controls: bool,
) -> tuple[tuple[int, ...], dict[str, _Entry]]:
    chain = [root]
    for part in parts:
        budget.check()
        child = _open_directory(stack, part, parent=chain[-1])
        if _mount_id(fdinfo, child, os.fstat(child).st_ino) != mount:
            raise CgroupResourceError("The cgroup path crossed its mount boundary")
        chain.append(child)
    limits = _COUNTER_LIMITS | _WORKLOAD_LIMITS if workload_controls else _COUNTER_LIMITS
    entries = {name: _open_entry(stack, chain[-1], name, limit, fdinfo, mount) for name, limit in limits.items()}
    return tuple(chain), entries


def _scope_digest(
    boot_id: str, mount: int, namespaces: dict[str, tuple[int, tuple[int, int]]], directory: int, parts: tuple[str, ...],
) -> str:
    return sha256(canonical_json({
        "kind": "linux-cgroup-v2-domain-v1", "boot_id": boot_id, "mount_id": mount,
        "namespaces": {name: identity for name, (_, identity) in namespaces.items()},
        "directory": _identity(os.fstat(directory)), "parts": parts,
    })).hexdigest()


@dataclass(frozen=True, slots=True)
class _CurrentCgroup:
    proc: int
    proc_mount: int
    task: int
    fdinfo: int
    descriptors: int
    namespace_dir: int
    namespaces: dict[str, tuple[int, tuple[int, int]]]
    pid: int
    tid: int
    boot_id: str
    mount: int
    membership: _Entry
    parts: tuple[str, ...]
    chain: tuple[int, ...]
    entries: dict[str, _Entry]
    scope_sha256: str

    @property
    def observer_namespaces(self) -> dict[str, dict[str, int]]:
        if not all(name in self.namespaces for name in _WORKLOAD_NAMESPACES):
            raise CgroupResourceError("Workload measurement requires pinned PID and time namespaces")
        result = {}
        for name in _WORKLOAD_NAMESPACES:
            _, (device, inode) = self.namespaces[name]
            result[name] = {"device": device, "inode": inode}
        return result

    def _recheck(self, budget: Budget) -> None:
        budget.check()
        if (
            (os.getpid(), get_native_id()) != (self.pid, self.tid)
            or os.readlink("thread-self", dir_fd=self.proc) != f"{self.pid}/task/{self.tid}"
            or _identity(os.stat("/proc", follow_symlinks=False)) != _identity(os.fstat(self.proc))
            or _boot_id(self.proc) != self.boot_id
        ):
            raise CgroupResourceError("The observer thread, proc mount, or Linux boot changed")
        namespace_dir = os.fstat(self.namespace_dir)
        if (
            _identity(os.stat("ns", dir_fd=self.task, follow_symlinks=False)) != _identity(namespace_dir)
            or _mount_id(self.fdinfo, self.namespace_dir, namespace_dir.st_ino) != self.proc_mount
        ):
            raise CgroupResourceError("The observer's namespace directory changed")
        with ExitStack() as current_namespaces:
            for name, (fd, expected) in self.namespaces.items():
                _, current = _open_namespace_entry(
                    current_namespaces, self.namespace_dir, name, fdinfo=self.fdinfo, descriptors=self.descriptors,
                )
                if current != expected or _namespace_fd_identity_at(self.fdinfo, self.descriptors, fd, name) != expected:
                    raise CgroupResourceError("The observer's pinned namespace changed")
        root = os.fstat(self.chain[0])
        if (
            _identity(os.stat(_MOUNT, follow_symlinks=False)) != _identity(root)
            or _mount_id(self.fdinfo, self.chain[0], root.st_ino) != self.mount
        ):
            raise CgroupResourceError("The pinned cgroup v2 mount changed")
        _, file_flags = _linux_flags()
        _require_mount(_read_mountinfo(self.task, self.fdinfo, self.proc_mount, file_flags, budget), self.mount, root.st_dev)
        for parent, name, child in zip(self.chain[:-1], self.parts, self.chain[1:], strict=True):
            if _identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _identity(os.fstat(child)):
                raise CgroupResourceError("The observed cgroup directory changed")
        if parse_cgroup_membership(self.membership.read(budget)) != self.parts:
            raise CgroupResourceError("The observer's cgroup membership changed")

    def observe(
        self, budget: Budget, *, expected_pids: frozenset[int] | None = None, retain_membership: bool = False,
    ) -> dict[str, object]:
        return _DomainCounters(
            self.pid, self.entries, "current-cgroup-v2-counters", self.scope_sha256,
            self._recheck, lambda: self.observer_namespaces,
        ).observe(budget, expected_pids=expected_pids, retain_membership=retain_membership)


@dataclass(frozen=True, slots=True)
class _DomainCounters:
    """Bracket a domain sample with checks of the reader and the selected workload."""

    pid: int
    entries: dict[str, _Entry]
    scope: str
    scope_sha256: str
    recheck: Callable[[Budget], None]
    observer_namespaces: Callable[[], dict[str, dict[str, int]]]

    def _roster(self, budget: Budget) -> tuple[frozenset[int], dict[str, int], bytes, bytes]:
        if self.entries["cgroup.type"].read(budget) != b"domain\n":
            raise CgroupResourceError("Cgroup inspection requires an ordinary cgroup v2 domain")
        process_text = self.entries["cgroup.procs"].read(budget)
        processes = parse_cgroup_processes(process_text)
        if self.pid not in processes:
            raise CgroupResourceError("The observed cgroup does not contain the expected process")
        tree = self.entries["cgroup.stat"].read(budget)
        return processes, parse_cgroup_stats(tree, _TREE_FIELDS), tree, process_text

    def observe(
        self, budget: Budget, *, expected_pids: frozenset[int] | None = None, retain_membership: bool = False,
    ) -> dict[str, object]:
        """Bracket workload counters with roster and leaf memory limit observations."""
        if type(retain_membership) is not bool:
            raise CgroupResourceError("Cgroup membership retention requires an explicit Boolean selection")
        if retain_membership and (
            type(expected_pids) is not frozenset or not 1 <= len(expected_pids) <= MAX_MACHINES + 1
            or any(type(pid) is not int or not 1 <= pid <= _MAX_PID for pid in expected_pids)
            or self.pid not in expected_pids
        ):
            raise CgroupResourceError("Retaining cgroup membership requires a bounded exact workload roster")
        if retain_membership and not _WORKLOAD_LIMITS.keys() <= self.entries.keys():
            raise CgroupResourceError("Workload measurement requires pinned memory controls")
        start = monotonic_ns()
        self.recheck(budget)
        processes, tree, tree_raw, process_text = self._roster(budget)
        if expected_pids is not None and processes != expected_pids:
            raise CgroupResourceError("The cgroup process roster differs from the expected workload")
        maximum = self.entries["memory.max"].read(budget) if retain_membership else None
        memory = self.entries["memory.current"].read(budget)
        peak = self.entries["memory.peak"].read(budget)
        cpu = self.entries["cpu.stat"].read(budget)
        controls: dict[str, str] = {}
        if maximum is not None:
            events = self.entries["memory.events.local"].read(budget)
            final_maximum = self.entries["memory.max"].read(budget)
            try:
                controls = {
                    "memory.max.before": maximum.decode("ascii"), "memory.max.after": final_maximum.decode("ascii"),
                    "memory.events.local": events.decode("ascii"),
                }
            except UnicodeDecodeError as exc:
                raise CgroupResourceError("Invalid cgroup memory control text") from exc
            parse_memory_control(controls)
        current_bytes, peak_bytes = parse_cgroup_counter(memory), parse_cgroup_counter(peak)
        if current_bytes > peak_bytes:
            raise CgroupResourceError("The kernel memory counters are inconsistent within the observation window")
        counters = parse_cgroup_stats(cpu, _CPU_FIELDS)
        final_processes, final_tree, _, final_process_text = self._roster(budget)
        if final_processes != processes or any(tree[name] != final_tree[name] for name in _TREE_FIELDS):
            raise CgroupResourceError("The observed cgroup roster or descendants changed during the read")
        self.recheck(budget)
        end = monotonic_ns()
        if end <= start:
            raise CgroupResourceError("The cgroup observation clock did not advance")
        report: dict[str, object] = {
            "schema_version": WORKLOAD_SAMPLE_VERSION if retain_membership else 1,
            "scope": self.scope, "scope_sha256": self.scope_sha256,
            "window_start_ns": start, "window_end_ns": end, "process_count": len(processes),
            "descendants": tree["nr_descendants"], "dying_descendants": tree["nr_dying_descendants"],
            "memory_current_bytes": current_bytes, "lifetime_memory_peak_bytes": peak_bytes,
            "cpu_usage_usec": counters["usage_usec"], "cpu_user_usec": counters["user_usec"], "cpu_system_usec": counters["system_usec"],
            "raw": {"memory.current": memory.decode("ascii"), "memory.peak": peak.decode("ascii"),
                    "cpu.stat": cpu.decode("ascii"), "cgroup.stat": tree_raw.decode("ascii"), **controls},
        }
        if retain_membership:
            report["observer_namespaces"] = self.observer_namespaces()
            report["membership"] = {"before": process_text.decode("ascii"), "after": final_process_text.decode("ascii")}
        return report


@contextmanager
def open_current_cgroup(*, budget: Budget, workload_controls: bool = False) -> Iterator[_CurrentCgroup]:
    """Pin the calling domain and only the interfaces required for this observation."""
    if type(workload_controls) is not bool:
        raise CgroupResourceError("Cgroup workload controls require a Boolean selection")
    if sys.platform != "linux":
        raise CgroupResourceError("Cgroup resource inspection requires Linux")
    try:
        budget.check()
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            pid, tid = os.getpid(), get_native_id()
            if os.readlink("thread-self", dir_fd=proc) != f"{pid}/task/{tid}":
                raise CgroupResourceError("The proc mount does not identify the calling thread")
            task = _descend(stack, proc, str(pid), "task", str(tid))
            fdinfo = _open_directory(stack, "fdinfo", parent=task)
            descriptors = _open_directory(stack, "fd", parent=task)
            namespace_dir = _open_directory(stack, "ns", parent=task)
            proc_mount = _mount_id(fdinfo, proc, os.fstat(proc).st_ino)
            if any(_mount_id(fdinfo, fd, os.fstat(fd).st_ino) != proc_mount for fd in (task, fdinfo, descriptors, namespace_dir)):
                raise CgroupResourceError("The observer's proc directories crossed their mount boundary")
            namespaces = {
                name: _open_namespace_entry(stack, namespace_dir, name, fdinfo=fdinfo, descriptors=descriptors)
                for name in (_NAMESPACES + _WORKLOAD_NAMESPACES if workload_controls else _NAMESPACES)
            }
            if len({identity for _, identity in namespaces.values()}) != len(namespaces):
                raise CgroupResourceError("Observer namespace identities must be distinct")
            boot_id = _boot_id(proc)
            membership = _open_entry(stack, task, "cgroup", MAX_CGROUP_MEMBERSHIP_BYTES, fdinfo, proc_mount)
            parts = parse_cgroup_membership(membership.read(budget))

            root = _open_directory(stack, _MOUNT)
            _require_cgroup2(root)
            root_info = os.fstat(root)
            mount = _mount_id(fdinfo, root, root_info.st_ino)
            _, file_flags = _linux_flags()
            _require_mount(_read_mountinfo(task, fdinfo, proc_mount, file_flags, budget), mount, root_info.st_dev)
            chain, entries = _open_domain(
                stack, root, parts, fdinfo, mount, budget, workload_controls=workload_controls,
            )
            scope = _scope_digest(boot_id, mount, namespaces, chain[-1], parts)
            pinned = _CurrentCgroup(proc, proc_mount, task, fdinfo, descriptors, namespace_dir, namespaces, pid, tid,
                                    boot_id, mount, membership, parts, chain, entries, scope)
            pinned._recheck(budget)
            yield pinned
    except (CgroupResourceError, TimeoutError):
        raise
    except (AttributeError, OSError, ValueError) as exc:
        raise CgroupResourceError("Could not verify the calling cgroup or read its bounded accounting files") from exc


def require_workload_options(measure: bool, required_leaf_memory_bytes: int | None) -> None:
    """Require a measured workload for an operator-selected finite leaf limit."""
    if type(measure) is not bool:
        raise ContainmentRejected("Native workload measurement requires an explicit Boolean selection")
    if required_leaf_memory_bytes is not None:
        if not measure:
            raise ContainmentRejected("A required memory.max limit needs --measure-workload-cgroup")
        if type(required_leaf_memory_bytes) is not int or not 1 <= required_leaf_memory_bytes <= _MAX_COUNTER:
            raise ContainmentRejected("The required memory.max limit must be a positive 64-bit unsigned byte count")


def observe_workload_cgroup(
    group: _CurrentCgroup, namespace: PinnedNetworkNamespace, budget: Budget, expected_pids: frozenset[int],
    *, previous: dict[str, object] | None = None, required_leaf_memory_bytes: int | None = None,
) -> dict[str, object]:
    """Retain the exact process roster and counters of the pinned workload leaf."""
    budget.check()
    require_workload_options(True, required_leaf_memory_bytes)
    if group.boot_id != namespace.identity.boot_id:
        raise ContainmentRejected("The UDP workload cgroup belongs to a different host boot")
    snapshot = group.observe(budget, expected_pids=expected_pids, retain_membership=True)
    version = snapshot.get("schema_version")
    if type(version) is not int or version != WORKLOAD_SAMPLE_VERSION or type(snapshot.get("membership")) is not dict:
        raise ContainmentRejected("The UDP workload requires retained cgroup membership and memory controls at each sample")
    if snapshot.get("scope_sha256") != group.scope_sha256:
        raise ContainmentRejected("The UDP workload cgroup scope changed")
    if snapshot.get("descendants") != 0 or snapshot.get("dying_descendants") != 0:
        raise ContainmentRejected("The UDP workload cgroup must have no live or dying descendants")
    try:
        current = verify_workload_sample(snapshot, expected_pids, previous=previous)
    except EvidenceError as exc:
        raise ContainmentRejected(str(exc)) from exc
    identities = group.observer_namespaces
    if snapshot["observer_namespaces"] != identities or any(
        (item["device"], item["inode"]) == (namespace.identity.device, namespace.identity.inode)
        for item in identities.values()
    ):
        raise ContainmentRejected("The workload PID or time namespace differs from its pin or aliases the network namespace")
    if required_leaf_memory_bytes is not None and current.limit_bytes != required_leaf_memory_bytes:
        raise ContainmentRejected("The observed leaf memory.max differs from the required byte limit")
    budget.check()
    return snapshot


def observe_current_cgroup() -> dict[str, object]:
    """Observe kernel counters for the caller's current cgroup without changing it."""
    budget = Budget("current-cgroup-resources", monotonic() + 5)
    with open_current_cgroup(budget=budget) as group:
        return group.observe(budget)
