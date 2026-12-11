# SPDX-License-Identifier: GPL-3.0-or-later
"""Read resource counters from the calling process's pinned cgroup v2 domain."""

from collections.abc import Iterator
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
    CgroupResourceError, _MAX_PID, parse_cgroup_counter, parse_cgroup_membership, parse_cgroup_processes, parse_cgroup_stats,
)
from .controller import Budget, ContainmentRejected
from .direct_log_storage import _read_mountinfo
from .evidence_manifest import canonical_json
from .host_link_identity import PinnedNetworkNamespace, _boot_id, _descend, _identity, _open_directory, _require_procfs
from .link_upper_state import _mount_id
from .network_environment import MAX_MACHINES


_MOUNT = "/sys/fs/cgroup"
_CGROUP2_SUPER_MAGIC = 0x63677270
_NS_GET_NSTYPE = 0xB703
_NAMESPACE_TYPES = {"mnt": 0x00020000, "cgroup": 0x02000000}
_CPU_FIELDS = ("usage_usec", "user_usec", "system_usec")
_TREE_FIELDS = ("nr_descendants", "nr_dying_descendants")
_COUNTER_LIMITS = {
    "memory.current": MAX_CGROUP_COUNTER_BYTES, "memory.peak": MAX_CGROUP_COUNTER_BYTES,
    "cpu.stat": MAX_CGROUP_STATS_BYTES, "cgroup.stat": MAX_CGROUP_STATS_BYTES,
    "cgroup.procs": MAX_CGROUP_PROCESSES_BYTES, "cgroup.type": 64,
}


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


def _pin_namespace(stack: ExitStack, namespace_dir: int, name: str) -> int:
    import fcntl

    # Open only a fixed proc magic link and check the resulting namespace type.
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=namespace_dir)
    stack.callback(os.close, fd)
    if fcntl.ioctl(fd, _NS_GET_NSTYPE) != _NAMESPACE_TYPES[name]:
        raise CgroupResourceError("The calling process has an unexpected Linux namespace type")
    return fd


@dataclass(frozen=True, slots=True)
class _Entry:
    parent: int
    name: str
    fd: int
    identity: tuple[int, int]
    limit: int

    def read(self, budget: Budget) -> bytes:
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


@dataclass(frozen=True, slots=True)
class _CurrentCgroup:
    proc: int
    proc_mount: int
    task: int
    fdinfo: int
    namespace_dir: int
    namespaces: dict[str, int]
    pid: int
    tid: int
    boot_id: str
    mount: int
    membership: _Entry
    parts: tuple[str, ...]
    chain: tuple[int, ...]
    entries: dict[str, _Entry]
    scope_sha256: str

    def _recheck(self, budget: Budget) -> None:
        budget.check()
        if (
            (os.getpid(), get_native_id()) != (self.pid, self.tid)
            or os.readlink("thread-self", dir_fd=self.proc) != f"{self.pid}/task/{self.tid}"
            or _identity(os.stat("/proc", follow_symlinks=False)) != _identity(os.fstat(self.proc))
            or _boot_id(self.proc) != self.boot_id
        ):
            raise CgroupResourceError("The observer thread, proc mount, or Linux boot changed")
        for name, fd in self.namespaces.items():
            if _identity(os.stat(name, dir_fd=self.namespace_dir)) != _identity(os.fstat(fd)):
                raise CgroupResourceError("The observer's cgroup or mount namespace changed")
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

    def _roster(self, budget: Budget) -> tuple[frozenset[int], dict[str, int], bytes, bytes]:
        if self.entries["cgroup.type"].read(budget) != b"domain\n":
            raise CgroupResourceError("Cgroup inspection requires an ordinary cgroup v2 domain")
        process_text = self.entries["cgroup.procs"].read(budget)
        processes = parse_cgroup_processes(process_text)
        if self.pid not in processes:
            raise CgroupResourceError("The observed cgroup does not contain the calling process")
        tree = self.entries["cgroup.stat"].read(budget)
        return processes, parse_cgroup_stats(tree, _TREE_FIELDS), tree, process_text

    def observe(
        self, budget: Budget, *, expected_pids: frozenset[int] | None = None, retain_membership: bool = False,
    ) -> dict[str, object]:
        """Read counters with a stable roster, optionally retaining its two original reads."""
        if type(retain_membership) is not bool:
            raise CgroupResourceError("Cgroup membership retention requires an explicit Boolean selection")
        if retain_membership and (
            type(expected_pids) is not frozenset or not 1 <= len(expected_pids) <= MAX_MACHINES + 1
            or any(type(pid) is not int or not 1 <= pid <= _MAX_PID for pid in expected_pids)
            or self.pid not in expected_pids
        ):
            raise CgroupResourceError("Retaining cgroup membership requires a bounded exact workload roster")
        start = monotonic_ns()
        self._recheck(budget)
        processes, tree, tree_raw, process_text = self._roster(budget)
        if expected_pids is not None and processes != expected_pids:
            raise CgroupResourceError("The cgroup process roster differs from the expected workload")
        memory = self.entries["memory.current"].read(budget)
        peak = self.entries["memory.peak"].read(budget)
        cpu = self.entries["cpu.stat"].read(budget)
        current_bytes, peak_bytes = parse_cgroup_counter(memory), parse_cgroup_counter(peak)
        if current_bytes > peak_bytes:
            raise CgroupResourceError("The kernel memory counters are inconsistent within the observation window")
        counters = parse_cgroup_stats(cpu, _CPU_FIELDS)
        final_processes, final_tree, _, final_process_text = self._roster(budget)
        if final_processes != processes or any(tree[name] != final_tree[name] for name in _TREE_FIELDS):
            raise CgroupResourceError("The observed cgroup roster or descendants changed during the read")
        self._recheck(budget)
        end = max(monotonic_ns(), start + 1)
        report: dict[str, object] = {
            "schema_version": 2 if retain_membership else 1, "scope": "current-cgroup-v2-counters", "scope_sha256": self.scope_sha256,
            "window_start_ns": start, "window_end_ns": end, "process_count": len(processes),
            "descendants": tree["nr_descendants"], "dying_descendants": tree["nr_dying_descendants"],
            "memory_current_bytes": current_bytes, "lifetime_memory_peak_bytes": peak_bytes,
            "cpu_usage_usec": counters["usage_usec"], "cpu_user_usec": counters["user_usec"], "cpu_system_usec": counters["system_usec"],
            "raw": {"memory.current": memory.decode("ascii"), "memory.peak": peak.decode("ascii"),
                    "cpu.stat": cpu.decode("ascii"), "cgroup.stat": tree_raw.decode("ascii")},
        }
        if retain_membership:
            report["membership"] = {"before": process_text.decode("ascii"), "after": final_process_text.decode("ascii")}
        return report


@contextmanager
def open_current_cgroup(*, budget: Budget) -> Iterator[_CurrentCgroup]:
    """Pin the calling process's existing domain without creating, moving, or resetting it."""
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
            namespace_dir = _open_directory(stack, "ns", parent=task)
            proc_mount = _mount_id(fdinfo, proc, os.fstat(proc).st_ino)
            if any(_mount_id(fdinfo, fd, os.fstat(fd).st_ino) != proc_mount for fd in (task, fdinfo, namespace_dir)):
                raise CgroupResourceError("The observer's proc directories crossed their mount boundary")
            namespaces = {name: _pin_namespace(stack, namespace_dir, name) for name in _NAMESPACE_TYPES}
            boot_id = _boot_id(proc)
            membership = _open_entry(stack, task, "cgroup", MAX_CGROUP_MEMBERSHIP_BYTES, fdinfo, proc_mount)
            parts = parse_cgroup_membership(membership.read(budget))

            root = _open_directory(stack, _MOUNT)
            _require_cgroup2(root)
            root_info = os.fstat(root)
            mount = _mount_id(fdinfo, root, root_info.st_ino)
            _, file_flags = _linux_flags()
            _require_mount(_read_mountinfo(task, fdinfo, proc_mount, file_flags, budget), mount, root_info.st_dev)
            chain = [root]
            for part in parts:
                budget.check()
                child = _open_directory(stack, part, parent=chain[-1])
                if _mount_id(fdinfo, child, os.fstat(child).st_ino) != mount:
                    raise CgroupResourceError("The cgroup path crossed its mount boundary")
                chain.append(child)
            directory = chain[-1]
            entries = {name: _open_entry(stack, directory, name, limit, fdinfo, mount) for name, limit in _COUNTER_LIMITS.items()}
            scope = sha256(canonical_json({
                "kind": "linux-cgroup-v2-domain-v1", "boot_id": boot_id, "mount_id": mount,
                "namespaces": {name: _identity(os.fstat(fd)) for name, fd in namespaces.items()},
                "directory": _identity(os.fstat(directory)), "parts": parts,
            })).hexdigest()
            pinned = _CurrentCgroup(proc, proc_mount, task, fdinfo, namespace_dir, namespaces, pid, tid,
                                    boot_id, mount, membership, parts, tuple(chain), entries, scope)
            pinned._recheck(budget)
            yield pinned
    except (CgroupResourceError, TimeoutError):
        raise
    except (AttributeError, OSError, ValueError) as exc:
        raise CgroupResourceError("Could not verify the calling cgroup or read its bounded accounting files") from exc


def observe_workload_cgroup(
    group: _CurrentCgroup, namespace: PinnedNetworkNamespace, budget: Budget, expected_pids: frozenset[int],
) -> dict[str, object]:
    """Retain the exact process roster and counters of the pinned workload leaf."""
    budget.check()
    if group.boot_id != namespace.identity.boot_id:
        raise ContainmentRejected("The UDP workload cgroup belongs to a different host boot")
    snapshot = group.observe(budget, expected_pids=expected_pids, retain_membership=True)
    if snapshot.get("schema_version") != 2 or type(snapshot.get("membership")) is not dict:
        raise ContainmentRejected("The UDP workload requires retained cgroup membership at each sample")
    if snapshot.get("scope_sha256") != group.scope_sha256:
        raise ContainmentRejected("The UDP workload cgroup scope changed")
    if snapshot.get("descendants") != 0 or snapshot.get("dying_descendants") != 0:
        raise ContainmentRejected("The UDP workload cgroup must have no live or dying descendants")
    budget.check()
    return snapshot


def observe_current_cgroup() -> dict[str, object]:
    """Observe kernel counters for the caller's current cgroup without changing it."""
    budget = Budget("current-cgroup-resources", monotonic() + 5)
    with open_current_cgroup(budget=budget) as group:
        return group.observe(budget)
