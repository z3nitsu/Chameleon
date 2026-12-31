# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin and recheck the threads whose socket slots a supervised inspection samples."""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import os

from .connected_qemu_runtime import _thread_ids
from .controller import Budget, ContainmentRejected
from .host_link_identity import PinnedNetworkNamespace, _open_directory, _open_proc_namespace, _read_entry
from .link_topology import NetworkNamespaceIdentity
from .qemu_guard_identity import QemuGuardIdentityError, _require_apparmor, _require_no_launch_capabilities
from .qemu_guard_retirement import _require_unmediated_status
from .qemu_runtime import QemuProcessPolicy, _MAX_STAT, _MAX_STATUS, _check_status, _start_ticks
from .qemu_transport_preflight import _syscall
from .tap_descriptor import _KCMP_FILES, _SYS_KCMP


ThreadGenerations = tuple[tuple[int, int], ...]


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected("The Windows inspection thread group could not be verified")


def require_inspection_groups() -> tuple[int, tuple[int, ...]]:
    gid, groups = os.getegid(), tuple(os.getgroups())
    _require(os.getresgid() == (gid,) * 3 and 0 < gid < 2**32 - 1 and 0 not in groups)
    return gid, groups


def _check_thread_status(
    raw: bytes, tid: int, leader: int, count: int, uid: int, gid: int, groups: tuple[int, ...],
) -> None:
    _check_status(raw, tid, QemuProcessPolicy(uid), tgid=leader, thread_count=count, require_no_permitted_caps=True)
    _check_account(raw, gid, groups)


def _check_account(raw: bytes, gid: int, groups: tuple[int, ...]) -> None:
    _require_no_launch_capabilities(raw)
    _require(0 < gid < 2**32 - 1 and 0 not in groups)
    expected = {
        b"Gid": [str(gid).encode("ascii")] * 4,
        b"Groups": [str(group).encode("ascii") for group in sorted(groups)],
        b"TracerPid": [b"0"],
    }
    for line in raw.split(b"\n"):
        key, delimiter, value = line.partition(b":")
        if key in (b"Gid", b"Groups", b"TracerPid"):
            _require(bool(delimiter) and expected.pop(key, None) == value.split())
    _require(not expected)


def _check_controller_status(raw: bytes, pid: int, uid: int, gid: int, groups: tuple[int, ...]) -> None:
    """The controller verifies unmediated recovery. Only its provider children run under seccomp."""
    try:
        _require_unmediated_status(raw)
    except QemuGuardIdentityError as exc:
        raise ContainmentRejected("The Windows controller recovery scope cannot be verified") from exc
    _check_account(raw, gid, groups)
    _require(1 < pid < 2**31 and 0 < uid < 2**32 - 1)
    expected = {
        b"Pid": [str(pid).encode("ascii")], b"Tgid": [str(pid).encode("ascii")],
        b"Threads": [b"1"], b"NoNewPrivs": [b"1"], b"Uid": [str(uid).encode("ascii")] * 4,
    }
    for line in raw.split(b"\n"):
        key, delimiter, value = line.partition(b":")
        if key in (b"Pid", b"Tgid", b"Threads", b"NoNewPrivs", b"Uid"):
            _require(bool(delimiter) and expected.pop(key, None) == value.split())
    _require(not expected)


@dataclass(frozen=True, slots=True)
class InspectionThreads:
    leader: int
    directory: int
    tasks: dict[int, int]

    @classmethod
    def hold(cls, stack: ExitStack, process: int, leader: int, budget: Budget) -> "InspectionThreads":
        directory = _open_directory(stack, "task", parent=process)
        tasks = {}
        for tid in _thread_ids(directory, leader):
            budget.check()
            tasks[tid] = _open_directory(stack, str(tid), parent=directory)
        return cls(leader, directory, tasks)

    def observe(
        self, namespace: PinnedNetworkNamespace, budget: Budget, *, apparmor_profile: str | None = None,
    ) -> ThreadGenerations:
        """Require the pinned tasks to share the leader's table at this observation."""
        gid, groups = require_inspection_groups()
        return self.observe_enrolled(
            namespace._proc_fd, namespace.identity, budget, uid=os.geteuid(), gid=gid, groups=groups,
            apparmor_profile=apparmor_profile,
        )

    def observe_enrolled(
        self, proc: int, network: NetworkNamespaceIdentity, budget: Budget, *, uid: int, gid: int,
        groups: tuple[int, ...], apparmor_profile: str | None, controller: bool = False,
    ) -> ThreadGenerations:
        """Read each task against the target namespace, even from a different observer namespace."""
        _require(_thread_ids(self.directory, self.leader) == tuple(self.tasks))
        if controller:
            _require(tuple(self.tasks) == (self.leader,) and apparmor_profile is not None)
        observed = []
        for tid, task in self.tasks.items():
            budget.check()
            start = _start_ticks(_read_entry(task, "stat", _MAX_STAT), tid)
            status = _read_entry(task, "status", _MAX_STATUS)
            if controller:
                _check_controller_status(status, tid, uid, gid, groups)
            else:
                _check_thread_status(status, tid, self.leader, len(self.tasks), uid, gid, groups)
            with ExitStack() as stack:
                _, identity = _open_proc_namespace(proc, task, "net", stack)
                _require(identity == (network.device, network.inode))
                if apparmor_profile is not None:
                    _require_apparmor(stack, task, apparmor_profile)
            if tid != self.leader:
                _require(_syscall()(
                    _SYS_KCMP, ctypes.c_int(self.leader), ctypes.c_int(tid), ctypes.c_int(_KCMP_FILES),
                    ctypes.c_ulong(0), ctypes.c_ulong(0),
                ) == 0)
            _require(_start_ticks(_read_entry(task, "stat", _MAX_STAT), tid) == start)
            observed.append((tid, start))
        _require(_thread_ids(self.directory, self.leader) == tuple(self.tasks))
        budget.check()
        return tuple(observed)
