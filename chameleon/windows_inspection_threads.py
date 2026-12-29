# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin and recheck the threads whose socket slots a supervised inspection samples."""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import os

from .connected_qemu_runtime import _thread_ids
from .controller import Budget, ContainmentRejected
from .host_link_identity import PinnedNetworkNamespace, _open_directory, _read_entry
from .qemu_guard_identity import _require_apparmor, _require_guest_namespace, _require_no_launch_capabilities
from .qemu_runtime import QemuProcessPolicy, _MAX_STAT, _MAX_STATUS, _check_status, _start_ticks
from .qemu_transport_preflight import _syscall
from .tap_descriptor import _SYS_KCMP


_KCMP_FILES = 2  # Linux UAPI, compare entire descriptor tables.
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
        _require(_thread_ids(self.directory, self.leader) == tuple(self.tasks))
        gid, groups = require_inspection_groups()
        uid = os.geteuid()
        observed = []
        for tid, task in self.tasks.items():
            budget.check()
            start = _start_ticks(_read_entry(task, "stat", _MAX_STAT), tid)
            _check_thread_status(
                _read_entry(task, "status", _MAX_STATUS), tid, self.leader, len(self.tasks), uid, gid, groups,
            )
            _require_guest_namespace(task, namespace)
            if apparmor_profile is not None:
                with ExitStack() as stack:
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
