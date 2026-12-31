# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind the monitor, TPM control and negotiated TPM data streams to two owned children."""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import os
import select
import socket
import stat

from .connected_qemu_runtime import _require_caller_pid_namespace
from .controller import Budget, ContainmentRejected
from .host_link_identity import PinnedNetworkNamespace, _identity, _open_directory, _read_entry
from .link_topology import LinkTopologyError
from .qemu_console_attachment import _FD_NAME
from .qemu_guard_identity import _WAIT_SAME_THREAD, _require_guest_namespace
from .qemu_native_launcher import _APPARMOR_NAME
from .qemu_runtime import _MAX_NUMBER, _MAX_STAT, _start_ticks
from .qemu_stream_attachment import _adopt_sample, _require_process_anchor, _require_same_file, _socket_inode
from .qemu_transport_preflight import _syscall
from .tap_descriptor import _SYS_PIDFD_GETFD, _native_abi
from .unix_stream_peer import UnixStreamPair, inspect_unix_stream_pair
from .windows_deployment import require_operator
from .windows_inspection_storage import InspectionStorage, Role, StorageSnapshot
from .windows_inspection_threads import InspectionThreads, ThreadGenerations
from .windows_installer_files import _check_budget


_ERROR = "The private Windows monitor and TPM streams could not be verified"
_MAX_SLOTS = 512


def _require(condition: bool) -> None:
    if not condition:
        raise ContainmentRejected(_ERROR)


def require_provider_profiles(profiles: tuple[str, str]) -> None:
    """Require separate enforcing targets for the emulator and TPM."""
    _require(type(profiles) is tuple and len(profiles) == 2
             and all(type(label) is str and _APPARMOR_NAME.fullmatch(label) for label in profiles)
             and profiles[0] != profiles[1])


@dataclass(frozen=True, slots=True)
class InspectionChannels:
    monitor: UnixStreamPair
    control: UnixStreamPair
    data: UnixStreamPair
    data_slots: tuple[int, int]
    generations: tuple[tuple[int, int], tuple[int, int]]
    threads: tuple[ThreadGenerations, ThreadGenerations]
    storage: tuple[StorageSnapshot, StorageSnapshot]


@dataclass(frozen=True, slots=True)
class OriginalChannels:
    namespace: PinnedNetworkNamespace
    monitor: UnixStreamPair
    control: UnixStreamPair
    profiles: tuple[str, str] | None = None

    @classmethod
    def observe(
        cls, namespace: PinnedNetworkNamespace, controller: socket.socket, monitor: socket.socket,
        link: socket.socket, control: socket.socket, budget: Budget, *, operator_authorized: bool,
        profiles: tuple[str, str] | None = None,
    ) -> "OriginalChannels":
        """Pin both pairs before either child can inherit an endpoint."""
        if profiles is not None:
            require_provider_profiles(profiles)
        try:
            return cls(namespace, *(
                inspect_unix_stream_pair(a, b, namespace=namespace, budget=budget, operator_authorized=operator_authorized)
                for a, b in ((controller, monitor), (link, control))
            ), profiles=profiles)
        except TimeoutError:
            raise
        except (LinkTopologyError, OSError, ValueError) as exc:
            raise ContainmentRejected(_ERROR) from exc

    def check(self, current: InspectionChannels, previous: InspectionChannels | None) -> None:
        _require((current.monitor, current.control) == (self.monitor, self.control))
        _require(previous is None or previous == current)


def _inventory(
    process: int, directory: int, budget: Budget, role: Role, storage: InspectionStorage | None,
) -> tuple[dict[int, int], StorageSnapshot]:
    result = {}
    seen = {}
    with ExitStack() as stack:
        scan = _open_directory(stack, ".", parent=directory)
        with os.scandir(scan) as entries:
            for entry in entries:
                budget.check()
                _require(len(seen) < _MAX_SLOTS and _FD_NAME.fullmatch(entry.name) is not None)
                slot = int(entry.name)
                _require(slot <= _MAX_NUMBER and slot not in seen)
                info = seen[slot] = os.stat(entry.name, dir_fd=directory)
                if stat.S_ISSOCK(info.st_mode):
                    _require(slot >= 3 and _socket_inode(directory, slot) == info.st_ino)
                    result[slot] = info.st_ino
    return result, storage.observe(process, seen, role, budget) if storage is not None else ()


@dataclass(frozen=True, slots=True)
class _Child:
    pid: int
    pidfd: int
    process: int
    directory: int
    ticks: int
    sockets: dict[int, int]
    threads: InspectionThreads | None
    generations: ThreadGenerations
    profile: str | None
    role: Role
    storage: InspectionStorage | None
    files: StorageSnapshot

    @classmethod
    def hold(
        cls, stack: ExitStack, pid: int, expected: dict[int, int], ns: PinnedNetworkNamespace, budget: Budget,
        *, verify_threads: bool, profile: str | None, role: Role, storage: InspectionStorage | None,
    ) -> "_Child":
        pidfd = os.pidfd_open(pid, 0)
        stack.callback(os.close, pidfd)
        _require(os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT | _WAIT_SAME_THREAD) is None)
        process = _open_directory(stack, str(pid), parent=ns._proc_fd)
        _require_guest_namespace(process, ns)
        ticks = _start_ticks(_read_entry(process, "stat", _MAX_STAT), pid)
        threads = InspectionThreads.hold(stack, process, pid, budget) if verify_threads else None
        generations = () if threads is None else threads.observe(ns, budget, apparmor_profile=profile)
        _require(threads is None or (pid, ticks) in generations)
        directory = _open_directory(stack, "fd", parent=process)
        sockets, files = _inventory(process, directory, budget, role, storage)
        # Exactly one additional socket is negotiated via the TPM control pair.
        _require(len(sockets) == len(expected) + 1 and expected.items() <= sockets.items())
        return cls(pid, pidfd, process, directory, ticks, sockets, threads, generations, profile, role, storage, files)

    def match(self, slot: int, sample: socket.socket) -> None:
        watcher = select.poll()
        watcher.register(self.pidfd, select.POLLIN)
        _require_same_file(_syscall(), watcher, pid=self.pid, slot=slot, duplicate=sample.fileno())
        _require(_socket_inode(self.directory, slot) == self.sockets[slot])

    def sample(self, stack: ExitStack, budget: Budget) -> dict[int, socket.socket]:
        result = {}
        for slot, inode in self.sockets.items():
            budget.check()
            duplicate = _syscall()(_SYS_PIDFD_GETFD, ctypes.c_int(self.pidfd), ctypes.c_int(slot), ctypes.c_uint(0))
            _require(duplicate >= 0)
            channel = _adopt_sample(stack, duplicate, inode)
            self.match(slot, channel)
            _require(channel.getsockname() == channel.getpeername() == "")
            result[slot] = channel
        return result

    def recheck(self, samples: dict[int, socket.socket], ns: PinnedNetworkNamespace, budget: Budget) -> None:
        _require_process_anchor(ns._proc_fd, self.pid, self.process, self.process)
        _require_guest_namespace(self.process, ns)
        _require(_start_ticks(_read_entry(self.process, "stat", _MAX_STAT), self.pid) == self.ticks)
        _require(_identity(os.stat("fd", dir_fd=self.process, follow_symlinks=False)) == _identity(os.fstat(self.directory)))
        _require(_inventory(self.process, self.directory, budget, self.role, self.storage) == (self.sockets, self.files))
        for slot, sample in samples.items():
            self.match(slot, sample)
        if self.threads is not None:
            _require(self.threads.observe(ns, budget, apparmor_profile=self.profile) == self.generations)


def inspect_windows_channels(
    *, controller: socket.socket, qemu_pid: int, tpm_pid: int, monitor_fd: int, link_fd: int, control_fd: int,
    expected_inodes: tuple[int, int, int, int], namespace: PinnedNetworkNamespace,
    budget: Budget, operator_authorized: bool, verify_threads: bool = True,
    profiles: tuple[str, str] | None = None, storage: InspectionStorage | None = None,
) -> InspectionChannels:
    """Inspect only the calling thread's live children without reading protocol bytes.

    The controller holds its original pidfds, leases and endpoint across the
    entire bracket. Only scripted peers may omit thread confinement checks.
    The returned value owns no descriptors.
    """
    require_operator()
    _check_budget(budget)
    _require(operator_authorized is True and _native_abi() and type(namespace) is PinnedNetworkNamespace)
    _require(type(verify_threads) is bool)
    _require(storage is None or (type(storage) is InspectionStorage and verify_threads))
    if profiles is not None:
        _require(verify_threads)
        require_provider_profiles(profiles)
    qemu_label, tpm_label = profiles or (None, None)
    _require(isinstance(controller, socket.socket) and controller.family == socket.AF_UNIX)
    _require(all(type(pid) is int and 1 < pid <= _MAX_NUMBER for pid in (qemu_pid, tpm_pid)) and qemu_pid != tpm_pid)
    slots = monitor_fd, link_fd, control_fd
    _require(all(type(fd) is int and 3 <= fd <= _MAX_NUMBER for fd in slots) and len(set(slots)) == 3)
    _require(type(expected_inodes) is tuple and len(expected_inodes) == 4
             and all(type(x) is int and 0 < x < 2**32 for x in expected_inodes) and len(set(expected_inodes)) == 4)
    local, monitor, link, control = expected_inodes

    def pair(first: socket.socket, second: socket.socket) -> UnixStreamPair:
        return inspect_unix_stream_pair(first, second, namespace=namespace, budget=budget, operator_authorized=True)

    try:
        namespace.recheck()
        _require_caller_pid_namespace(namespace._proc_fd)
        _require(os.fstat(controller.fileno()).st_ino == local and controller.getsockname() == controller.getpeername() == "")
        with ExitStack() as stack:
            qemu = _Child.hold(stack, qemu_pid, {monitor_fd: monitor, link_fd: link}, namespace, budget,
                               verify_threads=verify_threads, profile=qemu_label, role="qemu", storage=storage)
            tpm = _Child.hold(stack, tpm_pid, {control_fd: control}, namespace, budget,
                              verify_threads=verify_threads, profile=tpm_label, role="swtpm", storage=storage)
            _require(len({local, *qemu.sockets.values(), *tpm.sockets.values()}) == 6)
            qdata, = qemu.sockets.keys() - {monitor_fd, link_fd}
            tdata, = tpm.sockets.keys() - {control_fd}
            q = qemu.sample(stack, budget)
            t = tpm.sample(stack, budget)
            proof = InspectionChannels(
                pair(controller, q[monitor_fd]), pair(q[link_fd], t[control_fd]), pair(q[qdata], t[tdata]),
                (qdata, tdata), ((qemu.pid, qemu.ticks), (tpm.pid, tpm.ticks)),
                (qemu.generations, tpm.generations), (qemu.files, tpm.files),
            )
            qemu.recheck(q, namespace, budget)
            tpm.recheck(t, namespace, budget)
            _require(os.fstat(controller.fileno()).st_ino == local)
            namespace.recheck()
            budget.check()
            return proof
    except TimeoutError:
        raise
    except (OSError, OverflowError, ValueError, LinkTopologyError, AttributeError) as exc:
        budget.check()
        raise ContainmentRejected(_ERROR) from exc
