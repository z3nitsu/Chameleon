# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind held Unix streams to reviewed live QEMU socket slots."""

from __future__ import annotations

import ctypes
import os
import re
import select
import socket
import stat
import sys
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from math import inf
from socket import socket as _Socket
from threading import get_native_id

from .connected_qemu_runtime import _require_caller_pid_namespace
from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace, _identity, _open_directory, _read_entry, _require_procfs
from .link_topology import LinkTopologyError
from .qemu_executable import QemuExecutableFacts, _recheck_qemu_executable
from .qemu_runtime import _MAX_ARGV, _MAX_NUMBER, _MAX_STAT, _start_ticks
from .qemu_stream_launch import NativeQemuBinding, QemuStreamLaunchProfile
from .tap_descriptor import _KCMP_FILE, _SYS_KCMP, _SYS_PIDFD_GETFD, _native_abi
from .unix_stream_peer import UnixStreamPair, inspect_unix_stream_pair
from .virtualization import PreflightError

_SOCKET_LINK = re.compile(r"socket:\[([1-9][0-9]{0,9})\]", re.ASCII)


class QemuStreamAttachmentError(PreflightError):
    """The held broker stream could not be attributed to the enrolled QEMU slot."""


@dataclass(frozen=True, slots=True)
class QemuStreamAttachment:
    pid: int
    start_ticks: int
    argv_sha256: str
    backend_fd: int
    pair: UnixStreamPair


@dataclass(frozen=True, slots=True)
class QemuMonitorAttachment:
    pid: int
    start_ticks: int
    argv_sha256: str
    monitor_fd: int
    pair: UnixStreamPair


def _require_process_anchor(proc: int, pid: int, process: int, anchor: int) -> None:
    expected = os.fstat(anchor)
    if (
        not stat.S_ISDIR(expected.st_mode)
        or _identity(os.fstat(process)) != _identity(expected)
        or _identity(os.stat(str(pid), dir_fd=proc, follow_symlinks=False)) != _identity(expected)
    ):
        raise QemuStreamAttachmentError("The live QEMU process differs from the anchored proc directory")


def _read_generation_argv(process: int, pid: int, start_ticks: int) -> bytes:
    if _start_ticks(_read_entry(process, "stat", _MAX_STAT), pid) != start_ticks:
        raise QemuStreamAttachmentError("The live QEMU process generation differs from enrollment")
    return _read_entry(process, "cmdline", _MAX_ARGV)


def _socket_inode(descriptors: int, slot: int) -> int:
    return _socket_link_inode(os.readlink(str(slot), dir_fd=descriptors))


def _socket_link_inode(link: str) -> int:
    match = _SOCKET_LINK.fullmatch(link)
    if match is None or (inode := int(match[1])) > 2**32 - 1:
        raise QemuStreamAttachmentError("The enrolled QEMU backend slot does not identify a Linux socket inode")
    return inode


def _monitor_backend_inode(descriptors: int, slot: int, *, may_be_absent: bool) -> int | None:
    try:
        link = os.readlink(str(slot), dir_fd=descriptors)
    except FileNotFoundError:
        if may_be_absent:
            return None
        raise
    return _socket_link_inode(link)


def _require_same_file(syscall, watcher, *, pid: int, slot: int, duplicate: int) -> None:
    if watcher.poll(0) or syscall(
        _SYS_KCMP, ctypes.c_int(pid), ctypes.c_int(get_native_id()), ctypes.c_int(_KCMP_FILE),
        ctypes.c_ulong(slot), ctypes.c_ulong(duplicate),
    ) != 0 or watcher.poll(0):
        raise QemuStreamAttachmentError("Linux did not confirm the live QEMU slot shares the sampled socket description")


def _adopt_sample(stack: ExitStack, duplicate: int, inode: int) -> socket.socket:
    with ExitStack() as owner:
        owner.callback(os.close, duplicate)
        info = os.fstat(duplicate)
        if os.get_inheritable(duplicate) or not stat.S_ISSOCK(info.st_mode) or info.st_ino != inode:
            raise QemuStreamAttachmentError("The private QEMU backend sample differs from the enrolled socket slot")
        # With an existing descriptor CPython sets only the wrapper timeout
        # for this explicit flag. The default timeout path could alter the
        # underlying open-file status flags shared with QEMU.
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_NONBLOCK, 0, fileno=duplicate)
        owner.pop_all()
    return stack.enter_context(peer)


def inspect_pinned_qemu_stream(
    *, broker: socket.socket, process_dir: int, profile: QemuStreamLaunchProfile, pid: int, start_ticks: int,
    executable: QemuExecutableFacts, namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> QemuStreamAttachment:
    """Observe one enrolled QEMU socket and close all private references.

    Derive the matched launch and backend slot from the held process's argv
    using the enrolled profile. The caller holds the broker and proc descriptors
    and has already verified the executable, machine scope and paused provider
    state. The operator lease excludes competing mount, process, module and
    endpoint changes. Existing pidfd/KCMP permission must suffice.
    """
    digest, slot, pair = _inspect_pinned_qemu_socket(
        broker=broker, process_dir=process_dir, profile=profile, pid=pid, start_ticks=start_ticks,
        executable=executable, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        expected_monitor_fd=None,
    )
    return QemuStreamAttachment(pid, start_ticks, digest, slot, pair)


def inspect_pinned_qemu_monitor(
    *, monitor: socket.socket, process_dir: int, profile: QemuStreamLaunchProfile, pid: int, start_ticks: int,
    executable: QemuExecutableFacts, namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
    backend_may_be_absent: bool = False,
) -> QemuMonitorAttachment:
    """Observe the enrolled monitor's private peer under the provider lease.

    Native control may allow the data slot to be absent only for journaled
    STOP after broker retirement. The original monitor proof still applies.
    """
    if type(profile) is not QemuStreamLaunchProfile:
        raise QemuStreamAttachmentError("QEMU monitor attribution requires an explicitly enrolled monitor slot")
    if type(backend_may_be_absent) is not bool or (backend_may_be_absent and type(profile.binding) is not NativeQemuBinding):
        raise QemuStreamAttachmentError("An absent Ethernet slot is permitted only for native QEMU retirement")
    expected_slot = profile.expected_monitor_fd
    if type(expected_slot) is not int or not 3 <= expected_slot <= _MAX_NUMBER or expected_slot == profile.expected_backend_fd:
        raise QemuStreamAttachmentError("QEMU monitor attribution requires an explicitly enrolled monitor slot")
    digest, slot, pair = _inspect_pinned_qemu_socket(
        broker=monitor, process_dir=process_dir, profile=profile, pid=pid, start_ticks=start_ticks,
        executable=executable, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        expected_monitor_fd=expected_slot, backend_may_be_absent=backend_may_be_absent,
    )
    return QemuMonitorAttachment(pid, start_ticks, digest, slot, pair)


def _inspect_pinned_qemu_socket(
    *, broker: socket.socket, process_dir: int, profile: QemuStreamLaunchProfile, pid: int, start_ticks: int,
    executable: QemuExecutableFacts, namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
    expected_monitor_fd: int | None, backend_may_be_absent: bool = False,
) -> tuple[str, int, UnixStreamPair]:
    purpose = "stream" if expected_monitor_fd is None else "monitor"
    if (
        operator_authorized is not True or not _native_abi() or not hasattr(os, "pidfd_open")
        or sys.implementation.name != "cpython" or not hasattr(socket, "SOCK_NONBLOCK")
    ):
        raise QemuStreamAttachmentError(f"QEMU {purpose} attribution requires authorized native Linux x86-64 CPython")
    if (
        not isinstance(broker, _Socket) or broker.family != socket.AF_UNIX or broker.fileno() < 0
        or type(namespace) is not PinnedNetworkNamespace
        or type(process_dir) is not int or not 0 <= process_dir <= _MAX_NUMBER
        or type(pid) is not int or not 0 < pid <= _MAX_NUMBER
        or type(start_ticks) is not int or not 0 < start_ticks <= 2**64 - 1
        or type(profile) is not QemuStreamLaunchProfile
        or type(executable) is not QemuExecutableFacts
    ):
        endpoint = "broker" if expected_monitor_fd is None else "monitor socket"
        raise QemuStreamAttachmentError(f"QEMU {purpose} attribution requires a bound launch, process, namespace and {endpoint}")
    if executable.path != profile.executable_path:
        raise QemuStreamAttachmentError(f"The pinned QEMU executable differs from the enrolled {purpose} launch path")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
        raise QemuStreamAttachmentError(f"QEMU {purpose} attribution requires a finite stage deadline")

    budget.check()
    try:
        namespace.recheck()
        proc = namespace._proc_fd
        _require_procfs(process_dir)
        _require_caller_pid_namespace(proc)
        with ExitStack() as stack:
            process = _open_directory(stack, str(pid), parent=proc)
            _require_process_anchor(proc, pid, process, process_dir)
            launch = profile.inspect(_read_generation_argv(process, pid, start_ticks))
            slot = launch.backend_fd
            if expected_monitor_fd is not None:
                if launch.monitor_fd != expected_monitor_fd or launch.backend_fd == expected_monitor_fd:
                    raise QemuStreamAttachmentError("The live QEMU argv differs from the enrolled monitor slot")
                slot = expected_monitor_fd
            _recheck_qemu_executable(process, executable, budget)
            descriptors = _open_directory(stack, "fd", parent=process)

            syscall = ctypes.CDLL(None, use_errno=True).syscall
            syscall.argtypes = (ctypes.c_long,)
            syscall.restype = ctypes.c_long
            pidfd = os.pidfd_open(pid, 0)
            stack.callback(os.close, pidfd)
            watcher = select.poll()
            watcher.register(pidfd, select.POLLIN)
            if os.get_inheritable(pidfd) or watcher.poll(0):
                raise QemuStreamAttachmentError("The enrolled QEMU process could not be held live by pidfd")
            _require_process_anchor(proc, pid, process, process_dir)
            inode = _socket_inode(descriptors, slot)
            backend_inode = None
            if expected_monitor_fd is not None:
                backend_inode = _monitor_backend_inode(descriptors, launch.backend_fd, may_be_absent=backend_may_be_absent)
                if backend_inode == inode:
                    raise QemuStreamAttachmentError("The QEMU monitor shares the enrolled Ethernet backend socket")
            budget.check()
            duplicate = syscall(_SYS_PIDFD_GETFD, ctypes.c_int(pidfd), ctypes.c_int(slot), ctypes.c_uint(0))
            if duplicate < 0:
                raise QemuStreamAttachmentError("Linux did not permit the enrolled QEMU socket slot observation")
            peer = _adopt_sample(stack, duplicate, inode)
            _require_same_file(syscall, watcher, pid=pid, slot=slot, duplicate=duplicate)
            pair = inspect_unix_stream_pair(broker, peer, namespace=namespace, budget=budget, operator_authorized=True)
            if pair.namespace != namespace.identity or pair.peer.inode != inode:
                raise QemuStreamAttachmentError("The verified Unix pair differs from the enrolled QEMU socket")

            if sha256(_read_generation_argv(process, pid, start_ticks)).hexdigest() != launch.argv_sha256:
                raise QemuStreamAttachmentError(f"The live QEMU argv changed during {purpose} observation")
            _recheck_qemu_executable(process, executable, budget)
            _require_process_anchor(proc, pid, process, process_dir)
            if (
                _identity(os.stat("fd", dir_fd=process, follow_symlinks=False)) != _identity(os.fstat(descriptors))
                or _socket_inode(descriptors, slot) != inode
            ):
                raise QemuStreamAttachmentError("The enrolled QEMU socket slot changed during observation")
            if expected_monitor_fd is not None:
                current_backend = _monitor_backend_inode(descriptors, launch.backend_fd, may_be_absent=backend_may_be_absent)
                if current_backend != backend_inode and not (backend_may_be_absent and current_backend is None):
                    raise QemuStreamAttachmentError("The enrolled QEMU socket slot changed during observation")
            _require_same_file(syscall, watcher, pid=pid, slot=slot, duplicate=duplicate)
            namespace.recheck()
            budget.check()
            return launch.argv_sha256, slot, pair
    except (QemuStreamAttachmentError, TimeoutError):
        raise
    except (AttributeError, OSError, LinkTopologyError, PreflightError) as exc:
        raise QemuStreamAttachmentError(f"The pinned QEMU {purpose} attachment could not be verified") from exc
