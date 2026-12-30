# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify native transport primitives on an anonymous pair and an inert child."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
import ctypes
from errno import EACCES, EINVAL, ENOSYS, EOPNOTSUPP, EPERM, errorcode
from math import ceil
import os
import select
import signal
import socket
import subprocess
import sys
from threading import get_native_id
from time import monotonic
from uuid import uuid4

from .config import ConfigurationError
from .connected_qemu_runtime import _require_caller_pid_namespace, _thread_ids
from .controller import Budget, ContainmentRejected, RunCancelled
from .host_link_identity import PinnedNetworkNamespace, _descend, _identity, _open_directory, _read_entry, pin_network_namespace
from .link_topology import LinkTopologyError
from .qemu_exec_guard import _ISOLATED_PYTHON
from .qemu_guard_identity import (
    QemuGuardIdentityError, _WAIT_SAME_THREAD, _require_apparmor, _require_guest_namespace,
    _require_no_launch_capabilities, read_qemu_guard_identity, require_current_qemu_guard_identity,
)
from .qemu_guard_retirement import _require_recoverable_scope
from .qemu_runtime import _MAX_STAT, _MAX_STATUS, _start_ticks
from .qemu_stream_attachment import _adopt_sample, _require_process_anchor, _socket_inode
from .route_netlink import require_loopback_only
from .smoke_cli import _cancellation_signals
from .tap_descriptor import _KCMP_FILE, _KCMP_FILES, _SYS_KCMP, _SYS_PIDFD_GETFD, _native_abi
from .unix_diag_capability import hold_unix_diag_capability
from .unix_stream_peer import _observe_stream, inspect_unix_stream_pair


_SCOPE = "native-transport-primitives"
_MAX_SECONDS = 60
_REAP_SECONDS = 1.0
_READY = b"R"
_STAGE_ERRORS = (RunCancelled, ContainmentRejected, TimeoutError, OSError, ValueError, LinkTopologyError)
_MANAGED_DIAGNOSTICS = {
    "scope": "The native transport probe could not verify the enrolled Linux caller scope.",
    "controller_guard_identity": "The native transport probe could not verify the controller guard identity.",
    "controller_apparmor": "The native transport probe requires the controller's enrolled enforcing AppArmor profile.",
    "unix_diag_availability": "The native transport probe requires an already available Linux UNIX_DIAG handler.",
    "reciprocal_sock_diag": "The native transport probe could not verify reciprocal private Unix endpoints.",
    "owned_child": "The native transport probe could not verify its owned inert child.",
    "owned_child_apparmor": "The native transport probe requires its owned child to retain the enrolled enforcing AppArmor profile.",
    "pidfd_getfd": "The native transport probe could not sample the owned child's private socket descriptor.",
    "kcmp_file": "The native transport probe could not verify the same private socket description with KCMP_FILE.",
    "kcmp_files": "The native transport probe could not verify a shared descriptor table with KCMP_FILES.",
    "cleanup": "The native transport probe could not verify clean retirement of its owned child.",
}
_CHILD = """\
import os
import resource
import stat
import sys

try:
    parent, uid, gid, stream, threaded = map(int, sys.argv[1:])
    if os.getppid() != parent or os.getresuid() != (uid,) * 3 or os.getresgid() != (gid,) * 3:
        os._exit(126)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if threaded:
        import threading
        threading.Thread(target=threading.Event().wait, daemon=True).start()
    if not stat.S_ISSOCK(os.fstat(stream).st_mode) or os.write(1, b"R") != 1:
        os._exit(126)
    os.close(1)
    os._exit(0 if os.read(0, 1) == b"" else 126)
except Exception:
    os._exit(126)
"""


class _TransportProbeError(ValueError):
    """A reviewed transport observation was refused or inconclusive."""


class _TransportSyscallError(_TransportProbeError):
    def __init__(self, message: str, number: int) -> None:
        super().__init__(message)
        self.errno = number


class _ChildCleanupError(_TransportProbeError):
    pass


class NativeTransportReadinessError(ContainmentRejected):
    """A fixed readiness stage refused a launch before any guest reservation."""

    def __init__(self, stage: str, error: Exception) -> None:
        self.stage = stage
        message = _MANAGED_DIAGNOSTICS[stage]
        os_error = error if isinstance(error, (OSError, _TransportSyscallError)) else error.__cause__
        if isinstance(os_error, (OSError, _TransportSyscallError)) and os_error.errno in errorcode:
            message += f" Linux returned {errorcode[os_error.errno]}."
        super().__init__(message)


def _require_platform() -> tuple[int, int]:
    if (
        not _native_abi() or sys.implementation.name != "cpython"
        or not all(hasattr(os, name) for name in ("pidfd_open", "waitid", "P_PIDFD", "pipe2"))
        or not hasattr(signal, "pidfd_send_signal") or not hasattr(select, "poll")
    ):
        raise _TransportProbeError("The transport check requires native x86-64 Linux CPython with pidfds.")
    uid, gid = os.geteuid(), os.getegid()
    if uid == 0 or os.getresuid() != (uid,) * 3 or os.getresgid() != (gid,) * 3:
        raise _TransportProbeError("The transport check requires stable unprivileged user and group credentials.")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise _TransportProbeError("The transport check requires the default child exit disposition.")
    return uid, gid


def _require_scope(namespace: PinnedNetworkNamespace, budget: Budget) -> None:
    budget.check()
    namespace.recheck()
    require_loopback_only(deadline=budget.deadline)
    proc = namespace._proc_fd
    _require_caller_pid_namespace(proc)
    with ExitStack() as stack:
        thread = _descend(stack, proc, str(os.getpid()), "task", str(get_native_id()))
        status = _read_entry(thread, "status", _MAX_STATUS)
        _require_no_launch_capabilities(status)
        _require_recoverable_scope(stack, proc, thread, status)
    namespace.recheck()
    budget.check()


def _require_controller_apparmor(namespace: PinnedNetworkNamespace, profile: str, budget: Budget) -> None:
    budget.check()
    namespace.recheck()
    proc = namespace._proc_fd
    _require_caller_pid_namespace(proc)
    with ExitStack() as stack:
        thread = _descend(stack, proc, str(os.getpid()), "task", str(get_native_id()))
        _require_apparmor(stack, thread, profile)
    namespace.recheck()
    budget.check()


def _wait_child_ready(descriptor: int, budget: Budget) -> None:
    waiter = select.poll()
    waiter.register(descriptor, select.POLLIN)
    while True:
        budget.check()
        remaining_ms = ceil((budget.deadline - monotonic()) * 1000)
        events = waiter.poll(max(0, min(50, remaining_ms)))
        if events:
            fd, flags = events[0]
            if (
                len(events) != 1 or fd != descriptor or flags & ~(select.POLLIN | select.POLLHUP)
                or not flags & select.POLLIN or os.read(descriptor, 2) != _READY
            ):
                raise _TransportProbeError("The owned transport child did not acknowledge its fixed startup.")
            budget.check()
            return


def _reap_child(child: subprocess.Popen[bytes], owned_pidfd: int | None) -> int:
    try:
        try:
            return child.wait(timeout=_REAP_SECONDS)
        except subprocess.TimeoutExpired:
            if owned_pidfd is None:
                raise
            try:
                signal.pidfd_send_signal(owned_pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return child.wait(timeout=_REAP_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise _ChildCleanupError("The owned transport child could not be reaped within its cleanup bound.") from exc


@contextmanager
def _hold_child(
    peer: socket.socket, uid: int, gid: int, budget: Budget, *, threaded: bool = False,
) -> Iterator[tuple[int, int]]:
    """Own one inert process. Closing the exclusively owned writer releases it."""
    slot = peer.fileno()
    if slot < 3:
        raise _TransportProbeError("The owned socket overlaps the child's dedicated standard descriptors.")
    with ExitStack() as parent, ExitStack() as inherited, ExitStack() as release:
        hold_reader, hold_writer = os.pipe2(os.O_CLOEXEC)
        inherited.callback(os.close, hold_reader)
        release.callback(os.close, hold_writer)
        ready_reader, ready_writer = os.pipe2(os.O_CLOEXEC)
        parent.callback(os.close, ready_reader)
        inherited.callback(os.close, ready_writer)
        budget.check()
        child = subprocess.Popen(
            (*_ISOLATED_PYTHON, _CHILD, str(os.getpid()), str(uid), str(gid), str(slot),
             "1" if threaded else "0"),
            executable="/proc/self/exe", cwd="/", env={}, close_fds=True, pass_fds=(slot,),
            stdin=hold_reader, stdout=ready_writer, stderr=subprocess.DEVNULL,
        )
        owned_pidfd = None
        try:
            inherited.close()
            pidfd = os.pidfd_open(child.pid, 0)
            parent.callback(os.close, pidfd)
            if os.get_inheritable(pidfd) or os.waitid(
                os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT | _WAIT_SAME_THREAD,
            ) is not None:
                raise _TransportProbeError("The fixed transport child could not be held live by its creating thread.")
            owned_pidfd = pidfd
            _wait_child_ready(ready_reader, budget)
            yield child.pid, pidfd
        finally:
            try:
                release.close()
            except OSError as exc:
                raise _ChildCleanupError("The owned transport child could not be released for cleanup.") from exc
            finally:
                exit_code = _reap_child(child, owned_pidfd)
        if exit_code != 0:
            raise _ChildCleanupError("The fixed transport child did not exit cleanly.")


def _syscall():
    call = ctypes.CDLL(None, use_errno=True).syscall
    call.argtypes = (ctypes.c_long,)
    call.restype = ctypes.c_long
    return call


def _syscall_error(operation: str) -> _TransportProbeError:
    number = ctypes.get_errno()
    if number in (EACCES, EPERM):
        reason = "was denied"
    elif number in (ENOSYS, EOPNOTSUPP, EINVAL):
        reason = "is unavailable"
    else:
        reason = "failed"
    return _TransportSyscallError(f"{operation} {reason} ({errorcode.get(number, 'unknown errno')}).", number)


def _check_shared_files(process: int, pid: int, budget: Budget) -> None:
    """Exercise the cross-thread comparison on the pinned child before consuming a restore."""
    budget.check()
    with ExitStack() as held:
        tasks = _open_directory(held, "task", parent=process)
        threads = _thread_ids(tasks, pid)
        if len(threads) != 2:
            raise _TransportProbeError("Expected exactly one worker in the owned transport child.")
        tid, = (item for item in threads if item != pid)
        worker = _open_directory(held, str(tid), parent=tasks)
        start = _start_ticks(_read_entry(worker, "stat", _MAX_STAT), tid)
        budget.check()
        comparison = _syscall()(
            _SYS_KCMP, ctypes.c_int(pid), ctypes.c_int(tid), ctypes.c_int(_KCMP_FILES),
            ctypes.c_ulong(0), ctypes.c_ulong(0),
        )
        if comparison < 0:
            raise _syscall_error("KCMP_FILES for the owned inert child")
        if comparison != 0:
            raise _TransportProbeError("The owned child threads did not share a descriptor table.")
        if _start_ticks(_read_entry(worker, "stat", _MAX_STAT), tid) != start or _thread_ids(tasks, pid) != threads:
            raise _TransportProbeError("The owned transport child thread group changed during inspection.")
        budget.check()


def _observe_owned_pair(
    namespace: PinnedNetworkNamespace, uid: int, gid: int, budget: Budget, checks: dict[str, object],
    *, apparmor_profile: str | None = None, require_shared_files: bool = False,
) -> None:
    stage = "reciprocal_sock_diag"
    try:
        with ExitStack() as endpoints:
            budget.check()
            broker, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            endpoints.enter_context(broker)
            endpoints.enter_context(peer)
            inspect_unix_stream_pair(broker, peer, namespace=namespace, budget=budget, operator_authorized=True)
            checks[stage] = True
            stage = "owned_child"
            with _hold_child(peer, uid, gid, budget, threaded=require_shared_files) as (pid, pidfd), ExitStack() as held:
                namespace.recheck()
                proc = namespace._proc_fd
                process = _open_directory(held, str(pid), parent=proc)
                descriptors = _open_directory(held, "fd", parent=process)
                _require_guest_namespace(process, namespace)
                guard = read_qemu_guard_identity(pid, pidfd, budget)
                slot = peer.fileno()
                inode = _socket_inode(descriptors, slot)
                if (
                    guard.boot_id != namespace.identity.boot_id
                    or (guard.process_device, guard.process_inode) != _identity(os.fstat(process))
                    or (guard.proc_mount_device, guard.proc_mount_inode) != _identity(os.fstat(proc))
                    or inode != os.fstat(slot).st_ino
                ):
                    raise _TransportProbeError("The owned child or its sole inherited socket changed identity.")
                checks[stage] = True
                if apparmor_profile is not None:
                    stage = "owned_child_apparmor"
                    with ExitStack() as attributes:
                        _require_apparmor(attributes, process, apparmor_profile)
                stage = "pidfd_getfd"
                budget.check()
                invoke = _syscall()
                duplicate = invoke(_SYS_PIDFD_GETFD, ctypes.c_int(pidfd), ctypes.c_int(slot), ctypes.c_uint(0))
                if duplicate < 0:
                    raise _syscall_error("pidfd_getfd for the owned inert child")
                sample = _adopt_sample(held, duplicate, inode)
                if _observe_stream(sample) != _observe_stream(peer):
                    raise _TransportProbeError("The sampled socket differs from the owned private peer.")
                checks[stage] = True
                stage = "kcmp_file"
                budget.check()
                watcher = select.poll()
                watcher.register(pidfd, select.POLLIN)
                if watcher.poll(0):
                    raise _TransportProbeError("The owned child exited before comparing its socket description.")
                comparison = invoke(
                    _SYS_KCMP, ctypes.c_int(pid), ctypes.c_int(get_native_id()), ctypes.c_int(_KCMP_FILE),
                    ctypes.c_ulong(slot), ctypes.c_ulong(duplicate),
                )
                if comparison < 0:
                    raise _syscall_error("KCMP_FILE for the owned inert child")
                if comparison != 0 or watcher.poll(0):
                    raise _TransportProbeError("KCMP_FILE did not confirm the same private socket description.")
                if require_shared_files:
                    stage = "kcmp_files"
                    _check_shared_files(process, pid, budget)
                    stage = "kcmp_file"
                _require_process_anchor(proc, pid, process, process)
                _require_guest_namespace(process, namespace)
                if apparmor_profile is not None:
                    stage = "owned_child_apparmor"
                    with ExitStack() as attributes:
                        _require_apparmor(attributes, process, apparmor_profile)
                    stage = "kcmp_file"
                if (
                    _socket_inode(descriptors, slot) != inode
                    or read_qemu_guard_identity(pid, pidfd, budget) != guard
                ):
                    raise _TransportProbeError("The owned child or its socket changed during transport inspection.")
                namespace.recheck()
                budget.check()
                checks[stage] = True
                if require_shared_files:
                    checks["kcmp_files"] = True
    except _STAGE_ERRORS as exc:
        if isinstance(exc, _ChildCleanupError):
            stage = "cleanup"
        raise _FailedStage(stage, exc) from exc


class _FailedStage(Exception):
    def __init__(self, stage: str, error: Exception) -> None:
        self.stage = stage
        self.error = error


def _check_transport_access(
    namespace: PinnedNetworkNamespace, uid: int, gid: int, budget: Budget, checks: dict[str, object],
    *, apparmor_profile: str | None = None, require_shared_files: bool = False,
) -> None:
    stage = "scope"
    try:
        if apparmor_profile is not None:
            stage = "controller_apparmor"
            _require_controller_apparmor(namespace, apparmor_profile, budget)
        stage = "scope"
        _require_scope(namespace, budget)
        checks[stage] = True
        stage = "controller_guard_identity"
        require_current_qemu_guard_identity(namespace, budget)
        checks[stage] = True
        stage = "unix_diag_availability"
        with hold_unix_diag_capability(namespace) as capability:
            capability.recheck()
            checks[stage] = capability.source
            _observe_owned_pair(
                namespace, uid, gid, budget, checks, apparmor_profile=apparmor_profile,
                require_shared_files=require_shared_files,
            )
        stage = "scope"
        _require_scope(namespace, budget)
        if apparmor_profile is not None:
            if _require_platform() != (uid, gid):
                raise _TransportProbeError("The transport probe caller's credentials changed.")
            stage = "controller_apparmor"
            _require_controller_apparmor(namespace, apparmor_profile, budget)
    except _STAGE_ERRORS as exc:
        checks.pop(stage, None)
        raise _FailedStage(stage, exc) from exc


def require_native_transport_access(
    namespace: PinnedNetworkNamespace, budget: Budget, *, source_uid: int, apparmor_profile: str,
    require_shared_files: bool = False,
) -> None:
    """Prove current enrolled transport access before reserving any QEMU guest.

    Use the original controller namespace and deadline. The inert child holds
    only a private socket and its handshake pipes. For threaded providers,
    compare the child's descriptor tables while its worker is blocked.
    Actual QEMU admission must still verify its own process, confinement and endpoints.
    """
    try:
        budget.check()
        uid, gid = _require_platform()
        if (
            type(source_uid) is not int or source_uid != uid
            or type(apparmor_profile) is not str or not 1 <= len(apparmor_profile) <= 93
            or not apparmor_profile.isascii()
        ):
            raise _TransportProbeError("The transport probe requires the enrolled caller and AppArmor profile.")
        _check_transport_access(
            namespace, uid, gid, budget, {}, apparmor_profile=apparmor_profile,
            require_shared_files=require_shared_files,
        )
    except _FailedStage as exc:
        if isinstance(exc.error, (RunCancelled, TimeoutError)):
            raise exc.error from None
        raise NativeTransportReadinessError(exc.stage, exc.error) from exc.error
    except (ContainmentRejected, OSError, ValueError, LinkTopologyError) as exc:
        if isinstance(exc, TimeoutError):
            raise
        raise NativeTransportReadinessError("scope", exc) from exc


def _diagnostic(stage: str, error: Exception) -> str:
    if isinstance(error, RunCancelled):
        return "Transport qualification was cancelled."
    if isinstance(error, TimeoutError):
        return "The transport qualification deadline elapsed."
    if isinstance(error, (_TransportProbeError, QemuGuardIdentityError, ContainmentRejected, LinkTopologyError)):
        if isinstance(error.__cause__, OSError) and error.__cause__.errno in (EACCES, EPERM):
            return f"{error} Linux denied the requested operation ({errorcode[error.__cause__.errno]})."
        return str(error)
    if isinstance(error, OSError):
        return f"Linux refused or could not complete {stage} ({errorcode.get(error.errno, 'unknown errno')})."
    return f"Could not verify {stage} in the current Linux scope."


def check_native_transport_primitives(*, operator_authorized: bool, timeout: int) -> tuple[int, dict[str, object]]:
    """Measure exact transport access in the current, isolated operator scope.

    The caller excludes concurrent namespace, mount, kernel module and child
    reaper changes. The child executes only a fixed Python handshake and reads
    a private pipe. No VM, filesystem output or deployment state is opened.
    An observed permission applies to this child and current security context.
    """
    if operator_authorized is not True:
        raise ConfigurationError("Native transport qualification requires explicit operator authorization")
    if type(timeout) is not int or not 1 <= timeout <= _MAX_SECONDS:
        raise ConfigurationError(f"Native transport qualification timeout must be between 1 and {_MAX_SECONDS} seconds")

    checks: dict[str, object] = {}
    report = {"scope": _SCOPE, "live_containment_verified": False, "checks": checks}
    deadline = monotonic() + timeout
    try:
        uid, gid = _require_platform()
        with _cancellation_signals() as cancellation, pin_network_namespace() as namespace:
            budget = Budget(uuid4().hex, deadline, cancellation)
            _check_transport_access(namespace, uid, gid, budget, checks)
    except _FailedStage as exc:
        return 1, {**report, "ok": False, "failed_stage": exc.stage, "error": _diagnostic(exc.stage, exc.error)}
    except _STAGE_ERRORS as exc:
        checks.pop("scope", None)
        return 1, {**report, "ok": False, "failed_stage": "scope", "error": _diagnostic("scope", exc)}
    return 0, {**report, "ok": True}
