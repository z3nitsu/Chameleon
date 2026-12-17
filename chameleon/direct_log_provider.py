# SPDX-License-Identifier: GPL-3.0-or-later
"""Attribute a dedicated, already-running libvirt daemon's local endpoint.

The operator enrolls a socket created by this daemon and excludes concurrent
privileged provider, socket, mount and FD changes during admission and use.
One bounded probe sends no application bytes. Its kernel credentials describe
the listener at listen time. The receipt also checks the daemon still holds a
matching listener. It covers the daemon leader's root and mount namespace, its
main executable and argv, and the enrolled tmpfs caps. Paired admission also
holds and verifies the daemon leader's enrolled network namespace. Loaded code and
configuration, exclusive access to the daemon, and the actual QEMU log writers
require independent checks. A bare qemu:///system URI may select another route.
"""

from __future__ import annotations

import ctypes
import os
import re
import socket
import stat
import struct
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath
from threading import get_native_id
from time import monotonic

from .boot_artifacts import _check_chain, _directory_chain, _entry_stat, _linux_flags, _state
from .connected_qemu_runtime import _require_caller_pid_namespace
from .console_capture import LogIdentity
from .controller import Budget
from .direct_log_config import DirectLogConfigFacts, MONOLITHIC_DAEMON_CONFIG_PATH, inspect_monolithic_daemon_config
from .direct_log_storage import DirectLogStorageFacts, DirectLogStoragePolicy, _pin_mount_namespace, inspect_direct_log_storage
from .host_link_identity import (
    HostLinkIdentityError, _boot_id, _descend, _identity, _open_directory, _open_namespace_entry, _read_entry, _require_procfs,
)
from .link_topology import NetworkNamespaceIdentity
from .link_upper_state import _mount_id
from .qemu_executable import _check_file, _hash_executable, _native_abi
from .qemu_runtime import _MAX_ARGV, _MAX_STAT, _MAX_STATUS, _start_ticks
from .virtualization import PreflightError, _DIGEST

_VIRTQEMUD = "/usr/sbin/virtqemud"
_MODULAR_SOCKET = "/run/libvirt/virtqemud-sock"
_SOCKET_PATHS = frozenset((_MODULAR_SOCKET, _MODULAR_SOCKET + "-ro"))
_LIBVIRTD = "/usr/sbin/libvirtd"
_MONOLITHIC_SOCKET = "/run/libvirt/libvirt-sock"
_MONOLITHIC_COMPANIONS = (_MONOLITHIC_SOCKET + "-ro", "/run/libvirt/libvirt-admin-sock")
_MONOLITHIC_ARGV = b"\0".join((os.fsencode(_LIBVIRTD), b"--config", os.fsencode(MONOLITHIC_DAEMON_CONFIG_PATH), b""))
MONOLITHIC_ARGV_SHA256 = sha256(_MONOLITHIC_ARGV).hexdigest()
_MONOLITHIC_ENV = frozenset((b"PATH=/usr/sbin:/usr/bin:/sbin:/bin", b"LC_ALL=C"))
_DIAGNOSTIC_DIRECTORY = "/var/log/libvirt/qemu"
_MAX_UNIX_TABLE = 512 * 1024
_MAX_OPEN_FDS = 2048
_MAX_PROBE_SECONDS = 2.0
_SYS_PIDFD_GETFD = 438  # Native x86-64 Linux.
_UCRED = struct.Struct("=iII")
_UNIX_HEADER = b"Num       RefCount Protocol Flags    Type St Inode Path"
_DECIMAL = re.compile(rb"[1-9][0-9]{0,19}")


class DirectLogProviderError(PreflightError):
    """The dedicated daemon generation, storage view or endpoint was not established."""


@dataclass(frozen=True, slots=True, kw_only=True)
class DirectLogProviderPolicy:
    """Operator enrollment of one daemon generation and its dedicated socket."""

    pid: int
    start_ticks: int
    executable_sha256: str
    argv_sha256: str
    socket_path: str
    socket_identity: LogIdentity

    @property
    def executable_path(self) -> str:
        return _VIRTQEMUD

    @property
    def uri(self) -> str:
        return f"qemu+unix:///system?mode=direct&socket={self.socket_path}"

    def _allows_socket(self) -> bool:
        return self.socket_path in _SOCKET_PATHS

    def __post_init__(self) -> None:
        if type(self.pid) is not int or not 1 < self.pid < 2**31 or type(self.start_ticks) is not int or not 0 < self.start_ticks < 2**64:
            raise DirectLogProviderError("Provider enrollment requires a bounded daemon process generation")
        for digest in (self.executable_sha256, self.argv_sha256):
            if type(digest) is not str or _DIGEST.fullmatch(digest) is None:
                raise DirectLogProviderError("Provider enrollment requires canonical executable and argv digests")
        if type(self.socket_path) is not str or not self._allows_socket() or type(self.socket_identity) is not LogIdentity:
            raise DirectLogProviderError("Provider enrollment requires its explicit local socket and inode")


@dataclass(frozen=True, slots=True, kw_only=True)
class MonolithicDirectLogProviderPolicy(DirectLogProviderPolicy):
    """Explicit enrollment of a dedicated libvirtd launch and daemon configuration."""

    daemon_config_sha256: str

    @property
    def executable_path(self) -> str:
        return _LIBVIRTD

    @property
    def uri(self) -> str:
        return f"qemu+unix:///system?mode=legacy&socket={self.socket_path}"

    def _allows_socket(self) -> bool:
        return self.socket_path == _MONOLITHIC_SOCKET

    def __post_init__(self) -> None:
        DirectLogProviderPolicy.__post_init__(self)
        if type(self.daemon_config_sha256) is not str or _DIGEST.fullmatch(self.daemon_config_sha256) is None:
            raise DirectLogProviderError("The monolithic provider requires a canonical daemon configuration digest")
        if self.argv_sha256 != MONOLITHIC_ARGV_SHA256:
            raise DirectLogProviderError("The monolithic provider requires the exact reviewed daemon launch arguments")


@dataclass(frozen=True, slots=True)
class DirectLogProviderFacts:
    """Current provider sample, scoped to the returned explicit URI and caps."""

    uri: str
    pid: int
    start_ticks: int
    root_identity: LogIdentity
    root_mount_id: int
    mount_namespace_identity: LogIdentity
    executable_identity: LogIdentity
    socket_identity: LogIdentity
    listener_inode: int
    serial_storage: DirectLogStorageFacts
    diagnostics_storage: DirectLogStorageFacts
    peer_serial_storage: DirectLogStorageFacts | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class MonolithicDirectLogProviderFacts(DirectLogProviderFacts):
    """Local endpoint facts with ACL configuration and companion listeners."""

    daemon_config: DirectLogConfigFacts
    companion_sockets: tuple[tuple[LogIdentity, int], tuple[LogIdentity, int]]


def _require_generation(process: int, policy: DirectLogProviderPolicy) -> None:
    if _start_ticks(_read_entry(process, "stat", _MAX_STAT), policy.pid) != policy.start_ticks:
        raise DirectLogProviderError("The active provider process generation differs from enrollment")
    status = _read_entry(process, "status", _MAX_STATUS).split(b"\n")
    pid = str(policy.pid).encode("ascii")
    expected_fields = ((b"Tgid:", [pid]), (b"NSpid:", [pid]), (b"Uid:", [b"0"] * 4))
    monolithic = policy.executable_path == _LIBVIRTD
    if monolithic:
        expected_fields += ((b"Gid:", [b"0"] * 4),)
    for field, expected in expected_fields:
        values = [line[len(field):].split() for line in status if line.startswith(field)]
        if values != [expected]:
            raise DirectLogProviderError("The active provider is not the enrolled root daemon leader")
    argv = _read_entry(process, "cmdline", _MAX_ARGV)
    if (
        not argv.startswith(os.fsencode(policy.executable_path) + b"\0")
        or not argv.endswith(b"\0") or sha256(argv).hexdigest() != policy.argv_sha256
        or (monolithic and argv != _MONOLITHIC_ARGV)
    ):
        raise DirectLogProviderError("The active provider argv differs from enrollment")
    if monolithic:
        environment = _read_entry(process, "environ", 256).split(b"\0")
        if len(environment) != 3 or environment[-1] or set(environment[:-1]) != _MONOLITHIC_ENV:
            raise DirectLogProviderError("The monolithic provider lacks the reviewed clean launch environment")


def _executable_at(process: int, expected: os.stat_result, executable_path: str = _VIRTQEMUD) -> None:
    if (
        os.readlink("exe", dir_fd=process) != executable_path
        or _state(os.stat("exe", dir_fd=process), exact=True) != _state(expected, exact=True)
    ):
        raise DirectLogProviderError("The mapped libvirt executable differs from the enrolled file")


def _measure_executable(stack: ExitStack, process: int, policy: DirectLogProviderPolicy, budget: Budget) -> os.stat_result:
    if os.readlink("exe", dir_fd=process) != policy.executable_path:
        raise DirectLogProviderError("The mapped executable is outside the reviewed libvirt path")
    exe = os.open("exe", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=process)
    stack.callback(os.close, exe)
    measured = os.fstat(exe)
    _check_file(measured)
    _executable_at(process, measured, policy.executable_path)
    if _hash_executable(exe, measured.st_size, budget) != policy.executable_sha256:
        raise DirectLogProviderError("The mapped libvirt executable digest differs from enrollment")
    if _state(os.fstat(exe), exact=True) != _state(measured, exact=True):
        raise DirectLogProviderError("The mapped libvirt executable changed while being hashed")
    _executable_at(process, measured, policy.executable_path)
    return measured


def _require_root(process: int, fdinfo: int, expected: LogIdentity, mount_id: int) -> None:
    # The final fixed proc magic link exposes the daemon's actual root view.
    root = os.open("root", os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY, dir_fd=process)
    try:
        info = os.fstat(root)
        if (
            _identity(info) != (expected.device, expected.inode) or _mount_id(fdinfo, root, info.st_ino) != mount_id
            or _identity(os.stat("root", dir_fd=process)) != _identity(info)
        ):
            raise DirectLogProviderError("The daemon's root view differs from the capped-storage observer")
    finally:
        os.close(root)


def _socket_access(info: os.stat_result) -> tuple[int, int]:
    """Return the socket group and permission bits for a single inspection."""
    return info.st_gid, stat.S_IMODE(info.st_mode)


def _root_owned_socket(parent: int, path: str) -> os.stat_result:
    info = _entry_stat(path, parent)
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
        raise DirectLogProviderError("The dedicated provider socket path differs from its enrolled root-owned inode")
    if path == PurePosixPath(_MODULAR_SOCKET).name and info.st_mode & stat.S_IWOTH:
        raise DirectLogProviderError("The modular read-write provider socket allows writes by other users")
    return info


def _socket_at(parent: int, path: str, identity: LogIdentity) -> os.stat_result:
    info = _root_owned_socket(parent, path)
    if _identity(info) != (identity.device, identity.inode):
        raise DirectLogProviderError("The dedicated provider socket path differs from its enrolled root-owned inode")
    return info


def _private_monolithic_socket(parent: int, name: str) -> LogIdentity:
    info = _entry_stat(name, parent)
    if (
        not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
        or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise DirectLogProviderError("Each monolithic provider socket must be a private root:root mode 0600 socket")
    return LogIdentity(*_identity(info))


def observe_direct_log_daemon_policy(
    *, provider_kind: str, pid: int, executable_sha256: str, budget: Budget,
    argv_sha256: str | None = None, daemon_config_sha256: str | None = None,
) -> DirectLogProviderPolicy:
    """Collect generation and socket pins for an explicitly selected provider candidate.

    Run the full provider inspector before accepting this policy. It independently
    verifies executable and config bytes, listener ownership, and the storage view.
    This collection does not connect to libvirt.
    """
    if type(provider_kind) is not str or provider_kind not in ("modular", "monolithic"):
        raise DirectLogProviderError("Provider enrollment requires a reviewed daemon profile")
    if type(pid) is not int or not 1 < pid < 2**31:
        raise DirectLogProviderError("Provider enrollment requires an explicit bounded daemon PID")
    if type(executable_sha256) is not str or _DIGEST.fullmatch(executable_sha256) is None:
        raise DirectLogProviderError("Provider enrollment requires a reviewed executable digest")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -float("inf") < budget.deadline < float("inf"):
        raise DirectLogProviderError("Provider enrollment requires a finite stage deadline")

    monolithic = provider_kind == "monolithic"
    if monolithic:
        expected_argv = MONOLITHIC_ARGV_SHA256
        if argv_sha256 is not None and (type(argv_sha256) is not str or argv_sha256 != expected_argv):
            raise DirectLogProviderError("The monolithic provider requires the exact reviewed daemon launch arguments")
        if type(daemon_config_sha256) is not str or _DIGEST.fullmatch(daemon_config_sha256) is None:
            raise DirectLogProviderError("The monolithic provider requires a reviewed daemon configuration digest")
        argv_sha256 = expected_argv
    elif daemon_config_sha256 is not None or type(argv_sha256) is not str or _DIGEST.fullmatch(argv_sha256) is None:
        raise DirectLogProviderError("The modular provider requires only the reviewed daemon argv digest")

    if not _native_abi():
        raise DirectLogProviderError("Provider enrollment requires native x86-64 Linux")
    budget.check()
    path = PurePosixPath(_MONOLITHIC_SOCKET if monolithic else _MODULAR_SOCKET)
    process_name = str(pid)
    try:
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            _require_caller_pid_namespace(proc)
            proc_identity = _identity(os.fstat(proc))
            boot_id = _boot_id(proc)
            process = _open_directory(stack, process_name, parent=proc)
            process_identity = _identity(os.fstat(process))
            thread = _descend(stack, proc, str(os.getpid()), "task", str(get_native_id()))
            fdinfo = _open_directory(stack, "fdinfo", parent=thread)
            proc_mount = _mount_id(fdinfo, proc, proc_identity[1])
            if any(_mount_id(fdinfo, fd, os.fstat(fd).st_ino) != proc_mount for fd in (process, thread, fdinfo)):
                raise DirectLogProviderError("The candidate daemon proc paths cross the pinned proc mount")

            start_ticks = _start_ticks(_read_entry(process, "stat", _MAX_STAT), pid)
            flags, _ = _linux_flags()
            chain = _directory_chain(str(path.parent), 0, flags, stack)
            parent = chain[-1].fd
            if monolithic:
                socket_identity = _private_monolithic_socket(parent, path.name)
            else:
                socket_info = _root_owned_socket(parent, path.name)
                socket_identity = LogIdentity(*_identity(socket_info))
            fields = dict(
                pid=pid, start_ticks=start_ticks, executable_sha256=executable_sha256, argv_sha256=argv_sha256,
                socket_path=str(path), socket_identity=socket_identity,
            )
            if daemon_config_sha256 is None:
                policy = DirectLogProviderPolicy(**fields)
            else:
                policy = MonolithicDirectLogProviderPolicy(**fields, daemon_config_sha256=daemon_config_sha256)

            _require_generation(process, policy)
            if os.readlink("exe", dir_fd=process) != policy.executable_path:
                raise DirectLogProviderError("The candidate mapped executable is outside the reviewed libvirt path")
            budget.check()
            if monolithic:
                if _private_monolithic_socket(parent, path.name) != socket_identity:
                    raise DirectLogProviderError("The candidate monolithic socket changed during enrollment")
            else:
                current = _socket_at(parent, path.name, socket_identity)
                if _socket_access(current) != _socket_access(socket_info):
                    raise DirectLogProviderError("The modular socket group or mode changed during enrollment")
            _check_chain(chain)
            _require_generation(process, policy)
            _require_caller_pid_namespace(proc)
            if (
                _boot_id(proc) != boot_id or _identity(_entry_stat("/proc", None)) != proc_identity
                or _identity(_entry_stat(process_name, proc)) != process_identity
                or os.readlink("exe", dir_fd=process) != policy.executable_path
            ):
                raise DirectLogProviderError("The host boot, proc mount or candidate daemon changed during enrollment")
            budget.check()
    except (DirectLogProviderError, TimeoutError):
        raise
    except (AttributeError, OSError, ValueError) as exc:
        raise DirectLogProviderError("Could not collect the candidate daemon generation and socket identity") from exc
    return policy


def _listener_inode(raw: bytes, path: str) -> int:
    lines = raw.split(b"\n")
    if not raw.endswith(b"\n") or lines[0] != _UNIX_HEADER:
        raise DirectLogProviderError("The daemon UNIX socket table has invalid framing")
    name = path.encode("ascii")
    found = []
    for line in lines[1:-1]:
        fields = line.split(None, 7)
        if len(fields) == 8 and fields[7] == name and fields[2:6] == [b"00000000", b"00010000", b"0001", b"01"]:
            candidate = fields[6]
            if _DECIMAL.fullmatch(candidate) is None or int(candidate) >= 2**64:
                raise DirectLogProviderError("A named provider listener has an invalid kernel inode")
            found.append(int(candidate))
    if len(found) != 1:
        raise DirectLogProviderError("The daemon namespace has no unique listener at the dedicated socket path")
    return found[0]


def _find_listener_fd(directory: int, inode: int, budget: Budget) -> int:
    reference = f"socket:[{inode}]"
    with os.scandir(directory) as entries:
        for index, entry in enumerate(entries):
            budget.check()
            if index >= _MAX_OPEN_FDS:
                raise DirectLogProviderError("The dedicated provider descriptor inventory exceeded its bound")
            if not entry.name.isascii() or not entry.name.isdecimal() or len(entry.name) > 10:
                raise DirectLogProviderError("The provider descriptor inventory is not a kernel FD directory")
            try:
                if os.readlink(entry.name, dir_fd=directory) == reference:
                    info = os.stat(entry.name, dir_fd=directory)
                    if stat.S_ISSOCK(info.st_mode) and info.st_ino == inode:
                        return int(entry.name)
            except FileNotFoundError:
                continue  # An unrelated worker FD can close during normal provider activity.
    raise DirectLogProviderError("The active daemon does not hold the dedicated listening socket")


def _require_owned_listener(
    process: int, policy: DirectLogProviderPolicy, slot: int, inode: int, budget: Budget, *, socket_path: str | None = None,
) -> None:
    with ExitStack() as stack:
        pidfd = os.pidfd_open(policy.pid, 0)
        stack.callback(os.close, pidfd)
        _require_generation(process, policy)
        budget.check()
        syscall = ctypes.CDLL(None, use_errno=True).syscall
        syscall.argtypes = (ctypes.c_long,)
        syscall.restype = ctypes.c_long
        duplicate = syscall(_SYS_PIDFD_GETFD, ctypes.c_int(pidfd), ctypes.c_int(slot), ctypes.c_uint(0))
        if duplicate < 0:
            raise DirectLogProviderError("Linux would not provide the dedicated listener for read-only metadata checks")
        try:
            listener = socket.socket(fileno=duplicate)
        except OSError:
            os.close(duplicate)
            raise
        with listener:
            info = os.fstat(duplicate)
            if (
                os.get_inheritable(duplicate) or not stat.S_ISSOCK(info.st_mode) or info.st_ino != inode
                or listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM
                or listener.getsockname() != (policy.socket_path if socket_path is None else socket_path)
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
            ):
                raise DirectLogProviderError("The daemon FD is not the exact named UNIX stream listener")
        budget.check()


def _check_peer(policy: DirectLogProviderPolicy, budget: Budget, *, socket_path: str | None = None) -> None:
    budget.check()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        remaining = budget.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("Provider endpoint probe deadline elapsed")
        probe.settimeout(min(_MAX_PROBE_SECONDS, remaining))
        probe.connect(policy.socket_path if socket_path is None else socket_path)
        credentials = probe.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
        if len(credentials) != _UCRED.size or _UCRED.unpack(credentials)[:2] != (policy.pid, 0):
            raise DirectLogProviderError("The dedicated provider socket did not authenticate the enrolled root daemon")
        if policy.executable_path == _LIBVIRTD and _UCRED.unpack(credentials)[2] != 0:
            raise DirectLogProviderError("The monolithic provider socket did not authenticate the enrolled root group")
    budget.check()


@dataclass(frozen=True, slots=True)
class _PinnedDaemonEndpoint:
    """Process and listener checks valid for the lifetime of the caller's descriptor stack."""

    root: LogIdentity
    root_mount: int
    executable: LogIdentity
    require_listener: Callable[[], tuple[int, tuple[tuple[LogIdentity, int], ...], tuple[int, int]]]
    recheck: Callable[[], None]


def _pin_daemon_endpoint(
    stack: ExitStack, policy: DirectLogProviderPolicy, *, host_boot_id: str, namespace: LogIdentity,
    budget: Budget, expected_network_namespace: NetworkNamespaceIdentity | None = None,
) -> _PinnedDaemonEndpoint:
    monolithic = policy if type(policy) is MonolithicDirectLogProviderPolicy else None
    proc = _open_directory(stack, "/proc")
    _require_procfs(proc)
    _require_caller_pid_namespace(proc)
    process_name = str(policy.pid)
    process = _open_directory(stack, process_name, parent=proc)
    initial_process = _identity(os.fstat(process))
    thread = _descend(stack, proc, str(os.getpid()), "task", str(get_native_id()))
    fdinfo = _open_directory(stack, "fdinfo", parent=thread)
    caller_ns = _open_directory(stack, "ns", parent=thread)
    provider_ns = _open_directory(stack, "ns", parent=process)
    daemon_fd = _open_directory(stack, "fd", parent=process)
    daemon_net = _open_directory(stack, "net", parent=process)
    proc_mount = _mount_id(fdinfo, proc, os.fstat(proc).st_ino)
    proc_dirs = (process, thread, fdinfo, caller_ns, provider_ns, daemon_fd, daemon_net)
    descriptors = None
    if expected_network_namespace is not None:
        descriptors = _open_directory(stack, "fd", parent=thread)
        proc_dirs += (descriptors,)
    for fd in proc_dirs:
        if _mount_id(fdinfo, fd, os.fstat(fd).st_ino) != proc_mount:
            raise DirectLogProviderError("The delegated daemon proc paths cross the pinned proc mount")
    _pin_mount_namespace(stack, caller_ns, namespace)
    _pin_mount_namespace(stack, provider_ns, namespace)

    path = PurePosixPath(policy.socket_path)
    flags, _ = _linux_flags()
    chain = _directory_chain(str(path.parent), 0, flags, stack)
    caller_root, socket_parent = chain[0].fd, chain[-1].fd
    root = LogIdentity(*_identity(os.fstat(caller_root)))
    root_mount = _mount_id(fdinfo, caller_root, root.inode)

    def require_current_daemon(holder: ExitStack) -> None:
        budget.check()
        if (
            _boot_id(proc) != host_boot_id
            or _identity(os.stat("/proc", follow_symlinks=False)) != _identity(os.fstat(proc))
            or _identity(_entry_stat(process_name, proc)) != initial_process
        ):
            raise DirectLogProviderError("The host boot, proc mount or daemon process entry changed")
        _require_caller_pid_namespace(proc)
        _require_generation(process, policy)
        _pin_mount_namespace(holder, caller_ns, namespace)
        _pin_mount_namespace(holder, provider_ns, namespace)
        if expected_network_namespace is not None and descriptors is not None:
            try:
                _, identity = _open_namespace_entry(
                    holder, provider_ns, "net", fdinfo=fdinfo, descriptors=descriptors,
                )
            except (HostLinkIdentityError, OSError) as exc:
                raise DirectLogProviderError("Could not establish the paired daemon network namespace") from exc
            if identity != (expected_network_namespace.device, expected_network_namespace.inode):
                raise DirectLogProviderError("The paired daemon network namespace differs from the enrolled link")
        _require_root(process, fdinfo, root, root_mount)

    def require_listener() -> tuple[int, tuple[tuple[LogIdentity, int], ...], tuple[int, int]]:
        with ExitStack() as sample:
            require_current_daemon(sample)
            _check_chain(chain)
            socket_info = _socket_at(socket_parent, path.name, policy.socket_identity)
            if monolithic is not None and _private_monolithic_socket(socket_parent, path.name) != policy.socket_identity:
                raise DirectLogProviderError("The monolithic read-write socket changed during inspection")
            table = _read_entry(daemon_net, "unix", _MAX_UNIX_TABLE)
            current = _listener_inode(table, policy.socket_path)
            slot = _find_listener_fd(daemon_fd, current, budget)
            _require_owned_listener(process, policy, slot, current, budget)
            companions = []
            if monolithic is not None:
                for sibling in _MONOLITHIC_COMPANIONS:
                    identity = _private_monolithic_socket(socket_parent, PurePosixPath(sibling).name)
                    inode = _listener_inode(table, sibling)
                    slot = _find_listener_fd(daemon_fd, inode, budget)
                    _require_owned_listener(process, policy, slot, inode, budget, socket_path=sibling)
                    companions.append((identity, inode))
            return current, tuple(companions), _socket_access(socket_info)

    # Hold the original network namespace while bracketing the sampled
    # daemon, so a departing namespace cannot recycle the identity.
    require_current_daemon(stack)
    executable = _measure_executable(stack, process, policy, budget)

    def recheck() -> None:
        with ExitStack() as sample:
            require_current_daemon(sample)
        _executable_at(process, executable, policy.executable_path)
        budget.check()

    return _PinnedDaemonEndpoint(root, root_mount, LogIdentity(*_identity(executable)), require_listener, recheck)


def inspect_direct_log_provider(
    policy: DirectLogProviderPolicy, *, serial_storage: DirectLogStoragePolicy, diagnostics_storage: DirectLogStoragePolicy,
    budget: Budget, peer_serial_storage: DirectLogStoragePolicy | None = None,
    expected_network_namespace: NetworkNamespaceIdentity | None = None,
) -> DirectLogProviderFacts:
    """Check the exact provider and supplied log mounts before controller traffic."""
    if not _native_abi() or type(policy) not in (DirectLogProviderPolicy, MonolithicDirectLogProviderPolicy):
        raise DirectLogProviderError("Provider verification requires native x86-64 Linux and an exact enrollment")
    monolithic = policy if type(policy) is MonolithicDirectLogProviderPolicy else None
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -float("inf") < budget.deadline < float("inf"):
        raise DirectLogProviderError("Provider verification requires a finite stage deadline")
    storage_policies = (serial_storage, diagnostics_storage)
    if peer_serial_storage is not None:
        storage_policies += (peer_serial_storage,)
    if any(type(item) is not DirectLogStoragePolicy for item in storage_policies) or diagnostics_storage.directory != _DIAGNOSTIC_DIRECTORY:
        raise DirectLogProviderError("Provider verification requires exact enrolled storage caps")
    if expected_network_namespace is not None and (
        type(expected_network_namespace) is not NetworkNamespaceIdentity
        or expected_network_namespace.boot_id != serial_storage.host_boot_id
    ):
        raise DirectLogProviderError("The provider requires an exact enrolled network namespace on the same host boot")
    if (
        len({item.host_boot_id for item in storage_policies}) != 1
        or len({item.mount_namespace_identity for item in storage_policies}) != 1
        or len({item.mount_id for item in storage_policies}) != len(storage_policies)
        or len({item.directory_identity.device for item in storage_policies}) != len(storage_policies)
        or len({item.directory for item in storage_policies}) != len(storage_policies)
    ):
        raise DirectLogProviderError("Provider verification requires separate enrolled serial and diagnostics caps in the same host namespace")

    try:
        budget.check()
        storage = tuple(inspect_direct_log_storage(item, budget) for item in storage_policies)
        namespace = serial_storage.mount_namespace_identity
        with ExitStack() as stack:
            endpoint = _pin_daemon_endpoint(
                stack, policy, host_boot_id=serial_storage.host_boot_id, namespace=namespace, budget=budget,
                expected_network_namespace=expected_network_namespace,
            )
            daemon_config = None
            if monolithic is not None:
                config_inputs = {
                    "pid": policy.pid, "start_ticks": policy.start_ticks, "host_boot_id": serial_storage.host_boot_id,
                    "config_sha256": monolithic.daemon_config_sha256, "budget": budget, "operator_authorized": True,
                }
                daemon_config = inspect_monolithic_daemon_config(**config_inputs)
            listener_inode, companions, access = endpoint.require_listener()
            _check_peer(policy, budget)
            if monolithic is not None:
                for sibling in _MONOLITHIC_COMPANIONS:
                    _check_peer(policy, budget, socket_path=sibling)
                if inspect_monolithic_daemon_config(**config_inputs) != daemon_config:
                    raise DirectLogProviderError("The monolithic daemon configuration changed across endpoint verification")
            latest, latest_companions, latest_access = endpoint.require_listener()
            if latest_access != access:
                raise DirectLogProviderError("The provider socket group or mode changed across endpoint verification")
            if (latest, latest_companions) != (listener_inode, companions):
                raise DirectLogProviderError("The dedicated listener changed across endpoint verification")
            if tuple(inspect_direct_log_storage(item, budget) for item in storage_policies) != storage:
                raise DirectLogProviderError("The enrolled log storage caps changed across endpoint verification")
            endpoint.recheck()
    except (DirectLogProviderError, TimeoutError):
        raise
    except (AttributeError, OSError, ValueError) as exc:
        raise DirectLogProviderError("Could not establish the enrolled direct-log provider and its exact endpoint") from exc

    facts = (
        policy.uri, policy.pid, policy.start_ticks, endpoint.root, endpoint.root_mount,
        namespace, endpoint.executable, policy.socket_identity, listener_inode, *storage,
    )
    if monolithic is not None:
        if daemon_config is None or len(companions) != 2 or len({listener_inode, *(item[1] for item in companions)}) != 3:
            raise DirectLogProviderError("The monolithic provider did not establish three distinct local listeners")
        return MonolithicDirectLogProviderFacts(*facts, daemon_config=daemon_config, companion_sockets=(companions[0], companions[1]))
    return DirectLogProviderFacts(*facts)
