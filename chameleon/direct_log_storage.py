# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the enforced allocation limits of one enrolled, dedicated Linux tmpfs.

The bounds are per filesystem instance. Allocated data pages and inode space
have separate limits. Sparse logical file lengths and total kernel memory use
are outside this measurement. The operator excludes other writers and privileged
mount changes for the entire run. Mount aliases outside the calling thread's
mountinfo view are outside this observation. The caller independently binds each
writer's observed filesystem device and mount ID to these facts.
"""

from __future__ import annotations

import os
import re
import stat
from contextlib import ExitStack
from dataclasses import dataclass
from math import isfinite
from threading import get_native_id

from .boot_artifacts import _canonical_path, _check_chain, _directory_chain, _linux_flags, _valid_uid
from .console_capture import LogIdentity
from .controller import Budget
from .host_link_identity import _NS_GET_NSTYPE, _boot_id, _descend, _identity, _open_directory, _require_procfs
from .link_upper_state import _mount_id
from .virtualization import PreflightError, _UUID

_CLONE_NEWNS = 0x00020000
_MAX_MOUNT_ID = 2**31 - 1
_MAX_MOUNTINFO_BYTES = 512 * 1024
_MAX_MOUNTINFO_LINE = 8192
_MAX_CAPACITY = 2**63 - 1
_READ_CHUNK = 64 * 1024
_NSFS_ROOT = re.compile(rb"(?:cgroup|ipc|mnt|net|pid(?:_for_children)?|time(?:_for_children)?|user|uts):\[([1-9][0-9]{0,19})\]")


class DirectLogStorageError(PreflightError):
    """The Linux direct-log allocation limit could not be established."""


def _require_storage_inputs(directory: str, owner_uid: int, capacity_bytes: int, inode_capacity: int) -> None:
    if type(directory) is not str or not _canonical_path(directory) or not _valid_uid(owner_uid):
        raise DirectLogStorageError("Storage enrollment requires a canonical private Linux directory and owner")
    if any(type(value) is not int or not 1 <= value <= _MAX_CAPACITY for value in (capacity_bytes, inode_capacity)):
        raise DirectLogStorageError("Storage enrollment requires positive mount and allocation limits")


@dataclass(frozen=True, slots=True, kw_only=True)
class DirectLogStoragePolicy:
    """Trusted operator enrollment of one standalone writable tmpfs mount."""

    directory: str
    directory_owner_uid: int
    directory_identity: LogIdentity
    host_boot_id: str
    mount_namespace_identity: LogIdentity
    mount_id: int
    capacity_bytes: int
    inode_capacity: int

    def __post_init__(self) -> None:
        _require_storage_inputs(self.directory, self.directory_owner_uid, self.capacity_bytes, self.inode_capacity)
        if type(self.host_boot_id) is not str or not _UUID.fullmatch(self.host_boot_id):
            raise DirectLogStorageError("Storage enrollment requires a canonical Linux boot UUID")
        for identity in (self.directory_identity, self.mount_namespace_identity):
            if type(identity) is not LogIdentity or not (0 < identity.device <= 2**64 - 1 and identity.inode <= 2**64 - 1):
                raise DirectLogStorageError("Storage enrollment requires bounded directory and namespace identities")
        if type(self.mount_id) is not int or not 1 <= self.mount_id <= _MAX_MOUNT_ID:
            raise DirectLogStorageError("Storage enrollment requires positive mount and allocation limits")


@dataclass(frozen=True, slots=True)
class DirectLogStorageFacts:
    """Bracketed tmpfs facts for comparison with the independently observed writer."""

    directory: str
    directory_identity: LogIdentity
    host_boot_id: str
    mount_namespace_identity: LogIdentity
    mount_id: int
    capacity_bytes: int
    inode_capacity: int


def _pin_mount_namespace(stack: ExitStack, ns_dir: int, expected: LogIdentity | None) -> int:
    import fcntl

    reference = os.readlink("mnt", dir_fd=ns_dir)
    if expected is not None and reference != f"mnt:[{expected.inode}]":
        raise DirectLogStorageError("The calling thread's mount namespace differs from enrollment")
    # This fixed proc magic link intentionally opens the kernel namespace object.
    fd = os.open("mnt", os.O_RDONLY | os.O_CLOEXEC, dir_fd=ns_dir)
    stack.callback(os.close, fd)
    device, inode = _identity(os.fstat(fd))
    if (
        (expected is not None and (device, inode) != (expected.device, expected.inode))
        or reference != f"mnt:[{inode}]"
        or fcntl.ioctl(fd, _NS_GET_NSTYPE) != _CLONE_NEWNS
        or os.readlink("mnt", dir_fd=ns_dir) != reference
    ):
        raise DirectLogStorageError("The calling thread's mount namespace could not be pinned")
    return fd


def _read_mountinfo(thread: int, fdinfo: int, proc_mount: int, flags: int, budget: Budget) -> bytes:
    fd = os.open("mountinfo", flags, dir_fd=thread)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or _mount_id(fdinfo, fd, info.st_ino) != proc_mount:
            raise DirectLogStorageError("The calling thread's mountinfo is outside the pinned Linux proc mount")
        raw = bytearray()
        while len(raw) <= _MAX_MOUNTINFO_BYTES:
            budget.check()
            chunk = os.read(fd, min(_READ_CHUNK, _MAX_MOUNTINFO_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        if (
            len(raw) > _MAX_MOUNTINFO_BYTES
            or _identity(os.stat("mountinfo", dir_fd=thread, follow_symlinks=False)) != _identity(info)
        ):
            raise DirectLogStorageError("The Linux mount table changed or exceeded the observation limit")
        return bytes(raw)
    finally:
        os.close(fd)


def _valid_mount_root(root: bytes, filesystem: bytes) -> bool:
    if root.startswith(b"/"):
        return True
    # Linux prints the namespace object name for an nsfs bind mount's root.
    namespace = _NSFS_ROOT.fullmatch(root) if filesystem == b"nsfs" else None
    return namespace is not None and int(namespace[1]) <= 2**64 - 1


def _require_mount_record(raw: bytes, policy: DirectLogStoragePolicy) -> None:
    if len(raw) > _MAX_MOUNTINFO_BYTES or not raw.endswith(b"\n") or b"\x00" in raw:
        raise DirectLogStorageError("The Linux mount table has invalid framing")
    path = policy.directory.encode("ascii")
    subtree = path + b"/"
    mount_id = str(policy.mount_id).encode("ascii")
    device = policy.directory_identity.device
    device_number = f"{os.major(device)}:{os.minor(device)}".encode("ascii")
    found = False
    for line in raw.split(b"\n")[:-1]:
        before, separator, after = line.partition(b" - ")
        fields, fs = before.split(b" "), after.split(b" ")
        if (
            len(line) > _MAX_MOUNTINFO_LINE or not separator or len(fields) < 6 or len(fs) != 3
            or not all(fields) or not all(fs) or not _valid_mount_root(fields[3], fs[0]) or not fields[4].startswith(b"/")
        ):
            raise DirectLogStorageError("The Linux mount table contains an unsupported record")
        if fields[0] != mount_id:
            if fields[2] == device_number or fields[4] == path or fields[4].startswith(subtree):
                raise DirectLogStorageError("The enrolled storage has a visible mount alias, cover or child mount")
            continue
        if (
            found or fields[2:5] != [device_number, b"/", path] or fs[0] != b"tmpfs"
            or fields[6:] not in ([], [b"unbindable"])
            or fields[5].split(b",")[0] != b"rw" or fs[2].split(b",")[0] != b"rw"
        ):
            raise DirectLogStorageError("The enrolled directory is not one private writable whole tmpfs mount")
        found = True
    if not found:
        raise DirectLogStorageError("The enrolled tmpfs mount is not visible in the calling thread's namespace")


def _require_allocation_limits(directory: int, policy: DirectLogStoragePolicy) -> None:
    info = os.fstatvfs(directory)
    # On Linux shmem_statfs reports max_blocks in PAGE_SIZE units and exports
    # max_inodes. An unbounded dimension is reported as zero, not as free space.
    if (
        not 0 < info.f_frsize == info.f_bsize or info.f_blocks <= 0 or info.f_files <= 0
        or info.f_blocks * info.f_frsize != policy.capacity_bytes or info.f_files != policy.inode_capacity
    ):
        raise DirectLogStorageError("The live tmpfs does not enforce the enrolled byte and inode allocation limits")


def _observe_storage(
    directory_path: str, directory_owner_uid: int, capacity_bytes: int, inode_capacity: int, budget: Budget,
    *, policy: DirectLogStoragePolicy | None = None,
) -> DirectLogStoragePolicy:
    if (
        type(budget) is not Budget or type(budget.deadline) not in (int, float)
        or (type(budget.deadline) is float and not isfinite(budget.deadline))
    ):
        raise DirectLogStorageError("Direct-log storage inspection requires a finite stage deadline")
    budget.check()
    try:
        directory_flags, file_flags = _linux_flags()
        with ExitStack() as stack:
            chain = _directory_chain(directory_path, directory_owner_uid, directory_flags, stack)
            directory = chain[-1].fd
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            proc_identity = _identity(os.fstat(proc))
            pid, tid = str(os.getpid()), str(get_native_id())
            reference = f"{pid}/task/{tid}"
            if os.readlink("thread-self", dir_fd=proc) != reference:
                raise DirectLogStorageError("The Linux proc mount does not identify the calling thread")
            thread = _descend(stack, proc, pid, "task", tid)
            fdinfo = _open_directory(stack, "fdinfo", parent=thread)
            ns_dir = _open_directory(stack, "ns", parent=thread)
            proc_mount = _mount_id(fdinfo, proc, proc_identity[1])
            for fd in (thread, fdinfo, ns_dir):
                if _mount_id(fdinfo, fd, os.fstat(fd).st_ino) != proc_mount:
                    raise DirectLogStorageError("The calling thread's proc entries have a substituted mount")
            namespace = _pin_mount_namespace(stack, ns_dir, policy.mount_namespace_identity if policy is not None else None)
            if policy is None:
                directory_identity = LogIdentity(*_identity(os.fstat(directory)))
                policy = DirectLogStoragePolicy(
                    directory=directory_path, directory_owner_uid=directory_owner_uid, directory_identity=directory_identity,
                    host_boot_id=_boot_id(proc), mount_namespace_identity=LogIdentity(*_identity(os.fstat(namespace))),
                    mount_id=_mount_id(fdinfo, directory, directory_identity.inode), capacity_bytes=capacity_bytes,
                    inode_capacity=inode_capacity,
                )
            expected_directory = policy.directory_identity
            for _ in range(2):
                budget.check()
                root = os.fstat(directory)
                if (
                    _identity(root) != (expected_directory.device, expected_directory.inode)
                    or _mount_id(fdinfo, directory, root.st_ino) != policy.mount_id
                ):
                    raise DirectLogStorageError("The direct-log directory differs from its enrolled mount or inode")
                _require_mount_record(_read_mountinfo(thread, fdinfo, proc_mount, file_flags, budget), policy)
                _require_allocation_limits(directory, policy)
                _check_chain(chain)
                if (
                    _identity(os.stat("/proc", follow_symlinks=False)) != proc_identity
                    or os.readlink("thread-self", dir_fd=proc) != reference or _boot_id(proc) != policy.host_boot_id
                ):
                    raise DirectLogStorageError("The current boot or calling thread differs from storage enrollment")
                with ExitStack() as sample:
                    _pin_mount_namespace(sample, ns_dir, policy.mount_namespace_identity)
            budget.check()
    except (DirectLogStorageError, TimeoutError):
        raise
    except (OSError, ValueError) as exc:
        raise DirectLogStorageError("Could not establish the enrolled Linux direct-log storage cap") from exc
    return policy


def observe_direct_log_storage_policy(
    directory: str, *, directory_owner_uid: int, capacity_bytes: int, inode_capacity: int, budget: Budget,
) -> DirectLogStoragePolicy:
    """Sample volatile identities for a prepared mount with independently specified caps."""
    _require_storage_inputs(directory, directory_owner_uid, capacity_bytes, inode_capacity)
    return _observe_storage(directory, directory_owner_uid, capacity_bytes, inode_capacity, budget)


def inspect_direct_log_storage(policy: DirectLogStoragePolicy, budget: Budget) -> DirectLogStorageFacts:
    """Bracket a dedicated tmpfs observation in the calling Linux thread."""
    if type(policy) is not DirectLogStoragePolicy:
        raise DirectLogStorageError("Direct-log storage inspection requires an exact operator enrollment")
    _observe_storage(
        policy.directory, policy.directory_owner_uid, policy.capacity_bytes, policy.inode_capacity, budget, policy=policy,
    )
    return DirectLogStorageFacts(
        policy.directory, policy.directory_identity, policy.host_boot_id, policy.mount_namespace_identity,
        policy.mount_id, policy.capacity_bytes, policy.inode_capacity,
    )
