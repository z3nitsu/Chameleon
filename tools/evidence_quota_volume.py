# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise ENOSPC on one operator-enrolled, dedicated Linux tmpfs."""

from __future__ import annotations

import errno
import os
import stat
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from itertools import islice
from pathlib import Path
from time import monotonic
from uuid import uuid4

from chameleon.boot_artifacts import (
    _Directory, _canonical_path, _check_chain, _directory_chain, _entry_stat, _identity, _linux_flags, _state,
)
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget
from chameleon.direct_log_storage import DirectLogStoragePolicy, inspect_direct_log_storage
from chameleon.evidence_storage import EvidenceStoragePolicy


MAX_QUALIFICATION_VOLUME_BYTES = 16 * 1024 * 1024
_MAX_WRITES = 4096
_INODES_AFTER_FILL = 4
_BLOCK = b"x" * (64 * 1024)
_STAGE_SECONDS = 15


class QualificationVolumeError(ValueError):
    """The requested volume cannot supply the scoped qualification."""


@dataclass(frozen=True, slots=True)
class QuotaExhaustion:
    """Observed block exhaustion while the owned filler remains open."""

    errno: int
    bytes_written: int
    capacity_bytes: int


@dataclass(frozen=True, slots=True)
class QuotaSpace:
    """Available data pages and inodes from a single descriptor observation."""

    block_bytes: int
    available_bytes: int
    available_inodes: int


def _budget() -> Budget:
    return Budget(uuid4().hex, monotonic() + _STAGE_SECONDS)


def _names(directory: int, directory_flags: int) -> tuple[str, ...]:
    # Open a new directory stream at offset zero for each bounded observation.
    fd = os.open(".", directory_flags, dir_fd=directory)
    try:
        with os.scandir(fd) as entries:
            return tuple(entry.name for entry in islice(entries, 2))
    finally:
        os.close(fd)


def _private_directory(info: os.stat_result, owner: int) -> LogIdentity:
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != owner:
        raise QualificationVolumeError("Quota qualification requires operator-owned 0700 directories")
    return LogIdentity(info.st_dev, info.st_ino)


def _refresh_leaf(chain: list[_Directory]) -> None:
    leaf = chain[-1]
    current = os.fstat(leaf.fd)
    if _identity(current) != _identity(leaf.initial):
        raise QualificationVolumeError("A pinned qualification directory changed identity")
    chain[-1] = replace(leaf, initial=current)
    _check_chain(chain)


def _read_space(fd: int, policy: DirectLogStoragePolicy, *, required_inodes: int = 0) -> QuotaSpace:
    info = os.fstatvfs(fd)
    if (
        info.f_flag & os.ST_RDONLY or not 0 < info.f_frsize == info.f_bsize or info.f_blocks <= 0
        or info.f_blocks * info.f_frsize != policy.capacity_bytes or info.f_files != policy.inode_capacity
        or not 0 <= info.f_bavail <= info.f_blocks or not 0 <= required_inodes <= info.f_favail <= info.f_files
    ):
        raise QualificationVolumeError("The enrolled qualification volume has invalid allocation or inode facts")
    return QuotaSpace(info.f_frsize, info.f_bavail * info.f_frsize, info.f_favail)


def _free_blocks(fd: int, policy: DirectLogStoragePolicy, *, required_inodes: int = _INODES_AFTER_FILL) -> int:
    return _read_space(fd, policy, required_inodes=required_inodes).available_bytes


def _fill(fd: int, policy: DirectLogStoragePolicy, budget: Budget) -> QuotaExhaustion:
    written = 0
    for _ in range(_MAX_WRITES):
        budget.check()
        remaining = policy.capacity_bytes - written
        if not remaining:
            break
        chunk = _BLOCK[:remaining]
        try:
            size = os.write(fd, chunk)
        except OSError as exc:
            if exc.errno != errno.ENOSPC or not written or _free_blocks(fd, policy) != 0:
                raise QualificationVolumeError("The filler did not establish exhaustion of the enrolled data blocks") from exc
            os.fsync(fd)
            return QuotaExhaustion(exc.errno, written, policy.capacity_bytes)
        if not 0 < size <= len(chunk):
            raise QualificationVolumeError("The filler did not make bounded write progress")
        written += size
    raise QualificationVolumeError("The bounded filler did not observe ENOSPC")


@dataclass(slots=True)
class _QualificationVolume:
    directory: Path
    directory_identity: LogIdentity
    _directory_fd: int
    _policy: DirectLogStoragePolicy
    _check: Callable[[Budget], None]
    _active: bool = field(default=True, init=False)
    _filler: int | None = field(default=None, init=False)

    def _release(self) -> None:
        if self._filler is not None:
            fd, self._filler = self._filler, None
            os.close(fd)

    def verify(self) -> None:
        """Observe the same enrolled mount, workspace and separate state again."""
        if not self._active:
            raise QualificationVolumeError("The quota qualification workspace is closed")
        self._check(_budget())

    def space(self, *, required_inodes: int = 0) -> QuotaSpace:
        """Bracket the capacity sample with mount and directory identity checks."""
        self.verify()
        sample = _read_space(self._directory_fd, self._policy, required_inodes=required_inodes)
        self.verify()
        return sample

    def require_staging_space(self, file_limits: tuple[int, ...], *, inodes: int) -> QuotaSpace:
        """Reject a known shortage before dispatch, allowing for per-file page rounding."""
        sample = self.space(required_inodes=inodes)
        block = sample.block_bytes
        if sample.available_bytes <= sum(((limit + block - 1) // block) * block for limit in file_limits):
            raise QualificationVolumeError("The volume lacks space for the bounded staging files and a filler")
        return sample

    @contextmanager
    def exhausted(self) -> Iterator[QuotaExhaustion]:
        """Hold an unnamed filler while the caller tests writes on this volume.

        First retain a control bundle that occupies some blocks on this tmpfs.
        The filler remains within the enrolled capacity even at the failing
        write's requested extent.
        """
        if not self._active or self._filler is not None:
            raise QualificationVolumeError("The qualification volume is closed or already holds a filler")
        budget = _budget()
        self._check(budget)
        free = _free_blocks(self._directory_fd, self._policy, required_inodes=_INODES_AFTER_FILL + 1)
        if not 0 < free < self._policy.capacity_bytes:
            raise QualificationVolumeError("Quota qualification needs a retained control bundle and some free blocks")
        fd = os.open(".", os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC, 0o600, dir_fd=self._directory_fd)
        self._filler = fd
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 0
                or info.st_uid != self._policy.directory_owner_uid or info.st_dev != self.directory_identity.device
                or info.st_size != 0
            ):
                raise QualificationVolumeError("The quota filler must be an empty, private, unnamed file on the enrolled volume")
            receipt = _fill(fd, self._policy, budget)
            self._check(budget)
            if os.fstat(fd).st_size != receipt.bytes_written or _free_blocks(fd, self._policy) != 0:
                raise QualificationVolumeError("The verified exhaustion changed before qualification could proceed")
            yield receipt
            self.verify()
            if os.fstat(fd).st_size != receipt.bytes_written or _free_blocks(fd, self._policy) != 0:
                raise QualificationVolumeError("Exhaustion did not hold throughout the qualification")
        finally:
            self._release()


@contextmanager
def qualification_volume(policy: DirectLogStoragePolicy, state_root: Path) -> Iterator[_QualificationVolume]:
    """Prepare a private workspace on a previously provisioned empty tmpfs.

    The operator owns the whole mount and excludes other writers and mount
    changes for the qualification. State is on a separate device. The filler
    is released on exit, and any evidence produced by the caller is retained.
    """
    with _qualification_volume(policy, state_root, None) as volume:
        yield volume


def require_evidence_mount(policy: DirectLogStoragePolicy, evidence: EvidenceStoragePolicy) -> None:
    """Check the saved relationship without touching the mount or its contents."""
    if (
        type(policy) is not DirectLogStoragePolicy or type(evidence) is not EvidenceStoragePolicy
        or evidence.directory != (Path(policy.directory) / "evidence").as_posix()
        or evidence.directory_identity.device != policy.directory_identity.device
        or evidence.directory_identity == policy.directory_identity
        or evidence.capacity_bytes != policy.capacity_bytes or evidence.inode_capacity != policy.inode_capacity
    ):
        raise QualificationVolumeError("The evidence enrollment must match the dedicated tmpfs child and exact limits")


@contextmanager
def enrolled_qualification_volume(
    policy: DirectLogStoragePolicy, state_root: Path, evidence: EvidenceStoragePolicy,
    *, fresh_state: LogIdentity | None = None,
) -> Iterator[_QualificationVolume]:
    """Pin the existing evidence child of a dedicated disposable tmpfs.

    The caller verifies the managed evidence claim and retained baseline
    before introducing pressure. Never create or remove the enrolled root.
    Supply fresh_state only for a read-only inspection before registration.
    """
    if type(evidence) is not EvidenceStoragePolicy:
        raise QualificationVolumeError("Quota qualification requires the independent evidence enrollment")
    with _qualification_volume(policy, state_root, evidence, fresh_state=fresh_state) as volume:
        yield volume


@contextmanager
def _qualification_volume(
    policy: DirectLogStoragePolicy, state_root: Path, evidence: EvidenceStoragePolicy | None,
    *, fresh_state: LogIdentity | None = None,
) -> Iterator[_QualificationVolume]:
    if fresh_state is not None and (type(fresh_state) is not LogIdentity or evidence is None):
        raise QualificationVolumeError("A fresh inspection requires the enrolled child and exact state identity")
    if (
        type(policy) is not DirectLogStoragePolicy or not 0 < policy.capacity_bytes <= MAX_QUALIFICATION_VOLUME_BYTES
        or not isinstance(state_root, Path) or not _canonical_path(state_root.as_posix())
    ):
        raise QualificationVolumeError("Quota qualification requires an enrolled tmpfs up to 16 MiB and a canonical state root")
    root = Path(policy.directory)
    if state_root.is_relative_to(root) or root.is_relative_to(state_root):
        raise QualificationVolumeError("Quota qualification requires state and evidence paths on separate devices")
    if evidence is not None:
        require_evidence_mount(policy, evidence)
    directory_flags, _ = _linux_flags()
    if not hasattr(os, "O_TMPFILE"):
        raise QualificationVolumeError("Quota qualification requires unnamed Linux temporary-file support")
    owner = os.geteuid()
    if owner == 0 or owner != policy.directory_owner_uid:
        raise QualificationVolumeError("Quota qualification requires the enrolled nonroot operator")

    import fcntl

    with ExitStack() as stack:
        state_chain = _directory_chain(state_root.as_posix(), owner, directory_flags, stack)
        mount_chain = _directory_chain(policy.directory, owner, directory_flags, stack)
        mount = mount_chain[-1]
        state_identity = _private_directory(state_chain[-1].initial, owner)
        mount_identity = _private_directory(mount.initial, owner)
        if mount_identity != policy.directory_identity or state_identity.device == mount_identity.device:
            raise QualificationVolumeError("Quota qualification requires the enrolled tmpfs and an independent state device")
        if fresh_state is not None and fresh_state != state_identity:
            raise QualificationVolumeError("The fresh state directory changed before quota inspection")
        # A live trial updates its directories. A preflight must keep the
        # original metadata even if an intervening writer removes its entry.
        check_leaf = _check_chain if fresh_state is not None else _refresh_leaf
        fcntl.flock(mount.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        inspect_direct_log_storage(policy, _budget())
        check_leaf(state_chain)
        check_leaf(mount_chain)
        if evidence is None:
            if _names(mount.fd, directory_flags):
                raise QualificationVolumeError("Quota qualification requires an empty dedicated mount")
            name = f"quota-qualification-{uuid4().hex}"
            os.mkdir(name, mode=0o700, dir_fd=mount.fd)
        else:
            name = "evidence"
            if _names(mount.fd, directory_flags) != (name,):
                raise QualificationVolumeError("The dedicated mount must contain only the enrolled evidence directory")
        workspace_info = _entry_stat(name, mount.fd)
        workspace_identity = _private_directory(workspace_info, owner)
        if workspace_identity.device != mount_identity.device:
            raise QualificationVolumeError("The qualification workspace is outside the enrolled tmpfs")
        if evidence is not None and workspace_identity != evidence.directory_identity:
            raise QualificationVolumeError("The evidence directory differs from the enrolled identity")
        directory = os.open(name, directory_flags, dir_fd=mount.fd)
        stack.callback(os.close, directory)
        if _state(os.fstat(directory), exact=True) != _state(workspace_info, exact=True):
            raise QualificationVolumeError("The qualification workspace changed while opening")
        workspace_chain = [_Directory(name, mount.fd, directory, workspace_info, True)]

        def recheck(budget: Budget) -> None:
            inspect_direct_log_storage(policy, budget)
            if _names(mount.fd, directory_flags) != (name,):
                raise QualificationVolumeError("The dedicated mount contains entries outside the qualification workspace")
            if fresh_state is not None and (_names(state_chain[-1].fd, directory_flags) or _names(directory, directory_flags)):
                raise QualificationVolumeError("Quota preflight requires empty state and evidence directories")
            check_leaf(state_chain)
            check_leaf(mount_chain)
            check_leaf(workspace_chain)

        volume = _QualificationVolume(root / name, workspace_identity, directory, policy, recheck)
        if evidence is None:
            _refresh_leaf(mount_chain)
            os.fsync(mount.fd)
        else:
            volume.verify()
        try:
            yield volume
            if evidence is not None:
                volume.verify()
        finally:
            volume._active = False
            volume._release()
            check_leaf(mount_chain)
            check_leaf(workspace_chain)
            if evidence is None and not _names(directory, directory_flags):
                os.rmdir(name, dir_fd=mount.fd)
                os.fsync(mount.fd)
