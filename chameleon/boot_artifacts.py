# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect the exact direct-boot files enrolled by the Blackout lab operator."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, field, replace
from math import inf
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from .virtualization import PreflightError

if TYPE_CHECKING:
    from .controller import Budget

MAX_BOOT_ARTIFACT_BYTES = 64 * 1024 * 1024
_CHUNK_BYTES = 64 * 1024
_PATH = re.compile(r"(?:/[A-Za-z0-9._-]{1,255}){1,64}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_WRITABLE_BY_OTHER = stat.S_IWGRP | stat.S_IWOTH


class BootArtifactError(PreflightError):
    """A boot artifact could not be verified under its enrollment policy."""


def _canonical_path(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= 4096
        and _PATH.fullmatch(value) is not None
        and all(part not in (".", "..") for part in value.split("/"))
    )


def _valid_uid(value: object) -> bool:
    return type(value) is int and 0 <= value <= 2**32 - 2


@dataclass(frozen=True, slots=True)
class BootArtifactPin:
    path: str
    owner_uid: int
    sha256: str

    def __post_init__(self) -> None:
        if not _canonical_path(self.path):
            raise BootArtifactError("Boot artifact path must be a canonical absolute Linux path")
        if not _valid_uid(self.owner_uid):
            raise BootArtifactError("Boot artifact owner must be an enrolled numeric Linux UID")
        if not isinstance(self.sha256, str) or not _SHA256.fullmatch(self.sha256):
            raise BootArtifactError("Boot artifact requires an enrolled lowercase SHA-256 digest")


@dataclass(frozen=True, slots=True)
class BootArtifactsPolicy:
    """Exact paths and identities provisioned outside fixture and world inputs."""

    directory: str
    directory_owner_uid: int
    kernel: BootArtifactPin
    initrd: BootArtifactPin

    def __post_init__(self) -> None:
        if not _canonical_path(self.directory) or not _valid_uid(self.directory_owner_uid):
            raise BootArtifactError("Boot artifacts require an enrolled private Linux directory and owner")
        if not isinstance(self.kernel, BootArtifactPin) or not isinstance(self.initrd, BootArtifactPin):
            raise BootArtifactError("Boot artifacts require separate kernel and initrd pins")
        directory = PurePosixPath(self.directory)
        if (
            self.kernel.path == self.initrd.path
            or PurePosixPath(self.kernel.path).parent != directory
            or PurePosixPath(self.initrd.path).parent != directory
        ):
            raise BootArtifactError("Kernel and initrd must be distinct direct children of the enrolled directory")


@dataclass(frozen=True, slots=True)
class BootArtifactReceipt:
    path: str
    filesystem_device: int
    inode: int
    owner_uid: int
    group_gid: int
    mode: int
    file_bytes: int
    sha256: str
    modified_ns: int
    changed_ns: int


@dataclass(frozen=True, slots=True)
class BootArtifactsReceipt:
    directory: str
    directory_filesystem_device: int
    directory_inode: int
    directory_owner_uid: int
    directory_group_gid: int
    directory_mode: int
    kernel: BootArtifactReceipt
    initrd: BootArtifactReceipt
    scope: str = field(default="enrolled-boot-files", init=False)
    live_containment_verified: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _Directory:
    name: str
    parent_fd: int | None
    fd: int
    initial: os.stat_result
    private: bool


def _linux_flags() -> tuple[int, int]:
    if (
        sys.platform != "linux"
        or not all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK", "O_DIRECTORY", "O_NOCTTY"))
        or os.open not in os.supports_dir_fd
        or os.stat not in os.supports_dir_fd
        or os.stat not in os.supports_follow_symlinks
    ):
        raise BootArtifactError("Boot artifact inspection requires Linux with anchored no-follow file operations")
    common = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    return common | os.O_DIRECTORY, common | os.O_NONBLOCK | os.O_NOCTTY


def _entry_stat(name: str, parent_fd: int | None) -> os.stat_result:
    return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)


def _state(info: os.stat_result, *, exact: bool) -> tuple[int, ...]:
    identity = _identity(info)
    if exact:
        return (*identity, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    return identity


def _check_directory(info: os.stat_result, *, owner_uid: int, private: bool) -> None:
    if not stat.S_ISDIR(info.st_mode):
        raise BootArtifactError("Boot artifact path has a symlink or non-directory ancestor")
    if private:
        if info.st_uid != owner_uid or info.st_mode & _WRITABLE_BY_OTHER:
            raise BootArtifactError("The boot artifact directory differs from its enrolled owner or is writable by others")
    else:
        sticky_system_directory = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        if info.st_uid not in (0, owner_uid) or (info.st_mode & _WRITABLE_BY_OTHER and not sticky_system_directory):
            raise BootArtifactError("Boot artifact path has a writable or untrusted ancestor directory")


def _directory_chain(directory: str, owner_uid: int, flags: int, stack: ExitStack) -> list[_Directory]:
    names = PurePosixPath(directory).parts
    chain = []
    parent_fd = None
    for index, name in enumerate(names):
        private = index == len(names) - 1
        initial = _entry_stat(name, parent_fd)
        _check_directory(initial, owner_uid=owner_uid, private=private)
        fd = os.open(name, flags, dir_fd=parent_fd)
        stack.callback(os.close, fd)
        if _state(os.fstat(fd), exact=private) != _state(initial, exact=private):
            raise BootArtifactError("A boot artifact directory changed while opening")
        chain.append(_Directory(name, parent_fd, fd, initial, private))
        parent_fd = fd
    return chain


def _check_chain(chain: list[_Directory]) -> None:
    for directory in chain:
        expected = _state(directory.initial, exact=directory.private)
        if (
            _state(os.fstat(directory.fd), exact=directory.private) != expected
            or _state(_entry_stat(directory.name, directory.parent_fd), exact=directory.private) != expected
        ):
            raise BootArtifactError("The boot artifact directory path changed during inspection")


def _check_file(info: os.stat_result, pin: BootArtifactPin, directory: _Directory, qemu_uid: int | None) -> None:
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise BootArtifactError("Boot artifacts must be single-link regular files")
    if info.st_uid not in (pin.owner_uid, qemu_uid) or stat.S_IMODE(info.st_mode) != 0o444:
        raise BootArtifactError("Boot artifact differs from its enrolled owner or reviewed 0444 mode")
    if info.st_dev != directory.initial.st_dev:
        raise BootArtifactError("Boot artifact must be on the enrolled directory filesystem")
    if not 0 < info.st_size < MAX_BOOT_ARTIFACT_BYTES:
        raise BootArtifactError("Boot artifact size is outside the supported bounds")


def _hash_file(fd: int, size: int, *, budget: Budget | None = None) -> str:
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        if budget is not None:
            budget.check()
        data = os.read(fd, min(remaining, _CHUNK_BYTES))
        if not data:
            raise BootArtifactError("Boot artifact shortened during inspection")
        digest.update(data)
        remaining -= len(data)
    if budget is not None:
        budget.check()
    if os.read(fd, 1):
        raise BootArtifactError("Boot artifact grew during inspection")
    return digest.hexdigest()


def inspect_boot_artifacts(policy: BootArtifactsPolicy) -> BootArtifactsReceipt:
    """Check both pins against one anchor, with no guest or hypervisor interaction.

    Receipts compare stable facts across inspections. The operator must protect
    paths between inspection and consumption by the hypervisor.
    """
    return _inspect_boot_artifacts(policy, None)


def inspect_paused_boot_artifacts(
    policy: BootArtifactsPolicy, prepared: BootArtifactsReceipt, *, qemu_uid: int,
) -> BootArtifactsReceipt:
    """Verify the same inputs after libvirt has applied DAC ownership.

    Call only after verifying the bound QEMU process is paused, confined, and
    running as the enrolled UID. Libvirt may give that process DAC ownership
    and update ctime. The protected directory, mode, inode, size, mtime, and
    content digest still match preparation.
    """
    if not _valid_uid(qemu_uid) or qemu_uid == 0 or not isinstance(prepared, BootArtifactsReceipt):
        raise BootArtifactError("Paused boot inspection requires prepared receipts and a verified non-root QEMU owner")
    current = _inspect_boot_artifacts(policy, qemu_uid)
    normalized = []
    for before, after in ((prepared.kernel, current.kernel), (prepared.initrd, current.initrd)):
        if after.changed_ns < before.changed_ns or (
            after.owner_uid != qemu_uid and after.group_gid != before.group_gid
        ):
            raise BootArtifactError("Unexpected metadata change in paused boot artifact")
        normalized.append(replace(
            after, owner_uid=before.owner_uid, group_gid=before.group_gid, changed_ns=before.changed_ns,
        ))
    if replace(current, kernel=normalized[0], initrd=normalized[1]) != prepared:
        raise BootArtifactError("Boot file identities or content changed after run preparation")
    return current


def _inspect_boot_artifacts(policy: BootArtifactsPolicy, qemu_uid: int | None) -> BootArtifactsReceipt:
    with _open_boot_artifacts(policy, qemu_uid) as (_, _, receipt):
        return receipt


@contextmanager
def open_qemu_boot_inputs(policy: BootArtifactsPolicy, budget: Budget) -> Iterator[tuple[int, int, BootArtifactsReceipt]]:
    """Hold the pinned kernel and initrd FDs through an enrolled QEMU launch.

    The launch caller excludes concurrent writers with authority over these
    inodes. Only the held descriptors should be used to consume the files.
    """
    from .controller import Budget

    if type(policy) is not BootArtifactsPolicy:
        raise BootArtifactError("QEMU boot input pinning requires an exact enrolled policy")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
        raise BootArtifactError("QEMU boot input pinning requires a finite deadline")
    budget.check()
    with _open_boot_artifacts(policy, None, budget=budget) as pinned:
        yield pinned


@contextmanager
def _open_boot_artifacts(
    policy: BootArtifactsPolicy, qemu_uid: int | None, *, budget: Budget | None = None,
) -> Iterator[tuple[int, int, BootArtifactsReceipt]]:
    if not isinstance(policy, BootArtifactsPolicy):
        raise BootArtifactError("Boot artifact inspection requires an enrolled policy")
    directory_flags, file_flags = _linux_flags()
    with ExitStack() as stack:
        try:
            chain = _directory_chain(policy.directory, policy.directory_owner_uid, directory_flags, stack)
            parent = chain[-1]
            pins = (policy.kernel, policy.initrd)
            names = tuple(PurePosixPath(pin.path).name for pin in pins)
            identities = tuple(_entry_stat(name, parent.fd) for name in names)
            for info, pin in zip(identities, pins, strict=True):
                _check_file(info, pin, parent, qemu_uid)
            if os.path.samestat(*identities):
                raise BootArtifactError("Kernel and initrd must have distinct file identities")
            descriptors = []
            for info, name in zip(identities, names, strict=True):
                fd = os.open(name, file_flags, dir_fd=parent.fd)
                stack.callback(os.close, fd)
                if _state(os.fstat(fd), exact=True) != _state(info, exact=True):
                    raise BootArtifactError("A boot artifact changed while opening")
                if budget is not None and os.get_inheritable(fd):
                    raise BootArtifactError("An enrolled boot input was not opened close-on-exec")
                descriptors.append(fd)
            _check_chain(chain)
            receipts = []
            for fd, info, pin in zip(descriptors, identities, pins, strict=True):
                digest = _hash_file(fd, info.st_size, budget=budget)
                if digest != pin.sha256:
                    raise BootArtifactError("Boot artifact SHA-256 differs from its enrolled digest")
                receipts.append(BootArtifactReceipt(
                    pin.path, info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode),
                    info.st_size, digest, info.st_mtime_ns, info.st_ctime_ns,
                ))
            for fd, info, name in zip(descriptors, identities, names, strict=True):
                state = _state(info, exact=True)
                if _state(os.fstat(fd), exact=True) != state or _state(_entry_stat(name, parent.fd), exact=True) != state:
                    raise BootArtifactError("A boot artifact path or file changed during inspection")
            _check_chain(chain)
            if budget is not None:
                for descriptor in descriptors:
                    if os.lseek(descriptor, 0, os.SEEK_SET) != 0:
                        raise BootArtifactError("Could not rewind an enrolled boot input")
        except OSError as exc:
            if budget is not None and isinstance(exc, TimeoutError):
                raise
            raise BootArtifactError("An enrolled boot artifact or directory could not be safely opened or read") from exc
        if budget is not None:
            budget.check()
        directory = parent.initial
        receipt = BootArtifactsReceipt(
            policy.directory, directory.st_dev, directory.st_ino, directory.st_uid, directory.st_gid,
            stat.S_IMODE(directory.st_mode), *receipts,
        )
        yield descriptors[0], descriptors[1], receipt
