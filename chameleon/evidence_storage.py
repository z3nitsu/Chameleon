# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind an operator-prepared independent evidence root to one managed state."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from itertools import islice
from pathlib import Path

from .boot_artifacts import (
    BootArtifactError, _Directory, _canonical_path, _check_chain, _directory_chain, _entry_stat, _identity, _linux_flags, _state,
)
from .config import ConfigurationError
from .console_capture import LogIdentity
from .evidence_manifest import canonical_json


_CLAIM_DIRECTORY = ".chameleon-evidence"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_UINT64 = 2**64 - 1


def _bounded_positive(value: object) -> bool:
    return type(value) is int and 0 < value <= _MAX_UINT64


@dataclass(frozen=True, slots=True)
class EvidenceStoragePolicy:
    """The approved existing evidence directory and maximum filesystem totals."""

    directory: str
    directory_identity: LogIdentity
    capacity_bytes: int
    inode_capacity: int

    def __post_init__(self) -> None:
        if type(self.directory) is not str or not _canonical_path(self.directory):
            raise ConfigurationError("Independent evidence requires an absolute canonical Linux directory")
        if (
            type(self.directory_identity) is not LogIdentity
            or not _bounded_positive(self.directory_identity.device) or not _bounded_positive(self.directory_identity.inode)
            or not _bounded_positive(self.capacity_bytes) or not _bounded_positive(self.inode_capacity)
        ):
            raise ConfigurationError("Independent evidence requires a bounded device, inode and positive capacity limits")

    def claim_name(self, *, state_root: Path, state_identity: LogIdentity, deployment_sha256: str) -> str:
        """Derive the original claim marker without opening the enrolled mount."""
        return sha256(canonical_json({
            "schema_version": 1,
            "deployment_sha256": deployment_sha256,
            "state_root": state_root.as_posix(),
            "state_identity": asdict(state_identity),
            "evidence_storage": asdict(self),
        })).hexdigest()

    @classmethod
    def from_mapping(cls, value: object) -> EvidenceStoragePolicy:
        fields = {"directory", "directory_identity", "capacity_bytes", "inode_capacity"}
        if type(value) is not dict or value.keys() != fields:
            raise ConfigurationError("Independent evidence storage must contain exactly its enrolled fields")
        identity = value["directory_identity"]
        if type(identity) is not dict or identity.keys() != {"device", "inode"} or not all(map(_bounded_positive, identity.values())):
            raise ConfigurationError("The evidence directory identity needs its exact positive device and inode")
        return cls(value["directory"], LogIdentity(**identity), value["capacity_bytes"], value["inode_capacity"])


def _require_directory(info: os.stat_result, owner: int, device: int, inode: int) -> None:
    if (
        not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != owner
        or (info.st_dev, info.st_ino) != (device, inode)
    ):
        raise ConfigurationError("Independent evidence requires its original operator-owned 0700 directories")


def _names(directory_fd: int, flags: int) -> tuple[str, ...]:
    # The only comparisons are against empty or exactly one expected child.
    scan = os.open(".", flags, dir_fd=directory_fd)
    try:
        with os.scandir(scan) as entries:
            return tuple(entry.name for entry in islice(entries, 2))
    finally:
        os.close(scan)


def _lock_root(directory_fd: int, *, create: bool) -> None:
    import fcntl

    try:
        mode = fcntl.LOCK_EX if create else fcntl.LOCK_SH
        fcntl.flock(directory_fd, mode | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise ConfigurationError("The evidence root already has a claim operation in progress") from exc


def _private_child(root: _Directory, name: str, flags: int, stack: ExitStack) -> _Directory:
    initial = _entry_stat(name, root.fd)
    _require_directory(initial, root.initial.st_uid, root.initial.st_dev, initial.st_ino)
    descriptor = os.open(name, flags, dir_fd=root.fd)
    stack.callback(os.close, descriptor)
    if _state(os.fstat(descriptor), exact=True) != _state(initial, exact=True):
        raise ConfigurationError("The independent evidence claim changed while opening")
    return _Directory(name, root.fd, descriptor, initial, True)


def _refresh_directory(directory: _Directory) -> _Directory:
    observed = os.fstat(directory.fd)
    if _identity(observed) != _identity(directory.initial):
        raise ConfigurationError("The independent evidence directory changed during claim creation")
    return replace(directory, initial=observed)


@dataclass(frozen=True, slots=True)
class EvidenceStorageBinding:
    """An exact state identity, deployment and evidence-root claim."""

    policy: EvidenceStoragePolicy
    state_root: Path
    state_identity: LogIdentity
    deployment_sha256: str
    excluded_devices: frozenset[int] = frozenset()

    def __post_init__(self) -> None:
        if (
            type(self.policy) is not EvidenceStoragePolicy or not isinstance(self.state_root, Path)
            or not self.state_root.is_absolute() or type(self.state_identity) is not LogIdentity
            or type(self.deployment_sha256) is not str or _SHA256.fullmatch(self.deployment_sha256) is None
            or type(self.excluded_devices) is not frozenset
            or any(type(device) is not int or not 0 <= device <= _MAX_UINT64 for device in self.excluded_devices)
        ):
            raise ConfigurationError("Independent evidence requires exact state, deployment and excluded devices")
        if self.root.is_relative_to(self.state_root) or self.state_root.is_relative_to(self.root):
            raise ConfigurationError("Independent evidence and controller state paths must be disjoint")
        device = self.policy.directory_identity.device
        if device == self.state_identity.device or device in self.excluded_devices:
            raise ConfigurationError("Independent evidence cannot share a state, VM disk or log device")

    @property
    def root(self) -> Path:
        return Path(self.policy.directory)

    def _require_capacity(self, directory_fd: int) -> None:
        info = os.fstatvfs(directory_fd)
        if (
            info.f_flag & os.ST_RDONLY
            or not _bounded_positive(info.f_frsize) or not _bounded_positive(info.f_blocks) or not _bounded_positive(info.f_files)
            or info.f_blocks * info.f_frsize > self.policy.capacity_bytes or info.f_files > self.policy.inode_capacity
        ):
            raise ConfigurationError("The evidence filesystem must be writable with bounded total bytes and inodes")

    @contextmanager
    def _pinned(self) -> Iterator[tuple[list[_Directory], int]]:
        expected = self.policy.directory_identity
        state_identity = self.state_identity
        try:
            flags, _ = _linux_flags()
            if not _canonical_path(self.state_root.as_posix()):
                raise ConfigurationError("Independent evidence requires the exact canonical Linux state directory")
            with ExitStack() as stack:
                owner = os.geteuid()
                state = _directory_chain(self.state_root.as_posix(), owner, flags, stack)
                evidence = _directory_chain(self.policy.directory, owner, flags, stack)
                _require_directory(state[-1].initial, owner, state_identity.device, state_identity.inode)
                _require_directory(evidence[-1].initial, owner, expected.device, expected.inode)
                self._require_capacity(evidence[-1].fd)
                yield evidence, flags
                self._require_capacity(evidence[-1].fd)
                _check_chain(state)
                _check_chain(evidence)
        except (OSError, BootArtifactError) as exc:
            raise ConfigurationError("Could not verify the independent evidence and state directories") from exc

    def observe(self) -> None:
        """Verify both directory identities and the independent filesystem totals."""
        with self._pinned():
            pass

    @property
    def _claim_name(self) -> str:
        return self.policy.claim_name(
            state_root=self.state_root, state_identity=self.state_identity, deployment_sha256=self.deployment_sha256,
        )

    def _claim(self, *, create: bool, require_empty: bool) -> None:
        expected = self._claim_name
        with self._pinned() as (chain, flags), ExitStack() as stack:
            root = chain[-1]
            _lock_root(root.fd, create=create)
            try:
                _entry_stat(_CLAIM_DIRECTORY, root.fd)
            except FileNotFoundError:
                if not create:
                    raise ConfigurationError("The independent evidence root has no enrolled claim") from None
                if _names(root.fd, flags):
                    raise ConfigurationError("Independent evidence enrollment requires an empty preprovisioned root") from None
                os.mkdir(_CLAIM_DIRECTORY, mode=0o700, dir_fd=root.fd)
                root = chain[-1] = _refresh_directory(root)
            if require_empty and _names(root.fd, flags) != (_CLAIM_DIRECTORY,):
                raise ConfigurationError("Initializing independent evidence already contains data")
            claim = _private_child(root, _CLAIM_DIRECTORY, flags, stack)
            entries = _names(claim.fd, flags)
            if not entries and create:
                os.mkdir(expected, mode=0o700, dir_fd=claim.fd)
                claim = _refresh_directory(claim)
            elif entries != (expected,):
                raise ConfigurationError("The evidence root claim differs from this state or deployment")
            marker = _private_child(claim, expected, flags, stack)
            if _names(marker.fd, flags):
                raise ConfigurationError("The independent evidence claim marker contains unexpected files")
            if create:
                for directory in (marker, claim, root):
                    os.fsync(directory.fd)
            _check_chain([claim, marker])

    def bind(self, *, allow_new: bool) -> None:
        """Initialize an empty root or require its established exact claim."""
        if type(allow_new) is not bool:
            raise ConfigurationError("Evidence enrollment requires an explicit initialization selection")
        if allow_new:
            self._claim(create=True, require_empty=True)
        else:
            self.verify()

    def verify(self, *, require_empty: bool = False) -> None:
        """Read an established claim without requiring free blocks or writing files."""
        if type(require_empty) is not bool:
            raise ConfigurationError("Evidence claim verification requires an explicit emptiness selection")
        self._claim(create=False, require_empty=require_empty)
