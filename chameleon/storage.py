# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the bound offline QCOW2 file without opening guest data or backing paths."""

from __future__ import annotations

import os
import re
import stat
import struct
import sys
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import BinaryIO, cast

from .virtualization import LabBinding, PreflightError

_HEADER = struct.Struct(">4sIQIIQIIQQIIQQQQII")
_EXTENSION = struct.Struct(">II")
_SNAPSHOT = struct.Struct(">QIHHIIQII")
_FEATURE_NAMES = 0x6803F857
_MAX_SNAPSHOTS = 128
_MIN_CLUSTER_BITS = 9
# The header and refcount table each require at least one cluster.
MIN_QCOW2_BYTES = 2 << _MIN_CLUSTER_BITS
_MAX_INTEGER = (1 << 63) - 1
_WRITABLE_BY_OTHER = stat.S_IWGRP | stat.S_IWOTH


class StorageError(PreflightError):
    """The inspected file does not establish the required offline storage facts."""


def _require_storage_limits(owner_uid: int, max_file_bytes: int, max_virtual_bytes: int) -> None:
    ranges = (
        (owner_uid, 0, (1 << 32) - 2),
        (max_file_bytes, _HEADER.size, _MAX_INTEGER),
        (max_virtual_bytes, 512, _MAX_INTEGER),
    )
    if any(type(value) is not int or not low <= value <= high for value, low, high in ranges):
        raise StorageError("Invalid storage identity or size limit")


@dataclass(frozen=True, slots=True)
class StoragePolicy:
    """Identity and size limits enrolled separately by the lab operator."""

    lab_binding_sha256: str
    filesystem_device: int
    inode: int
    owner_uid: int
    max_file_bytes: int
    max_virtual_bytes: int

    def __post_init__(self) -> None:
        if not isinstance(self.lab_binding_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", self.lab_binding_sha256):
            raise StorageError("Storage policy needs the exact lab binding digest")
        if (
            type(self.filesystem_device) is not int or not 0 <= self.filesystem_device < 1 << 64
            or type(self.inode) is not int or not 1 <= self.inode < 1 << 64
        ):
            raise StorageError("Invalid storage identity or size limit")
        _require_storage_limits(self.owner_uid, self.max_file_bytes, self.max_virtual_bytes)

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> StoragePolicy:
        fields = ("filesystem_device", "inode", "owner_uid", "max_file_bytes", "max_virtual_bytes")
        if value.keys() != {*fields, "lab_binding_sha256"}:
            raise StorageError("Storage policy must contain exactly the enrolled identity and size fields")
        values = tuple(value[field] for field in fields)
        digest = value["lab_binding_sha256"]
        if not isinstance(digest, str) or not all(type(item) is int for item in values):
            raise StorageError("Storage policy needs a binding digest and integer identity and size fields")
        return cls(digest, *cast(tuple[int, int, int, int, int], values))


@dataclass(frozen=True, slots=True)
class Qcow2Metadata:
    virtual_bytes: int
    cluster_bytes: int
    snapshot_count: int
    snapshot_id: str


@dataclass(frozen=True, slots=True)
class DiskRevision:
    """Host fields compared only during a quiescent inspection."""

    group_gid: int
    mode: int
    modified_ns: int
    changed_ns: int

    @classmethod
    def from_stat(cls, info: os.stat_result) -> DiskRevision:
        return cls(info.st_gid, info.st_mode, info.st_mtime_ns, info.st_ctime_ns)


@dataclass(frozen=True, slots=True)
class StorageReceipt:
    lab_binding_sha256: str
    disk_path: str
    filesystem_device: int
    inode: int
    owner_uid: int
    file_bytes: int
    allocated_bytes: int
    qcow2: Qcow2Metadata
    checked_at_utc: str
    revision: DiskRevision = field(kw_only=True, repr=False)
    scope: str = field(default="offline-qcow2-metadata", init=False)
    live_containment_verified: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, object]:
        # Keep transient filesystem metadata out of the public receipt.
        report = asdict(self)
        del report["revision"]
        return report


def _read_at(stream: BinaryIO, offset: int, count: int, file_size: int) -> bytes:
    if offset < 0 or count < 0 or offset + count > file_size:
        raise StorageError("QCOW2 metadata extends outside the bound image")
    stream.seek(offset)
    data = stream.read(count)
    if len(data) != count:
        raise StorageError("QCOW2 metadata is truncated")
    return data


type _Extent = tuple[int, int]


def _table_range(offset: int, count: int, file_size: int, cluster: int) -> _Extent:
    if offset < cluster or offset % cluster or count < 1 or offset + count > file_size:
        raise StorageError("QCOW2 metadata table has an invalid range")
    return offset, offset + count


def _minimum_l1_bytes(virtual_size: int, cluster: int) -> int:
    # The supported profile excludes extended L2 entries. Each 8-byte L1
    # entry addresses a cluster of 8-byte L2 entries, one per guest cluster.
    span = cluster * (cluster // 8)
    return 8 * ((virtual_size + span - 1) // span)


def _l1_range(offset: int, entries: int, file_size: int, cluster: int, virtual_size: int) -> _Extent:
    if entries * 8 < _minimum_l1_bytes(virtual_size, cluster):
        raise StorageError("QCOW2 L1 table cannot cover the virtual disk")
    return _table_range(offset, entries * 8, file_size, cluster)


def _extensions(stream: BinaryIO, header_size: int, cluster: int, file_size: int) -> None:
    data = _read_at(stream, _HEADER.size, cluster - _HEADER.size, file_size)
    optional_size = header_size - _HEADER.size
    if any(data[:optional_size]):
        raise StorageError("QCOW2 uses unsupported optional header fields")
    cursor = optional_size
    saw_feature_names = False
    while cursor + _EXTENSION.size <= len(data):
        kind, size = _EXTENSION.unpack_from(data, cursor)
        cursor += _EXTENSION.size
        if kind == 0 and size == 0:
            return
        if kind != _FEATURE_NAMES or saw_feature_names or not size or size % 48:
            raise StorageError("QCOW2 contains an unsupported header extension")
        saw_feature_names = True
        cursor += (size + 7) & ~7
    raise StorageError("QCOW2 header extensions lack a bounded terminator")


def _snapshot_metadata(
    stream: BinaryIO, file_size: int, cluster: int, table: int, count: int, name: str, virtual_size: int
) -> tuple[str, list[_Extent]]:
    _table_range(table, _SNAPSHOT.size, file_size, cluster)
    extents = []
    end = table
    matches = []
    for _ in range(count):
        cursor = (end + 7) & ~7
        l1, l1_size, id_size, name_size, _, _, _, legacy_vm_state, extra_size = _SNAPSHOT.unpack(
            _read_at(stream, cursor, _SNAPSHOT.size, file_size)
        )
        if not 16 <= extra_size <= 1024 or not 1 <= id_size <= 256 or not 1 <= name_size <= 256:
            raise StorageError("QCOW2 snapshot metadata exceeds the supported bounds")
        body = _read_at(stream, cursor + _SNAPSHOT.size, extra_size + id_size + name_size, file_size)
        vm_state, snapshot_virtual_size = struct.unpack_from(">QQ", body)
        try:
            snapshot_id = body[extra_size:extra_size + id_size].decode("utf-8")
            snapshot_name = body[extra_size + id_size:].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StorageError("QCOW2 snapshot identifiers must be valid UTF-8") from exc
        if name in (snapshot_name, snapshot_id):
            if (
                snapshot_name != name or vm_state or legacy_vm_state or snapshot_virtual_size != virtual_size
                or not snapshot_id.isascii() or not snapshot_id.isprintable()
            ):
                raise StorageError("QCOW2 baseline must identify an unambiguous, offline snapshot of the bound size")
            matches.append(snapshot_id)
        extents.append(_l1_range(l1, l1_size, file_size, cluster, snapshot_virtual_size))
        end = cursor + _SNAPSHOT.size + len(body)
    if len(matches) != 1:
        raise StorageError("QCOW2 does not contain exactly one matching offline snapshot")
    extents.append((table, end))
    return matches[0], extents


def inspect_qcow2(stream: BinaryIO, *, file_size: int, snapshot_name: str, max_virtual_bytes: int) -> Qcow2Metadata:
    """Inspect the bounded metadata of the supported QCOW2 v3 profile."""
    (
        magic, version, backing_offset, backing_size, cluster_bits, virtual_size, encryption,
        l1_size, l1_offset, refcount_offset, refcount_clusters, snapshots, snapshot_offset,
        incompatible, compatible, autoclear, refcount_order, header_size,
    ) = _HEADER.unpack(_read_at(stream, 0, _HEADER.size, file_size))
    if magic != b"QFI\xfb" or version != 3 or not _MIN_CLUSTER_BITS <= cluster_bits <= 21:
        raise StorageError("Storage must be a supported QCOW2 version 3 image")
    if backing_offset or backing_size or encryption or incompatible or compatible or autoclear:
        raise StorageError("QCOW2 has backing storage, encryption, or unsupported feature bits")
    cluster = 1 << cluster_bits
    if not _HEADER.size <= header_size <= cluster - _EXTENSION.size or header_size % 8 or refcount_order > 6:
        raise StorageError("QCOW2 header geometry is invalid")
    if not 0 < virtual_size <= max_virtual_bytes or virtual_size % 512 or not 1 <= snapshots <= _MAX_SNAPSHOTS:
        raise StorageError("QCOW2 virtual size or number of snapshots is outside policy")
    active = _l1_range(l1_offset, l1_size, file_size, cluster, virtual_size)
    refcounts = _table_range(refcount_offset, refcount_clusters * cluster, file_size, cluster)
    _extensions(stream, header_size, cluster, file_size)
    snapshot_id, extents = _snapshot_metadata(
        stream, file_size, cluster, snapshot_offset, snapshots, snapshot_name, virtual_size,
    )
    ordered = sorted([active, refcounts, *extents])
    if any(end > start for (_, end), (start, _) in zip(ordered, ordered[1:])):
        raise StorageError("QCOW2 metadata tables overlap")
    return Qcow2Metadata(virtual_size, cluster, snapshots, snapshot_id)


def _open_disk(path: PurePosixPath, owner: int) -> int:
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open("/", directory_flags)
    try:
        for index, component in enumerate(path.parts[1:-1], start=1):
            child = os.open(component, directory_flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            info = os.fstat(descriptor)
            sticky_ancestor = info.st_uid == 0 and info.st_mode & stat.S_ISVTX and index < len(path.parts) - 2
            if info.st_uid not in {0, owner, os.geteuid()} or (info.st_mode & _WRITABLE_BY_OTHER and not sticky_ancestor):
                raise StorageError("The bound disk has a writable or untrusted ancestor directory")
        return os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=descriptor
        )
    finally:
        os.close(descriptor)


def _disk_facts(info: os.stat_result) -> tuple[int | DiskRevision, ...]:
    blocks = getattr(info, "st_blocks", None)
    if type(blocks) is not int or blocks < 0:
        raise StorageError("The bound disk has no valid filesystem allocation counter")
    return (
        info.st_dev, info.st_ino, info.st_uid, info.st_nlink, info.st_size, blocks, DiskRevision.from_stat(info),
    )


def _inspect_disk_metadata(
    stream: BinaryIO, info: os.stat_result, binding: LabBinding, policy: StoragePolicy,
) -> Qcow2Metadata:
    if (info.st_dev, info.st_ino, info.st_uid) != (policy.filesystem_device, policy.inode, policy.owner_uid):
        raise StorageError("Disk identity differs from the enrolled filesystem device, inode, or owner")
    if (
        not stat.S_ISREG(info.st_mode) or info.st_mode & _WRITABLE_BY_OTHER or info.st_nlink != 1
        or info.st_size > policy.max_file_bytes
    ):
        raise StorageError("Bound disk is linked, writable by other accounts, irregular, or oversized")
    image = inspect_qcow2(
        stream, file_size=info.st_size, snapshot_name=binding.snapshot_name, max_virtual_bytes=policy.max_virtual_bytes,
    )
    expected = _disk_facts(info)
    if _disk_facts(os.fstat(stream.fileno())) != expected:
        raise StorageError("The bound disk changed during storage inspection")
    # An ancestor can be replaced without changing the original open inode.
    # Walk the enrolled path again while the inspected descriptor is still held.
    current = _open_disk(PurePosixPath(binding.disk_path), policy.owner_uid)
    try:
        if any(_disk_facts(os.fstat(fd)) != expected for fd in (current, stream.fileno())):
            raise StorageError("The bound disk path or identity changed during storage inspection")
    finally:
        os.close(current)
    return image


def observe_storage_policy(
    binding: LabBinding, *, owner_uid: int, max_file_bytes: int, max_virtual_bytes: int,
) -> StoragePolicy:
    """Observe the protected offline disk identity for an exact reviewed lab binding."""
    if type(binding) is not LabBinding:
        raise StorageError("Storage observation requires an exact lab binding")
    _require_storage_limits(owner_uid, max_file_bytes, max_virtual_bytes)
    if sys.platform != "linux":
        raise StorageError("Storage preflight requires the Linux lab host")
    path = PurePosixPath(binding.disk_path)
    try:
        with os.fdopen(_open_disk(path, owner_uid), "rb") as stream:
            info = os.fstat(stream.fileno())
            policy = StoragePolicy(binding.sha256, info.st_dev, info.st_ino, owner_uid, max_file_bytes, max_virtual_bytes)
            _inspect_disk_metadata(stream, info, binding, policy)
    except OSError as exc:
        raise StorageError("The enrolled disk could not be safely opened or read") from exc
    return policy


def inspect_storage(binding: LabBinding, policy: StoragePolicy) -> StorageReceipt:
    """Inspect the exact enrolled file through a read-only Linux descriptor."""
    if type(binding) is not LabBinding or type(policy) is not StoragePolicy:
        raise StorageError("Storage inspection requires an exact lab binding and storage policy")
    if binding.sha256 != policy.lab_binding_sha256:
        raise StorageError("Storage policy belongs to a different lab binding")
    if sys.platform != "linux":
        raise StorageError("Storage preflight requires the Linux lab host")
    try:
        with os.fdopen(_open_disk(PurePosixPath(binding.disk_path), policy.owner_uid), "rb") as stream:
            info = os.fstat(stream.fileno())
            image = _inspect_disk_metadata(stream, info, binding, policy)
    except OSError as exc:
        raise StorageError("The enrolled disk could not be safely opened or read") from exc
    return StorageReceipt(
        binding.sha256, binding.disk_path, info.st_dev, info.st_ino, info.st_uid, info.st_size,
        info.st_blocks * 512, image, datetime.now(UTC).isoformat(), revision=DiskRevision.from_stat(info),
    )
