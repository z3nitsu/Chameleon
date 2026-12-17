# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the private disk measurement retained during a powered-off device check."""

import stat

from .controller import _is_journal_utc
from .evidence_manifest import EvidenceError, _fields, _unsigned
from .idle_storage import _STAT_BLOCK_BYTES
from .storage import (
    DiskRevision, Qcow2Metadata, StoragePolicy, StorageReceipt, _MAX_INTEGER, _MAX_SNAPSHOTS, _MIN_CLUSTER_BITS,
    _SNAPSHOT, _WRITABLE_BY_OTHER, _minimum_l1_bytes,
)
from .virtualization import LabBinding


def _revision(value: object) -> DiskRevision:
    row = _fields(value, "device disk revision", {"group_gid", "mode", "modified_ns", "changed_ns"})
    mode = _unsigned(row["mode"], "device disk mode", 0o177777)
    if not stat.S_ISREG(mode) or mode & _WRITABLE_BY_OTHER:
        raise EvidenceError("The recorded device disk has an unsupported file type or write permissions")
    return DiskRevision(
        _unsigned(row["group_gid"], "device disk group", (1 << 32) - 2), mode,
        _unsigned(row["modified_ns"], "device disk modification time", _MAX_INTEGER),
        _unsigned(row["changed_ns"], "device disk change time", _MAX_INTEGER),
    )


def _metadata(value: object, binding: LabBinding, policy: StoragePolicy, size: int) -> Qcow2Metadata:
    row = _fields(value, "device QCOW2 metadata", {"virtual_bytes", "cluster_bytes", "snapshot_count", "snapshot_id"})
    virtual = _unsigned(row["virtual_bytes"], "device virtual capacity", policy.max_virtual_bytes)
    cluster = _unsigned(row["cluster_bytes"], "device cluster size", 1 << 21)
    count = _unsigned(row["snapshot_count"], "device snapshot count", _MAX_SNAPSHOTS)
    identifier = row["snapshot_id"]
    if (
        not virtual or virtual % 512 or cluster < 1 << _MIN_CLUSTER_BITS or cluster & (cluster - 1)
        or not count or type(identifier) is not str or not 1 <= len(identifier) <= 256
        or not identifier.isascii() or not identifier.isprintable()
    ):
        raise EvidenceError("Invalid device disk geometry or snapshot metadata")

    # The snapshot table starts after the header cluster. Each entry has
    # at least 16 extra bytes and two nonempty strings. Only the last entry
    # may omit its alignment padding, and the selected entry can occur anywhere.
    minimum = _SNAPSHOT.size + 16 + 2
    selected = _SNAPSHOT.size + 16 + len(identifier) + len(binding.snapshot_name)
    aligned = (minimum + 7) & ~7
    table = (count - 1) * aligned + selected
    if count > 1:
        table = min(table, (count - 2) * aligned + ((selected + 7) & ~7) + minimum)
    # Each table starts on its own cluster. The active and selected L1
    # tables cover the bound size. Other snapshots need at least one entry.
    # Only the final table can end without padding to the next cluster.
    l1 = _minimum_l1_bytes(virtual, cluster)
    lengths = [table, l1, l1] + [8] * (count - 1)
    padding = [(-length) % cluster for length in lengths]
    required = 2 * cluster + sum(lengths) + sum(padding) - max(padding)
    if size < required:
        raise EvidenceError("The recorded disk cannot hold the required QCOW2 metadata")
    return Qcow2Metadata(virtual, cluster, count, identifier)


def read_device_storage(value: object, binding: LabBinding, policy: StoragePolicy) -> StorageReceipt:
    """Check a retained private StorageReceipt against enrollment without opening the disk."""
    if type(binding) is not LabBinding or type(policy) is not StoragePolicy or binding.sha256 != policy.lab_binding_sha256:
        raise EvidenceError("Device storage requires a matching lab binding and storage policy")
    row = _fields(value, "device disk measurement", {
        "scope", "live_containment_verified", "lab_binding_sha256", "disk_path", "filesystem_device", "inode",
        "owner_uid", "file_bytes", "allocated_bytes", "qcow2", "checked_at_utc", "revision",
    })
    checked = row["checked_at_utc"]
    if (
        type(row["scope"]) is not str or row["scope"] != "offline-qcow2-metadata"
        or row["live_containment_verified"] is not False or type(checked) is not str or not _is_journal_utc(checked)
    ):
        raise EvidenceError("Invalid device disk measurement scope or time")
    if (
        type(row["lab_binding_sha256"]) is not str or row["lab_binding_sha256"] != binding.sha256
        or type(row["disk_path"]) is not str or row["disk_path"] != binding.disk_path
        or any(type(row[key]) is not int or row[key] != getattr(policy, key)
               for key in ("filesystem_device", "inode", "owner_uid"))
    ):
        raise EvidenceError("The recorded device disk differs from its enrollment")
    size = _unsigned(row["file_bytes"], "device disk length", policy.max_file_bytes)
    allocated = _unsigned(row["allocated_bytes"], "device disk allocation", _MAX_INTEGER * _STAT_BLOCK_BYTES)
    if allocated % _STAT_BLOCK_BYTES:
        raise EvidenceError("The recorded device disk allocation is not block aligned")
    return StorageReceipt(
        binding.sha256, binding.disk_path, policy.filesystem_device, policy.inode, policy.owner_uid, size, allocated,
        _metadata(row["qcow2"], binding, policy, size), checked, revision=_revision(row["revision"]),
    )
