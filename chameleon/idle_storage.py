# SPDX-License-Identifier: GPL-3.0-or-later
"""Account for powered-off guest disks and direct-boot files during preflight."""

from collections.abc import Mapping
from dataclasses import asdict, dataclass
import os
import stat

from .boot_artifacts import BootArtifactReceipt, _PinnedBootArtifacts
from .storage import StorageReceipt
from .virtualization import PreflightError


_STAT_BLOCK_BYTES = 512


@dataclass(frozen=True, slots=True)
class _FileAllocation:
    logical_bytes: int
    allocated_bytes: int


@dataclass(frozen=True, slots=True)
class _GuestAllocation:
    lab_binding_sha256: str
    disk_checked_at_utc: str
    disk_virtual_bytes: int
    disk: _FileAllocation
    kernel: _FileAllocation
    initrd: _FileAllocation

    @property
    def total_allocated_bytes(self) -> int:
        return self.disk.allocated_bytes + self.kernel.allocated_bytes + self.initrd.allocated_bytes


@dataclass(frozen=True, slots=True)
class IdleStorageAllocation:
    """A path-free projection of the enrolled files observed in one idle check."""

    roles: tuple[tuple[str, _GuestAllocation], ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1, "scope": "idle-guest-storage", "stat_block_bytes": _STAT_BLOCK_BYTES,
            "roles": {
                role: {**asdict(item), "total_allocated_bytes": item.total_allocated_bytes}
                for role, item in self.roles
            },
            "total_allocated_bytes": sum(item.total_allocated_bytes for _, item in self.roles),
        }


def _boot_file(fd: int, expected: BootArtifactReceipt) -> _FileAllocation:
    try:
        info = os.fstat(fd)
    except OSError as exc:
        raise PreflightError("The boot file allocation is unavailable") from exc
    if (
        not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
        or (info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
            expected.filesystem_device, expected.inode, expected.owner_uid, expected.group_gid, expected.mode,
        )
        or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
            expected.file_bytes, expected.modified_ns, expected.changed_ns,
        )
    ):
        raise PreflightError("The measured boot descriptor differs from the verified file")
    blocks = getattr(info, "st_blocks", None)
    if type(blocks) is not int or blocks < 0:
        raise PreflightError("The boot file allocation counter is invalid")
    return _FileAllocation(info.st_size, blocks * _STAT_BLOCK_BYTES)


def observe_idle_storage(
    roles: Mapping[str, tuple[StorageReceipt, _PinnedBootArtifacts]],
) -> IdleStorageAllocation:
    """Use only verified disk observations and boot descriptors held by the caller.

    The caller must check the same disks again and revalidate all boot pins
    before publishing the report. Virtual capacity is never added to allocation.
    """
    if not roles:
        raise PreflightError("Idle storage requires at least one enrolled guest")
    seen = set()
    measurements = []
    for name, (disk, pins) in roles.items():
        boot = pins.receipt
        for item in (disk, boot.kernel, boot.initrd):
            identity = (item.filesystem_device, item.inode)
            if identity in seen:
                raise PreflightError("The idle guest inventory repeats a file identity")
            seen.add(identity)
        if (
            type(disk.allocated_bytes) is not int or disk.allocated_bytes < 0
            or disk.allocated_bytes % _STAT_BLOCK_BYTES
        ):
            raise PreflightError("The guest disk allocation counter is invalid")
        measurements.append((name, _GuestAllocation(
            disk.lab_binding_sha256, disk.checked_at_utc, disk.qcow2.virtual_bytes,
            _FileAllocation(disk.file_bytes, disk.allocated_bytes),
            _boot_file(pins.kernel_fd, boot.kernel), _boot_file(pins.initrd_fd, boot.initrd),
        )))
    return IdleStorageAllocation(tuple(measurements))
