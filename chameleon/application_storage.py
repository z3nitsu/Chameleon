# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only admission and recovery estimates for shared application journals."""

from contextlib import ExitStack
import os
from pathlib import Path
import stat

from . import boot_artifacts
from .application_capacity import MAX_GUESTS
from .application_leases import pool_path
from .application_quarantine import require_healthy
from .config import ConfigurationError

_GUEST_BYTES = 2 * 1024**2
_GUEST_INODES = 64
_MARGIN_BYTES = 8 * 1024**2
_MARGIN_INODES = 128


class ReadOnlyJournal(ConfigurationError):
    """A valid filesystem sample cannot be used to admit journal writes."""


def _available(fd: int) -> tuple[int, int, int]:
    info = os.fstatvfs(fd)
    counters = (info.f_flag, info.f_frsize, info.f_bavail, info.f_blocks, info.f_favail, info.f_files)
    if (any(type(value) is not int or not 0 <= value < 2**64 - 1 for value in counters)
            or not info.f_frsize
            or info.f_bavail > info.f_blocks or info.f_favail > info.f_files):
        raise ConfigurationError("Journal filesystem has invalid capacity counters")
    if info.f_flag & os.ST_RDONLY:
        raise ReadOnlyJournal("Journal filesystem is read-only")
    return info.f_bavail * info.f_frsize, info.f_favail, info.f_frsize


def check_recovery_storage(receipts: list[tuple[str, int, int]]) -> None:
    """Check each pinned filesystem for the exact set of missing receipts."""
    devices: dict[int, list[tuple[str, int, int, int]]] = {}
    for machine, fd, size in receipts:
        free, inodes, unit = _available(fd)
        if size:
            # Each receipt occupies a separate inode and allocation units.
            required = ((size + unit - 1) // unit) * unit
            devices.setdefault(os.fstat(fd).st_dev, []).append((machine, required, free, inodes))

    shortages = []
    for entries in devices.values():
        names, sizes, available, remaining = zip(*entries, strict=True)
        machines = ", ".join(sorted(names))
        if sum(sizes) > min(available):
            shortages.append(f"free blocks for {machines}")
        if len(entries) > min(remaining):
            shortages.append(f"free inodes for {machines}")
    if shortages:
        raise ConfigurationError("Shared recovery needs " + " and ".join(sorted(shortages)))


def journal_capacity(roots: list[Path], reserved: int = 0) -> dict:
    """Charge one guest per root and all concurrent reservations on each filesystem."""
    if (type(roots) is not list or not 1 <= len(roots) <= MAX_GUESTS
            or type(reserved) is not int or not 0 <= reserved <= MAX_GUESTS
            or any(not isinstance(root, Path) or not boot_artifacts._canonical_path(root.as_posix())
                   for root in roots)):
        raise ConfigurationError("Invalid journal run roots or guest reservation")

    devices: dict[int, dict[str, int]] = {}
    try:
        flags, _ = boot_artifacts._linux_flags()
        uid = os.geteuid()
        if not uid:
            raise ConfigurationError("Journal capacity requires an unprivileged operator")
        with ExitStack() as stack:
            chains = []
            identities = set()
            for root in roots:
                if root.is_relative_to(pool_path(uid)):
                    raise ConfigurationError("Keep guest journals outside the shared reservation directory")
                chain = boot_artifacts._directory_chain(root.as_posix(), uid, flags, stack)
                chains.append(chain)
                leaf = chain[-1]
                info = leaf.initial
                key = info.st_dev, info.st_ino
                if stat.S_IMODE(info.st_mode) != 0o700 or key in identities:
                    raise ConfigurationError("Each guest requires a distinct private 0700 run root")
                identities.add(key)
                require_healthy(root, leaf.fd)
                space, inodes, _ = _available(leaf.fd)
                device = devices.setdefault(info.st_dev, {
                    "guests": 0, "reserved_guests": reserved, "free_bytes": space, "free_inodes": inodes,
                })
                device["guests"] += 1
                device["free_bytes"] = min(device["free_bytes"], space)
                device["free_inodes"] = min(device["free_inodes"], inodes)

            for chain in chains:
                if any((item.initial.st_dev, item.initial.st_ino) in identities for item in chain[:-1]):
                    raise ConfigurationError("Guest run roots must not overlap")
                boot_artifacts._check_chain(chain)
    except (boot_artifacts.BootArtifactError, OSError, AttributeError, OverflowError) as exc:
        raise ConfigurationError("Cannot verify Linux journal storage") from exc

    maximum = MAX_GUESTS
    fits = True
    for device in devices.values():
        count = device["guests"] + reserved
        device["required_bytes"] = _MARGIN_BYTES + count * _GUEST_BYTES
        device["required_inodes"] = _MARGIN_INODES + count * _GUEST_INODES
        capacity = min((device["free_bytes"] - _MARGIN_BYTES) // _GUEST_BYTES,
                       (device["free_inodes"] - _MARGIN_INODES) // _GUEST_INODES)
        fits = fits and count <= capacity
        maximum = min(maximum, max(0, capacity - reserved))
    return {"fits": fits, "estimated_max_guests": maximum, "filesystems": list(devices.values())}
