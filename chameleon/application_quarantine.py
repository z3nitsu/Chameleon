# SPDX-License-Identifier: GPL-3.0-or-later
"""Fence an unhealthy run root until explicit recovery verifies its journal."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import errno
from hashlib import sha256
import os
from pathlib import Path
import re

from . import boot_artifacts as boot
from .application_integrity import JournalDamage, StorageQuarantined, checked, protected
from .application_leases import operator_pool
from .application_recovery import _read, publish_record
from .evidence_manifest import canonical_json

_MARKER = ".quarantine.json"
_BLOCKED = "Guest storage is quarantined. Check storage and evidence, then run explicit recovery"


def _fallback(root: Path) -> str:
    return "quarantine-" + sha256(os.fsencode(root)).hexdigest()


def _present(fd: int, name: str) -> bool:
    try:
        boot._entry_stat(name, fd)
    except FileNotFoundError:
        return False
    return True


def require_healthy(root: Path, parent: int) -> None:
    with ExitStack() as stack:
        _, pool = operator_pool(stack, create=False)
        if _present(parent, _MARKER) or (pool is not None and _present(pool, _fallback(root))):
            raise StorageQuarantined(_BLOCKED)


def _unhealthy(exc: BaseException | None) -> bool:
    while exc is not None:
        if isinstance(exc, JournalDamage):
            return True
        if isinstance(exc, OSError) and exc.errno in {
            errno.EIO, errno.EROFS, errno.ESTALE, getattr(errno, "EUCLEAN", -1),
        }:
            return True
        exc = exc.__cause__
    return False


@dataclass
class JournalGuard:
    run_id: str | None = None
    digest: str | None = None

    def identify(self, run_id: str, digest: str | None = None) -> None:
        if self.run_id is not None and self.run_id != run_id:
            raise JournalDamage("Quarantined run identity differs")
        if self.digest is not None and digest is not None and self.digest != digest:
            raise JournalDamage("Quarantined receipt digest differs")
        self.run_id = run_id
        self.digest = digest or self.digest


def _mark(root: Path, parent: int, flags: int, guard: JournalGuard) -> None:
    try:
        inode = boot._entry_stat("active", parent).st_ino
    except FileNotFoundError:
        inode = None
    except OSError:
        inode = 0
    raw = canonical_json(protected({"run_id": guard.run_id, "receipt_sha256": guard.digest,
                                    "active_inode": inode}))

    try:
        publish_record(parent, flags, _MARKER, raw)
    except FileExistsError:
        return
    except (OSError, JournalDamage):
        # The journal filesystem itself may already be read-only.
        with ExitStack() as stack:
            top, pool = operator_pool(stack, create=True)
            if pool is None:
                raise StorageQuarantined("Cannot pin the operator quarantine directory")
            publish_record(pool, flags, _fallback(root), raw)
            os.fsync(top)


def _renamed_run(parent: int, inode: int) -> str:
    # A damaged start record can leave the original run ID unknown. Recovery
    # may since have restored it and crashed after the final directory rename.
    with os.scandir(parent) as entries:
        for i, entry in enumerate(entries):
            if i >= 4096:
                break
            if entry.inode() == inode and re.fullmatch("[a-f0-9]{32}", entry.name):
                return entry.name
    raise JournalDamage("Cannot locate the quarantined journal")


@contextmanager
def _fence_errors(
    root: Path, parent: int, flags: int, guard: JournalGuard, markers: dict[tuple[int, str], bytes],
) -> Iterator[None]:
    try:
        yield
    except (OSError, ValueError) as exc:
        if _unhealthy(exc):
            try:
                if not any(_present(fd, name) for fd, name in markers):
                    _mark(root, parent, flags, guard)
            except (ValueError, OSError) as marker_error:
                raise StorageQuarantined("Cannot persist quarantine. Isolate this run root for inspection") from marker_error
        raise


@contextmanager
def guard_storage(
    root: Path, parent: int, flags: int, *, verify: Callable[[Path, str | None], None] | None = None,
) -> Iterator[JournalGuard]:
    """Run under the root lease. Only explicit, successful reconciliation may clear a fence."""
    guard = JournalGuard()
    markers: dict[tuple[int, str], bytes] = {}
    with ExitStack() as stack, _fence_errors(root, parent, flags, guard, markers):
        _, pool = operator_pool(stack, create=False)
        for fd, name in ((parent, _MARKER), (pool, _fallback(root))):
            if fd is None or not _present(fd, name):
                continue
            if verify is None:
                raise StorageQuarantined(_BLOCKED)
            raw = _read(fd, flags, name)
            markers[fd, name] = raw
            record = checked(raw, required=True)
            run_id, digest = record["run_id"], record["receipt_sha256"]
            inode = record["active_inode"]
            if (record.keys() != {"run_id", "receipt_sha256", "active_inode", "integrity"}
                    or inode is not None and (type(inode) is not int or inode < 0)
                    or run_id is not None and not re.fullmatch("[a-f0-9]{32}", run_id)
                    or digest is not None and (not run_id or not re.fullmatch("[a-f0-9]{64}", digest))):
                raise JournalDamage("Invalid quarantine record")
            if _present(parent, "active"):
                if inode and boot._entry_stat("active", parent).st_ino != inode:
                    raise JournalDamage("Quarantined journal was replaced")
            else:
                if inode is not None and not run_id:
                    run_id = _renamed_run(parent, inode)
                if run_id:
                    verify(root / run_id, digest)
            if run_id:
                guard.identify(run_id, digest)
        yield guard
        for (fd, name), raw in markers.items():
            if _read(fd, flags, name) != raw:
                raise JournalDamage("Quarantine record changed")
            os.unlink(name, dir_fd=fd)
            os.fsync(fd)
