# SPDX-License-Identifier: GPL-3.0-or-later
"""Fence an unhealthy run root until explicit recovery verifies its journal."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import errno
import os
from pathlib import Path
import re

from . import boot_artifacts as boot
from .application_integrity import JournalDamage, StorageQuarantined, checked, protected
from .application_leases import operator_pool
from .application_recovery import _read, publish_record
from .application_registry import Storage, _MARKER, _fallback, _present, open_registry
from .application_witness import Witness, match, pending
from .evidence_manifest import canonical_json

_BLOCKED = "Guest storage is quarantined. Check storage and evidence, then run explicit recovery"


def require_healthy(root: Path, parent: int) -> None:
    with ExitStack() as stack:
        _, flags = boot._linux_flags()
        storage = open_registry(stack, root, parent, flags)
        if storage:
            storage.require_finished()
            if storage.witness is not None and pending(storage.witness, storage.enrollment):
                raise StorageQuarantined(_BLOCKED)
            if _present(storage.state, storage.fence) or _present(storage.state, storage.ready):
                raise StorageQuarantined(_BLOCKED)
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


def _mark(root: Path, parent: int, flags: int, guard: JournalGuard, storage: Storage | None) -> None:
    try:
        inode = boot._entry_stat("active", parent).st_ino
    except FileNotFoundError:
        inode = None
    except OSError:
        inode = 0
    record = {"run_id": guard.run_id, "receipt_sha256": guard.digest, "active_inode": inode}
    if storage:
        try:
            raw = canonical_json(protected({**record, "enrollment": storage.enrollment}))
            publish_record(storage.state, flags, storage.fence, raw)
            return
        except FileExistsError:
            return
        except (OSError, JournalDamage):
            # Preserve a local fence too if the independent device is failing.
            pass

    raw = canonical_json(protected(record))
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
    storage: Storage | None,
) -> Iterator[None]:
    try:
        yield
    except (OSError, ValueError) as exc:
        if _unhealthy(exc):
            try:
                if not any(_present(fd, name) for fd, name in markers):
                    _mark(root, parent, flags, guard, storage)
            except (ValueError, OSError) as marker_error:
                raise StorageQuarantined("Cannot persist quarantine. Isolate this run root for inspection") from marker_error
        raise


def guarded_registry(
    stack: ExitStack, root: Path, parent: int, flags: int, *, create: bool = False,
) -> Storage | None:
    # Until the independent directory has been authenticated, only the
    # already locked root and operator pool can hold a trustworthy marker.
    with _fence_errors(root, parent, flags, JournalGuard(), {}, None):
        return open_registry(stack, root, parent, flags, create=create)


@contextmanager
def guard_storage(
    root: Path, parent: int, flags: int, *, verify: Callable[[Path, str | None], None] | None = None,
    witness: Witness | None = None,
) -> Iterator[JournalGuard]:
    """Run under the root lease. Only explicit, successful reconciliation may clear a fence."""
    guard = JournalGuard()
    markers: dict[tuple[int, str], bytes] = {}
    with ExitStack() as stack:
        storage = guarded_registry(stack, root, parent, flags)
        match(witness, storage)
        pool_handles = stack.enter_context(ExitStack())
        stack.enter_context(_fence_errors(root, parent, flags, guard, markers, storage))
        _, pool = operator_pool(pool_handles, create=False)
        locations = [(parent, _MARKER), (pool, _fallback(root))]
        if storage:
            storage.require_finished()
            locations.extend([(storage.state, storage.fence), (storage.state, storage.ready)])
        if witness and witness.run_id:
            guard.identify(witness.run_id)
            if verify is None:
                raise StorageQuarantined(_BLOCKED)
            if not _present(parent, "active"):
                verify(root / witness.run_id, None)
        for fd, name in locations:
            if fd is None or not _present(fd, name):
                continue
            if verify is None:
                raise StorageQuarantined(_BLOCKED)
            repaired = storage is not None and name == storage.ready
            raw = storage.record(name) if repaired else _read(fd, flags, name)
            markers[fd, name] = raw
            record = checked(raw, required=True)
            external = storage is not None and fd == storage.state
            if external and record.pop("enrollment", None) != storage.enrollment:
                raise JournalDamage("Quarantine enrollment changed")
            if repaired:
                record.pop("repair_id")
                record.update(run_id=None, receipt_sha256=None)
            run_id, digest = record["run_id"], record["receipt_sha256"]
            inode = record["active_inode"]
            if (record.keys() != {"run_id", "receipt_sha256", "active_inode", "integrity"}
                    or inode is not None and (type(inode) is not int or inode < 0)
                    or run_id is not None and not re.fullmatch("[a-f0-9]{32}", run_id)
                    or digest is not None and (not run_id or not re.fullmatch("[a-f0-9]{64}", digest))):
                raise JournalDamage("Invalid quarantine record")
            if _present(parent, "active"):
                if (repaired and inode is None) or (inode and boot._entry_stat("active", parent).st_ino != inode):
                    raise JournalDamage("Quarantined journal was replaced")
            else:
                if inode is not None and not run_id:
                    run_id = _renamed_run(parent, inode)
                if run_id:
                    verify(root / run_id, digest)
            if run_id:
                guard.identify(run_id, digest)
        if storage:
            storage.probe()
        yield guard
        if storage and (markers or witness and witness.existing):
            storage.probe()
        for (fd, name), raw in markers.items():
            if _read(fd, flags, name) != raw:
                raise JournalDamage("Quarantine record changed")
            try:
                os.unlink(name, dir_fd=fd)
                os.fsync(fd)
            except OSError as exc:
                # Even a space or quota error here can leave the last marker
                # absent. Re-establish the fence before returning the failure.
                raise JournalDamage("Quarantine clearance was not synchronized") from exc
