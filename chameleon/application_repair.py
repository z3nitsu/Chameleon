# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent application storage enrollment and restartable offline repair checks."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
from uuid import uuid4

from . import boot_artifacts as boot
from .application_integrity import JournalDamage, StorageQuarantined, checked, protected
from .application_leases import operator_pool
from .application_quarantine import JournalGuard, _fence_errors, guarded_registry
from .application_recovery import lock_root, publish_record
from .application_registry import Storage, _MARKER, _fallback, _present
from .application_witness import Witness, match, watch_root
from .config import ConfigurationError
from .evidence_manifest import canonical_json
from .linux_file_publication import rename_noreplace
from .operator_files import private_path


@contextmanager
def _locked(root: Path, *, create: bool = False) -> Iterator[tuple[Storage, Witness | None]]:
    if sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Require an unprivileged Linux storage operator")
    try:
        with ExitStack() as stack:
            root = private_path(root, "application runs")
            ticket = None if create else stack.enter_context(watch_root(root, "inspect"))
            chain, _, flags = lock_root(stack, root)
            storage = guarded_registry(stack, root, chain[-1].fd, flags, create=create)
            if storage is None:
                raise ConfigurationError("Enroll independent storage first")
            if not create:
                match(ticket, storage)
            with _fence_errors(root, storage.parent, storage.flags, JournalGuard(), {}, storage):
                yield storage, ticket
                boot._check_chain(chain, exact_private=False)
    except ConfigurationError:
        raise
    except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError) as exc:
        raise ConfigurationError("Cannot verify storage state. Preserve both filesystems") from exc


def enroll_storage(root: Path) -> dict:
    with _locked(root, create=True) as (storage, _):
        return {"ok": True, "enrollment_sha256": storage.enrollment}


def storage_health(root: Path) -> dict:
    with _locked(root) as (storage, ticket), ExitStack() as stack:
        storage.require_finished()
        root = root.absolute()
        storage.probe()
        _, pool = operator_pool(stack, create=False)
        fenced = (_present(storage.parent, _MARKER) or _present(storage.state, storage.fence)
                  or _present(storage.state, storage.ready) or pool is not None and _present(pool, _fallback(root)))
        result = {"ok": True, "quarantined": fenced, "enrollment_sha256": storage.enrollment}
        if ticket and ticket.existing:
            result.update(quarantined=True, incident_sha256=ticket.pin, witnessed_run=ticket.run_id)
        return result


def _active_inode(storage: Storage, stack: ExitStack) -> int | None:
    import fcntl

    if not _present(storage.parent, "active"):
        return None
    dirs, _ = boot._linux_flags()
    directory = os.open("active", dirs, dir_fd=storage.parent)
    stack.callback(os.close, directory)
    info = os.fstat(directory)
    if (info.st_dev != os.fstat(storage.parent).st_dev or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise JournalDamage("Unsafe repair journal directory")
    before = boot._entry_stat("console.raw", directory)
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1
            or before.st_dev != info.st_dev or stat.S_IMODE(before.st_mode) != 0o600):
        raise JournalDamage("Unsafe repair console")
    console = os.open("console.raw", storage.flags, dir_fd=directory)
    stack.callback(os.close, console)
    fcntl.flock(console, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if (not os.path.samestat(before, os.fstat(console))
            or not os.path.samestat(info, boot._entry_stat("active", storage.parent))):
        raise JournalDamage("Repair journal changed")
    return info.st_ino


def begin_repair(root: Path) -> dict:
    """Record durable intent before the operator takes the volume offline."""
    with _locked(root) as (storage, _), ExitStack() as stack:
        if _present(storage.state, storage.ready):
            raise StorageQuarantined("Explicit recovery is required after repair")
        inode = _active_inode(storage, stack)
        if not _present(storage.state, storage.pending):
            data = canonical_json(protected({"enrollment": storage.enrollment, "repair_id": uuid4().hex,
                                             "active_inode": inode}))
            publish_record(storage.state, storage.flags, storage.pending, data)
        raw = storage.record(storage.pending)
        if checked(raw)["active_inode"] != inode:
            raise JournalDamage("Pending repair journal changed")
        os.fsync(storage.state)
        return {"ok": True, "repair_sha256": sha256(raw).hexdigest(), "quarantined": True}


def finish_repair(root: Path, pin: str) -> dict:
    """Recheck storage after external repair. Only recovery can reopen admission."""
    with _locked(root) as (storage, _), ExitStack() as stack:
        pending = _present(storage.state, storage.pending)
        if pending == _present(storage.state, storage.ready):
            raise ConfigurationError("Require exactly one pending or rechecked repair")
        name = storage.pending if pending else storage.ready
        raw = storage.record(name)
        if sha256(raw).hexdigest() != pin or checked(raw)["active_inode"] != _active_inode(storage, stack):
            raise ConfigurationError("Repair pin or journal identity differs")
        storage.probe()
        if storage.record(name) != raw:
            raise JournalDamage("Storage repair record changed")
        if pending:
            rename_noreplace(storage.state, storage.pending, storage.ready)
        os.fsync(storage.state)
        if storage.record(storage.ready) != raw:
            raise JournalDamage("Rechecked repair record changed")
        return {"ok": True, "repair_sha256": pin, "quarantined": True}
