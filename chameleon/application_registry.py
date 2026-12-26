# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind a private run root to independent storage and verify live filesystem operations."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from . import boot_artifacts as boot
from .application_integrity import JournalDamage, StorageQuarantined, checked, protected
from .application_leases import pool_path
from .application_recovery import _read, _require_writable, publish_record
from .config import ConfigurationError
from .evidence_manifest import canonical_json
from .linux_file_publication import rename_noreplace

_STATE = "CHAMELEON_STORAGE_STATE"
_LOCAL = ".storage.json"
_ENROLLING = ".storage-pending.json"
_MARKER = ".quarantine.json"
_PENDING = "Storage repair is pending. Finish the pinned repair before recovery"


def _key(root: Path) -> str:
    return sha256(os.fsencode(root)).hexdigest()


def _fallback(root: Path) -> str:
    return "quarantine-" + _key(root)


def _present(fd: int, name: str) -> bool:
    try:
        boot._entry_stat(name, fd)
    except FileNotFoundError:
        return False
    return True


def _check_devices(parent: int, state: int) -> None:
    if (os.fstat(parent).st_dev == os.fstat(state).st_dev
            or os.fstatvfs(parent).f_fsid == os.fstatvfs(state).f_fsid):
        raise ConfigurationError("Keep quarantine state on an independent filesystem")
    # A distinct device number alone would also admit a temporary RAM mount.
    with open(f"/proc/self/fdinfo/{state}", encoding="ascii") as info:
        mount, = [row.split()[1] for row in info if row.startswith("mnt_id:")]
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as mounts:
        entry, = [row.split() for row in mounts if row.startswith(mount + " ")]
    if entry[entry.index("-") + 1] not in {"ext4", "xfs", "btrfs", "f2fs"}:
        raise ConfigurationError("Use a supported persistent local filesystem for quarantine state")


def _probe(directory: int, flags: int, enrollment: str) -> None:
    """Exercise creation, sync, rename, readback and removal on the locked filesystem."""
    _require_writable(directory)
    name = ".probe-" + enrollment

    def remove(raw: bytes) -> None:
        before = boot._entry_stat(name, directory)
        if (_read(directory, flags, name) != raw
                or not os.path.samestat(before, boot._entry_stat(name, directory))):
            raise JournalDamage("Storage probe changed")
        os.unlink(name, dir_fd=directory)
        os.fsync(directory)

    if _present(directory, name):
        # Resume only our own completed probe after a controller interruption.
        old = _read(directory, flags, name)
        prior = checked(old, required=True)
        if (prior.keys() != {"probe", "enrollment", "integrity"} or prior["enrollment"] != enrollment
                or not re.fullmatch("[a-f0-9]{32}", prior["probe"])):
            raise JournalDamage("Invalid interrupted storage probe")
        remove(old)
    raw = canonical_json(protected({"probe": uuid4().hex, "enrollment": enrollment}))
    publish_record(directory, flags, name, raw)
    remove(raw)
    _require_writable(directory)


@dataclass(frozen=True)
class Storage:
    parent: int
    state: int
    flags: int
    enrollment: str

    @property
    def fence(self) -> str:
        return "quarantine-" + self.enrollment

    @property
    def pending(self) -> str:
        return "repair-" + self.enrollment

    @property
    def ready(self) -> str:
        return "rechecked-" + self.enrollment

    def require_finished(self) -> None:
        if _present(self.state, self.pending):
            raise StorageQuarantined(_PENDING)

    def probe(self) -> None:
        try:
            for directory in (self.state, self.parent):
                _probe(directory, self.flags, self.enrollment)
        except (OSError, ValueError) as exc:
            raise JournalDamage("Storage health check failed. Inspect both filesystems") from exc

    def record(self, name: str) -> bytes:
        raw = _read(self.state, self.flags, name)
        data = checked(raw, required=True)
        if (data.keys() != {"enrollment", "repair_id", "active_inode", "integrity"}
                or data["enrollment"] != self.enrollment or not re.fullmatch("[a-f0-9]{32}", data["repair_id"])
                or data["active_inode"] is not None and (
                    type(data["active_inode"]) is not int or data["active_inode"] <= 0)):
            raise JournalDamage("Invalid storage repair record")
        return raw


def _identity(fd: int, path: Path) -> dict:
    return {"path_sha256": _key(path), "inode": os.fstat(fd).st_ino, "filesystem": os.fstatvfs(fd).f_fsid}


def open_registry(
    stack: ExitStack, root: Path, parent: int, flags: int, *, create: bool = False,
) -> Storage | None:
    """Pin both sides of enrollment. Never obtain an operator path from a damaged journal."""
    setting = os.environ.get(_STATE)
    local = _present(parent, _LOCAL)
    pending = _present(parent, _ENROLLING)
    if setting is None and not local and not pending and not create:
        return None
    if not setting or not boot._canonical_path(setting):
        raise StorageQuarantined("Set CHAMELEON_STORAGE_STATE to the original private state directory")
    path = Path(setting)
    uid = os.geteuid()
    if (not uid or path.is_relative_to(root) or root.is_relative_to(path)
            or path.is_relative_to(pool_path(uid))):
        raise ConfigurationError("Require separate private journal and state directories")
    dirs, _ = boot._linux_flags()
    chain = boot._directory_chain(setting, uid, dirs, stack)
    state = chain[-1].fd
    if stat.S_IMODE(chain[-1].initial.st_mode) != 0o700:
        raise ConfigurationError("Require a private 0700 storage state directory")
    _check_devices(parent, state)
    peer = "binding-" + _key(root)
    exists = _present(state, peer)
    if (local and (pending or not exists) or exists and not (local or pending)
            or not create and not (local and exists)):
        raise StorageQuarantined("Incomplete independent storage enrollment")
    identity = {"version": 1, "uid": uid, "root": _identity(parent, root), "state": _identity(state, path)}
    if local or pending:
        raw = _read(parent, flags, _LOCAL if local else _ENROLLING)
        token = checked(raw, required=True).get("token")
        if (not isinstance(token, str) or not re.fullmatch("[a-f0-9]{32}", token)
                or raw != canonical_json(protected({**identity, "token": token}))):
            raise StorageQuarantined("Storage enrollment identity changed")
    else:
        raw = canonical_json(protected({**identity, "token": uuid4().hex}))
        publish_record(parent, flags, _ENROLLING, raw)
    if not exists:
        publish_record(state, flags, peer, raw)
    if _read(state, flags, peer) != raw:
        raise StorageQuarantined("Storage enrollment records disagree")
    if create:
        os.fsync(state)
        if not local:
            rename_noreplace(parent, _ENROLLING, _LOCAL)
        os.fsync(parent)
    if _read(parent, flags, _LOCAL) != raw:
        raise StorageQuarantined("Storage enrollment record changed")
    stack.callback(boot._check_chain, chain, exact_private=False)
    return Storage(parent, state, flags, sha256(raw).hexdigest())
