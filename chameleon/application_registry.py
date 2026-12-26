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
_WITNESS = "CHAMELEON_STORAGE_WITNESS"
_LOCAL = ".storage.json"
_ENROLLING = ".storage-pending.json"
_ARCHIVE = ".backup.json"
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
    witness: int | None = None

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
            if self.witness is not None:
                _probe(self.witness, self.flags, self.enrollment)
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


def _auxiliary(stack: ExitStack, setting: str, *separate: Path) -> int:
    if not setting or not boot._canonical_path(setting):
        raise StorageQuarantined("Require an absolute private storage directory")
    path = Path(setting)
    uid = os.geteuid()
    if (not uid or path.is_relative_to(pool_path(uid))
            or any(path.is_relative_to(p) or p.is_relative_to(path) for p in separate)):
        raise ConfigurationError("Require separate private journal and state directories")
    dirs, _ = boot._linux_flags()
    # Other roots publish records concurrently. Pin this directory's identity
    # and permissions while each binding and incident gets exact file checks.
    chain = boot._directory_chain(setting, uid, dirs, stack, exact_private=False)
    if stat.S_IMODE(chain[-1].initial.st_mode) != 0o700:
        raise ConfigurationError("Require a private 0700 storage state directory")
    stack.callback(boot._check_chain, chain, exact_private=False)
    return chain[-1].fd


def _domains(stack: ExitStack, root: Path, parent: int) -> tuple[dict, list[int]]:
    setting = os.environ.get(_STATE)
    third = os.environ.get(_WITNESS)
    if not setting or not boot._canonical_path(setting):
        raise StorageQuarantined("Set CHAMELEON_STORAGE_STATE to the original private state directory")
    path = Path(setting)
    state = _auxiliary(stack, setting, root)
    _check_devices(parent, state)
    identity = {"version": 1, "uid": os.geteuid(), "root": _identity(parent, root), "state": _identity(state, path)}
    peers = [state]
    if third is not None:
        witness = _auxiliary(stack, third, root, path)
        _check_devices(parent, witness)
        _check_devices(state, witness)
        identity.update(version=2, witness=_identity(witness, Path(third)))
        peers.append(witness)
    return identity, peers


def prepare_replacement(root: Path, parent: int, flags: int, vault: int) -> str:
    """Seed an unpublished journal inode for its final path, without touching existing bindings."""
    with ExitStack() as stack:
        identity, peers = _domains(stack, root, parent)
        if len(peers) != 2:
            raise ConfigurationError("Restore requires both quarantine and witness storage")
        for fd in (parent, *peers):
            _check_devices(vault, fd)
        if any(_present(fd, "binding-" + _key(root)) for fd in peers):
            raise StorageQuarantined("Replacement path already has storage bindings")
        raw = canonical_json(protected({**identity, "token": uuid4().hex}))
        pin = sha256(raw).hexdigest()
        Storage(parent, peers[0], flags, pin, peers[1]).probe()
        publish_record(parent, flags, _ENROLLING, raw)
        return pin


def open_registry(
    stack: ExitStack, root: Path, parent: int, flags: int, *, create: bool = False,
) -> Storage | None:
    """Pin both sides of enrollment. Never obtain an operator path from a damaged journal."""
    if _present(parent, _ARCHIVE):
        raise StorageQuarantined("Backup storage cannot serve as a live journal")
    local = _present(parent, _LOCAL)
    pending = _present(parent, _ENROLLING)
    if _STATE not in os.environ and _WITNESS not in os.environ and not local and not pending and not create:
        return None
    identity, peers = _domains(stack, root, parent)
    state, witness = peers[0], peers[1] if len(peers) == 2 else None
    peer = "binding-" + _key(root)
    existing = {fd for fd in peers if _present(fd, peer)}
    if (local and (pending or len(existing) != len(peers)) or existing and not (local or pending)
            or not create and not local):
        raise StorageQuarantined("Incomplete independent storage enrollment")
    if local or pending:
        raw = _read(parent, flags, _LOCAL if local else _ENROLLING)
        token = checked(raw, required=True).get("token")
        if (not isinstance(token, str) or not re.fullmatch("[a-f0-9]{32}", token)
                or raw != canonical_json(protected({**identity, "token": token}))):
            raise StorageQuarantined("Storage enrollment identity changed")
    else:
        raw = canonical_json(protected({**identity, "token": uuid4().hex}))
        publish_record(parent, flags, _ENROLLING, raw)
    if any(_read(fd, flags, peer) != raw for fd in existing):
        raise StorageQuarantined("Storage enrollment records disagree")
    if create:
        for fd in peers:
            if fd not in existing:
                publish_record(fd, flags, peer, raw)
            os.fsync(fd)
            if _read(fd, flags, peer) != raw:
                raise StorageQuarantined("Storage enrollment changed during publication")
        if not local:
            rename_noreplace(parent, _ENROLLING, _LOCAL)
        os.fsync(parent)
    if _read(parent, flags, _LOCAL) != raw:
        raise StorageQuarantined("Storage enrollment record changed")
    return Storage(parent, state, flags, sha256(raw).hexdigest(), witness)
