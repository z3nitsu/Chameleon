# SPDX-License-Identifier: GPL-3.0-or-later
"""Capture and restore private, powered-off Windows machine state on Linux."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import stat
from time import monotonic
from typing import Literal
from uuid import uuid4

from . import boot_artifacts as boot
from .application_storage import _available
from .config import ConfigurationError
from .controller import Budget
from .evidence_manifest import canonical_json
from .linux_file_publication import rename_noreplace
from .windows_deployment import MAX_DISK_BYTES, read_deployment, require_operator
from .windows_inputs import INPUT_LIMITS


_LIMITS = {"disk.raw": MAX_DISK_BYTES, "uefi-vars.fd": INPUT_LIMITS["uefi_vars"], "tpm2-00.permall": 16 * 1024**2}
_STAGING = ".chameleon-cold-"
_CHUNK = 1024**2


def _require(condition: bool) -> None:
    if not condition:
        raise ConfigurationError("Windows machine state is incomplete, unsafe or changed during inspection")


def _path(value: str) -> PurePosixPath:
    if not boot._canonical_path(value) or any(part.startswith(_STAGING) for part in value.split("/")):
        raise ConfigurationError("Use a canonical absolute Linux path outside snapshot staging")
    return PurePosixPath(value)


def _open(stack: ExitStack, parent: int, name: str, flags: int) -> int:
    fd = os.open(name, flags, 0o600, dir_fd=parent)
    stack.callback(os.close, fd)
    _require(not os.get_inheritable(fd))
    return fd


def _inventory(directory: int) -> set[str]:
    found = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            _require(entry.name in _LIMITS or entry.name == ".lock")
            _require(entry.name not in found)
            found.add(entry.name)
    return found


@dataclass(frozen=True)
class _File:
    fd: int
    info: os.stat_result

    def check(self, directory: int, name: str) -> None:
        expected = boot._state(self.info, exact=True)
        _require(boot._state(os.fstat(self.fd), exact=True) == expected)
        _require(boot._state(boot._entry_stat(name, directory), exact=True) == expected)

    def digest(self, budget: Budget) -> str:
        os.lseek(self.fd, 0, os.SEEK_SET)
        return boot._hash_file(self.fd, self.info.st_size, check_budget=budget.check)


def _check_set(directory: int, files: dict[str, _File]) -> None:
    _require(_inventory(directory) == files.keys())
    for name, item in files.items():
        item.check(directory, name)


def _open_state(stack: ExitStack, directory: int, flags: int, mode: int, *, capture: bool) -> dict[str, _File]:
    import fcntl

    fcntl.flock(directory, fcntl.LOCK_SH | fcntl.LOCK_NB)
    names = _inventory(directory)
    _require(names == _LIMITS.keys() or (capture and names == {*_LIMITS, ".lock"}))
    files = {}
    for name in sorted(names):
        info = boot._entry_stat(name, directory)
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                 and info.st_dev == os.fstat(directory).st_dev and stat.S_IMODE(info.st_mode) == mode)
        if name == ".lock":
            # swtpm leaves an empty lock file after a cold shutdown. Never clone it.
            _require(info.st_size == 0)
        else:
            _require(0 < info.st_size <= _LIMITS[name] and (name != "disk.raw" or info.st_size % 512 == 0))
        fd = _open(stack, directory, name, flags)
        files[name] = _File(fd, info)
        files[name].check(directory, name)
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        fcntl.lockf(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    return files


def _copy(source: _File, fd: int, budget: Budget) -> None:
    os.lseek(source.fd, 0, os.SEEK_SET)
    remaining = source.info.st_size
    while remaining:
        budget.check()
        data = os.read(source.fd, min(remaining, _CHUNK))
        _require(bool(data))
        remaining -= len(data)
        if data.count(0) == len(data):
            os.lseek(fd, len(data), os.SEEK_CUR)
            continue
        pending = memoryview(data)
        while pending:
            budget.check()
            written = os.write(fd, pending)
            _require(0 < written <= len(pending))
            pending = pending[written:]
    _require(not os.read(source.fd, 1))
    os.ftruncate(fd, source.info.st_size)


def _write_file(
    stack: ExitStack, directory: int, flags: int, name: str, source: _File, mode: int, budget: Budget,
) -> _File:
    fd = _open(stack, directory, name, (flags & ~os.O_ACCMODE) | os.O_RDWR | os.O_CREAT | os.O_EXCL)
    initial = os.fstat(fd)
    _require(stat.S_ISREG(initial.st_mode) and initial.st_uid == os.geteuid() and initial.st_nlink == 1
             and initial.st_dev == os.fstat(directory).st_dev and initial.st_size == 0
             and stat.S_IMODE(initial.st_mode) == 0o600)
    _copy(source, fd, budget)
    if mode == 0o400:
        os.fchmod(fd, mode)
    os.fsync(fd)
    final = os.fstat(fd)
    _require(os.path.samestat(initial, final) and final.st_size == source.info.st_size and final.st_nlink == 1
             and final.st_uid == initial.st_uid and stat.S_IMODE(final.st_mode) == mode)
    return _File(fd, final)


def _publish(
    stack: ExitStack, destination: PurePosixPath, mode: int, source: list[boot._Directory],
    files: dict[str, _File], hashes: dict[str, str], budget: Budget,
) -> None:
    import fcntl

    dirs, flags = boot._linux_flags()
    parents = boot._directory_chain(str(destination.parent), os.geteuid(), dirs, stack)
    parent = parents[-1]
    _require(stat.S_IMODE(parent.initial.st_mode) == 0o700)
    _require(not any(os.path.samestat(item.initial, source[-1].initial) for item in parents))
    fcntl.flock(parent.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        boot._entry_stat(destination.name, parent.fd)
    except FileNotFoundError:
        pass
    else:
        raise ConfigurationError("Windows state destination already exists")

    try:
        free, inodes, unit = _available(parent.fd)
    except ConfigurationError:
        raise ConfigurationError("Cannot confirm writable capacity for Windows machine state") from None
    required = sum((files[name].info.st_size + unit - 1) // unit * unit for name in _LIMITS)
    if free < required + unit or inodes < len(_LIMITS) + 1:
        raise ConfigurationError("Insufficient space or inodes for a private Windows state copy")

    temporary = _STAGING + uuid4().hex
    boot._check_chain(parents)
    os.mkdir(temporary, 0o700, dir_fd=parent.fd)
    directory = _open(stack, parent.fd, temporary, dirs)
    # A reader can find the final name before the rename is durable.
    fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
    created = os.fstat(directory)
    _require(created.st_dev == parent.initial.st_dev and created.st_uid == os.geteuid()
             and stat.S_IMODE(created.st_mode) == 0o700)
    copies = {}

    def recheck(name: str) -> None:
        boot._check_chain(parents, exact_private=False)
        _require(boot._identity(created) == boot._identity(boot._entry_stat(name, parent.fd)))
        _check_set(directory, copies)
        _check_set(source[-1].fd, files)
        boot._check_chain(source)
        budget.check()

    recheck(temporary)
    for name in _LIMITS:
        copies[name] = _write_file(stack, directory, flags, name, files[name], mode, budget)
        _require(copies[name].digest(budget) == hashes[name])
    os.fsync(directory)
    recheck(temporary)
    try:
        rename_noreplace(parent.fd, temporary, destination.name)
        os.fsync(parent.fd)
        recheck(destination.name)
    except (OSError, boot.BootArtifactError, ConfigurationError):
        raise ConfigurationError("Windows state publication unconfirmed. Preserve both directories and verify before reuse") from None


def windows_snapshot(
    action: Literal["capture-snapshot", "restore-snapshot", "verify-snapshot"], source: str, *,
    deployment_sha256: str, deployment: Path | None = None, destination: str | None = None,
    snapshot_sha256: str | None = None, restored: bool = False,
) -> dict[str, object]:
    """Bind one cold state to a reviewed deployment. No guest admission is implied."""
    capture, verify = action == "capture-snapshot", action == "verify-snapshot"
    _require(action in ("capture-snapshot", "restore-snapshot", "verify-snapshot"))
    _require(type(restored) is bool and (not restored or verify) and verify == (destination is None))
    if not isinstance(deployment_sha256, str) or not boot._SHA256.fullmatch(deployment_sha256):
        raise ConfigurationError("Supply a lowercase deployment SHA-256")
    if capture:
        _require(snapshot_sha256 is None)
    elif not isinstance(snapshot_sha256, str) or not boot._SHA256.fullmatch(snapshot_sha256):
        raise ConfigurationError("Supply a lowercase snapshot SHA-256")
    path = _path(source)
    target = _path(destination) if destination is not None else None
    if target is not None:
        _require(not target.is_relative_to(path) and not path.is_relative_to(target))

    require_operator()
    plan = read_deployment(deployment, deployment_sha256)["deployment"] if deployment is not None else None
    budget = Budget(uuid4().hex, monotonic() + 7200)
    try:
        dirs, flags = boot._linux_flags()
        uid = os.geteuid()
        with ExitStack() as stack:
            chain = boot._directory_chain(str(path), uid, dirs, stack)
            root = chain[-1]
            _require(stat.S_IMODE(root.initial.st_mode) == 0o700)
            files = _open_state(stack, root.fd, flags, 0o600 if capture or restored else 0o400, capture=capture)
            if plan is not None and (
                files["disk.raw"].info.st_size != plan["disk_bytes"]
                or files["uefi-vars.fd"].info.st_size != plan["inputs"]["uefi_vars"]["bytes"]
            ):
                raise ConfigurationError("Windows disk or variable store size differs from the pinned deployment")
            hashes = {name: files[name].digest(budget) for name in _LIMITS}
            inventory = {name: {"bytes": files[name].info.st_size, "sha256": hashes[name]} for name in _LIMITS}
            # Include the binding mode in the digest so a restore cannot drop the plan check.
            manifest = {"schema_version": 2 if plan is not None else 1, "kind": "windows-cold-snapshot",
                        "deployment_sha256": deployment_sha256, "files": inventory}
            digest = sha256(canonical_json(manifest)).hexdigest()
            _check_set(root.fd, files)
            boot._check_chain(chain)
            budget.check()
            if not capture and snapshot_sha256 != digest:
                raise ConfigurationError("Windows state differs from the pinned snapshot or deployment")
            if target is not None:
                _publish(stack, target, 0o400 if capture else 0o600, chain, files, hashes, budget)
    except TimeoutError:
        raise ConfigurationError("Windows state operation timed out. Preserve private staging files") from None
    except (boot.BootArtifactError, OSError):
        raise ConfigurationError("Cannot access protected Windows state on Linux. Preserve private staging files") from None
    layout = "writable" if restored or action == "restore-snapshot" else "snapshot"
    return {**manifest, "ok": True, "snapshot_sha256": digest, "action": action, "layout": layout,
            "guest_started": False, "execution_allowed": False}
