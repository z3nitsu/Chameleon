# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare, capture and restore private, powered-off Windows machine state on Linux."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import stat
from struct import pack
from time import monotonic
from typing import Literal
from uuid import uuid4

from . import boot_artifacts as boot
from . import windows_gpt
from .application_storage import _available
from .config import ConfigurationError
from .controller import Budget
from .evidence_manifest import canonical_json
from .linux_file_publication import rename_noreplace
from .windows_deployment import MAX_DISK_BYTES, inspect_deployment, read_deployment, require_operator
from .windows_inputs import INPUT_LIMITS


_LIMITS = {"disk.raw": MAX_DISK_BYTES, "uefi-vars.fd": INPUT_LIMITS["uefi_vars"], "tpm2-00.permall": 16 * 1024**2}
_STAGING = ".chameleon-cold-"
_CLAIM = ".chameleon-restore.json"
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


def _inventory(directory: int, *, extra: str | None = None) -> set[str]:
    found = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            _require(entry.name in _LIMITS or entry.name in (".lock", extra))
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
    _require(_inventory(directory, extra=_CLAIM) == files.keys())
    for name, item in files.items():
        item.check(directory, name)


def _tpm_lock_info(directory: int) -> os.stat_result:
    info = boot._entry_stat(".lock", directory)
    _require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
             and info.st_uid == os.geteuid() and info.st_dev == os.fstat(directory).st_dev
             and info.st_nlink == 1 and info.st_size == 0)
    return info


def _range_lock(fd: int, kind: int) -> None:
    """Apply a nonblocking whole-file lock to this open description on Linux."""
    import fcntl

    # A process-owned lock would disappear on close of any other open of the
    # same file. Use native flock fields, a zero PID and a range through EOF.
    _require(hasattr(fcntl, "F_OFD_SETLK"))
    record = pack("@hhqqi0q", kind, os.SEEK_SET, 0, 0, 0)
    fcntl.fcntl(fd, fcntl.F_OFD_SETLK, record)


def _pin_tpm_lock(stack: ExitStack, directory: int, flags: int) -> _File:
    """Require an idle swtpm lock file and pin it without creating or truncating it."""
    import fcntl

    info = _tpm_lock_info(directory)
    fd = _open(stack, directory, ".lock", (flags & ~os.O_ACCMODE) | os.O_RDWR)
    lock = _File(fd, info)
    lock.check(directory, ".lock")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    _range_lock(fd, fcntl.F_WRLCK)
    lock.check(directory, ".lock")
    return lock


def _open_state(
    stack: ExitStack, directory: int, flags: int, mode: int, *, capture: bool, exclusive: bool = False,
    claim: bytes | None = None,
) -> dict[str, _File]:
    import fcntl

    claimed = claim is not None
    _require(not claimed or (not capture and not exclusive and mode == 0o600))
    lock = fcntl.LOCK_EX if exclusive or claimed else fcntl.LOCK_SH
    fcntl.flock(directory, lock | fcntl.LOCK_NB)
    names = _inventory(directory, extra=_CLAIM if claimed else None)
    required = set(_LIMITS)
    if claimed:
        required.add(_CLAIM)
    _require(names == required or ((capture or claimed) and names == required | {".lock"}))
    files = {}
    for name in sorted(names):
        if name == ".lock":
            files[name] = _pin_tpm_lock(stack, directory, flags)
            continue
        info = boot._entry_stat(name, directory)
        expected_mode = 0o400 if name == _CLAIM else mode
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                 and info.st_dev == os.fstat(directory).st_dev and stat.S_IMODE(info.st_mode) == expected_mode)
        if name == _CLAIM:
            _require(claim is not None and info.st_size == len(claim))
        else:
            _require(0 < info.st_size <= _LIMITS[name] and (name != "disk.raw" or info.st_size % 512 == 0))
        writable = exclusive and name in ("disk.raw", "uefi-vars.fd")
        fd = _open(stack, directory, name, (flags & ~os.O_ACCMODE) | os.O_RDWR if writable else flags)
        files[name] = _File(fd, info)
        files[name].check(directory, name)
        fcntl.flock(fd, lock | fcntl.LOCK_NB)
        _range_lock(fd, fcntl.F_WRLCK if writable else fcntl.F_RDLCK)
    if claim is not None:
        _require(os.pread(files[_CLAIM].fd, len(claim) + 1, 0) == claim)
        files[_CLAIM].check(directory, _CLAIM)
    return files


def _write_bytes(fd: int, data: bytes, budget: Budget) -> None:
    pending = memoryview(data)
    while pending:
        budget.check()
        written = os.write(fd, pending)
        _require(0 < written <= len(pending))
        pending = pending[written:]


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
        _write_bytes(fd, data, budget)
    _require(not os.read(source.fd, 1))
    os.ftruncate(fd, source.info.st_size)


@dataclass(frozen=True)
class _Output:
    size: int
    fill: Callable[[int], None]
    expected_sha256: str | None  # A new sparse disk must read back entirely as zeros.


def _blank_digest(file: _File, budget: Budget) -> str:
    os.lseek(file.fd, 0, os.SEEK_SET)
    digest = sha256()
    remaining = file.info.st_size
    while remaining:
        budget.check()
        block = os.read(file.fd, min(remaining, _CHUNK))
        if not block or block.count(0) != len(block):
            raise ConfigurationError("New Windows disk failed the blank disk check")
        digest.update(block)
        remaining -= len(block)
    _require(not os.read(file.fd, 1))
    return digest.hexdigest()


def _write_file(
    stack: ExitStack, directory: int, flags: int, name: str, output: _Output, mode: int,
) -> _File:
    fd = _open(stack, directory, name, (flags & ~os.O_ACCMODE) | os.O_RDWR | os.O_CREAT | os.O_EXCL)
    initial = os.fstat(fd)
    _require(stat.S_ISREG(initial.st_mode) and initial.st_uid == os.geteuid() and initial.st_nlink == 1
             and initial.st_dev == os.fstat(directory).st_dev and initial.st_size == 0
             and stat.S_IMODE(initial.st_mode) == 0o600)
    output.fill(fd)
    if mode == 0o400:
        os.fchmod(fd, mode)
    os.fsync(fd)
    final = os.fstat(fd)
    _require(os.path.samestat(initial, final) and final.st_size == output.size and final.st_nlink == 1
             and final.st_uid == initial.st_uid and stat.S_IMODE(final.st_mode) == mode)
    return _File(fd, final)


def _copy_identity(parent: int, directory: int, files: dict[str, _File]) -> str:
    """Bind a local copy separately from the portable digest of its contents."""
    identity = {
        "parent": boot._identity(os.fstat(parent)),
        "directory": boot._state(os.fstat(directory), exact=True),
        "files": {name: boot._state(item.info, exact=True) for name, item in files.items()},
    }
    return sha256(canonical_json(identity)).hexdigest()


def _confirm_copy(
    parents: list[boot._Directory], name: str, directory: int, files: dict[str, _File], copy_id: str,
) -> None:
    """Recheck a held replacement after the last inspection of the quarantined state."""
    boot._check_chain(parents, exact_private=False)
    parent = parents[-1].fd
    _require(os.path.samestat(os.fstat(directory), boot._entry_stat(name, parent)))
    _check_set(directory, files)
    _require(_copy_identity(parent, directory, files) == copy_id)


def _publish(
    stack: ExitStack, destination: PurePosixPath, mode: int, outputs: dict[str, _Output], budget: Budget,
    *, source: tuple[list[boot._Directory], dict[str, _File]] | None = None,
    check_destination: Callable[[list[boot._Directory]], None] | None = None,
) -> tuple[dict[str, dict], str]:
    """Publish a new machine directory only after reading every file back through its own descriptor."""
    import fcntl

    dirs, flags = boot._linux_flags()
    parents = boot._directory_chain(str(destination.parent), os.geteuid(), dirs, stack)
    parent = parents[-1]
    _require(stat.S_IMODE(parent.initial.st_mode) == 0o700)
    if source is not None:
        chain, originals = source
        _require(not any(os.path.samestat(item.initial, chain[-1].initial) for item in parents))
    if check_destination is not None:
        check_destination(parents)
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
    required = sum((output.size + unit - 1) // unit * unit for output in outputs.values())
    if free < required + unit or inodes < len(outputs) + 1:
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
        if source is not None:
            _check_set(chain[-1].fd, originals)
            boot._check_chain(chain)
        if check_destination is not None:
            check_destination(parents)
        budget.check()

    recheck(temporary)
    inventory = {}
    for name, output in outputs.items():
        budget.check()
        item = copies[name] = _write_file(stack, directory, flags, name, output, mode)
        if output.expected_sha256 is None:
            _require(name == "disk.raw" and source is None)
            digest = _blank_digest(item, budget)
        else:
            digest = item.digest(budget)
            _require(digest == output.expected_sha256)
        inventory[name] = {"bytes": item.info.st_size, "sha256": digest}
    os.fsync(directory)
    recheck(temporary)
    try:
        rename_noreplace(parent.fd, temporary, destination.name)
        os.fsync(parent.fd)
        recheck(destination.name)
        copy_id = _copy_identity(parent.fd, directory, copies)
        if check_destination is not None:
            stack.callback(_confirm_copy, parents, destination.name, directory, copies, copy_id)
    except (OSError, boot.BootArtifactError, ConfigurationError):
        raise ConfigurationError("Windows state publication unconfirmed. Preserve both directories and verify before reuse") from None
    return inventory, copy_id


def prepare_install(
    destination: str, deployment: Path, deployment_sha256: str, *, media: str, uefi_code: str, uefi_vars: str,
) -> dict[str, object]:
    """Stage a fresh disk and writable firmware variables without creating a TPM or a VM."""
    target = _path(destination)
    receipt, template = inspect_deployment(
        deployment, deployment_sha256, media=media, uefi_code=uefi_code, uefi_vars=uefi_vars, retain_template=True,
    )
    plan = receipt["deployment"]
    size = plan["disk_bytes"]
    budget = Budget(uuid4().hex, monotonic() + 7200)
    outputs = {
        "disk.raw": _Output(size, lambda fd: os.ftruncate(fd, size), None),
        "uefi-vars.fd": _Output(len(template), partial(_write_bytes, data=template, budget=budget),
                                plan["inputs"]["uefi_vars"]["sha256"]),
    }
    try:
        with ExitStack() as stack:
            inventory, _ = _publish(stack, target, 0o600, outputs, budget)
    except TimeoutError:
        raise ConfigurationError("Windows installation preparation timed out. Preserve private staging files") from None
    except (boot.BootArtifactError, OSError):
        raise ConfigurationError("Cannot prepare Windows storage on Linux. Preserve private staging files") from None
    return {
        "ok": True, "schema_version": 1, "kind": "windows-install-storage", "deployment_sha256": deployment_sha256,
        "files": inventory, "tpm_initialized": False, "guest_started": False, "execution_allowed": False,
    }


def _snapshot_manifest(
    files: dict[str, _File], plan: dict | None, deployment_sha256: str, budget: Budget,
) -> tuple[dict, str]:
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
    return manifest, digest


def _copy_outputs(files: dict[str, _File], manifest: dict, budget: Budget) -> dict[str, _Output]:
    return {
        name: _Output(files[name].info.st_size, partial(_copy, files[name], budget=budget),
                      manifest["files"][name]["sha256"])
        for name in _LIMITS
    }


def windows_snapshot(
    action: Literal["inspect-state", "capture-snapshot", "restore-snapshot", "verify-snapshot"], source: str, *,
    deployment_sha256: str, deployment: Path | None = None, destination: str | None = None,
    snapshot_sha256: str | None = None, require_state_sha256: str | None = None,
    restored: bool = False, inspect_gpt: bool = False, study_vm_uuid: str | None = None,
) -> dict[str, object]:
    """Bind one cold state to a reviewed deployment. No guest admission is implied."""
    _require(action in ("inspect-state", "capture-snapshot", "restore-snapshot", "verify-snapshot"))
    stopped = action in ("inspect-state", "capture-snapshot")
    read_only = action in ("inspect-state", "verify-snapshot")
    _require(type(restored) is bool and (not restored or action == "verify-snapshot"))
    _require(read_only == (destination is None))
    if type(inspect_gpt) is not bool or (inspect_gpt and (not read_only or deployment is None)):
        raise ConfigurationError("GPT inspection requires a read-only check with a pinned deployment plan")
    if study_vm_uuid is not None:
        _require(deployment is not None and (action == "restore-snapshot" or restored))
    if (action == "inspect-state" or require_state_sha256 is not None) and deployment is None:
        raise ConfigurationError("Windows state inspection and pinned capture require a deployment plan")
    if require_state_sha256 is not None and (
        action != "capture-snapshot" or type(require_state_sha256) is not str
        or not boot._SHA256.fullmatch(require_state_sha256)
    ):
        raise ConfigurationError("Supply a lowercase state SHA-256 for snapshot capture")
    inspection = {}
    if not isinstance(deployment_sha256, str) or not boot._SHA256.fullmatch(deployment_sha256):
        raise ConfigurationError("Supply a lowercase deployment SHA-256")
    if stopped:
        _require(snapshot_sha256 is None)
    elif not isinstance(snapshot_sha256, str) or not boot._SHA256.fullmatch(snapshot_sha256):
        raise ConfigurationError("Supply a lowercase snapshot SHA-256")
    path = _path(source)
    target = _path(destination) if destination is not None else None
    if target is not None:
        _require(not target.is_relative_to(path) and not path.is_relative_to(target))

    require_operator()
    plan = read_deployment(deployment, deployment_sha256)["deployment"] if deployment is not None else None
    if study_vm_uuid is not None and (plan is None or plan["vm_uuid"] != study_vm_uuid):
        raise ConfigurationError("Windows deployment machine differs from the study plan")
    budget = Budget(uuid4().hex, monotonic() + 7200)
    try:
        dirs, flags = boot._linux_flags()
        uid = os.geteuid()
        with ExitStack() as stack:
            chain = boot._directory_chain(str(path), uid, dirs, stack)
            root = chain[-1]
            _require(stat.S_IMODE(root.initial.st_mode) == 0o700)
            if study_vm_uuid is not None and restored:
                parent = chain[-2].initial
                _require(parent.st_uid == uid and stat.S_IMODE(parent.st_mode) == 0o700
                         and parent.st_dev == root.initial.st_dev)
            files = _open_state(stack, root.fd, flags, 0o600 if stopped or restored else 0o400, capture=stopped)
            manifest, digest = _snapshot_manifest(files, plan, deployment_sha256, budget)
            _check_set(root.fd, files)
            boot._check_chain(chain)
            budget.check()
            if require_state_sha256 is not None:
                if require_state_sha256 != digest:
                    raise ConfigurationError("Windows state differs from the reviewed state digest")
                inspection["required_state_sha256"] = require_state_sha256
            if not stopped and snapshot_sha256 != digest:
                raise ConfigurationError("Windows state differs from the pinned snapshot or deployment")
            if inspect_gpt or study_vm_uuid is not None:
                disk = files["disk.raw"]
                partitions = windows_gpt.inspect_gpt(disk.fd, disk.info.st_size)
                if study_vm_uuid is not None and not windows_gpt.has_windows_partitions(partitions):
                    raise ConfigurationError("The Windows study disk requires EFI and Microsoft Basic Data partitions")
                if inspect_gpt:
                    inspection["gpt"] = {
                        "sector_bytes": windows_gpt.SECTOR_BYTES, "disk_sha256": manifest["files"]["disk.raw"]["sha256"],
                        "partitions": partitions,
                    }
                _check_set(root.fd, files)
                boot._check_chain(chain)
                budget.check()
            if target is not None:
                outputs = _copy_outputs(files, manifest, budget)
                mode = 0o400 if action == "capture-snapshot" else 0o600
                _, copy_id = _publish(stack, target, mode, outputs, budget, source=(chain, files))
            elif study_vm_uuid is not None:
                copy_id = _copy_identity(chain[-2].fd, root.fd, files)
            if study_vm_uuid is not None:
                inspection["copy_sha256"] = copy_id
    except TimeoutError:
        raise ConfigurationError("Windows state operation timed out. Preserve private staging files") from None
    except (boot.BootArtifactError, OSError):
        raise ConfigurationError("Cannot access protected Windows state on Linux. Preserve private staging files") from None
    if action == "inspect-state":
        return {
            "ok": True, "action": action, "deployment_sha256": deployment_sha256,
            "files": manifest["files"], "state_sha256": digest, "snapshot_created": False,
            "guest_started": False, "execution_allowed": False, **inspection,
        }
    layout = "writable" if restored or action == "restore-snapshot" else "snapshot"
    return {**manifest, **inspection, "ok": True, "snapshot_sha256": digest, "action": action, "layout": layout,
            "guest_started": False, "execution_allowed": False}
