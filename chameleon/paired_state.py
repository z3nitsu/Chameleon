# SPDX-License-Identifier: GPL-3.0-or-later
"""Durably co-enroll both physical domains under one private state root.

The root's bootstrap lock serializes preparation. An incomplete enrollment
retains its intent and any committed domain claims, and supplies no authority
to operate either domain as a pair. Each historical domain registry settles
independently, so a conflicting authority on an unclaimed domain requires
operator reconciliation. The subsequent lifecycle must use one controller
lease and durable mutation journal for both domains.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from contextlib import ExitStack, closing
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from typing import Literal, cast

from . import boot_artifacts
from .config import ConfigurationError
from .console_capture import LogIdentity
from .controller_status import _CONTROLLER_DB, _file_revision, _identity, _journal_directory, _journal_file
from .smoke_cli import (
    _PAIR_REGISTRY, _SQLITE_SUFFIXES, _STATE_FILES, _domain_registry_name, _entry_if_present, _private_path,
    _register_state_registry, _registry_file, _require_no_blackout_evidence_mode, _state_bootstrap_lock, _verify_state_root,
)
from .storage import StoragePolicy
from .virtualization import LabBinding, _DIGEST


_ANALYSIS_DB = "paired-analysis-mutations.sqlite3"
_SIMULATOR_DB = "paired-simulator-mutations.sqlite3"
_PAIRED_RUN_DB = "paired-runs.sqlite3"
_ROLE_FILES = tuple(name + suffix for name in (_ANALYSIS_DB, _SIMULATOR_DB, _PAIRED_RUN_DB) for suffix in _SQLITE_SUFFIXES)
_LIFECYCLE_SCHEMA = """
CREATE TABLE paired_lifecycle_bootstrap (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    phase TEXT NOT NULL CHECK (phase IN ('initializing', 'ready'))
)
"""

type _LifecyclePhase = Literal["initializing", "ready"]


def paired_journal_revisions(state: Path) -> tuple[tuple[int, ...], ...]:
    """Sample all four journals together, outside their independent SQLite transactions."""
    state = state.absolute()
    try:
        directory = _journal_directory(state)
        revisions = [_identity(directory)]
        for name in (_CONTROLLER_DB, _PAIRED_RUN_DB, _ANALYSIS_DB, _SIMULATOR_DB):
            info = _journal_file(state / name, directory, max_file_bytes=None)
            revisions.append(_file_revision(info))
        return tuple(revisions)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigurationError("Could not check the retained paired journals") from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedStateEnrollment:
    """Bind the reviewed deployment and both role-specific physical disk pins."""

    analysis_binding: LabBinding
    analysis_storage: StoragePolicy
    simulator_binding: LabBinding
    simulator_storage: StoragePolicy
    deployment_sha256: str

    def __post_init__(self) -> None:
        if type(self.deployment_sha256) is not str or _DIGEST.fullmatch(self.deployment_sha256) is None:
            raise ConfigurationError("Paired registration requires a canonical deployment SHA-256")
        for binding, storage in ((self.analysis_binding, self.analysis_storage), (self.simulator_binding, self.simulator_storage)):
            if type(binding) is not LabBinding or type(storage) is not StoragePolicy or storage.lab_binding_sha256 != binding.sha256:
                raise ConfigurationError("Each paired role requires its exact typed lab binding and disk enrollment")
        if (
            self.analysis_binding.domain_uuid == self.simulator_binding.domain_uuid
            or self.analysis_binding.disk_path == self.simulator_binding.disk_path
            or (self.analysis_storage.filesystem_device, self.analysis_storage.inode)
            == (self.simulator_storage.filesystem_device, self.simulator_storage.inode)
        ):
            raise ConfigurationError("Paired registration requires distinct physical domain and disk identities")

    @property
    def sha256(self) -> str:
        encoded = json.dumps({"version": 1, **asdict(self)}, sort_keys=True, separators=(",", ":")).encode("ascii")
        return sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class PairedStateRegistration:
    """Both historical registry claims were confirmed under the bootstrap lock."""

    enrollment_sha256: str
    deployment_sha256: str
    state_root: Path
    state_identity: LogIdentity
    analysis_domain_uuid: str
    simulator_domain_uuid: str


def _require_disk_pin(binding: LabBinding, storage: StoragePolicy, *, require_initial_owner: bool) -> None:
    disk = Path(binding.disk_path)
    try:
        directory_flags, _ = boot_artifacts._linux_flags()
        with ExitStack() as stack:
            chain = boot_artifacts._directory_chain(str(disk.parent), os.geteuid(), directory_flags, stack)
            info = boot_artifacts._entry_stat(disk.name, chain[-1].fd)
            if (
                not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o022
                or (info.st_dev, info.st_ino) != (storage.filesystem_device, storage.inode)
                or (require_initial_owner and info.st_uid != storage.owner_uid)
            ):
                raise ConfigurationError("A paired disk no longer matches the enrolled local single-link file")
            boot_artifacts._check_chain(chain)
    except (OSError, boot_artifacts.BootArtifactError) as exc:
        raise ConfigurationError("A paired disk could not be identified under its protected parent") from exc


def register_paired_state(
    enrollment: PairedStateEnrollment, state_root: Path, state_identity: LogIdentity,
    *, existing_only: bool = False,
) -> PairedStateRegistration:
    """Claim or verify both domains before creating controller or evidence state.

    Start with an existing operator-owned 0700 directory. An interrupted caller
    may retry with the same immutable enrollment and directory. After completion,
    both historical registries must already exist on each invocation. Recovery
    and replay set existing_only to require an already completed pair.
    """
    if (
        type(enrollment) is not PairedStateEnrollment or not isinstance(state_root, Path)
        or type(state_identity) is not LogIdentity or type(existing_only) is not bool
    ):
        raise ConfigurationError("Paired registration requires typed deployment and state root enrollment")
    state = _private_path(state_root, "paired state")
    digest = enrollment.sha256
    # Keep the historical SQLite schema while reserving a disjoint key space.
    key = f"paired:{digest}"
    roles = ((enrollment.analysis_binding, enrollment.analysis_storage), (enrollment.simulator_binding, enrollment.simulator_storage))
    claim_order = sorted(roles, key=lambda role: role[0].domain_uuid)
    with _state_bootstrap_lock(state, state_identity) as root:
        _require_no_blackout_evidence_mode(root)
        marker_present = _entry_if_present(_PAIR_REGISTRY, root) is not None
        state_started = any(_entry_if_present(name, root) is not None for name in (*_STATE_FILES, *_ROLE_FILES, "evidence"))
        if existing_only and not marker_present:
            raise ConfigurationError("Recovery and replay require an existing paired enrollment")
        if not marker_present and state_started:
            raise ConfigurationError("Existing controller or evidence state cannot bootstrap a new paired enrollment")
        if not marker_present:
            for binding, storage in roles:
                _require_disk_pin(binding, storage, require_initial_owner=True)
        complete = _register_state_registry(
            state, _PAIR_REGISTRY, key, state, state_identity,
            registration="existing" if state_started or existing_only else "establish", pair_progress="read",
        )
        if (state_started or existing_only) and not complete:
            raise ConfigurationError("Existing paired controller state requires the original completed enrollment")
        # A completed claim can be reopened for recovery after libvirt changed
        # the pinned disk's owner during startup. The lifecycle checks the
        # ownership required for the actual phase before operating on the VM.
        if marker_present:
            for binding, storage in roles:
                _require_disk_pin(binding, storage, require_initial_owner=not complete)
        try:
            for binding, _ in claim_order:
                _register_state_registry(
                    Path(binding.disk_path).parent, _domain_registry_name(binding), key, state, state_identity,
                    registration="existing" if complete else "establish",
                )
            for binding, storage in roles:
                _require_disk_pin(binding, storage, require_initial_owner=not complete)
            if not complete:
                _register_state_registry(
                    state, _PAIR_REGISTRY, key, state, state_identity, registration="existing", pair_progress="complete",
                )
        except ConfigurationError as exc:
            raise ConfigurationError("Paired state is quarantined until both physical domain registrations match") from exc
    return PairedStateRegistration(
        digest, enrollment.deployment_sha256, state, state_identity,
        enrollment.analysis_binding.domain_uuid, enrollment.simulator_binding.domain_uuid,
    )


def _lifecycle_phase(db: sqlite3.Connection) -> _LifecyclePhase | None:
    table = db.execute(
        "SELECT name, type FROM sqlite_master WHERE name = 'paired_lifecycle_bootstrap' COLLATE NOCASE"
    ).fetchone()
    if table is None:
        return None
    if table != ("paired_lifecycle_bootstrap", "table"):
        raise ConfigurationError("The paired lifecycle bootstrap table is invalid")
    rows = db.execute("SELECT singleton, phase FROM paired_lifecycle_bootstrap LIMIT 2").fetchall()
    if len(rows) != 1 or rows[0][0] != 1 or rows[0][1] not in ("initializing", "ready"):
        raise ConfigurationError("The paired lifecycle bootstrap record is invalid")
    return cast(_LifecyclePhase, rows[0][1])


def paired_lifecycle_bootstrap(
    enrollment: PairedStateEnrollment, state_root: Path, identity: LogIdentity, directory_fd: int, *,
    phase: _LifecyclePhase | None = None,
) -> _LifecyclePhase | None:
    """Read or advance the lifecycle bootstrap under the caller's held lock.

    A missing marker in the completed registry identifies legacy state. The
    caller validates lifecycle files before marking legacy state ready or
    finishing initialization. The existing database may recover its own
    rollback journal when reopened after an interruption.
    """
    if (
        type(enrollment) is not PairedStateEnrollment or not isinstance(state_root, Path)
        or type(identity) is not LogIdentity or type(directory_fd) is not int or directory_fd < 0
        or (phase is not None and (type(phase) is not str or phase not in ("initializing", "ready")))
    ):
        raise ConfigurationError("Paired lifecycle bootstrap requires the enrolled root, descriptor and phase")
    state = _private_path(state_root, "paired state")
    try:
        directory_flags, _ = boot_artifacts._linux_flags()
        account = os.geteuid()
        initial = os.fstat(directory_fd)
        if (
            not stat.S_ISDIR(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o700 or initial.st_uid != account
            or (initial.st_dev, initial.st_ino) != (identity.device, identity.inode)
        ):
            raise ConfigurationError("Paired lifecycle bootstrap requires the original private state directory descriptor")
        _verify_state_root(state, identity, account, directory_flags)
        anchor = boot_artifacts._Directory(state.name, None, directory_fd, initial, True)
        registry = _registry_file(_PAIR_REGISTRY, anchor, account)
        if registry is None:
            raise ConfigurationError("Paired lifecycle bootstrap requires the existing completed pair registry")

        uri = f"{(state / _PAIR_REGISTRY).as_uri()}?mode=rw"
        with closing(sqlite3.connect(uri, uri=True)) as db, db:
            db.execute("PRAGMA synchronous = FULL")
            db.execute("BEGIN" if phase is None else "BEGIN IMMEDIATE")
            expected = (1, f"paired:{enrollment.sha256}", str(state), str(identity.device), str(identity.inode))
            rows = db.execute(
                "SELECT singleton, deployment_sha256, state_path, state_device, state_inode FROM state_registration LIMIT 2"
            ).fetchall()
            if rows != [expected]:
                raise ConfigurationError("The pair registry belongs to a different deployment or private state root")
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'paired_registration_complete'"
            ).fetchone() != (1,):
                raise ConfigurationError("Paired lifecycle bootstrap requires a completed pair registration")
            current = _lifecycle_phase(db)
            if phase is not None and phase != current:
                if current == "ready":
                    raise ConfigurationError("A ready paired lifecycle cannot return to initialization")
                if current is None:
                    db.execute(_LIFECYCLE_SCHEMA)
                    db.execute("INSERT INTO paired_lifecycle_bootstrap VALUES (1, ?)", (phase,))
                else:
                    db.execute("UPDATE paired_lifecycle_bootstrap SET phase = ? WHERE singleton = 1", (phase,))
                current = _lifecycle_phase(db)
                if current != phase:
                    raise ConfigurationError("The paired lifecycle bootstrap change did not take effect")

        latest = _registry_file(_PAIR_REGISTRY, anchor, account)
        if latest is None or boot_artifacts._identity(latest) != boot_artifacts._identity(registry):
            raise ConfigurationError("The pair registry changed identity during lifecycle bootstrap")
        if boot_artifacts._identity(os.fstat(directory_fd)) != boot_artifacts._identity(initial):
            raise ConfigurationError("The private state directory changed during lifecycle bootstrap")
        os.fsync(directory_fd)
        _verify_state_root(state, identity, account, directory_flags)
        return current
    except (OSError, sqlite3.DatabaseError, boot_artifacts.BootArtifactError) as exc:
        raise ConfigurationError("Could not verify or persist the paired lifecycle bootstrap record") from exc
