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
import stat
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path

from . import boot_artifacts
from .config import ConfigurationError
from .console_capture import LogIdentity
from .smoke_cli import (
    _PAIR_REGISTRY, _STATE_FILES, _domain_registry_name, _entry_if_present, _private_path,
    _register_state_registry, _state_bootstrap_lock,
)
from .storage import StoragePolicy
from .virtualization import LabBinding, _DIGEST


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
) -> PairedStateRegistration:
    """Claim or verify both domains before creating controller or evidence state.

    Start with an existing operator-owned 0700 directory. An interrupted caller
    may retry with the same immutable enrollment and directory. After completion,
    both historical registries must already exist on each invocation.
    """
    if type(enrollment) is not PairedStateEnrollment or not isinstance(state_root, Path) or type(state_identity) is not LogIdentity:
        raise ConfigurationError("Paired registration requires typed deployment and state root enrollment")
    state = _private_path(state_root, "paired state")
    digest = enrollment.sha256
    # Keep the historical SQLite schema while reserving a disjoint key space.
    key = f"paired:{digest}"
    roles = ((enrollment.analysis_binding, enrollment.analysis_storage), (enrollment.simulator_binding, enrollment.simulator_storage))
    claim_order = sorted(roles, key=lambda role: role[0].domain_uuid)
    with _state_bootstrap_lock(state, state_identity) as root:
        marker_present = _entry_if_present(_PAIR_REGISTRY, root) is not None
        state_started = any(_entry_if_present(name, root) is not None for name in (*_STATE_FILES, "evidence"))
        if not marker_present and state_started:
            raise ConfigurationError("Existing controller or evidence state cannot bootstrap a new paired enrollment")
        if not marker_present:
            for binding, storage in roles:
                _require_disk_pin(binding, storage, require_initial_owner=True)
        complete = _register_state_registry(
            state, _PAIR_REGISTRY, key, state, state_identity,
            registration="existing" if state_started else "establish", pair_progress="read",
        )
        if state_started and not complete:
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
