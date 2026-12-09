# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage the simulator's fixed configuration files in a private Linux workspace."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import islice
from pathlib import Path

from . import boot_artifacts
from .config import ConfigurationError
from .console_capture import LogIdentity
from .evidence_manifest import canonical_json
from .simulation import SimulationExport, _DNS_CONFIG_NAME, _DNS_ZONE_NAME, _HTTP_CONFIG_NAME
from .simulator_readiness import SimulatorReadinessError, _readiness_profile
from .worlds import WorldPlan


_MAX_SERVICE_CONFIG_BYTES = 8192


class SimulatorServicePlanError(ValueError):
    """The fixed services or the caller's private workspace could not be staged safely."""


@dataclass(frozen=True, slots=True)
class SimulatorServicePlan:
    """Verified file preparation for one compiled world and workspace identity."""

    world_sha256: str
    configuration_sha256: str
    dns_enabled: bool
    http_enabled: bool
    workspace_identity: LogIdentity


def _configuration(world: WorldPlan) -> tuple[SimulationExport, str, dict[str, bytes]]:
    try:
        export, digest = _readiness_profile(world)
    except (ConfigurationError, SimulatorReadinessError) as exc:
        raise SimulatorServicePlanError(str(exc)) from exc
    names = []
    if export.dns_response is not None:
        names.append(_DNS_CONFIG_NAME)
        if export.dns_response == "address":
            names.append(_DNS_ZONE_NAME)
    if export.http_status_code is not None:
        names.append(_HTTP_CONFIG_NAME)
    files = export.to_dict()["files"]
    if type(files) is not dict or set(files) != set(names) or any(
        type(value) is not str or not 0 < len(value) <= _MAX_SERVICE_CONFIG_BYTES
        or not value.isascii() or "\0" in value
        for value in files.values()
    ):
        raise SimulatorServicePlanError("The compiled simulator files differ from the bounded service profile")
    if sha256(canonical_json(files)).hexdigest() != digest:
        raise SimulatorServicePlanError("The compiled simulator files differ from the readiness configuration digest")
    return export, digest, {name: files[name].encode("ascii") for name in names}


@contextmanager
def _held_workspace(workspace: Path) -> Iterator[tuple[boot_artifacts._Directory, int, ExitStack]]:
    if not isinstance(workspace, Path) or not boot_artifacts._canonical_path(str(workspace)):
        raise SimulatorServicePlanError("The simulator workspace requires a canonical absolute Linux path")
    with ExitStack() as stack:
        try:
            directory_flags, file_flags = boot_artifacts._linux_flags()
            chain = boot_artifacts._directory_chain(str(workspace), os.geteuid(), directory_flags, stack)
            parent = chain[-1]
            if stat.S_IMODE(parent.initial.st_mode) != 0o700:
                raise SimulatorServicePlanError("The simulator workspace must be caller-owned and mode 0700")
            boot_artifacts._check_chain(chain)
        except (boot_artifacts.BootArtifactError, OSError) as exc:
            raise SimulatorServicePlanError("Could not safely open the private Linux simulator workspace") from exc
        yield parent, file_flags, stack
        try:
            # Directory writes change its timestamps. Retain the original identity
            # and compare the current descriptor and directory entry through the chain.
            current = os.fstat(parent.fd)
            if boot_artifacts._identity(current) != boot_artifacts._identity(parent.initial):
                raise SimulatorServicePlanError("The simulator workspace changed during use")
            chain[-1] = replace(parent, initial=current)
            boot_artifacts._check_chain(chain)
        except (boot_artifacts.BootArtifactError, OSError) as exc:
            raise SimulatorServicePlanError("Could not recheck the private Linux simulator workspace") from exc


@contextmanager
def open_simulator_workspace(workspace: Path) -> Iterator[int]:
    """Hold a caller-owned mode-0700 workspace and yield its directory descriptor."""
    with _held_workspace(workspace) as (parent, _, _):
        yield parent.fd


def _require_inventory(directory: int, expected: dict[str, bytes]) -> None:
    if os.scandir not in os.supports_fd:
        raise SimulatorServicePlanError("Simulator staging requires an anchored Linux workspace inventory")
    with os.scandir(directory) as entries:
        observed = sorted(entry.name for entry in islice(entries, len(expected) + 1))
    if observed != sorted(expected):
        raise SimulatorServicePlanError("The simulator workspace has an incomplete or unexpected file inventory")


def _stage_file(
    parent: boot_artifacts._Directory, file_flags: int, stack: ExitStack, name: str, payload: bytes,
) -> tuple[int, os.stat_result]:
    fd = os.open(name, file_flags | os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o400, dir_fd=parent.fd)
    stack.callback(os.close, fd)
    # The exclusive create establishes ownership of this inode. Set the reviewed
    # mode exactly even when the caller's umask is more restrictive.
    os.fchmod(fd, 0o400)
    with os.fdopen(fd, "r+b", closefd=False) as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(fd)
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o400
            or info.st_uid != parent.initial.st_uid or info.st_dev != parent.initial.st_dev
            or info.st_size != len(payload)
        ):
            raise SimulatorServicePlanError("A staged simulator file does not have its required private metadata")
        stream.seek(0)
        if stream.read(len(payload) + 1) != payload:
            raise SimulatorServicePlanError("A staged simulator file differs from the compiled bytes")
    return fd, info


def stage_simulator_service_plan(world: WorldPlan, workspace: Path) -> SimulatorServicePlan:
    """Create and verify only the compiled files in an exclusively owned empty workspace.

    The caller enrolls and retains ownership of the workspace through launch.
    An unsuccessful stage leaves the directory and any created files in place.
    """
    export, digest, files = _configuration(world)
    try:
        with _held_workspace(workspace) as (parent, flags, stack):
            _require_inventory(parent.fd, {})
            staged = {name: _stage_file(parent, flags, stack, name, data) for name, data in files.items()}
            os.fsync(parent.fd)
            _require_inventory(parent.fd, files)
            for name, (fd, info) in staged.items():
                expected = boot_artifacts._state(info, exact=True)
                if (
                    boot_artifacts._state(os.fstat(fd), exact=True) != expected
                    or boot_artifacts._state(boot_artifacts._entry_stat(name, parent.fd), exact=True) != expected
                ):
                    raise SimulatorServicePlanError("A simulator configuration changed during staging")
            identity = LogIdentity(parent.initial.st_dev, parent.initial.st_ino)
    except OSError as exc:
        raise SimulatorServicePlanError("Could not safely write or verify the compiled simulator files") from exc
    return SimulatorServicePlan(export.world_sha256, digest, export.dns_response is not None,
                                export.http_status_code is not None, identity)
