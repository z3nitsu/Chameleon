# SPDX-License-Identifier: GPL-3.0-or-later
"""Parse the operator-selected paired provider inputs without observing a host."""

from dataclasses import dataclass
from itertools import combinations
from pathlib import PurePosixPath
from typing import Literal, cast

from .boot_artifacts import _valid_uid
from .config import ConfigurationError
from .network_smoke_direct_logs import _DIAGNOSTIC_CAPACITY, _DIAGNOSTIC_DIRECTORY, _MAX_LOG_INODES, _SERIAL_CAPACITY
from .virtualization import _DIGEST, _canonical_path


_RECIPE_FIELDS = {
    "schema_version", "daemon", "driver_config_sha256", "qemu_sha256", "analysis_serial", "simulator_serial", "diagnostics",
}
_DAEMON_FIELDS = {"kind", "pid", "executable_sha256"}
_CAPACITY_FIELDS = {"capacity_bytes", "inode_capacity"}
_SERIAL_FIELDS = _CAPACITY_FIELDS | {"directory", "directory_owner_uid"}


@dataclass(frozen=True, slots=True)
class DaemonRecipe:
    kind: Literal["modular", "monolithic"]
    pid: int
    executable_sha256: str
    argv_sha256: str | None
    daemon_config_sha256: str | None


@dataclass(frozen=True, slots=True)
class LogMountRecipe:
    directory: str
    directory_owner_uid: int
    capacity_bytes: int
    inode_capacity: int


@dataclass(frozen=True, slots=True)
class PairedProviderRecipe:
    daemon: DaemonRecipe
    driver_config_sha256: str
    qemu_sha256: str
    analysis_serial: LogMountRecipe
    simulator_serial: LogMountRecipe
    diagnostics: LogMountRecipe


def _fields(value: object, expected: set[str], label: str) -> dict[str, object]:
    if type(value) is not dict or value.keys() != expected:
        raise ConfigurationError(f"The {label} requires its exact recipe fields")
    return value


def _digest(value: object, label: str) -> str:
    if type(value) is not str or _DIGEST.fullmatch(value) is None:
        raise ConfigurationError(f"The {label} requires a lowercase SHA-256 digest")
    return value


def _daemon(value: object) -> DaemonRecipe:
    kind = value.get("kind") if type(value) is dict else None
    if type(kind) is not str or kind not in ("modular", "monolithic"):
        raise ConfigurationError("The provider recipe requires a modular or monolithic daemon")
    pin = "argv_sha256" if kind == "modular" else "daemon_config_sha256"
    data = _fields(value, _DAEMON_FIELDS | {pin}, "daemon")
    pid = data["pid"]
    if type(pid) is not int or not 1 < pid < 2**31:
        raise ConfigurationError("The daemon recipe requires a bounded Linux PID greater than 1")
    digest = _digest(data[pin], "daemon launch or configuration pin")
    executable = _digest(data["executable_sha256"], "daemon executable pin")
    return DaemonRecipe(kind, pid, executable, digest if kind == "modular" else None,
                        digest if kind == "monolithic" else None)


def _mount(value: object, label: str, *, diagnostics: bool = False) -> LogMountRecipe:
    data = _fields(value, _CAPACITY_FIELDS if diagnostics else _SERIAL_FIELDS, label)
    directory = _DIAGNOSTIC_DIRECTORY if diagnostics else data["directory"]
    uid = 0 if diagnostics else data["directory_owner_uid"]
    if type(directory) is not str or not _canonical_path(directory) or not _valid_uid(uid):
        raise ConfigurationError(f"The {label} requires a canonical absolute Linux directory and numerical owner UID")
    maximum = _DIAGNOSTIC_CAPACITY if diagnostics else _SERIAL_CAPACITY
    capacity, inodes = data["capacity_bytes"], data["inode_capacity"]
    if type(capacity) is not int or type(inodes) is not int or not 1 <= capacity <= maximum or not 1 <= inodes <= _MAX_LOG_INODES:
        raise ConfigurationError(f"The {label} requires positive reviewed byte and inode caps")
    return LogMountRecipe(directory, cast(int, uid), capacity, inodes)


def parse_paired_provider_recipe(value: object) -> PairedProviderRecipe:
    """Read reviewed executable pins, daemon selection, and three distinct mount paths."""
    data = _fields(value, _RECIPE_FIELDS, "paired provider")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ConfigurationError("Only paired provider recipe schema version 1 is supported")
    daemon = _daemon(data["daemon"])
    driver = _digest(data["driver_config_sha256"], "QEMU driver configuration pin")
    qemu = _digest(data["qemu_sha256"], "QEMU executable pin")
    analysis = _mount(data["analysis_serial"], "analysis serial mount")
    simulator = _mount(data["simulator_serial"], "simulator serial mount")
    diagnostics = _mount(data["diagnostics"], "diagnostics mount", diagnostics=True)
    if analysis.directory_owner_uid != simulator.directory_owner_uid:
        raise ConfigurationError("Both serial mounts must have the same controller owner UID")
    paths = (PurePosixPath(mount.directory) for mount in (analysis, simulator, diagnostics))
    if any(left == right or left in right.parents or right in left.parents for left, right in combinations(paths, 2)):
        raise ConfigurationError("The paired provider recipe requires three distinct, non-nested log directories")
    return PairedProviderRecipe(daemon, driver, qemu, analysis, simulator, diagnostics)
