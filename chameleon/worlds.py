# SPDX-License-Identifier: GPL-3.0-or-later
"""World configuration validation for the Blackout foundation."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .config import ConfigurationError, read_json_object

DEFAULT_TIMEOUT_SECONDS = 60
MAX_TIMEOUT_SECONDS = 300


@dataclass(frozen=True)
class WorldPlan:
    """Validated settings whose serialized form defines the configuration hash."""

    canonical_json: bytes
    timeout_seconds: int

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_json).hexdigest()

    def settings(self) -> dict[str, object]:
        return json.loads(self.canonical_json)


def _object(
    value: object, label: str, required: set[str], optional: frozenset[str] = frozenset()
) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ConfigurationError(f"{label} must be an object")
    missing = required - value.keys()
    unknown = value.keys() - required - optional
    if missing:
        raise ConfigurationError(f"{label} is missing {', '.join(map(repr, sorted(missing)))}")
    if unknown:
        raise ConfigurationError(f"{label} has unsupported fields {', '.join(sorted(map(repr, unknown)))}")
    return value


def validate_world(value: object) -> WorldPlan:
    root = _object(value, "world", {"name", "version", "network", "experiment"})
    if type(root["version"]) is not int or root["version"] != 1:
        raise ConfigurationError("Only world schema version 1 is supported")
    if root["name"] != "blackout":
        raise ConfigurationError("Only the Blackout world is supported in this foundation")

    network = _object(root["network"], "network", {"external_access", "dns", "http"})
    dns = _object(network["dns"], "network.dns", {"mode"})
    http = _object(network["http"], "network.http", {"enabled"})
    if network["external_access"] is not False:
        raise ConfigurationError("Blackout requires network.external_access=false")
    if dns["mode"] != "disabled" or http["enabled"] is not False:
        raise ConfigurationError("Blackout requires disabled DNS and HTTP simulation")

    experiment = _object(
        root["experiment"], "experiment", {"restore_snapshot"}, frozenset({"timeout_seconds"})
    )
    if experiment["restore_snapshot"] is not True:
        raise ConfigurationError("Blackout requires experiment.restore_snapshot=true")
    timeout = experiment.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ConfigurationError(f"experiment.timeout_seconds must be an integer from 1 to {MAX_TIMEOUT_SECONDS}")

    resolved = {
        "name": "blackout",
        "version": 1,
        "network": {"external_access": False, "dns": {"mode": "disabled"}, "http": {"enabled": False}},
        "experiment": {"timeout_seconds": timeout, "restore_snapshot": True},
    }
    return WorldPlan(json.dumps(resolved, sort_keys=True, separators=(",", ":")).encode("utf-8"), timeout)


def load_world(path: Path) -> WorldPlan:
    return validate_world(read_json_object(path))
