# SPDX-License-Identifier: GPL-3.0-or-later
"""Versioned world configuration validation and canonicalization."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object, read_json_object

DEFAULT_TIMEOUT_SECONDS = 60
MAX_TIMEOUT_SECONDS = 300
MAX_LATENCY_MS = 2000
MAX_LOSS_PERCENT = 100
DEFAULT_LOSS_SEED = 1
MAX_LOSS_SEED = 2**32 - 1
MAX_SERVICE_EXCHANGES = 8
WORLD_NAMES = ("blackout", "ghost-internet", "broken-internet", "slow-internet", "custom")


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


def _bounded_int(value: object, label: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ConfigurationError(f"{label} must be an integer from {minimum} to {maximum}")
    return value


@dataclass(frozen=True, slots=True)
class HttpOutage:
    """A contiguous window of unavailable replies on one simulated HTTP port."""

    first: int
    count: int

    def __post_init__(self) -> None:
        _bounded_int(self.first, "first", 1, MAX_SERVICE_EXCHANGES - 1)
        _bounded_int(self.count, "count", 1, MAX_SERVICE_EXCHANGES - self.first)

    @classmethod
    def parse(cls, value: object) -> "HttpOutage":
        fields = _object(value, "HTTP outage", {"first", "count"})
        return cls(fields["first"], fields["count"])

    def covers(self, ordinal: int) -> bool:
        """Count the first completed HTTP request on a port as one."""
        return self.first <= ordinal < self.first + self.count

    def world(self) -> WorldPlan:
        data = {
            "version": 2, "name": "custom",
            "experiment": {"timeout_seconds": 3, "restore_snapshot": True},
            "network": {
                "external_access": False, "latency_ms": 0, "packet_loss_percent": 0,
                "dns": {"mode": "simulated", "response": "address"},
                "http": {"enabled": True, "status_code": 200, "outage": {"first": self.first, "count": self.count}},
            },
        }
        return WorldPlan(json.dumps(data, sort_keys=True, separators=(",", ":")).encode(), 3)


def _response_world(value: dict) -> WorldPlan:
    """Bind HTTPS independently of plain HTTP in a shared response trace."""
    network = value["network"]
    https = _validate_http(network["https"])
    shared = validate_world({
        **value, "version": 1,
        "network": {k: v for k, v in network.items() if k != "https"},
    })
    if (value["name"] != "custom" or shared.timeout_seconds != 3
            or network["dns"]["mode"] != "simulated" or not network["http"]["enabled"]
            or not https["enabled"] or network["latency_ms"] > 250):
        raise ConfigurationError("Invalid shared response world")
    resolved = shared.settings()
    resolved["version"] = 3
    resolved["network"]["https"] = https
    return WorldPlan(json.dumps(resolved, sort_keys=True, separators=(",", ":")).encode(), 3)


def validate_recorded_world(value: object) -> WorldPlan:
    """Read service-only records without enabling them in general-purpose world execution."""
    if type(value) is not dict or value.get("version") not in (2, 3):
        return validate_world(value)
    try:
        if value["version"] == 3:
            world = _response_world(value)
        else:
            world = HttpOutage.parse(value["network"]["http"]["outage"]).world()
        if json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() != world.canonical_json:
            raise ConfigurationError("Noncanonical shared service world")
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigurationError("Invalid recorded service world") from exc
    return world


def _validate_dns(value: object) -> dict[str, object]:
    dns = _object(value, "network.dns", {"mode"}, frozenset({"response"}))
    if dns["mode"] == "disabled":
        if "response" in dns:
            raise ConfigurationError("network.dns.response requires simulated DNS")
    elif dns["mode"] == "simulated":
        if dns.get("response") not in ("address", "nxdomain"):
            raise ConfigurationError("Simulated DNS requires network.dns.response to be address or nxdomain")
    else:
        raise ConfigurationError("network.dns.mode must be disabled or simulated")
    return dns


def _validate_http(value: object) -> dict[str, object]:
    http = _object(value, "network.http", {"enabled"}, frozenset({"status_code"}))
    if http["enabled"] is True:
        status = http.get("status_code")
        if type(status) is not int or status not in (200, 503):
            raise ConfigurationError("Enabled HTTP requires network.http.status_code to be 200 or 503")
    elif http["enabled"] is False:
        if "status_code" in http:
            raise ConfigurationError("network.http.status_code requires enabled HTTP")
    else:
        raise ConfigurationError("network.http.enabled must be a boolean")
    return http


def _validate_network(value: object, name: str) -> dict[str, object]:
    # Blackout's v1 canonical representation predates shaping controls.
    shaping_fields = frozenset({"latency_ms", "packet_loss_percent", "loss_seed"})
    network = _object(
        value, "network", {"external_access", "dns", "http"}, shaping_fields if name != "blackout" else frozenset()
    )
    if network["external_access"] is not False:
        raise ConfigurationError("Worlds require network.external_access=false")
    dns = _validate_dns(network["dns"])
    http = _validate_http(network["http"])
    resolved: dict[str, object] = {"external_access": False, "dns": dns, "http": http}
    if name == "blackout":
        if dns["mode"] != "disabled" or http["enabled"] is not False:
            raise ConfigurationError("Blackout requires disabled DNS and HTTP simulation")
        return resolved

    latency = _bounded_int(network.get("latency_ms", 0), "network.latency_ms", 0, MAX_LATENCY_MS)
    loss = _bounded_int(network.get("packet_loss_percent", 0), "network.packet_loss_percent", 0, MAX_LOSS_PERCENT)
    resolved.update(latency_ms=latency, packet_loss_percent=loss)
    if loss:
        resolved["loss_seed"] = _bounded_int(
            network.get("loss_seed", DEFAULT_LOSS_SEED), "network.loss_seed", 1, MAX_LOSS_SEED
        )
    elif "loss_seed" in network:
        raise ConfigurationError("network.loss_seed requires nonzero packet loss")

    if name == "custom":
        if dns["mode"] == "disabled" and http["enabled"] is False:
            raise ConfigurationError("Custom requires at least one simulated service")
        return resolved

    dns_response, http_status = ("nxdomain", 503) if name == "broken-internet" else ("address", 200)
    if dns.get("response") != dns_response or http.get("status_code") != http_status:
        raise ConfigurationError(f"{name} requires simulated DNS {dns_response} and HTTP {http_status}")
    if name == "slow-internet":
        if not (latency or loss):
            raise ConfigurationError("slow-internet requires nonzero latency or packet loss")
    elif latency or loss:
        raise ConfigurationError(f"{name} requires zero latency and packet loss")
    return resolved


def validate_world(value: object) -> WorldPlan:
    root = _object(value, "world", {"name", "version", "network", "experiment"})
    if type(root["version"]) is not int or root["version"] != 1:
        raise ConfigurationError("Only world schema version 1 is supported")
    name = root["name"]
    if type(name) is not str or name not in WORLD_NAMES:
        raise ConfigurationError(f"world.name must be one of {', '.join(WORLD_NAMES)}")
    network = _validate_network(root["network"], name)

    experiment = _object(
        root["experiment"], "experiment", {"restore_snapshot"}, frozenset({"timeout_seconds"})
    )
    if experiment["restore_snapshot"] is not True:
        raise ConfigurationError("Worlds require experiment.restore_snapshot=true")
    timeout = _bounded_int(
        experiment.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS), "experiment.timeout_seconds", 1, MAX_TIMEOUT_SECONDS
    )

    resolved = {
        "name": name,
        "version": 1,
        "network": network,
        "experiment": {"timeout_seconds": timeout, "restore_snapshot": True},
    }
    return WorldPlan(json.dumps(resolved, sort_keys=True, separators=(",", ":")).encode("utf-8"), timeout)


def validate_connected_world_plan(world: WorldPlan) -> WorldPlan:
    """Require a canonical connected plan before binding it to a paired run."""
    if (
        type(world) is not WorldPlan or type(world.timeout_seconds) is not int
        or type(world.canonical_json) is not bytes or len(world.canonical_json) > MAX_CONFIG_BYTES
    ):
        raise ConfigurationError("Paired execution requires a canonical connected world")
    settings = decode_json_object(world.canonical_json)
    resolved = validate_world(settings)
    if resolved != world or settings["name"] == "blackout":
        raise ConfigurationError("Paired execution requires a canonical connected world")
    return resolved


def load_world(path: Path) -> WorldPlan:
    return validate_world(read_json_object(path))
