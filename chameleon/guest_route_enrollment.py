# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical guest IPv4 address and on-link host route enrollment."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from hashlib import sha256
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, cast

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .network_ipv4 import APPROVED_IPV4_SUBNETS

if TYPE_CHECKING:
    from .network_environment import NetworkEnvironmentPlan


ISOLATION_PROBE_FILE = "isolation-probe.v1.json"
MAX_GUEST_ROUTE_BYTES = 8192
MAX_GUEST_ROUTE_DESTINATIONS = 129  # 127 other v1 machines and two selected frontends.
_VERSION = 1
_FIELDS = {"version", "environment_sha256", "machine_id", "guest_mac", "address", "destinations"}
_DIGEST = re.compile(r"[0-9a-f]{64}")
_MACHINE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


class GuestRouteEnrollmentError(ValueError):
    """The guest route enrollment could not be validated or compiled."""


def _host_address(value: object) -> IPv4Address:
    if type(value) is not str or not 7 <= len(value) <= 15:
        raise GuestRouteEnrollmentError("Guest route enrollment requires canonical IPv4 host addresses")
    try:
        address = IPv4Address(value)
    except ValueError as exc:
        raise GuestRouteEnrollmentError("Guest route enrollment requires canonical IPv4 host addresses") from exc
    if str(address) != value or not any(
        address in subnet and address not in (subnet.network_address, subnet.broadcast_address)
        for subnet in APPROVED_IPV4_SUBNETS
    ):
        raise GuestRouteEnrollmentError("Guest route enrollment requires usable RFC1918 or TEST-NET addresses")
    return address


@dataclass(frozen=True, slots=True)
class ScopedGuestRoutes:
    """One machine's enrolled IPv4 address and explicitly selected /32 targets."""

    environment_sha256: str
    machine_id: str
    guest_mac: str
    address: str
    destinations: tuple[str, ...]
    canonical_json: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if type(self.environment_sha256) is not str or _DIGEST.fullmatch(self.environment_sha256) is None:
            raise GuestRouteEnrollmentError("Guest route enrollment requires a canonical environment digest")
        if type(self.machine_id) is not str or _MACHINE_ID.fullmatch(self.machine_id) is None:
            raise GuestRouteEnrollmentError("Guest route enrollment requires a bounded machine ID")
        if (
            type(self.guest_mac) is not str or _MAC.fullmatch(self.guest_mac) is None
            or int(self.guest_mac[:2], 16) & 3 != 2
        ):
            raise GuestRouteEnrollmentError("Guest route enrollment requires a canonical locally administered unicast MAC")
        address = _host_address(self.address)
        if type(self.destinations) is not tuple or len(self.destinations) > MAX_GUEST_ROUTE_DESTINATIONS:
            raise GuestRouteEnrollmentError("Guest route enrollment requires a bounded tuple of destinations")
        targets = tuple(_host_address(value) for value in self.destinations)
        if address in targets or targets != tuple(sorted(set(targets))):
            raise GuestRouteEnrollmentError("Guest route destinations must be unique, sorted and distinct from the guest address")
        record = {
            "version": _VERSION, "environment_sha256": self.environment_sha256, "machine_id": self.machine_id,
            "guest_mac": self.guest_mac, "address": self.address, "destinations": self.destinations,
        }
        canonical = json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        if len(canonical) > MAX_GUEST_ROUTE_BYTES:
            raise GuestRouteEnrollmentError("Guest route enrollment exceeds its byte limit")
        object.__setattr__(self, "canonical_json", canonical)

    @property
    def sha256(self) -> str:
        return sha256(self.canonical_json).hexdigest()


def decode_scoped_guest_routes(raw: bytes) -> ScopedGuestRoutes:
    """Validate the exact canonical bytes of a version 1 guest route sidecar."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_GUEST_ROUTE_BYTES:
        raise GuestRouteEnrollmentError("Guest route enrollment requires bounded nonempty bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise GuestRouteEnrollmentError("Guest route enrollment requires strict JSON") from exc
    if data.keys() != _FIELDS or type(data["version"]) is not int or data["version"] != _VERSION:
        raise GuestRouteEnrollmentError("Unknown guest route enrollment version or fields")
    destinations = data["destinations"]
    if type(destinations) is not list or len(destinations) > MAX_GUEST_ROUTE_DESTINATIONS:
        raise GuestRouteEnrollmentError("Guest route enrollment requires a bounded list of destinations")
    routes = ScopedGuestRoutes(data["environment_sha256"], data["machine_id"], data["guest_mac"], data["address"], tuple(destinations))
    if raw != routes.canonical_json:
        raise GuestRouteEnrollmentError("Guest route enrollment requires exact canonical bytes")
    return routes


def compile_scoped_guest_routes(
    plan: NetworkEnvironmentPlan, machine_id: str, guest_mac: str, *, tcp_peer_returns: bool = False,
) -> ScopedGuestRoutes:
    """Bind approved directed peers and service frontends to one machine's routes."""
    from .network_environment import NetworkEnvironmentPlan, validate_network_environment

    if (
        type(plan) is not NetworkEnvironmentPlan or type(plan.canonical_json) is not bytes
        or not 0 < len(plan.canonical_json) <= MAX_CONFIG_BYTES
    ):
        raise GuestRouteEnrollmentError("Guest route compilation requires a bounded environment plan")
    try:
        settings = decode_json_object(plan.canonical_json)
        canonical = validate_network_environment(settings)
    except ConfigurationError as exc:
        raise GuestRouteEnrollmentError("Guest route compilation requires a valid environment plan") from exc
    if canonical != plan:
        raise GuestRouteEnrollmentError("Guest route compilation requires the canonical environment plan")
    if type(machine_id) is not str or _MACHINE_ID.fullmatch(machine_id) is None:
        raise GuestRouteEnrollmentError("Guest route compilation requires a bounded machine ID")
    if type(tcp_peer_returns) is not bool:
        raise GuestRouteEnrollmentError("TCP peer return routing requires a boolean selection")

    machines = {machine["id"]: machine for machine in cast(list[dict[str, object]], settings["machines"])}
    machine = machines.get(machine_id)
    if machine is None or machine["network"] is None:
        raise GuestRouteEnrollmentError("Guest route compilation requires a connected machine in the plan")
    destinations = {
        cast(str, machines[rule.destination]["address"]) for rule in canonical.rules if rule.source == machine_id
    }
    if tcp_peer_returns:
        destinations.update(
            cast(str, machines[rule.source]["address"])
            for rule in canonical.rules if rule.protocol == "tcp" and rule.destination == machine_id
        )
    services = cast(list[dict[str, object]], settings["services"])
    selected = machine["dns"], machine["http"]
    destinations.update(
        frontend["address"] for service in services if service["id"] in selected
        for frontend in cast(list[dict[str, str]], service["frontends"]) if frontend["network"] == machine["network"]
    )
    return ScopedGuestRoutes(
        canonical.sha256, machine_id, guest_mac, cast(str, machine["address"]),
        tuple(sorted(destinations, key=IPv4Address)),
    )
