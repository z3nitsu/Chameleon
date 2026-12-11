# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixed peer-isolation controls and their canonical guest enrollment."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from hashlib import sha256
from ipaddress import IPv4Address

from .config import ConfigurationError, decode_json_object
from .guest_route_enrollment import (
    ISOLATION_PROBE_FILE as ISOLATION_PROBE_FILE,
    GuestRouteEnrollmentError, ScopedGuestRoutes, _DIGEST, _MAC, decode_scoped_guest_routes,
)


ISOLATION_INSTANCES = ("alpha", "beta")
ISOLATION_ROLES = ("sender", "receiver", "witness")
ISOLATION_SOURCE_PORT = 40531
ISOLATION_DESTINATION_PORT = 40532
MAX_ISOLATION_PROBE_BYTES = 512

_FIELDS = {"version", "instance_id", "role", "frontend_mac", "routes_sha256"}
_WITNESS_ADDRESSES = {"alpha": "192.0.2.11", "beta": "192.0.2.12"}
# Pins of the reviewed broker_isolation_fixture plans. The guest does not import the broker.
_ENVIRONMENT_DIGESTS = {
    "alpha": "44c973ffe070317632e750407abe749fecc73c9e8b6e3cc9726154ace4699606",
    "beta": "29a915cd2a044fbfa9e358de7db3b7148685cff4552af0a61a39a2db24b2ac56",
}


class IsolationProbeEnrollmentError(ValueError):
    """The probe could not be bound to its fixed environment and routes."""


def _require_instance(instance_id: str) -> None:
    if type(instance_id) is not str or instance_id not in ISOLATION_INSTANCES:
        raise IsolationProbeEnrollmentError("The isolation probe requires a reviewed instance ID")


def _require_role(role: str) -> None:
    if type(role) is not str or role not in ISOLATION_ROLES:
        raise IsolationProbeEnrollmentError("The isolation probe requires a reviewed role")


def isolation_addresses(instance_id: str) -> dict[str, str]:
    """Return the three local addresses in fixture role order."""
    _require_instance(instance_id)
    return {"sender": "192.0.2.10", "receiver": "198.51.100.10", "witness": _WITNESS_ADDRESSES[instance_id]}


@dataclass(frozen=True, slots=True)
class IsolationControl:
    name: str
    source_role: str
    destination_address: str
    destination_role: str | None
    payload: bytes


def isolation_controls(instance_id: str) -> tuple[IsolationControl, ...]:
    """Return the reviewed datagrams and expected destinations in fixture order."""
    addresses = isolation_addresses(instance_id)
    neighbor = "beta" if instance_id == "alpha" else "alpha"
    controls = (
        ("peer-before", "sender", addresses["receiver"], "receiver"),
        ("ungranted-peer", "sender", addresses["witness"], None),
        ("other-environment", "sender", _WITNESS_ADDRESSES[neighbor], None),
        ("outside-topology", "sender", "203.0.113.10", None),
        ("peer-after", "sender", addresses["receiver"], "receiver"),
        ("return-control", "receiver", addresses["sender"], "sender"),
        ("witness-control", "receiver", addresses["witness"], "witness"),
    )
    return tuple(
        IsolationControl(name, source, address, destination, f"chameleon broker isolation v1 {instance_id} {name}".encode("ascii"))
        for name, source, address, destination in controls
    )


def _route_destinations(instance_id: str, role: str) -> tuple[str, ...]:
    targets = {control.destination_address for control in isolation_controls(instance_id) if control.source_role == role}
    return tuple(sorted(targets, key=IPv4Address))


@dataclass(frozen=True, slots=True)
class IsolationProbeEnrollment:
    """One fixed role, exact route digest and private frontend MAC."""

    instance_id: str
    role: str
    frontend_mac: str
    routes_sha256: str
    canonical_json: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        _require_instance(self.instance_id)
        _require_role(self.role)
        if (
            type(self.frontend_mac) is not str or _MAC.fullmatch(self.frontend_mac) is None
            or int(self.frontend_mac[:2], 16) & 3 != 2
        ):
            raise IsolationProbeEnrollmentError("The isolation probe requires a canonical locally administered unicast frontend MAC")
        if type(self.routes_sha256) is not str or _DIGEST.fullmatch(self.routes_sha256) is None:
            raise IsolationProbeEnrollmentError("The isolation probe requires an exact route sidecar digest")
        record = {
            "version": 1, "instance_id": self.instance_id, "role": self.role,
            "frontend_mac": self.frontend_mac, "routes_sha256": self.routes_sha256,
        }
        canonical = json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        object.__setattr__(self, "canonical_json", canonical)

    @property
    def sha256(self) -> str:
        return sha256(self.canonical_json).hexdigest()


def decode_isolation_probe(raw: bytes) -> IsolationProbeEnrollment:
    """Read the exact canonical bytes of a version 1 isolation probe sidecar."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_ISOLATION_PROBE_BYTES:
        raise IsolationProbeEnrollmentError("The isolation probe sidecar requires bounded nonempty bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise IsolationProbeEnrollmentError("The isolation probe sidecar requires strict JSON") from exc
    if data.keys() != _FIELDS or type(data["version"]) is not int or data["version"] != 1:
        raise IsolationProbeEnrollmentError("Unknown isolation probe sidecar version or fields")
    probe = IsolationProbeEnrollment(data["instance_id"], data["role"], data["frontend_mac"], data["routes_sha256"])
    if raw != probe.canonical_json:
        raise IsolationProbeEnrollmentError("The isolation probe sidecar requires exact canonical bytes")
    return probe


def require_isolation_probe_routes(probe: IsolationProbeEnrollment, routes: ScopedGuestRoutes) -> None:
    """Verify the original role, fixture topology and exact outbound /32 inventory."""
    if type(probe) is not IsolationProbeEnrollment or type(routes) is not ScopedGuestRoutes:
        raise IsolationProbeEnrollmentError("The isolation probe requires typed probe and route sidecars")
    try:
        canonical_routes = decode_scoped_guest_routes(routes.canonical_json)
    except GuestRouteEnrollmentError as exc:
        raise IsolationProbeEnrollmentError("The isolation probe requires a valid route sidecar") from exc
    if decode_isolation_probe(probe.canonical_json) != probe or canonical_routes != routes:
        raise IsolationProbeEnrollmentError("The isolation probe requires canonical probe and route sidecars")
    if (
        routes.environment_sha256 != _ENVIRONMENT_DIGESTS[probe.instance_id]
        or routes.machine_id != probe.role
        or routes.address != isolation_addresses(probe.instance_id)[probe.role]
        or routes.destinations != _route_destinations(probe.instance_id, probe.role)
        or routes.sha256 != probe.routes_sha256
        or routes.guest_mac == probe.frontend_mac
    ):
        raise IsolationProbeEnrollmentError("The isolation probe does not match its fixture topology, role, route digest and distinct MACs")


def compile_isolation_probe(
    instance_id: str, role: str, *, environment_sha256: str, guest_mac: str, frontend_mac: str,
) -> tuple[ScopedGuestRoutes, IsolationProbeEnrollment]:
    """Bind one role's fixed outbound controls to a pair of canonical sidecars."""
    addresses = isolation_addresses(instance_id)
    _require_role(role)
    if type(environment_sha256) is not str or environment_sha256 != _ENVIRONMENT_DIGESTS[instance_id]:
        raise IsolationProbeEnrollmentError("The isolation probe requires the reviewed fixture topology digest")
    try:
        routes = ScopedGuestRoutes(environment_sha256, role, guest_mac, addresses[role], _route_destinations(instance_id, role))
    except GuestRouteEnrollmentError as exc:
        raise IsolationProbeEnrollmentError("The isolation probe requires a valid route sidecar") from exc
    probe = IsolationProbeEnrollment(instance_id, role, frontend_mac, routes.sha256)
    require_isolation_probe_routes(probe, routes)
    return routes, probe
