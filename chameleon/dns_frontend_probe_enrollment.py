# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical enrollment for one fixed DNS-only guest frontend exchange."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from hashlib import sha256
from typing import TYPE_CHECKING, Literal, cast

from .config import ConfigurationError, decode_json_object
from .guest_route_enrollment import (
    GuestRouteEnrollmentError, ScopedGuestRoutes, _DIGEST, _MACHINE_ID, _host_address,
    compile_scoped_guest_routes, decode_scoped_guest_routes,
)
from .network_service_wire import _DNS_HEADER, _DNS_QUESTION, dns_reply

if TYPE_CHECKING:
    from .network_environment import NetworkEnvironmentPlan


MAX_DNS_FRONTEND_PROBE_BYTES = 1024
_SOURCE_PORT_BASE = 49152
_SOURCE_PORT_COUNT = 65536 - _SOURCE_PORT_BASE
_TUPLE_DOMAIN = b"chameleon.dns-frontend.udp-tuple.v1\0"
_ENROLLMENT_FIELDS = ("instance_id", "machine_id", "routes_sha256", "local_address", "frontend_address", "response")
_FIELDS = {"version", *_ENROLLMENT_FIELDS, "source_port", "transaction_id"}


class DnsFrontendProbeEnrollmentError(ValueError):
    """The fixed DNS exchange is outside its canonical enrollment."""


@dataclass(frozen=True, slots=True)
class DnsFrontendProbeEnrollment:
    """One exact route-bound DNS question and expected frontend response."""

    instance_id: str
    machine_id: str
    routes_sha256: str
    local_address: str
    frontend_address: str
    response: Literal["address", "nxdomain"]
    source_port: int = field(init=False)
    transaction_id: int = field(init=False)
    canonical_json: bytes = field(init=False, repr=False)
    query: bytes = field(init=False, repr=False)
    expected_reply: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if any(type(value) is not str or _MACHINE_ID.fullmatch(value) is None for value in (self.instance_id, self.machine_id)):
            raise DnsFrontendProbeEnrollmentError("The DNS probe requires canonical instance and machine IDs")
        if type(self.routes_sha256) is not str or _DIGEST.fullmatch(self.routes_sha256) is None:
            raise DnsFrontendProbeEnrollmentError("The DNS probe requires the exact route enrollment digest")
        if type(self.response) is not str or self.response not in ("address", "nxdomain"):
            raise DnsFrontendProbeEnrollmentError("The DNS probe requires a reviewed A or NXDOMAIN response")
        try:
            local, frontend = _host_address(self.local_address), _host_address(self.frontend_address)
        except GuestRouteEnrollmentError as exc:
            raise DnsFrontendProbeEnrollmentError("The DNS probe requires canonical approved IPv4 addresses") from exc
        if local == frontend:
            raise DnsFrontendProbeEnrollmentError("The DNS probe requires distinct source and frontend addresses")

        digest = sha256(_TUPLE_DOMAIN + bytes.fromhex(self.routes_sha256) + self.instance_id.encode("ascii")).digest()
        port = _SOURCE_PORT_BASE + int.from_bytes(digest[:2], "big") % _SOURCE_PORT_COUNT
        transaction = int.from_bytes(digest[2:4], "big")
        query = _DNS_HEADER.pack(transaction, 0, 1, 0, 0, 0) + _DNS_QUESTION
        reply = dns_reply(query, response=self.response, answer_address=self.frontend_address if self.response == "address" else None)
        if reply is None:
            raise DnsFrontendProbeEnrollmentError("The DNS probe has no exact fixture reply")
        record = {field: getattr(self, field) for field in _ENROLLMENT_FIELDS}
        record.update(version=1, source_port=port, transaction_id=transaction)
        canonical = json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        object.__setattr__(self, "source_port", port)
        object.__setattr__(self, "transaction_id", transaction)
        object.__setattr__(self, "query", query)
        object.__setattr__(self, "expected_reply", reply)
        object.__setattr__(self, "canonical_json", canonical)

    @property
    def sha256(self) -> str:
        return sha256(self.canonical_json).hexdigest()


def decode_dns_frontend_probe(raw: bytes) -> DnsFrontendProbeEnrollment:
    """Read exact, bounded version 1 sidecar bytes and rederive the UDP tuple."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_DNS_FRONTEND_PROBE_BYTES:
        raise DnsFrontendProbeEnrollmentError("The DNS probe sidecar requires bounded nonempty bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise DnsFrontendProbeEnrollmentError("The DNS probe sidecar requires strict JSON") from exc
    if data.keys() != _FIELDS or type(data["version"]) is not int or data["version"] != 1:
        raise DnsFrontendProbeEnrollmentError("Unknown DNS probe sidecar version or fields")
    probe = DnsFrontendProbeEnrollment(*(data[field] for field in _ENROLLMENT_FIELDS))
    if raw != probe.canonical_json:
        raise DnsFrontendProbeEnrollmentError("The DNS probe sidecar differs from its canonical enrollment and UDP tuple")
    return probe


def require_dns_probe_routes(probe: DnsFrontendProbeEnrollment, routes: ScopedGuestRoutes) -> None:
    """Require the exact source and sole enrolled DNS frontend host route."""
    if type(probe) is not DnsFrontendProbeEnrollment or type(routes) is not ScopedGuestRoutes:
        raise DnsFrontendProbeEnrollmentError("The DNS probe requires typed probe and route sidecars")
    try:
        canonical = decode_scoped_guest_routes(routes.canonical_json)
    except GuestRouteEnrollmentError as exc:
        raise DnsFrontendProbeEnrollmentError("The DNS probe requires a valid guest route sidecar") from exc
    if (
        decode_dns_frontend_probe(probe.canonical_json) != probe or canonical != routes
        or (probe.machine_id, probe.routes_sha256, probe.local_address) != (routes.machine_id, routes.sha256, routes.address)
        or routes.destinations != (probe.frontend_address,)
    ):
        raise DnsFrontendProbeEnrollmentError("The DNS probe requires the exact route enrollment with only its frontend destination")


def compile_dns_frontend_probe(
    plan: NetworkEnvironmentPlan, machine_id: str, guest_mac: str, *, instance_id: str,
) -> DnsFrontendProbeEnrollment:
    """Select one unshaped DNS-only machine and its enrolled local frontend."""
    try:
        routes = compile_scoped_guest_routes(plan, machine_id, guest_mac)
    except GuestRouteEnrollmentError as exc:
        raise DnsFrontendProbeEnrollmentError("The DNS probe requires a connected machine in the canonical plan") from exc
    settings = plan.settings()
    machine = next(item for item in cast(list[dict[str, object]], settings["machines"]) if item["id"] == machine_id)
    world = cast(dict[str, dict[str, object]], machine["world"])
    network = world["network"]
    dns = cast(dict[str, object], network["dns"])
    http = cast(dict[str, object], network["http"])
    if (
        machine["dns"] is None or dns["mode"] != "simulated" or machine["http"] is not None or http["enabled"] is not False
        or network["latency_ms"] or network["packet_loss_percent"]
        or any(machine_id in (rule.source, rule.destination) for rule in plan.rules)
    ):
        raise DnsFrontendProbeEnrollmentError("The DNS probe requires an unshaped DNS-only machine without peer grants")
    addresses = tuple(
        frontend["address"] for service in cast(list[dict[str, object]], settings["services"])
        if service["id"] == machine["dns"] and service["kind"] == "dns"
        for frontend in cast(list[dict[str, str]], service["frontends"]) if frontend["network"] == machine["network"]
    )
    if len(addresses) != 1:
        raise DnsFrontendProbeEnrollmentError("The DNS probe requires one frontend on its machine's segment")
    response = cast(Literal["address", "nxdomain"], dns["response"])
    probe = DnsFrontendProbeEnrollment(instance_id, machine_id, routes.sha256, routes.address, addresses[0], response)
    require_dns_probe_routes(probe, routes)
    return probe
