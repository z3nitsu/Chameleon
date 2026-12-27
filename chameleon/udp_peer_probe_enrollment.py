# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile the two enrolled roles for the reviewed UDP peer probe."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from hashlib import sha256
from typing import TYPE_CHECKING, Literal, cast

from .config import ConfigurationError, decode_json_object
from .guest_route_enrollment import (
    GuestRouteEnrollmentError, ScopedGuestRoutes, _DIGEST, _host_address,
    compile_scoped_guest_routes, decode_scoped_guest_routes,
)

if TYPE_CHECKING:
    from .network_environment import NetworkEnvironmentPlan


SENDER_PORT = 40531
RECEIVER_PORT = 40532
CONTROL_PORT = 40533
PROBE_PAYLOAD = b"chameleon scoped udp probe"
CONTROL_PAYLOAD = b"chameleon scoped udp control"
DENIED_PAYLOAD = b"chameleon scoped udp denied"
MAX_UDP_PEER_PROBE_BYTES = 512
_FIELDS_V1 = {"version", "role", "local_address", "peer_address", "routes_sha256"}
_FIELDS_BY_VERSION = {1: _FIELDS_V1, 2: _FIELDS_V1 | {"traffic_tag_sha256"}}
_TRAFFIC_TAG_DOMAIN = b"chameleon.udp-peer.traffic-tag.v2\x00"


class UdpPeerProbeEnrollmentError(ValueError):
    """The fixed probe could not be bound to its enrolled routes and policy."""


@dataclass(frozen=True, slots=True)
class UdpPeerProbeEnrollment:
    """One reviewed role, exact local routes, and optional traffic discriminator."""

    role: Literal["sender", "receiver"]
    local_address: str
    peer_address: str
    routes_sha256: str
    traffic_tag_sha256: str | None = None
    canonical_json: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if type(self.role) is not str or self.role not in ("sender", "receiver"):
            raise UdpPeerProbeEnrollmentError("The UDP probe requires a reviewed role")
        try:
            local = _host_address(self.local_address)
            peer = _host_address(self.peer_address)
        except GuestRouteEnrollmentError as exc:
            raise UdpPeerProbeEnrollmentError("The UDP probe requires canonical approved IPv4 addresses") from exc
        if local == peer:
            raise UdpPeerProbeEnrollmentError("The UDP probe requires distinct local and peer addresses")
        if type(self.routes_sha256) is not str or _DIGEST.fullmatch(self.routes_sha256) is None:
            raise UdpPeerProbeEnrollmentError("The UDP probe requires an exact route sidecar digest")
        record = {
            "version": 1, "role": self.role, "local_address": self.local_address,
            "peer_address": self.peer_address, "routes_sha256": self.routes_sha256,
        }
        if self.traffic_tag_sha256 is not None:
            if type(self.traffic_tag_sha256) is not str or _DIGEST.fullmatch(self.traffic_tag_sha256) is None:
                raise UdpPeerProbeEnrollmentError("The UDP probe requires a lowercase SHA-256 traffic tag")
            record.update(version=2, traffic_tag_sha256=self.traffic_tag_sha256)
        canonical = json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        object.__setattr__(self, "canonical_json", canonical)

    @property
    def sha256(self) -> str:
        return sha256(self.canonical_json).hexdigest()


def decode_udp_peer_probe(raw: bytes) -> UdpPeerProbeEnrollment:
    """Validate the exact bytes of a reviewed canonical UDP probe sidecar."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_UDP_PEER_PROBE_BYTES:
        raise UdpPeerProbeEnrollmentError("The UDP probe sidecar requires bounded nonempty bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise UdpPeerProbeEnrollmentError("The UDP probe sidecar requires strict JSON") from exc
    version = data.get("version")
    if type(version) is not int or data.keys() != _FIELDS_BY_VERSION.get(version):
        raise UdpPeerProbeEnrollmentError("Unknown UDP probe sidecar version or fields")
    probe = UdpPeerProbeEnrollment(
        data["role"], data["local_address"], data["peer_address"], data["routes_sha256"], data.get("traffic_tag_sha256"),
    )
    if probe.canonical_json != raw:
        raise UdpPeerProbeEnrollmentError("The UDP probe sidecar requires exact canonical bytes")
    return probe


def enrolled_udp_payload(base: bytes, probe: UdpPeerProbeEnrollment) -> bytes:
    """Return the exact fixture bytes for an enrolled role's traffic profile."""
    if type(base) is not bytes or base not in (PROBE_PAYLOAD, CONTROL_PAYLOAD, DENIED_PAYLOAD):
        raise UdpPeerProbeEnrollmentError("The UDP probe requires a reviewed base payload")
    if type(probe) is not UdpPeerProbeEnrollment:
        raise UdpPeerProbeEnrollmentError("The UDP probe payload requires a typed enrollment")
    if probe.traffic_tag_sha256 is None:
        return base
    return base + b"\x00" + bytes.fromhex(probe.traffic_tag_sha256)


def require_probe_routes(probe: UdpPeerProbeEnrollment, routes: ScopedGuestRoutes) -> None:
    """Require the canonical local route sidecar and its enrolled peer /32."""
    if type(probe) is not UdpPeerProbeEnrollment or type(routes) is not ScopedGuestRoutes:
        raise UdpPeerProbeEnrollmentError("The UDP probe requires typed probe and route sidecars")
    try:
        canonical_routes = decode_scoped_guest_routes(routes.canonical_json)
    except GuestRouteEnrollmentError as exc:
        raise UdpPeerProbeEnrollmentError("The UDP probe requires a valid route sidecar") from exc
    if (
        decode_udp_peer_probe(probe.canonical_json) != probe or canonical_routes != routes
        or probe.routes_sha256 != canonical_routes.sha256 or probe.local_address != canonical_routes.address
        or probe.peer_address not in canonical_routes.destinations
    ):
        raise UdpPeerProbeEnrollmentError("The UDP probe does not match the enrolled local address, route digest and peer")


def compile_udp_peer_probe(
    environment: NetworkEnvironmentPlan, *, sender: str, receiver: str, sender_mac: str, receiver_mac: str,
    instance_id: str | None = None,
) -> tuple[UdpPeerProbeEnrollment, UdpPeerProbeEnrollment]:
    """Bind a forward probe, reverse control, and denied reverse port to one plan."""
    if type(sender) is not str or type(receiver) is not str or sender == receiver:
        raise UdpPeerProbeEnrollmentError("The UDP probe requires two distinct machine IDs")
    try:
        sender_routes = compile_scoped_guest_routes(environment, sender, sender_mac)
        receiver_routes = compile_scoped_guest_routes(environment, receiver, receiver_mac)
    except GuestRouteEnrollmentError as exc:
        raise UdpPeerProbeEnrollmentError("The UDP probe requires two connected machines in the canonical plan") from exc

    machines = cast(list[dict[str, object]], environment.settings()["machines"])
    by_id = {machine["id"]: machine for machine in machines}
    first, second = by_id[sender], by_id[receiver]
    if first["network"] == second["network"]:
        raise UdpPeerProbeEnrollmentError("The UDP probe requires distinct machine segments")
    for machine in (first, second):
        world = cast(dict[str, dict[str, object]], machine["world"])
        network = world["network"]
        if machine.get("http_outage") is not None:
            raise UdpPeerProbeEnrollmentError("The UDP probe does not exercise HTTP outages")
        if machine.get("http_proxy"):
            raise UdpPeerProbeEnrollmentError("The UDP probe does not exercise HTTP proxies")
        if network["latency_ms"] or network["packet_loss_percent"] or machine.get("rate_bps") is not None:
            raise UdpPeerProbeEnrollmentError("The UDP probe requires both machines to have zero delay and loss and no rate cap")
    if (
        not environment.allows_machine_flow(sender, receiver, "udp", RECEIVER_PORT)
        or not environment.allows_machine_flow(receiver, sender, "udp", CONTROL_PORT)
        or environment.allows_machine_flow(receiver, sender, "udp", SENDER_PORT)
    ):
        raise UdpPeerProbeEnrollmentError("The UDP probe requires both positive grants and the denied reverse port")

    traffic_tag_sha256 = None
    if instance_id is not None:
        from .network_attribution import _LOGICAL_ID

        if type(instance_id) is not str or _LOGICAL_ID.fullmatch(instance_id) is None:
            raise UdpPeerProbeEnrollmentError("The tagged UDP probe requires a canonical environment instance ID")
        tag_input = _TRAFFIC_TAG_DOMAIN + bytes.fromhex(sender_routes.environment_sha256) + instance_id.encode("ascii")
        traffic_tag_sha256 = sha256(tag_input).hexdigest()

    outgoing = UdpPeerProbeEnrollment(
        "sender", sender_routes.address, receiver_routes.address, sender_routes.sha256, traffic_tag_sha256,
    )
    incoming = UdpPeerProbeEnrollment(
        "receiver", receiver_routes.address, sender_routes.address, receiver_routes.sha256, traffic_tag_sha256,
    )
    require_probe_routes(outgoing, sender_routes)
    require_probe_routes(incoming, receiver_routes)
    return outgoing, incoming
