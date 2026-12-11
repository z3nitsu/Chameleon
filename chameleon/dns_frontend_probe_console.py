# SPDX-License-Identifier: GPL-3.0-or-later
"""Preserve the fixed DNS exchange in its original stopped console capture."""

import json
from dataclasses import dataclass

from .dns_frontend_probe_enrollment import (
    DnsFrontendProbeEnrollment, DnsFrontendProbeEnrollmentError, decode_dns_frontend_probe, require_dns_probe_routes,
)
from .guest_route_enrollment import ScopedGuestRoutes
from .scoped_route_probe_console import ScopedRouteProbeConsoleError, ScopedRouteProbeObservation, verify_scoped_route_probe_console


DNS_FRONTEND_RESULT_PREFIX = b"CHAMELEON_DNS_FRONTEND_PROBE_V1 "
_RESULT_MARKER = DNS_FRONTEND_RESULT_PREFIX.rstrip()
_OTHER_MARKERS = (b"CHAMELEON_SCOPED_PROBE", b"CHAMELEON_UDP_PEER_PROBE_V1")


class DnsFrontendProbeConsoleError(ValueError):
    """The captured console cannot verify the enrolled DNS exchange."""


@dataclass(frozen=True, slots=True)
class DnsFrontendConsoleSpan:
    """The complete result line range, including its original line ending."""

    offset: int
    length: int


@dataclass(frozen=True, slots=True)
class DnsFrontendProbeObservation:
    """Guest-reported DNS bytes and their original console locators."""

    route: ScopedRouteProbeObservation
    result: DnsFrontendConsoleSpan
    probe_sha256: str
    instance_id: str
    machine_id: str
    query: bytes
    reply: bytes


def encode_dns_frontend_result(probe: DnsFrontendProbeEnrollment, reply: bytes) -> bytes:
    """Render the exact DNS bytes accepted by the enrolled worker."""
    try:
        if type(probe) is not DnsFrontendProbeEnrollment or decode_dns_frontend_probe(probe.canonical_json) != probe:
            raise DnsFrontendProbeConsoleError("The DNS result requires its exact canonical probe")
    except DnsFrontendProbeEnrollmentError as exc:
        raise DnsFrontendProbeConsoleError("The DNS result requires its exact canonical probe") from exc
    if type(reply) is not bytes or reply != probe.expected_reply:
        raise DnsFrontendProbeConsoleError("The DNS result differs from the enrolled frontend reply")
    record = {
        "version": 1, "probe_sha256": probe.sha256, "routes_sha256": probe.routes_sha256,
        "query_hex": probe.query.hex(), "reply_hex": reply.hex(),
    }
    return DNS_FRONTEND_RESULT_PREFIX + json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def verify_dns_frontend_console(
    raw: bytes, *, routes: ScopedGuestRoutes, probe: DnsFrontendProbeEnrollment,
) -> DnsFrontendProbeObservation:
    """Bind one guest DNS claim to the enrolled route marker in stopped console bytes."""
    try:
        require_dns_probe_routes(probe, routes)
        route = verify_scoped_route_probe_console(raw, routes=routes)
        expected = encode_dns_frontend_result(probe, probe.expected_reply)
    except (ScopedRouteProbeConsoleError, DnsFrontendProbeEnrollmentError) as exc:
        raise DnsFrontendProbeConsoleError(str(exc)) from exc

    result = None
    offset = 0
    while offset < len(raw):
        newline = raw.find(b"\n", offset)
        if raw.startswith(_OTHER_MARKERS, offset):
            raise DnsFrontendProbeConsoleError("The DNS console reports a scoped failure or different probe")
        if raw.startswith(_RESULT_MARKER, offset):
            if result is not None or offset < route.offset + route.length:
                raise DnsFrontendProbeConsoleError("A DNS result was duplicated or preceded route readiness")
            if newline == -1 or raw[offset:newline + 1] not in (expected, expected[:-1] + b"\r\n"):
                raise DnsFrontendProbeConsoleError("The DNS result differs from the enrolled exchange")
            result = DnsFrontendConsoleSpan(offset, newline + 1 - offset)
        elif newline == -1 and any(marker.startswith(raw[offset:]) for marker in (_RESULT_MARKER, *_OTHER_MARKERS)):
            raise DnsFrontendProbeConsoleError("The DNS console ends within a probe marker")
        if newline == -1:
            break
        offset = newline + 1
    if result is None:
        raise DnsFrontendProbeConsoleError("The DNS console lacks a complete result after route readiness")
    return DnsFrontendProbeObservation(route, result, probe.sha256, probe.instance_id, probe.machine_id, probe.query, probe.expected_reply)
