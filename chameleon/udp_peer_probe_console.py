# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the route readiness and both UDP probe records in a stopped console."""

from dataclasses import dataclass

from .guest_route_enrollment import ScopedGuestRoutes
from .scoped_route_probe_console import (
    ScopedRouteProbeConsoleError, ScopedRouteProbeObservation, verify_scoped_route_probe_console,
)
from .udp_peer_probe import UDP_PEER_PROBE_PREFIX, UdpPeerProbeError, encode_udp_peer_probe_record
from .udp_peer_probe_enrollment import UdpPeerProbeEnrollment, UdpPeerProbeEnrollmentError, require_probe_routes


_UDP_MARKER = UDP_PEER_PROBE_PREFIX.rstrip()
_FAILURE_MARKER = b"CHAMELEON_SCOPED_PROBE"


class UdpPeerProbeConsoleError(ValueError):
    """The stopped guest console could not establish the enrolled UDP probe outcome."""


@dataclass(frozen=True, slots=True)
class UdpProbeConsoleSpan:
    """The location of one UDP probe record in the exact serial bytes."""

    offset: int
    length: int


@dataclass(frozen=True, slots=True)
class UdpPeerProbeObservation:
    """Enrollment-bound guest claims with locators into the original capture."""

    route: ScopedRouteProbeObservation
    probe_sha256: str
    role: str
    started: UdpProbeConsoleSpan
    success: UdpProbeConsoleSpan


def verify_udp_peer_probe_console(
    raw: bytes, *, routes: ScopedGuestRoutes, probe: UdpPeerProbeEnrollment,
) -> UdpPeerProbeObservation:
    """Check guest output under an independently verified boot and console binding.

    Verify host forwarding, drop decisions and guest shutdown separately.
    """
    try:
        require_probe_routes(probe, routes)
        route = verify_scoped_route_probe_console(raw, routes=routes)
        expected = (
            encode_udp_peer_probe_record(probe, phase="started"),
            encode_udp_peer_probe_record(probe, phase="success"),
        )
    except (ScopedRouteProbeConsoleError, UdpPeerProbeEnrollmentError, UdpPeerProbeError) as exc:
        raise UdpPeerProbeConsoleError(str(exc)) from exc

    spans = []
    offset = 0
    while offset < len(raw):
        newline = raw.find(b"\n", offset)
        if raw.startswith(_FAILURE_MARKER, offset):
            raise UdpPeerProbeConsoleError("The guest reported a scoped probe failure")
        if raw.startswith(_UDP_MARKER, offset):
            if len(spans) >= len(expected) or offset < route.offset + route.length:
                raise UdpPeerProbeConsoleError("A UDP probe record was duplicated or preceded route readiness")
            current = expected[len(spans)]
            if newline == -1 or raw[offset:newline + 1] not in (current, current[:-1] + b"\r\n"):
                raise UdpPeerProbeConsoleError("The UDP probe record differs from the expected phase or enrollment")
            spans.append(UdpProbeConsoleSpan(offset, newline + 1 - offset))
        elif newline == -1 and any(marker.startswith(raw[offset:]) for marker in (_UDP_MARKER, _FAILURE_MARKER)):
            raise UdpPeerProbeConsoleError("The guest console ends within a probe marker")
        if newline == -1:
            break
        offset = newline + 1
    if len(spans) != len(expected):
        raise UdpPeerProbeConsoleError("The guest console lacks both complete UDP probe records")
    return UdpPeerProbeObservation(route, probe.sha256, probe.role, spans[0], spans[1])
