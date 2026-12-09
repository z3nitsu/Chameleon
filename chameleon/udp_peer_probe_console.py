# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify enrolled UDP probe records in live and stopped serial captures."""

from dataclasses import dataclass
from hashlib import sha256

from .guest_route_enrollment import ScopedGuestRoutes
from .scoped_route_probe_console import (
    MAX_ROUTE_PROBE_CONSOLE_BYTES, ScopedRouteProbeConsoleError, ScopedRouteProbeObservation,
    _MARKER as _ROUTE_MARKER, expected_scoped_route_readiness, verify_scoped_route_probe_console,
)
from .udp_peer_probe import UDP_PEER_PROBE_PREFIX, UdpPeerProbeError, encode_udp_peer_probe_record
from .udp_peer_probe_enrollment import UdpPeerProbeEnrollment, UdpPeerProbeEnrollmentError, require_probe_routes


_UDP_MARKER = UDP_PEER_PROBE_PREFIX.rstrip()
_FAILURE_MARKER = b"CHAMELEON_SCOPED_PROBE"


class UdpPeerProbeConsoleError(ValueError):
    """The guest console could not establish its enrolled UDP probe phase."""


@dataclass(frozen=True, slots=True)
class UdpProbeConsoleSpan:
    """The location of one UDP probe record in the exact serial bytes."""

    offset: int
    length: int


@dataclass(frozen=True, slots=True)
class UdpPeerProbeStarted:
    """Receiver socket readiness located in a measured startup prefix."""

    route: ScopedRouteProbeObservation
    probe_sha256: str
    started: UdpProbeConsoleSpan


@dataclass(frozen=True, slots=True)
class UdpPeerProbeObservation:
    """Enrollment-bound guest claims with locators into the original capture."""

    route: ScopedRouteProbeObservation
    probe_sha256: str
    role: str
    started: UdpProbeConsoleSpan
    success: UdpProbeConsoleSpan


def find_udp_peer_receiver_started(
    raw: bytes, *, routes: ScopedGuestRoutes, probe: UdpPeerProbeEnrollment,
) -> UdpPeerProbeStarted | None:
    """Find the enrolled receiver's bound-socket record before sender release.

    The caller establishes the live console writer and bounds polling. The
    route observation hashes the entire supplied prefix, including other text.
    """
    if type(raw) is not bytes or len(raw) > MAX_ROUTE_PROBE_CONSOLE_BYTES:
        raise UdpPeerProbeConsoleError("The UDP receiver requires a bounded console prefix")
    try:
        require_probe_routes(probe, routes)
        if probe.role != "receiver":
            raise UdpPeerProbeConsoleError("The UDP startup gate requires the enrolled receiver")
        expected = (expected_scoped_route_readiness(routes), encode_udp_peer_probe_record(probe, phase="started"))
    except (ScopedRouteProbeConsoleError, UdpPeerProbeEnrollmentError, UdpPeerProbeError) as exc:
        raise UdpPeerProbeConsoleError(str(exc)) from exc

    markers = (_ROUTE_MARKER, _UDP_MARKER)
    spans: list[UdpProbeConsoleSpan] = []
    offset = 0
    while offset < len(raw):
        if raw.startswith(_FAILURE_MARKER, offset):
            raise UdpPeerProbeConsoleError("The guest reported a scoped probe failure")
        newline = raw.find(b"\n", offset)
        if newline == -1:
            tail = raw[offset:]
            if any(tail.startswith(marker) or marker.startswith(tail) for marker in (*markers, _FAILURE_MARKER)):
                return None
            break
        for index, marker in enumerate(markers):
            if raw.startswith(marker, offset):
                record = expected[index]
                if len(spans) != index or raw[offset:newline + 1] not in (record, record[:-1] + b"\r\n"):
                    raise UdpPeerProbeConsoleError("The UDP receiver startup record differs from its expected phase or enrollment")
                spans.append(UdpProbeConsoleSpan(offset, newline + 1 - offset))
                break
        offset = newline + 1
    if len(spans) != len(expected):
        return None
    ready, started = spans
    route = ScopedRouteProbeObservation(routes.sha256, sha256(raw).hexdigest(), ready.offset, ready.length)
    return UdpPeerProbeStarted(route, probe.sha256, started)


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
