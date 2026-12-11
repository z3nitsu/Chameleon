# SPDX-License-Identifier: GPL-3.0-or-later
"""Locate enrolled UDP isolation worker records in their original serial bytes."""

from dataclasses import dataclass
from hashlib import sha256

from .guest_route_enrollment import ScopedGuestRoutes
from .isolation_probe import IsolationProbeError, encode_isolation_probe_record
from .isolation_probe_enrollment import IsolationProbeEnrollment, IsolationProbeEnrollmentError, require_isolation_probe_routes
from .scoped_route_probe_console import (
    MAX_ROUTE_PROBE_CONSOLE_BYTES, ScopedRouteProbeConsoleError, ScopedRouteProbeObservation,
    _MARKER as _ROUTE_MARKER, expected_scoped_route_readiness,
)


_MARKERS = (
    _ROUTE_MARKER, b"CHAMELEON_ISOLATION_PROBE_", b"CHAMELEON_SCOPED_PROBE",
    b"CHAMELEON_UDP_PEER_PROBE_", b"CHAMELEON_DNS_FRONTEND_PROBE_",
)


class IsolationProbeConsoleError(ValueError):
    """The captured console cannot verify the enrolled isolation probe phase."""


@dataclass(frozen=True, slots=True)
class IsolationProbeConsoleSpan:
    """A complete line range, including the original line ending."""

    offset: int
    length: int


@dataclass(frozen=True, slots=True)
class IsolationProbeStarted:
    """An enrolled startup claim located in a measured console prefix."""

    route: ScopedRouteProbeObservation
    probe_sha256: str
    instance_id: str
    role: str
    started: IsolationProbeConsoleSpan


@dataclass(frozen=True, slots=True)
class IsolationProbeObservation:
    """Enrolled guest claims located in the original stopped console bytes."""

    route: ScopedRouteProbeObservation
    probe_sha256: str
    instance_id: str
    role: str
    started: IsolationProbeConsoleSpan
    success: IsolationProbeConsoleSpan


def _expected_records(routes: ScopedGuestRoutes, probe: IsolationProbeEnrollment) -> tuple[bytes, bytes, bytes]:
    try:
        require_isolation_probe_routes(probe, routes)
        return (
            expected_scoped_route_readiness(routes),
            encode_isolation_probe_record(probe, phase="started"),
            encode_isolation_probe_record(probe, phase="success"),
        )
    except (IsolationProbeEnrollmentError, IsolationProbeError, ScopedRouteProbeConsoleError) as exc:
        raise IsolationProbeConsoleError("The isolation console requires its exact route and probe enrollments") from exc


def _scan(console: bytes, expected: tuple[bytes, ...], *, prospective: bool) -> tuple[IsolationProbeConsoleSpan, ...] | None:
    if type(console) is not bytes or len(console) > MAX_ROUTE_PROBE_CONSOLE_BYTES:
        raise IsolationProbeConsoleError("The isolation probe requires a bounded console capture")
    forms = tuple((record, record[:-1] + b"\r\n") for record in expected)
    found: list[IsolationProbeConsoleSpan] = []
    offset = 0
    while offset < len(console):
        newline = console.find(b"\n", offset)
        candidates = forms[len(found)] if len(found) < len(forms) else ()
        if newline == -1:
            tail = console[offset:]
            recognized = tail.startswith(_MARKERS)
            partial_marker = not recognized and any(marker.startswith(tail) for marker in _MARKERS)
            if prospective and (partial_marker or any(record.startswith(tail) for record in candidates)):
                return None
            if recognized or partial_marker:
                raise IsolationProbeConsoleError("The isolation console ends within an unexpected probe record")
            break
        end = newline + 1
        if console.startswith(_MARKERS, offset):
            if console[offset:end] not in candidates:
                raise IsolationProbeConsoleError("The isolation console contains a failed or unexpected probe record")
            found.append(IsolationProbeConsoleSpan(offset, end - offset))
        offset = end
    return tuple(found) if len(found) == len(forms) else None


def find_isolation_probe_started(
    console: bytes, *, routes: ScopedGuestRoutes, probe: IsolationProbeEnrollment,
) -> IsolationProbeStarted | None:
    """Find exact route and worker readiness in a bounded live console prefix.

    The caller independently establishes the writer and bounds startup polling.
    A completed worker is outside the startup observation.
    """
    spans = _scan(console, _expected_records(routes, probe)[:2], prospective=True)
    if spans is None:
        return None
    ready, started = spans
    route = ScopedRouteProbeObservation(routes.sha256, sha256(console).hexdigest(), ready.offset, ready.length)
    return IsolationProbeStarted(route, probe.sha256, probe.instance_id, probe.role, started)


def verify_isolation_probe_console(
    console: bytes, *, routes: ScopedGuestRoutes, probe: IsolationProbeEnrollment,
) -> IsolationProbeObservation:
    """Verify exact worker claims in the independently stopped console capture."""
    spans = _scan(console, _expected_records(routes, probe), prospective=False)
    if spans is None:
        raise IsolationProbeConsoleError("The isolation console lacks complete route, startup or success records")
    ready, started, success = spans
    route = ScopedRouteProbeObservation(routes.sha256, sha256(console).hexdigest(), ready.offset, ready.length)
    return IsolationProbeObservation(route, probe.sha256, probe.instance_id, probe.role, started, success)
