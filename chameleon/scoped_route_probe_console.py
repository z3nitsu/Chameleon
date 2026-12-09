# SPDX-License-Identifier: GPL-3.0-or-later
"""Record and verify the scoped route probe's single console readiness line."""

import json
from dataclasses import dataclass
from hashlib import sha256

from .guest_route_enrollment import ScopedGuestRoutes


MAX_ROUTE_PROBE_CONSOLE_BYTES = 128 * 1024
_MARKER = b"CHAMELEON_SCOPED_ROUTES"
_READY_PREFIX = _MARKER + b" READY "


class ScopedRouteProbeConsoleError(ValueError):
    """The captured console cannot establish scoped route readiness."""


@dataclass(frozen=True, slots=True)
class ScopedRouteProbeObservation:
    """A readiness claim located in the original measured console bytes."""

    routes_sha256: str
    console_sha256: str
    offset: int
    length: int


def expected_scoped_route_readiness(routes: ScopedGuestRoutes) -> bytes:
    """Render the single expected console record for a pinned route enrollment."""
    if type(routes) is not ScopedGuestRoutes:
        raise ScopedRouteProbeConsoleError("The route probe requires a typed guest route enrollment")
    record = {
        "version": 1, "environment_sha256": routes.environment_sha256, "machine_id": routes.machine_id,
        "routes_sha256": routes.sha256, "destination_count": len(routes.destinations),
    }
    payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
    return _READY_PREFIX + payload + b"\n"


def verify_scoped_route_probe_console(raw: bytes, *, routes: ScopedGuestRoutes) -> ScopedRouteProbeObservation:
    """Verify one complete record in the caller's stopped, bounded console capture.

    The caller establishes the console writer and the measured guest boot.
    """
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_ROUTE_PROBE_CONSOLE_BYTES:
        raise ScopedRouteProbeConsoleError("The route probe requires a bounded console capture")
    expected = expected_scoped_route_readiness(routes)
    console_form = expected[:-1] + b"\r\n"
    offset = 0
    extent = None
    while offset < len(raw):
        newline = raw.find(b"\n", offset)
        if raw.startswith(_MARKER, offset):
            if extent is not None:
                raise ScopedRouteProbeConsoleError("The route probe console contains multiple readiness records")
            if newline == -1 or raw[offset:newline + 1] not in (expected, console_form):
                raise ScopedRouteProbeConsoleError("The route probe console readiness differs from enrollment")
            extent = (offset, newline + 1 - offset)
        elif newline == -1 and _MARKER.startswith(raw[offset:]):
            raise ScopedRouteProbeConsoleError("The route probe console ends within a readiness marker")
        if newline == -1:
            break
        offset = newline + 1
    if extent is None:
        raise ScopedRouteProbeConsoleError("The route probe console lacks a complete readiness record")
    return ScopedRouteProbeObservation(routes.sha256, sha256(raw).hexdigest(), *extent)
