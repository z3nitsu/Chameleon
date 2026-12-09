# SPDX-License-Identifier: GPL-3.0-or-later
"""Report verified guest route setup on the enrolled output-only UART."""

import json
import os
import sys
from time import monotonic

from .guest_route_enrollment import MAX_GUEST_ROUTE_BYTES, ScopedGuestRoutes, decode_scoped_guest_routes
from .guest_scoped_network import configure_scoped_guest_routes
from .network_smoke_init import _PEER_DIRECTORY, _PEER_FILE, _poweroff, _read_sidecar, _reviewed_invocation, _verify_console


SCOPED_ROUTE_FILE = "scoped-guest-routes.v1.json"
_READY_PREFIX = b"CHAMELEON_SCOPED_ROUTES READY "


def expected_scoped_route_readiness(routes: ScopedGuestRoutes) -> bytes:
    """Render the single expected console record for a pinned route enrollment."""
    if type(routes) is not ScopedGuestRoutes:
        raise ValueError("The route probe requires a typed guest route enrollment")
    record = {
        "version": 1, "environment_sha256": routes.environment_sha256, "machine_id": routes.machine_id,
        "routes_sha256": routes.sha256, "destination_count": len(routes.destinations),
    }
    payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
    return _READY_PREFIX + payload + b"\n"


def main() -> int:
    """Verify the scoped route image's guest network before emitting readiness."""
    if not _reviewed_invocation():
        return 2
    try:
        _verify_console()
        if os.path.lexists(f"{_PEER_DIRECTORY}/{_PEER_FILE}"):
            raise ValueError("The scoped route image cannot contain a paired peer record")
        raw = _read_sidecar(SCOPED_ROUTE_FILE, MAX_GUEST_ROUTE_BYTES, "The guest route record")
        routes = decode_scoped_guest_routes(raw)
        configure_scoped_guest_routes(routes, deadline=monotonic() + 10)
        sys.stdout.buffer.write(expected_scoped_route_readiness(routes))
        sys.stdout.buffer.flush()
        return 0
    finally:
        _poweroff()


if __name__ == "__main__":
    raise SystemExit(main())
