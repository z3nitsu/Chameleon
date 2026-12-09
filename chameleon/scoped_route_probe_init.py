# SPDX-License-Identifier: GPL-3.0-or-later
"""Report verified guest route setup on the enrolled output-only UART."""

import os
import sys
from time import monotonic

from .guest_route_enrollment import MAX_GUEST_ROUTE_BYTES, decode_scoped_guest_routes
from .guest_scoped_network import configure_scoped_guest_routes
from .network_smoke_init import _PEER_DIRECTORY, _PEER_FILE, _poweroff, _read_sidecar, _reviewed_invocation, _verify_console
from .scoped_route_probe_console import expected_scoped_route_readiness


SCOPED_ROUTE_FILE = "scoped-guest-routes.v1.json"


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
