# SPDX-License-Identifier: GPL-3.0-or-later
"""Report verified guest route setup on the enrolled output-only UART."""

import json
import os
import subprocess
import sys
from time import monotonic

from .guest_route_enrollment import MAX_GUEST_ROUTE_BYTES, decode_scoped_guest_routes
from .guest_scoped_network import configure_scoped_guest_routes
from .network_smoke_init import (
    _PEER_DIRECTORY, _PEER_FILE, _PYTHON, _boot_profile, _poweroff, _read_sidecar, _reviewed_invocation, _verify_console,
)
from .scoped_route_probe_console import expected_scoped_route_readiness
from .udp_peer_probe_enrollment import MAX_UDP_PEER_PROBE_BYTES, decode_udp_peer_probe, require_probe_routes


SCOPED_ROUTE_FILE = "scoped-guest-routes.v1.json"
UDP_PEER_PROBE_FILE = "udp-peer-probe.v1.json"
_ROUTE_MARKER = b"chameleon.analysis=scoped-routes-v1"
_UDP_MARKER = b"chameleon.analysis=scoped-udp-v1"


def _report_failure(stage: str, error: Exception) -> None:
    detail = "".join(char if " " <= char <= "~" else "?" for char in str(error)[:200])
    record = {"version": 1, "stage": stage, "error": type(error).__name__, "detail": detail}
    payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
    try:
        sys.stdout.buffer.write(b"CHAMELEON_SCOPED_PROBE FAILURE " + payload + b"\n")
        sys.stdout.buffer.flush()
    except OSError:
        pass


def main() -> int:
    """Verify scoped routes and execute the enrolled UDP fixture when selected."""
    if not _reviewed_invocation():
        return 2
    console_verified = False
    stage = "console"
    try:
        _verify_console()
        console_verified = True
        stage = "boot-profile"
        marker = _boot_profile(allowed=frozenset({_ROUTE_MARKER, _UDP_MARKER}))
        stage = "route-enrollment"
        if os.path.lexists(f"{_PEER_DIRECTORY}/{_PEER_FILE}"):
            raise ValueError("The scoped route image cannot contain a paired peer record")
        raw = _read_sidecar(SCOPED_ROUTE_FILE, MAX_GUEST_ROUTE_BYTES, "The guest route record")
        routes = decode_scoped_guest_routes(raw)
        probe = None
        if marker == _UDP_MARKER:
            stage = "udp-enrollment"
            raw_probe = _read_sidecar(UDP_PEER_PROBE_FILE, MAX_UDP_PEER_PROBE_BYTES, "The UDP probe record")
            probe = decode_udp_peer_probe(raw_probe)
            require_probe_routes(probe, routes)
        elif os.path.lexists(f"{_PEER_DIRECTORY}/{UDP_PEER_PROBE_FILE}"):
            raise ValueError("The route-only image cannot contain a UDP peer probe")
        stage = "route-setup"
        configure_scoped_guest_routes(routes, deadline=monotonic() + 10, udp_probe=probe is not None)
        stage = "route-readiness"
        sys.stdout.buffer.write(expected_scoped_route_readiness(routes))
        sys.stdout.buffer.flush()
        if probe is not None:
            stage = "udp-worker"
            subprocess.run(
                (_PYTHON, "-I", "-S", "-B", "-m", "chameleon.udp_peer_probe"), input=probe.canonical_json,
                cwd="/", env={}, user=65534, group=65534, extra_groups=(), umask=0o077, close_fds=True,
                stderr=subprocess.DEVNULL, check=True, timeout=20,
            )
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        if console_verified:
            _report_failure(stage, exc)
        raise
    finally:
        _poweroff()


if __name__ == "__main__":
    raise SystemExit(main())
