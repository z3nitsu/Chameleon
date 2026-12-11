# SPDX-License-Identifier: GPL-3.0-or-later
"""Report verified guest route setup on the enrolled output-only UART."""

import json
import os
import subprocess
import sys
from time import monotonic

from .guest_route_enrollment import ISOLATION_PROBE_FILE, MAX_GUEST_ROUTE_BYTES, decode_scoped_guest_routes
from .guest_scoped_network import _ISOLATION_PROBE_MARKER, configure_scoped_guest_routes
from .network_smoke_init import (
    _PEER_DIRECTORY, _PEER_FILE, _PYTHON, _boot_profile, _poweroff, _read_sidecar, _reviewed_invocation, _verify_console,
)
from .scoped_route_probe_console import expected_scoped_route_readiness
from .udp_peer_probe_enrollment import MAX_UDP_PEER_PROBE_BYTES, decode_udp_peer_probe, require_probe_routes


SCOPED_ROUTE_FILE = "scoped-guest-routes.v1.json"
UDP_PEER_PROBE_FILE = "udp-peer-probe.v1.json"
DNS_FRONTEND_PROBE_FILE = "dns-frontend-probe.v1.json"
_ROUTE_MARKER = b"chameleon.analysis=scoped-routes-v1"
_UDP_MARKER = b"chameleon.analysis=scoped-udp-v1"
_DNS_MARKER = b"chameleon.analysis=scoped-dns-v1"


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
    """Verify scoped routes and execute the exact enrolled optional fixture."""
    if not _reviewed_invocation():
        return 2
    console_verified = False
    stage = "console"
    try:
        _verify_console()
        console_verified = True
        stage = "boot-profile"
        marker = _boot_profile(allowed=frozenset({_ROUTE_MARKER, _UDP_MARKER, _DNS_MARKER, _ISOLATION_PROBE_MARKER}))
        stage = "route-enrollment"
        if os.path.lexists(f"{_PEER_DIRECTORY}/{_PEER_FILE}"):
            raise ValueError("The scoped route image cannot contain a paired peer record")
        if marker != _UDP_MARKER and os.path.lexists(f"{_PEER_DIRECTORY}/{UDP_PEER_PROBE_FILE}"):
            raise ValueError("This scoped route profile cannot contain a UDP peer probe")
        if marker != _DNS_MARKER and os.path.lexists(f"{_PEER_DIRECTORY}/{DNS_FRONTEND_PROBE_FILE}"):
            raise ValueError("This scoped route profile cannot contain a DNS frontend probe")
        if marker != _ISOLATION_PROBE_MARKER and os.path.lexists(f"{_PEER_DIRECTORY}/{ISOLATION_PROBE_FILE}"):
            raise ValueError("This scoped route profile cannot contain an isolation probe")
        raw = _read_sidecar(SCOPED_ROUTE_FILE, MAX_GUEST_ROUTE_BYTES, "The guest route record")
        routes = decode_scoped_guest_routes(raw)
        worker = None
        isolation_probe = None
        if marker == _UDP_MARKER:
            stage = "udp-enrollment"
            raw_probe = _read_sidecar(UDP_PEER_PROBE_FILE, MAX_UDP_PEER_PROBE_BYTES, "The UDP probe record")
            probe = decode_udp_peer_probe(raw_probe)
            require_probe_routes(probe, routes)
            worker = ("udp-worker", "chameleon.udp_peer_probe", probe.canonical_json)
        elif marker == _DNS_MARKER:
            from .dns_frontend_probe_enrollment import (
                MAX_DNS_FRONTEND_PROBE_BYTES, decode_dns_frontend_probe, require_dns_probe_routes,
            )

            stage = "dns-enrollment"
            raw_dns = _read_sidecar(DNS_FRONTEND_PROBE_FILE, MAX_DNS_FRONTEND_PROBE_BYTES, "The DNS frontend probe record")
            dns = decode_dns_frontend_probe(raw_dns)
            require_dns_probe_routes(dns, routes)
            worker = ("dns-worker", "chameleon.dns_frontend_probe", dns.canonical_json)
        elif marker == _ISOLATION_PROBE_MARKER:
            from .isolation_probe_enrollment import MAX_ISOLATION_PROBE_BYTES, decode_isolation_probe, require_isolation_probe_routes

            stage = "isolation-enrollment"
            isolation_probe = decode_isolation_probe(_read_sidecar(
                ISOLATION_PROBE_FILE, MAX_ISOLATION_PROBE_BYTES, "The isolation probe record",
            ))
            require_isolation_probe_routes(isolation_probe, routes)
            worker = ("isolation-worker", "chameleon.isolation_probe", isolation_probe.canonical_json)
        stage = "route-setup"
        if isolation_probe is not None:
            configure_scoped_guest_routes(routes, deadline=monotonic() + 10, isolation_probe=isolation_probe)
        elif marker == _DNS_MARKER:
            configure_scoped_guest_routes(routes, deadline=monotonic() + 10, udp_probe=True, dns_probe=True)
        else:
            configure_scoped_guest_routes(routes, deadline=monotonic() + 10, udp_probe=worker is not None)
        stage = "route-readiness"
        sys.stdout.buffer.write(expected_scoped_route_readiness(routes))
        sys.stdout.buffer.flush()
        if worker is not None:
            stage, module, worker_input = worker
            subprocess.run(
                (_PYTHON, "-I", "-S", "-B", "-m", module), input=worker_input,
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
