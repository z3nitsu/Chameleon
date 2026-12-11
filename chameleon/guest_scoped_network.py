# SPDX-License-Identifier: GPL-3.0-or-later
"""Apply and observe the enrolled IPv4 host routes inside a scoped guest."""

from __future__ import annotations

import os
import subprocess
import sys
from contextlib import ExitStack
from math import isfinite
from typing import TYPE_CHECKING

from .guest_route_enrollment import GuestRouteEnrollmentError, ScopedGuestRoutes, decode_scoped_guest_routes
from .host_link_identity import _descend, _open_directory, _read_entry, pin_network_namespace
from .link_topology import LinkTopologyError
from .link_upper_state import _require_sysfs
from .simulator_peer import (
    SimulatorPeerError, _ADDRESSES, _LINK_UPDATES, _LOOPBACK_ROUTES, _ROUTES4, _ROUTES6, _ROUTE_FIELDS,
    _PeerProfile, _decode_ip_rows, _execute_ip, _interfaces, _remaining, _require_controls, _require_driver,
    _require_marker,
)

if TYPE_CHECKING:
    from .isolation_probe_enrollment import IsolationProbeEnrollment


_SCOPED_MARKER = b"chameleon.analysis=scoped-routes-v1"
_UDP_PROBE_MARKER = b"chameleon.analysis=scoped-udp-v1"
_DNS_PROBE_MARKER = b"chameleon.analysis=scoped-dns-v1"
_ISOLATION_PROBE_MARKER = b"chameleon.analysis=scoped-isolation-v1"
_RULES4 = ("-j", "-4", "rule", "show")
_NEIGHBORS4 = ("-j", "-4", "neigh", "show", "nud", "all")
_PROXY_NEIGHBORS4 = ("-j", "-4", "neigh", "show", "proxy")
_QUERIES = frozenset((_ADDRESSES, _ROUTES4, _ROUTES6, _RULES4, _NEIGHBORS4, _PROXY_NEIGHBORS4))
_EXPECTED_RULES = (
    {"priority": 0, "src": "all", "table": "local"},
    {"priority": 32766, "src": "all", "table": "main"},
    {"priority": 32767, "src": "all", "table": "default"},
)


class ScopedGuestNetworkError(SimulatorPeerError):
    """The guest did not establish its exact enrolled scoped-route profile."""


def _read_rows(argv: tuple[str, ...], deadline: float) -> list[dict[str, object]]:
    if argv not in _QUERIES:
        raise ScopedGuestNetworkError("Unsupported scoped guest network observation")
    return _decode_ip_rows(_execute_ip(argv, deadline))


def _require_rules(deadline: float) -> None:
    observed = _read_rows(_RULES4, deadline)
    if tuple(observed) != _EXPECTED_RULES or any(type(row["priority"]) is not int for row in observed):
        raise ScopedGuestNetworkError("The scoped guest requires the exact default IPv4 policy rules")


def _require_isolation_neighbors(destinations: tuple[str, ...], frontend_mac: str, deadline: float) -> None:
    rows = _read_rows(_NEIGHBORS4, deadline)
    expected = {dst: {"dst": dst, "dev": "eth0", "lladdr": frontend_mac, "state": ["PERMANENT"]} for dst in destinations}
    found = set()
    for row in rows:
        dst = row.get("dst")
        if type(dst) is not str or dst in found or expected.get(dst) != row:
            raise ScopedGuestNetworkError("The isolation guest has an unexpected IPv4 neighbor")
        found.add(dst)
    if found != expected.keys() or _read_rows(_PROXY_NEIGHBORS4, deadline):
        raise ScopedGuestNetworkError("The isolation guest requires exactly its enrolled permanent IPv4 neighbors")


def _require_witness_receive_controls(proc: int) -> None:
    # The witness receives a positive control from a peer for which it has no outbound route.
    with ExitStack() as stack:
        for scope in ("all", "eth0"):
            directory = _descend(stack, proc, "sys", "net", "ipv4", "conf", scope)
            if _read_entry(directory, "rp_filter", 2) != b"0\n":
                raise ScopedGuestNetworkError("The isolation witness kernel must permit its route-free receive control")


def _require_routes(
    enrollment: ScopedGuestRoutes, deadline: float, *, loopback_up: bool, configured: bool,
) -> None:
    if _read_rows(_ROUTES6, deadline):
        raise ScopedGuestNetworkError("The scoped guest has an unexpected IPv6 route")
    expected = {(*route, "kernel") for route in _LOOPBACK_ROUTES} if loopback_up else set()
    if configured:
        address = enrollment.address
        expected.add((address, "eth0", "local", "local", "host", address, "kernel"))
        expected.update(
            (destination, "eth0", "unicast", "main", "link", address, "static")
            for destination in enrollment.destinations
        )
    found = set()
    for row in _read_rows(_ROUTES4, deadline):
        flags = row.get("flags")
        route = (
            row.get("dst"), row.get("dev"), row.get("type", "unicast"), row.get("table", "main"),
            row.get("scope"), row.get("prefsrc"), row.get("protocol"),
        )
        if (
            row.keys() - _ROUTE_FIELDS or (flags != [] and (row.get("dev") != "eth0" or flags != ["linkdown"]))
            or any(type(part) is not str for part in route) or route not in expected or route in found
        ):
            raise ScopedGuestNetworkError("The scoped guest has an unexpected IPv4 route")
        found.add(route)
    if found != expected:
        raise ScopedGuestNetworkError("The scoped guest is missing a required IPv4 route")


def configure_scoped_guest_routes(
    enrollment: ScopedGuestRoutes, *, deadline: float, udp_probe: bool = False, dns_probe: bool = False,
    isolation_probe: IsolationProbeEnrollment | None = None,
) -> None:
    """Verify guest PID 1 and configure the enrolled IPv4 routes and fixture neighbors.

    The caller supplies the immutable boot and ip tool and excludes competing
    guest network writers. It must power off on failure, including after any
    partial state change. Host policy and peer delivery are checked separately.
    """
    if sys.platform != "linux" or os.getpid() != 1 or os.geteuid() != 0:
        raise ScopedGuestNetworkError("Scoped guest route setup requires Linux root PID 1")
    try:
        if type(deadline) not in (int, float) or not isfinite(deadline):
            raise ScopedGuestNetworkError("Scoped guest route setup requires a finite deadline")
        _remaining(deadline)
        if type(enrollment) is not ScopedGuestRoutes or decode_scoped_guest_routes(enrollment.canonical_json) != enrollment:
            raise ScopedGuestNetworkError("Scoped guest route setup requires its canonical enrollment")
        if (
            type(udp_probe) is not bool or type(dns_probe) is not bool or (dns_probe and not udp_probe)
            or (isolation_probe is not None and (udp_probe or dns_probe))
        ):
            raise ScopedGuestNetworkError("The scoped guest requires an exact boot profile")
        marker = _UDP_PROBE_MARKER if udp_probe else _SCOPED_MARKER
        if dns_probe:
            marker = _DNS_PROBE_MARKER
        neighbor_updates = ()
        if isolation_probe is not None:
            from .isolation_probe_enrollment import require_isolation_probe_routes

            try:
                require_isolation_probe_routes(isolation_probe, enrollment)
            except ValueError as exc:
                raise ScopedGuestNetworkError("The scoped guest requires the exact isolation probe enrollment") from exc
            marker = _ISOLATION_PROBE_MARKER
            neighbor_updates = tuple(
                ("-4", "neigh", "add", destination, "lladdr", isolation_probe.frontend_mac, "nud", "permanent", "dev", "eth0")
                for destination in enrollment.destinations
            )
        profile = _PeerProfile(marker, enrollment.address, 1024, prefix_length=32)
        routes = tuple(
            ("-4", "route", "add", f"{destination}/32", "dev", "eth0", "scope", "link", "proto", "static",
             "src", enrollment.address)
            for destination in enrollment.destinations
        )
        with pin_network_namespace() as pinned, ExitStack() as stack:
            _require_marker(pinned._proc_fd, profile)
            sysfs = _open_directory(stack, "/sys")
            _require_sysfs(sysfs)
            _require_controls(pinned._proc_fd, profile)
            before, loopback_up = _interfaces(
                enrollment.guest_mac, deadline, profile, configured=False, read_rows=_read_rows,
            )
            _require_routes(enrollment, deadline, loopback_up=loopback_up, configured=False)
            _require_rules(deadline)
            _require_driver(sysfs, before)
            if isolation_probe is not None:
                _require_isolation_neighbors((), isolation_probe.frontend_mac, deadline)
                if isolation_probe.role == "witness":
                    _require_witness_receive_controls(pinned._proc_fd)

            for argv in (*_LINK_UPDATES, profile.address_update, *routes, *neighbor_updates):
                _remaining(deadline)
                pinned.recheck()
                if _execute_ip(argv, deadline):
                    raise ScopedGuestNetworkError("A scoped guest network change returned unexpected output")

            after, _ = _interfaces(enrollment.guest_mac, deadline, profile, configured=True, read_rows=_read_rows)
            if after != before:
                raise ScopedGuestNetworkError("A scoped guest interface changed identity during setup")
            _require_routes(enrollment, deadline, loopback_up=True, configured=True)
            _require_rules(deadline)
            _require_driver(sysfs, after)
            _require_controls(pinned._proc_fd, profile)
            if isolation_probe is not None:
                _require_isolation_neighbors(enrollment.destinations, isolation_probe.frontend_mac, deadline)
                if isolation_probe.role == "witness":
                    _require_witness_receive_controls(pinned._proc_fd)
            pinned.recheck()
            _remaining(deadline)
    except (ScopedGuestNetworkError, TimeoutError):
        raise
    except SimulatorPeerError as exc:
        raise ScopedGuestNetworkError(str(exc)) from exc
    except (OSError, LinkTopologyError, GuestRouteEnrollmentError, OverflowError, subprocess.SubprocessError) as exc:
        raise ScopedGuestNetworkError("Could not verify the scoped guest network setup") from exc
