# SPDX-License-Identifier: GPL-3.0-or-later
"""Configure the enrolled IPv4 address and optional neighbor inside a paired guest."""

from __future__ import annotations

import json
import os
import selectors
import subprocess
import sys
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from itertools import islice
from math import isfinite
from time import monotonic

from .config import ConfigurationError, _finite_float, _invalid_constant, _unique_object
from .host_link_identity import (
    PinnedNetworkNamespace, _descend, _identity, _open_directory, _read_entry, pin_network_namespace,
)
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity
from .link_upper_state import _require_sysfs
from .simulation import ANALYSIS_ADDRESS, DNS_PORT, SIMULATOR_ADDRESS
from .simulator_link import _MAC_ADDRESS


_IP = "/usr/sbin/ip"
_MAX_REPLY_BYTES = 32 * 1024
_REAP_SECONDS = 0.5
_INTERFACES = {"lo", "eth0"}
_ADDRESSES = ("-j", "address", "show")
_ROUTES4 = ("-j", "-4", "route", "show", "table", "all")
_ROUTES6 = ("-j", "-6", "route", "show", "table", "all")
_NEIGHBORS4 = ("-j", "-4", "neigh", "show", "nud", "all")
_PROXY_NEIGHBORS4 = ("-j", "-4", "neigh", "show", "proxy")
_LINK_UPDATES = (
    ("link", "set", "dev", "lo", "up"),
    ("link", "set", "dev", "eth0", "up"),
)
_ZERO_MAC = "00:00:00:00:00:00"
_LOOPBACK_ADDRESS = "127.0.0.1"
_FOREVER = 2**32 - 1
_ROUTE_FIELDS = {"dst", "dev", "type", "table", "protocol", "scope", "prefsrc", "flags"}
_ADDRESS_FIELDS = {"family", "local", "prefixlen", "scope", "label", "valid_life_time", "preferred_life_time"}
_LOOPBACK_ROUTES = frozenset((
    ("127.0.0.0/8", "lo", "local", "local", "host", _LOOPBACK_ADDRESS),
    (_LOOPBACK_ADDRESS, "lo", "local", "local", "host", _LOOPBACK_ADDRESS),
    ("127.255.255.255", "lo", "broadcast", "local", "link", _LOOPBACK_ADDRESS),
))


@dataclass(frozen=True, slots=True)
class _PeerProfile:
    marker: bytes
    address: str
    port_floor: int
    prefix_length: int = 30

    @property
    def address_update(self) -> tuple[str, ...]:
        return ("-4", "address", "add", f"{self.address}/{self.prefix_length}", "dev", "eth0")


_SIMULATOR = _PeerProfile(b"chameleon.simulator=paired-v1", SIMULATOR_ADDRESS, DNS_PORT)
_ANALYSIS = _PeerProfile(b"chameleon.analysis=paired-v1", ANALYSIS_ADDRESS, 1024)
_ROLE_KEYS = {b"chameleon.analysis", b"chameleon.simulator"}
_OPERATIONS = frozenset((
    _ADDRESSES, _ROUTES4, _ROUTES6, _NEIGHBORS4, _PROXY_NEIGHBORS4,
    *_LINK_UPDATES, _SIMULATOR.address_update, _ANALYSIS.address_update,
))


@dataclass(frozen=True, slots=True)
class SimulatorPeerNeighborObservation:
    """The original IPv4 neighbor inventories from a verified paired guest."""

    namespace: NetworkNamespaceIdentity
    ifindex: int
    peer_address: str
    peer_mac: str
    raw_neighbors: bytes
    raw_proxy_neighbors: bytes
    local_mac: str


class SimulatorPeerError(LinkTopologyError):
    """The paired guest did not establish its exact isolated IPv4 configuration."""


def _remaining(deadline: float) -> float:
    duration = deadline - monotonic()
    if duration <= 0:
        raise TimeoutError("The paired simulator setup reached its deadline")
    return duration


def _run_ip(argv: tuple[str, ...], deadline: float) -> bytes:
    if argv not in _OPERATIONS:
        raise SimulatorPeerError("Unsupported paired simulator network operation")
    return _execute_ip(argv, deadline)


def _execute_ip(argv: tuple[str, ...], deadline: float) -> bytes:
    """Execute an internal, profile-approved ip operation under one deadline."""
    _remaining(deadline)
    with selectors.DefaultSelector() as selector:
        child = subprocess.Popen(
            (_IP, *argv), cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            close_fds=True, env={"LC_ALL": "C"},
        )
        stdout, stderr = child.stdout, child.stderr
        try:
            if stdout is None or stderr is None:
                raise SimulatorPeerError("Paired simulator network observation requires both output pipes")
            output = bytearray()
            selector.register(stdout, selectors.EVENT_READ)
            selector.register(stderr, selectors.EVENT_READ)
            while selector.get_map():
                events = selector.select(_remaining(deadline))
                if not events:
                    raise TimeoutError("The paired simulator network operation timed out")
                for key, _ in events:
                    _remaining(deadline)
                    if key.fileobj is stderr:
                        if os.read(key.fd, 1):
                            raise SimulatorPeerError("The guest network operation reported diagnostics")
                        selector.unregister(stderr)
                        continue
                    chunk = os.read(key.fd, min(8192, _MAX_REPLY_BYTES + 1 - len(output)))
                    if not chunk:
                        selector.unregister(stdout)
                        continue
                    output.extend(chunk)
                    if len(output) > _MAX_REPLY_BYTES:
                        raise SimulatorPeerError("Paired simulator network output exceeded its byte limit")
            try:
                status = child.wait(timeout=_remaining(deadline))
            except subprocess.TimeoutExpired as exc:
                raise TimeoutError("The paired simulator network operation timed out") from exc
            _remaining(deadline)
            if status != 0:
                raise SimulatorPeerError("The guest network operation did not succeed")
            return bytes(output)
        finally:
            try:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=_REAP_SECONDS)
            finally:
                if stdout is not None:
                    stdout.close()
                if stderr is not None:
                    stderr.close()


def _rows(argv: tuple[str, ...], deadline: float) -> list[dict[str, object]]:
    return _decode_ip_rows(_run_ip(argv, deadline))


def _decode_ip_rows(raw: bytes) -> list[dict[str, object]]:
    if not 0 < len(raw) <= _MAX_REPLY_BYTES:
        raise SimulatorPeerError("The guest network observation has an invalid extent")
    try:
        rows = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant, parse_float=_finite_float,
        )
    except (ValueError, RecursionError) as exc:
        raise SimulatorPeerError("The guest network observation is malformed") from exc
    if type(rows) is not list or any(type(row) is not dict for row in rows):
        raise SimulatorPeerError("The guest network observation must be an array of records")
    return rows


def _require_neighbors(
    pinned: PinnedNetworkNamespace, deadline: float, expected: list[dict[str, object]], *, after_services: bool = False,
) -> tuple[bytes, bytes]:
    _remaining(deadline)
    pinned.recheck()
    raw_neighbors = _run_ip(_NEIGHBORS4, deadline)
    rows = _decode_ip_rows(raw_neighbors)
    if after_services:
        # Local readiness traffic can create one Linux loopback neighbor. Keep
        # the original listing and still require the exact enrolled Ethernet peer.
        loopback = {"dst": "0.0.0.0", "dev": "lo", "lladdr": _ZERO_MAC, "state": ["NOARP"]}
        if loopback in rows:
            rows.remove(loopback)
    if rows != expected:
        raise SimulatorPeerError("The paired guest IPv4 neighbor inventory differs from enrollment")
    _remaining(deadline)
    pinned.recheck()
    raw_proxy_neighbors = _run_ip(_PROXY_NEIGHBORS4, deadline)
    if _decode_ip_rows(raw_proxy_neighbors):
        raise SimulatorPeerError("The paired guest has an unexpected IPv4 proxy neighbor")
    pinned.recheck()
    _remaining(deadline)
    return raw_neighbors, raw_proxy_neighbors


def _observe_peer_neighbor(
    pinned: PinnedNetworkNamespace, deadline: float, *, ifindex: int, local_mac: str, peer_address: str, peer_mac: str,
    after_services: bool = False,
) -> SimulatorPeerNeighborObservation:
    raw_neighbors, raw_proxy_neighbors = _require_neighbors(pinned, deadline, [
        {"dst": peer_address, "dev": "eth0", "lladdr": peer_mac, "state": ["PERMANENT"]},
    ], after_services=after_services)
    return SimulatorPeerNeighborObservation(
        pinned.identity, ifindex, peer_address, peer_mac, raw_neighbors, raw_proxy_neighbors, local_mac,
    )


def _require_addr(row: object, name: str, local: str, prefix: int, scope: str) -> None:
    if type(row) is not dict or row.keys() - _ADDRESS_FIELDS:
        raise SimulatorPeerError("The paired simulator has unsupported address properties")
    if (
        (row.get("family"), row.get("local"), row.get("scope")) != ("inet", local, scope)
        or type(row.get("prefixlen")) is not int or row["prefixlen"] != prefix
        or row.get("label", name) != name
        or any(type(row.get(key)) is not int or row[key] != _FOREVER
               for key in ("valid_life_time", "preferred_life_time"))
    ):
        raise SimulatorPeerError("The paired simulator address is outside the reviewed fixed profile")


def _interfaces(
    mac_address: str, deadline: float, profile: _PeerProfile, *, configured: bool,
    read_rows: Callable[[tuple[str, ...], float], list[dict[str, object]]] | None = None,
) -> tuple[dict[str, int], bool]:
    inventory = {}
    loopback_up = False
    rows = _rows if read_rows is None else read_rows
    for row in rows(_ADDRESSES, deadline):
        name, index, flags, addresses = (row.get(key) for key in ("ifname", "ifindex", "flags", "addr_info"))
        if (
            type(name) is not str or name not in _INTERFACES or name in inventory
            or type(index) is not int or not 0 < index < 2**31 or index in inventory.values()
            or type(flags) is not list or any(type(flag) is not str for flag in flags)
            or type(addresses) is not list or row.keys() & {"master", "link", "link_index", "link_netnsid", "linkinfo"}
        ):
            raise SimulatorPeerError("The paired simulator link inventory is outside the enrolled profile")
        common = {"UP", "LOWER_UP", "RUNNING", "NO-CARRIER", "DORMANT"}
        if name == "lo":
            required, link_type, mac = {"LOOPBACK"}, "loopback", _ZERO_MAC
        else:
            required, link_type, mac = {"BROADCAST", "MULTICAST"}, "ether", mac_address
        observed_flags = set(flags)
        up = "UP" in observed_flags
        if (
            not required <= observed_flags or observed_flags - (common | required) or len(flags) != len(observed_flags)
            or row.get("link_type") != link_type or row.get("address") != mac or (configured and not up)
        ):
            raise SimulatorPeerError("The paired simulator interface kind, MAC or state differs from enrollment")
        if name == "lo":
            loopback_up = up
            expected = (_LOOPBACK_ADDRESS, 8, "host") if up else None
        else:
            expected = (profile.address, profile.prefix_length, "global") if configured else None
        if len(addresses) != int(expected is not None):
            raise SimulatorPeerError("The paired simulator has a missing or unexpected interface address")
        if expected is not None:
            _require_addr(addresses[0], name, *expected)
        inventory[name] = index
    if inventory.keys() != _INTERFACES or inventory["lo"] != 1:
        raise SimulatorPeerError("The paired simulator requires exactly Linux lo and enrolled eth0")
    return inventory, loopback_up


def _require_routes(deadline: float, profile: _PeerProfile, *, loopback_up: bool, configured: bool) -> None:
    if _rows(_ROUTES6, deadline):
        raise SimulatorPeerError("The paired simulator has an unexpected IPv6 route")
    expected = set(_LOOPBACK_ROUTES) if loopback_up else set()
    if configured:
        expected.update((
            ("192.0.2.0/30", "eth0", "unicast", "main", "link", profile.address),
            (profile.address, "eth0", "local", "local", "host", profile.address),
            ("192.0.2.3", "eth0", "broadcast", "local", "link", profile.address),
        ))
    found = set()
    for row in _rows(_ROUTES4, deadline):
        flags = row.get("flags")
        key = (row.get("dst"), row.get("dev"), row.get("type", "unicast"), row.get("table", "main"),
               row.get("scope"), row.get("prefsrc"))
        if (
            row.keys() - _ROUTE_FIELDS or row.get("protocol") != "kernel"
            or (flags != [] and (row.get("dev") != "eth0" or flags != ["linkdown"]))
            or any(type(part) is not str for part in key) or key not in expected or key in found
        ):
            raise SimulatorPeerError("The paired simulator has an unexpected IPv4 route")
        found.add(key)
    if found != expected:
        raise SimulatorPeerError("The paired simulator is missing a required local or connected IPv4 route")


def _require_controls(proc: int, profile: _PeerProfile) -> None:
    if not os.fstatvfs(proc).f_flag & os.ST_RDONLY:
        raise SimulatorPeerError("The paired simulator requires its enrolled read-only proc mount")
    with ExitStack() as stack:
        root = _descend(stack, proc, "sys", "net")
        ipv4 = _open_directory(stack, "ipv4", parent=root)
        for name, expected in (
            ("ip_forward", b"0\n"), ("ip_unprivileged_port_start", f"{profile.port_floor}\n".encode("ascii")),
        ):
            if _read_entry(ipv4, name, len(expected)) != expected:
                raise SimulatorPeerError("A required paired guest IPv4 control differs from enrollment")
        for name in ("all", "default", "lo", "eth0"):
            scope = _descend(stack, ipv4, "conf", name)
            for control in ("forwarding", "proxy_arp", "proxy_arp_pvlan"):
                if _read_entry(scope, control, 2) != b"0\n":
                    raise SimulatorPeerError("Paired guest forwarding and proxy ARP must be disabled")
        for name in ("lo", "eth0"):
            scope = _descend(stack, root, "ipv6", "conf", name)
            if _read_entry(scope, "disable_ipv6", 2) != b"1\n":
                raise SimulatorPeerError("IPv6 must be disabled for each paired guest interface")


def _require_marker(proc: int, profile: _PeerProfile) -> None:
    raw = _read_entry(proc, "cmdline", 4096)
    if not raw.endswith(b"\n") or any(delimiter in raw for delimiter in (b'"', b"'", b"\\")):
        raise SimulatorPeerError("The paired simulator kernel command line differs from the unquoted profile")
    args = raw.split()
    markers = [argument for argument in args if argument.split(b"=", 1)[0] in _ROLE_KEYS]
    kernel_args = args[:args.index(b"--")] if b"--" in args else args
    if markers != [profile.marker] or profile.marker not in kernel_args:
        raise SimulatorPeerError("Paired guest setup requires its exact, unambiguous boot marker")


def _require_driver(sysfs: int, inventory: dict[str, int]) -> None:
    with ExitStack() as stack:
        net = _descend(stack, sysfs, "class", "net")
        with os.scandir(net) as entries:
            names = tuple(entry.name for entry in islice(entries, 3))
        if len(names) != len(inventory) or set(names) != inventory.keys():
            raise SimulatorPeerError("Sysfs does not enumerate only the paired simulator interfaces")
        expected = _descend(stack, sysfs, "bus", "virtio", "drivers", "virtio_net")
        for name, index in inventory.items():
            # Follow only this kernel-created class link and its known driver edge.
            device = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=net)
            stack.callback(os.close, device)
            if (
                os.fstat(device).st_dev != os.fstat(sysfs).st_dev
                or _read_entry(device, "ifindex", 11) != f"{index}\n".encode("ascii")
            ):
                raise SimulatorPeerError("Sysfs does not match the enrolled paired link index")
            if name == "eth0" and _identity(os.stat("device/driver", dir_fd=device)) != _identity(os.fstat(expected)):
                raise SimulatorPeerError("The enrolled eth0 link requires the native virtio_net driver")
        if _identity(os.stat("/sys", follow_symlinks=False)) != _identity(os.fstat(sysfs)):
            raise SimulatorPeerError("The paired simulator sysfs mount changed")


def _is_enrolled_mac(value: object) -> bool:
    return type(value) is str and _MAC_ADDRESS.fullmatch(value) is not None and int(value[:2], 16) & 3 == 2


def _require_guest_context(deadline: float) -> None:
    if sys.platform != "linux" or os.getpid() != 1 or os.geteuid() != 0:
        raise SimulatorPeerError("Paired simulator setup requires Linux root PID 1")
    try:
        finite = type(deadline) in (int, float) and isfinite(deadline)
    except OverflowError:
        finite = False
    if not finite:
        raise SimulatorPeerError("The paired simulator requires a finite setup deadline")
    _remaining(deadline)


def configure_simulator_peer(
    mac_address: str, *, deadline: float, peer_mac: str | None = None,
) -> SimulatorPeerNeighborObservation | None:
    """Activate lo and the fixed IPv4 address inside the paired simulator guest."""
    return _configure_peer(mac_address, deadline, _SIMULATOR, ANALYSIS_ADDRESS, peer_mac)


def configure_analysis_peer(
    mac_address: str, *, deadline: float, peer_mac: str | None = None,
) -> SimulatorPeerNeighborObservation | None:
    """Activate lo and the fixed IPv4 address inside the paired analysis guest."""
    return _configure_peer(mac_address, deadline, _ANALYSIS, SIMULATOR_ADDRESS, peer_mac)


def require_simulator_peer_neighbor(
    previous: SimulatorPeerNeighborObservation, *, deadline: float, after_services: bool = False,
) -> SimulatorPeerNeighborObservation:
    """Refresh the simulator's exact permanent neighbor in its original guest scope."""
    _require_guest_context(deadline)
    if (
        type(after_services) is not bool or type(previous) is not SimulatorPeerNeighborObservation
        or type(previous.namespace) is not NetworkNamespaceIdentity
        or type(previous.ifindex) is not int or not 1 < previous.ifindex < 2**31
        or previous.peer_address != ANALYSIS_ADDRESS
        or not _is_enrolled_mac(previous.local_mac) or not _is_enrolled_mac(previous.peer_mac)
        or previous.local_mac == previous.peer_mac
    ):
        raise SimulatorPeerError("The simulator permanent neighbor requires its original guest observation")
    try:
        with pin_network_namespace(expected=previous.namespace) as pinned, ExitStack() as stack:
            _require_marker(pinned._proc_fd, _SIMULATOR)
            sysfs = _open_directory(stack, "/sys")
            _require_sysfs(sysfs)
            inventory, _ = _interfaces(previous.local_mac, deadline, _SIMULATOR, configured=True)
            if inventory["eth0"] != previous.ifindex:
                raise SimulatorPeerError("The paired simulator interface changed identity before neighbor readback")
            _require_routes(deadline, _SIMULATOR, loopback_up=True, configured=True)
            observation = _observe_peer_neighbor(
                pinned, deadline, ifindex=previous.ifindex, local_mac=previous.local_mac,
                peer_address=ANALYSIS_ADDRESS, peer_mac=previous.peer_mac,
                after_services=after_services,
            )
            _require_driver(sysfs, inventory)
            _require_controls(pinned._proc_fd, _SIMULATOR)
            pinned.recheck()
            _remaining(deadline)
            return observation
    except (SimulatorPeerError, TimeoutError):
        raise
    except (OSError, LinkTopologyError, ConfigurationError, subprocess.SubprocessError) as exc:
        raise SimulatorPeerError("Could not verify the original paired simulator neighbor") from exc


def _configure_peer(
    mac_address: str, deadline: float, profile: _PeerProfile, peer_address: str, peer_mac: str | None,
) -> SimulatorPeerNeighborObservation | None:
    """Verify the selected paired boot and configure its fixed IPv4 address.

    Call from trusted PID 1 after verifying the paired boot marker and immutable
    enrollments. The caller excludes competing network writers and owns the
    guest on failure, including after any partial setup. This function does not
    attest host isolation, peer delivery, or independent guest packet hooks.
    """
    _require_guest_context(deadline)
    if not _is_enrolled_mac(mac_address):
        raise SimulatorPeerError("The paired simulator requires its canonical enrolled unicast MAC")
    if peer_mac is not None and (not _is_enrolled_mac(peer_mac) or peer_mac == mac_address):
        raise SimulatorPeerError("The paired guest requires a distinct canonical enrolled peer MAC")
    try:
        with pin_network_namespace() as pinned, ExitStack() as stack:
            _require_marker(pinned._proc_fd, profile)
            sysfs = _open_directory(stack, "/sys")
            _require_sysfs(sysfs)
            _require_controls(pinned._proc_fd, profile)
            before, loopback_up = _interfaces(mac_address, deadline, profile, configured=False)
            _require_routes(deadline, profile, loopback_up=loopback_up, configured=False)
            _require_driver(sysfs, before)
            if peer_mac is not None:
                _require_neighbors(pinned, deadline, [])
            for argv in (*_LINK_UPDATES, profile.address_update):
                _remaining(deadline)
                pinned.recheck()
                if _run_ip(argv, deadline):
                    raise SimulatorPeerError("The fixed simulator network change returned unexpected output")
            if peer_mac is not None:
                _remaining(deadline)
                pinned.recheck()
                argv = ("-4", "neigh", "add", peer_address, "lladdr", peer_mac, "nud", "permanent", "dev", "eth0")
                if _execute_ip(argv, deadline):
                    raise SimulatorPeerError("The fixed paired guest neighbor change returned unexpected output")

            after, _ = _interfaces(mac_address, deadline, profile, configured=True)
            if after != before:
                raise SimulatorPeerError("A paired simulator interface changed identity during setup")
            _require_routes(deadline, profile, loopback_up=True, configured=True)
            observation = None
            if peer_mac is not None:
                observation = _observe_peer_neighbor(
                    pinned, deadline, ifindex=after["eth0"], local_mac=mac_address,
                    peer_address=peer_address, peer_mac=peer_mac,
                )
            _require_driver(sysfs, after)
            _require_controls(pinned._proc_fd, profile)
            pinned.recheck()
            _remaining(deadline)
            return observation
    except (SimulatorPeerError, TimeoutError):
        raise
    except (OSError, LinkTopologyError, ConfigurationError, subprocess.SubprocessError) as exc:
        raise SimulatorPeerError("Could not verify the paired simulator guest network setup") from exc
