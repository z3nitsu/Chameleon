# SPDX-License-Identifier: GPL-3.0-or-later
"""Configure the one fixed IPv4 peer inside the admitted paired simulator guest."""

from __future__ import annotations

import json
import os
import selectors
import subprocess
import sys
from contextlib import ExitStack
from itertools import islice
from math import isfinite
from time import monotonic

from .config import ConfigurationError, _finite_float, _invalid_constant, _unique_object
from .host_link_identity import _descend, _identity, _open_directory, _read_entry, pin_network_namespace
from .link_topology import LinkTopologyError
from .link_upper_state import _require_sysfs
from .simulation import DNS_PORT, SIMULATOR_ADDRESS
from .simulator_link import _MAC_ADDRESS


_IP = "/usr/sbin/ip"
_PAIRED_MARKER = b"chameleon.simulator=paired-v1"
_MAX_REPLY_BYTES = 32 * 1024
_REAP_SECONDS = 0.5
_INTERFACES = {"lo", "eth0"}
_ADDRESSES = ("-j", "address", "show")
_ROUTES4 = ("-j", "-4", "route", "show", "table", "all")
_ROUTES6 = ("-j", "-6", "route", "show", "table", "all")
_UPDATES = (
    ("link", "set", "dev", "lo", "up"),
    ("link", "set", "dev", "eth0", "up"),
    ("-4", "address", "add", f"{SIMULATOR_ADDRESS}/30", "dev", "eth0"),
)
_OPERATIONS = frozenset((_ADDRESSES, _ROUTES4, _ROUTES6, *_UPDATES))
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
_PEER_ROUTES = frozenset((
    ("192.0.2.0/30", "eth0", "unicast", "main", "link", SIMULATOR_ADDRESS),
    (SIMULATOR_ADDRESS, "eth0", "local", "local", "host", SIMULATOR_ADDRESS),
    ("192.0.2.3", "eth0", "broadcast", "local", "link", SIMULATOR_ADDRESS),
))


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
    raw = _run_ip(argv, deadline)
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


def _interfaces(mac_address: str, deadline: float, *, configured: bool) -> tuple[dict[str, int], bool]:
    inventory = {}
    loopback_up = False
    for row in _rows(_ADDRESSES, deadline):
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
            expected = (SIMULATOR_ADDRESS, 30, "global") if configured else None
        if len(addresses) != int(expected is not None):
            raise SimulatorPeerError("The paired simulator has a missing or unexpected interface address")
        if expected is not None:
            _require_addr(addresses[0], name, *expected)
        inventory[name] = index
    if inventory.keys() != _INTERFACES or inventory["lo"] != 1:
        raise SimulatorPeerError("The paired simulator requires exactly Linux lo and enrolled eth0")
    return inventory, loopback_up


def _require_routes(deadline: float, *, loopback_up: bool, configured: bool) -> None:
    if _rows(_ROUTES6, deadline):
        raise SimulatorPeerError("The paired simulator has an unexpected IPv6 route")
    expected = (_LOOPBACK_ROUTES if loopback_up else frozenset()) | (_PEER_ROUTES if configured else frozenset())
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


def _require_controls(proc: int) -> None:
    if not os.fstatvfs(proc).f_flag & os.ST_RDONLY:
        raise SimulatorPeerError("The paired simulator requires its enrolled read-only proc mount")
    with ExitStack() as stack:
        root = _descend(stack, proc, "sys", "net")
        ipv4 = _open_directory(stack, "ipv4", parent=root)
        for name, expected in (("ip_forward", b"0\n"), ("ip_unprivileged_port_start", f"{DNS_PORT}\n".encode("ascii"))):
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


def _require_marker(proc: int) -> None:
    raw = _read_entry(proc, "cmdline", 4096)
    if not raw.endswith(b"\n") or any(delimiter in raw for delimiter in (b'"', b"'", b"\\")):
        raise SimulatorPeerError("The paired simulator kernel command line differs from the unquoted profile")
    args = raw.split()
    if b"--" in args:
        args = args[:args.index(b"--")]
    markers = [argument for argument in args if argument.split(b"=", 1)[0] == b"chameleon.simulator"]
    if markers != [_PAIRED_MARKER]:
        raise SimulatorPeerError("Paired simulator setup requires the exact paired guest boot marker")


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


def configure_simulator_peer(mac_address: str, *, deadline: float) -> None:
    """Activate only lo and the fixed IPv4 peer inside the reviewed paired guest.

    Call from trusted PID 1 after verifying the paired boot marker and immutable
    enrollments. The caller excludes competing network writers and owns the
    guest on failure, including after any partial setup. This function does not
    attest host isolation, peer delivery, or independent guest packet hooks.
    """
    if sys.platform != "linux" or os.getpid() != 1 or os.geteuid() != 0:
        raise SimulatorPeerError("Paired simulator setup requires Linux root PID 1")
    if type(mac_address) is not str or not _MAC_ADDRESS.fullmatch(mac_address) or int(mac_address[:2], 16) & 3 != 2:
        raise SimulatorPeerError("The paired simulator requires its canonical enrolled unicast MAC")
    if type(deadline) not in (int, float) or not isfinite(deadline):
        raise SimulatorPeerError("The paired simulator requires a finite setup deadline")
    _remaining(deadline)
    try:
        with pin_network_namespace() as pinned, ExitStack() as stack:
            _require_marker(pinned._proc_fd)
            sysfs = _open_directory(stack, "/sys")
            _require_sysfs(sysfs)
            _require_controls(pinned._proc_fd)
            before, loopback_up = _interfaces(mac_address, deadline, configured=False)
            _require_routes(deadline, loopback_up=loopback_up, configured=False)
            _require_driver(sysfs, before)
            for argv in _UPDATES:
                _remaining(deadline)
                pinned.recheck()
                if _run_ip(argv, deadline):
                    raise SimulatorPeerError("The fixed simulator network change returned unexpected output")

            after, _ = _interfaces(mac_address, deadline, configured=True)
            if after != before:
                raise SimulatorPeerError("A paired simulator interface changed identity during setup")
            _require_routes(deadline, loopback_up=True, configured=True)
            _require_driver(sysfs, after)
            _require_controls(pinned._proc_fd)
            pinned.recheck()
            _remaining(deadline)
    except (SimulatorPeerError, TimeoutError):
        raise
    except (OSError, LinkTopologyError, ConfigurationError, subprocess.SubprocessError) as exc:
        raise SimulatorPeerError("Could not verify the paired simulator guest network setup") from exc
