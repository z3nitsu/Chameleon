# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the fixed simulator listeners and their supervised child owners."""

from __future__ import annotations

import os
import re
import stat
import sys
from contextlib import ExitStack
from dataclasses import dataclass
from ipaddress import IPv4Address
from threading import get_native_id

from .host_link_identity import PinnedNetworkNamespace, _descend, _identity, _open_directory, _read_entry
from .link_topology import LinkTopologyError
from .link_upper_state import _mount_id
from .simulation import DNS_PORT, HTTP_PORT, SIMULATOR_ADDRESS


_TABLES = ("tcp", "tcp6", "udp", "udp6")
_SERVICE_PORTS = frozenset({DNS_PORT, HTTP_PORT})
_MAX_TABLE_BYTES = 256 * 1024
_MAX_ROW_BYTES = 512
_MAX_FDS = 256
_MAX_PID = (1 << 31) - 1
_MAX_U64 = (1 << 64) - 1
_TCP_LISTEN = 0x0A
_UDP_UNCONNECTED = 0x07
_ADDRESS_WORD = f"{int.from_bytes(IPv4Address(SIMULATOR_ADDRESS).packed, sys.byteorder):08X}".encode("ascii")
_HEADER_TAIL = b"st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode".split()
_ROW_END = (
    rb" +(?P<state>[0-9A-F]{2}) +[0-9A-F]{8}:[0-9A-F]{8} +[0-9A-F]{2}:[0-9A-F]{8,16}"
    rb" +[0-9A-F]{8} +[0-9]{1,10} +-?[0-9]{1,10} +(?P<inode>[0-9]{1,20})(?P<tail>(?: +[!-~]+){2,7}) *"
)
_ROWS = {
    width: re.compile(
        rb" *[0-9]{1,10}: +(?P<address>[0-9A-F]{%d}):(?P<port>[0-9A-F]{4})"
        rb" +(?P<remote>[0-9A-F]{%d}):(?P<remote_port>[0-9A-F]{4})" % (width, width) + _ROW_END
    )
    for width in (8, 32)
}
_FD_NAME = re.compile(r"(?:0|[1-9][0-9]{0,9})")
_SOCKET_LINK = re.compile(r"socket:\[([1-9][0-9]{0,19})\]")


class SimulatorListenerError(LinkTopologyError):
    """The scoped simulator binding or child ownership check failed."""


class SimulatorListenersPending(SimulatorListenerError):
    """One or more expected child-owned bindings are still absent."""


@dataclass(frozen=True, slots=True)
class _Listener:
    table: str
    address: bytes
    port: int
    state: int
    remote: bytes
    remote_port: int
    inode: int


def _parse_table(name: str, raw: bytes) -> tuple[_Listener, ...]:
    if not raw.endswith(b"\n") or len(raw) > _MAX_TABLE_BYTES:
        raise SimulatorListenerError("The simulator socket table is incomplete or exceeds its byte limit")
    header, *rows = raw[:-1].split(b"\n")
    ipv6 = name.endswith("6")
    udp = name.startswith("udp")
    remote = b"remote_address" if ipv6 else b"rem_address"
    expected_header = [b"sl", b"local_address", remote, *_HEADER_TAIL]
    if udp:
        expected_header.extend((b"ref", b"pointer", b"drops"))
    if len(header) > _MAX_ROW_BYTES or [word for word in header.split(b" ") if word] != expected_header:
        raise SimulatorListenerError("The simulator socket table header differs from the Linux profile")

    pattern = _ROWS[32 if ipv6 else 8]
    listeners = []
    for row in rows:
        match = pattern.fullmatch(row) if len(row) <= _MAX_ROW_BYTES else None
        if match is None:
            raise SimulatorListenerError("The simulator socket table contains a malformed row")
        port = int(match["port"], 16)
        state = int(match["state"], 16)
        tail_fields = len(match["tail"].split())
        if udp:
            valid_tail = tail_fields == 3
        else:
            valid_tail = tail_fields == 7 or (state != _TCP_LISTEN and tail_fields == 2)
        if not 1 <= state <= 0x0C or not valid_tail:
            raise SimulatorListenerError("The simulator socket table contains an unknown state or incomplete row")
        if port not in _SERVICE_PORTS or (not udp and state != _TCP_LISTEN):
            continue
        inode = int(match["inode"])
        if not 0 < inode <= _MAX_U64:
            raise SimulatorListenerError("The simulator socket binding has no valid kernel inode")
        listeners.append(_Listener(
            name, match["address"], port, state, match["remote"], int(match["remote_port"], 16), inode,
        ))
    return tuple(listeners)


def _require_mount(fdinfo: int, mount: int, descriptor: int) -> os.stat_result:
    opened = os.fstat(descriptor)
    if _mount_id(fdinfo, descriptor, opened.st_ino) != mount:
        raise SimulatorListenerError("A simulator proc read crossed the pinned mount")
    return opened


def _read_table(net: int, fdinfo: int, mount: int, name: str) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(name, flags, dir_fd=net)
    try:
        opened = _require_mount(fdinfo, mount, fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_dev != os.fstat(net).st_dev:
            raise SimulatorListenerError("A simulator socket table is outside the pinned proc view")
        raw = bytearray()
        while len(raw) <= _MAX_TABLE_BYTES:
            chunk = os.read(fd, _MAX_TABLE_BYTES + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        if _identity(os.stat(name, dir_fd=net, follow_symlinks=False)) != _identity(opened):
            raise SimulatorListenerError("A simulator socket table changed during the read")
        return bytes(raw)
    finally:
        os.close(fd)


def _child_start(process: int, ns: int, pid: int, pinned: PinnedNetworkNamespace) -> int:
    raw = _read_entry(process, "stat", 4096)
    command, separator, tail = raw.rpartition(b") ")
    fields = tail.split()
    if (
        not separator or not command.startswith(f"{pid} (".encode("ascii")) or not raw.endswith(b"\n")
        or len(fields) < 20 or fields[0] not in (b"R", b"S", b"D", b"I")
        or fields[1] != str(os.getpid()).encode("ascii") or not re.fullmatch(rb"[1-9][0-9]{0,19}", fields[19])
    ):
        raise SimulatorListenerError("The simulator provider is not a live owned child generation")
    start = int(fields[19])
    if start > _MAX_U64 or os.readlink("net", dir_fd=ns) != f"net:[{pinned.identity.inode}]":
        raise SimulatorListenerError("The simulator provider generation or network namespace differs")
    return start


def _socket_inodes(directory: int) -> frozenset[int]:
    sockets = set()
    with ExitStack() as stack:
        # A fresh open file description gives each sample its own directory cursor.
        scan = _open_directory(stack, ".", parent=directory)
        entries = stack.enter_context(os.scandir(scan))
        for count, entry in enumerate(entries, 1):
            if count > _MAX_FDS or _FD_NAME.fullmatch(entry.name) is None:
                raise SimulatorListenerError("The simulator provider FD directory exceeds its inspection profile")
            try:
                target = os.readlink(entry.name, dir_fd=directory)
            except FileNotFoundError:
                # Descriptors unrelated to listening may close during inspection.
                # Every observed listener must still be found in both FD samples.
                continue
            if target.startswith("socket:"):
                match = _SOCKET_LINK.fullmatch(target)
                if match is None or int(match[1]) > _MAX_U64:
                    raise SimulatorListenerError("The simulator provider has a malformed socket FD link")
                sockets.add(int(match[1]))
    return frozenset(sockets)


def _match_listeners(net: int, fdinfo: int, mount: int, expected: dict[tuple[str, int], int]) -> dict[tuple[str, int], int]:
    found = {}
    used = set()
    for table in _TABLES:
        for row in _parse_table(table, _read_table(net, fdinfo, mount, table)):
            key = row.table, row.port
            if (
                key not in expected or key in found or row.inode in used or row.address != _ADDRESS_WORD
                or row.remote != b"00000000" or row.remote_port != 0
                or row.state != (_TCP_LISTEN if table == "tcp" else _UDP_UNCONNECTED)
            ):
                raise SimulatorListenerError("An unexpected simulator service port binding was observed")
            found[key] = row.inode
            used.add(row.inode)
    return found


def _check_owners(found: dict[tuple[str, int], int], expected: dict[tuple[str, int], int], fds: dict[int, int]) -> None:
    sockets = {pid: _socket_inodes(directory) for pid, directory in fds.items()}
    for key, inode in found.items():
        holders = {pid for pid, owned in sockets.items() if inode in owned}
        if holders != {expected[key]}:
            raise SimulatorListenerError("A simulator listener does not match its enrolled provider child")


def _observe(pinned: PinnedNetworkNamespace, expected: dict[tuple[str, int], int]) -> None:
    if sys.platform != "linux" or type(pinned) is not PinnedNetworkNamespace:
        raise SimulatorListenerError("Simulator listener checks require an open Linux namespace pin")
    try:
        pinned.recheck()
        with ExitStack() as stack:
            proc = pinned._proc_fd
            thread = _descend(stack, proc, str(os.getpid()), "task", str(get_native_id()))
            fdinfo = _open_directory(stack, "fdinfo", parent=thread)
            net = _open_directory(stack, "net", parent=thread)
            mount = _mount_id(fdinfo, proc, os.fstat(proc).st_ino)
            for directory in (thread, fdinfo, net):
                _require_mount(fdinfo, mount, directory)

            children = {}
            fds = {}
            for pid in sorted(set(expected.values())):
                process = _open_directory(stack, str(pid), parent=proc)
                namespace = _open_directory(stack, "ns", parent=process)
                fds[pid] = _open_directory(stack, "fd", parent=process)
                for directory in (process, namespace, fds[pid]):
                    _require_mount(fdinfo, mount, directory)
                children[pid] = (process, namespace, _child_start(process, namespace, pid, pinned))

            first = _match_listeners(net, fdinfo, mount, expected)
            _check_owners(first, expected, fds)
            second = _match_listeners(net, fdinfo, mount, expected)
            _check_owners(second, expected, fds)
            for pid, (process, namespace, start) in children.items():
                if _child_start(process, namespace, pid, pinned) != start:
                    raise SimulatorListenerError("A simulator provider child changed generation")
            pinned.recheck()
    except SimulatorListenerError:
        raise
    except (OSError, LinkTopologyError) as exc:
        raise SimulatorListenerError("The pinned simulator socket or provider view could not be read") from exc

    if first.items() - second.items():
        raise SimulatorListenerError("A simulator listener changed during the observation bracket")
    if first.keys() != expected.keys():
        raise SimulatorListenersPending("Waiting for the expected simulator provider bindings")


def require_clean_simulator_listeners(pinned: PinnedNetworkNamespace) -> None:
    """Require no observed TCP listener or UDP binding on either fixed service port."""
    _observe(pinned, {})


def require_simulator_listeners(
    pinned: PinnedNetworkNamespace, *, dns_pid: int | None, http_pid: int | None,
) -> None:
    """Require the enabled child-owned bindings and exclude other scoped bindings.

    Observe the current guest namespace and fixed service ports only. The
    supervisor holds both child generations, excludes competing socket writers
    under the guest lease, and checks child liveness through admission.
    """
    pids = tuple(pid for pid in (dns_pid, http_pid) if pid is not None)
    if any(type(pid) is not int or not 1 < pid <= _MAX_PID for pid in pids) or len(set(pids)) != len(pids):
        raise SimulatorListenerError("Simulator providers require distinct owned child PIDs")

    expected = {}
    if dns_pid is not None:
        expected.update({("tcp", DNS_PORT): dns_pid, ("udp", DNS_PORT): dns_pid})
    if http_pid is not None:
        expected[("tcp", HTTP_PORT)] = http_pid
    _observe(pinned, expected)
