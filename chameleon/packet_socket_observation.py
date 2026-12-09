# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect an empty or exclusively enrolled Linux AF_PACKET socket table."""

from __future__ import annotations

import os
import re
import stat
from contextlib import ExitStack
from dataclasses import dataclass
from threading import get_native_id
from time import monotonic_ns

from .host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace, _descend, _identity, _open_directory
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity
from .link_upper_state import LinkUpperStateError, _mount_id


_HEADER_FIELDS = (b"sk", b"RefCnt", b"Type", b"Proto", b"Iface", b"R", b"Rmem", b"User", b"Inode")
_MAX_PREFIX_BYTES = 128
_MAX_OBSERVATION_NS = 1_000_000_000
_SIGNED_32_MAX = 2**31 - 1
_UNSIGNED_32_MAX = 2**32 - 1
_UNSIGNED_64_MAX = 2**64 - 1
_POINTER_COLUMN = re.compile(rb"(?:[0-9a-f]{8}|[0-9a-f]{16})")
_UNSIGNED_COLUMN = re.compile(rb"(?:0|[1-9][0-9]{0,9})")


class PacketSocketObservationError(LinkTopologyError):
    """The enrolled namespace did not establish the required AF_PACKET table state."""


@dataclass(frozen=True, slots=True)
class PacketSocketAbsence:
    """An empty AF_PACKET table observed inside the recorded host monotonic bracket."""

    namespace: NetworkNamespaceIdentity
    before_ns: int
    after_ns: int


@dataclass(frozen=True, slots=True)
class PacketSocketIdentity:
    """Enrolled interface index, socket inode and UID in the observing user view."""

    ifindex: int
    inode: int
    uid: int

    def __post_init__(self) -> None:
        if any(type(value) is not int or not lower <= value <= upper for value, lower, upper in (
            (self.ifindex, 1, _SIGNED_32_MAX), (self.inode, 1, _UNSIGNED_64_MAX), (self.uid, 0, _UNSIGNED_32_MAX - 1),
        )):
            raise PacketSocketObservationError("AF_PACKET socket enrollment requires bounded interface, inode and UID identities")


@dataclass(frozen=True, slots=True)
class PacketSocketExclusivity:
    """One enrolled socket row observed inside the recorded monotonic bracket."""

    namespace: NetworkNamespaceIdentity
    before_ns: int
    after_ns: int
    identity: PacketSocketIdentity


def _read_table_prefix(namespace: PinnedNetworkNamespace, *, through_row: bool = False) -> bytes:
    proc = namespace._proc_fd
    with ExitStack() as stack:
        thread = _descend(stack, proc, str(os.getpid()), "task", str(get_native_id()))
        fdinfo = _open_directory(stack, "fdinfo", parent=thread)
        net = _open_directory(stack, "net", parent=thread)
        mount = _mount_id(fdinfo, proc, os.fstat(proc).st_ino)
        for directory in (thread, fdinfo, net):
            if _mount_id(fdinfo, directory, os.fstat(directory).st_ino) != mount:
                raise PacketSocketObservationError("The AF_PACKET table path crossed the pinned proc mount")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open("packet", flags, dir_fd=net)
        try:
            entry = os.fstat(fd)
            if (not stat.S_ISREG(entry.st_mode) or entry.st_dev != os.fstat(net).st_dev
                    or _mount_id(fdinfo, fd, entry.st_ino) != mount):
                raise PacketSocketObservationError("The AF_PACKET table differs from the enrolled proc view")
            # Read one byte beyond the required lines to distinguish actual EOF
            # from extra records. A nonblocking read error remains an error.
            data = bytearray()
            lines = 2 if through_row else 1
            for _ in range(_MAX_PREFIX_BYTES * lines):
                byte = os.read(fd, 1)
                if not byte:
                    break
                data.extend(byte)
                if byte == b"\n":
                    lines -= 1
                    if lines == 0:
                        data.extend(os.read(fd, 1))
                        break
            if _identity(os.stat("packet", dir_fd=net, follow_symlinks=False)) != _identity(entry):
                raise PacketSocketObservationError("The AF_PACKET table changed during observation")
        finally:
            os.close(fd)
    return bytes(data)


def _observe_table(
    namespace: PinnedNetworkNamespace, expected: NetworkNamespaceIdentity, *, through_row: bool = False,
) -> tuple[bytes, int, int]:
    if type(namespace) is not PinnedNetworkNamespace or type(expected) is not NetworkNamespaceIdentity:
        raise PacketSocketObservationError("AF_PACKET inspection requires an exact namespace enrollment and pin")
    if namespace.identity != expected:
        raise PacketSocketObservationError("The AF_PACKET table namespace differs from enrollment")
    before = monotonic_ns()
    try:
        namespace.recheck()
        prefix = _read_table_prefix(namespace, through_row=True) if through_row else _read_table_prefix(namespace)
        namespace.recheck()
    except (AttributeError, OSError, HostLinkIdentityError, LinkUpperStateError) as exc:
        raise PacketSocketObservationError("The pinned Linux AF_PACKET table could not be read") from exc
    after = monotonic_ns()
    if not 0 < after - before <= _MAX_OBSERVATION_NS:
        raise PacketSocketObservationError("The AF_PACKET observation exceeded its time bracket")
    header, separator, trailing = prefix.partition(b"\n")
    if not separator or len(header) + 1 >= _MAX_PREFIX_BYTES or len(prefix) >= _MAX_PREFIX_BYTES * (2 if through_row else 1):
        raise PacketSocketObservationError("The AF_PACKET table header is incomplete")
    if tuple(word for word in header.split(b" ") if word) != _HEADER_FIELDS:
        raise PacketSocketObservationError("The AF_PACKET table header is unrecognized")
    return trailing, before, after


def inspect_packet_socket_absence(
    namespace: PinnedNetworkNamespace, *, expected: NetworkNamespaceIdentity,
) -> PacketSocketAbsence:
    """Require an empty AF_PACKET table in the pinned calling network namespace.

    Use before opening the authorized packet collector. An absent proc entry,
    an unrecognized header, or a trailing socket record makes this check fail.
    The result describes one proc iteration. It cannot exclude AF_XDP, sockets
    in other namespaces, or changes between observations. The operator excludes
    untrusted changes to the namespace and its proc mount.
    """
    trailing, before, after = _observe_table(namespace, expected)
    if trailing:
        raise PacketSocketObservationError("The AF_PACKET table contains entries or unexpected trailing data")
    return PacketSocketAbsence(expected, before, after)


def inspect_packet_socket_exclusive(
    namespace: PinnedNetworkNamespace, *, expected: NetworkNamespaceIdentity, identity: PacketSocketIdentity,
) -> PacketSocketExclusivity:
    """Require one running SOCK_RAW ETH_P_ALL socket matching the enrolled identity.

    The caller independently pins the socket, verifies its locked filter, and
    excludes concurrent changes to the namespace and its proc mount. The row
    identifies the socket in this table and UID view. Ownership by a specific
    process, other socket families and other namespaces need separate checks.
    """
    if type(identity) is not PacketSocketIdentity:
        raise PacketSocketObservationError("Exclusive AF_PACKET inspection requires an exact socket identity")
    trailing, before, after = _observe_table(namespace, expected, through_row=True)
    row, separator, extra = trailing.partition(b"\n")
    if not separator or extra or len(row) + 1 >= _MAX_PREFIX_BYTES:
        raise PacketSocketObservationError("The AF_PACKET table does not contain exactly one complete socket row")
    fields = [word for word in row.split(b" ") if word]
    # Linux packet_seq_show prints the type in decimal and ntohs(protocol)
    # in four hex digits, then the interface index and running flag.
    expected_fields = (b"3", b"0003", str(identity.ifindex).encode("ascii"), b"1")
    if (
        len(fields) != 9 or _POINTER_COLUMN.fullmatch(fields[0]) is None
        or _UNSIGNED_COLUMN.fullmatch(fields[1]) is None or not 0 < int(fields[1]) <= _SIGNED_32_MAX
        or tuple(fields[2:6]) != expected_fields
        or _UNSIGNED_COLUMN.fullmatch(fields[6]) is None or int(fields[6]) > _UNSIGNED_32_MAX
        or fields[7] != str(identity.uid).encode("ascii") or fields[8] != str(identity.inode).encode("ascii")
    ):
        raise PacketSocketObservationError("The AF_PACKET row differs from the enrolled running SOCK_RAW ETH_P_ALL socket")
    return PacketSocketExclusivity(expected, before, after, identity)
