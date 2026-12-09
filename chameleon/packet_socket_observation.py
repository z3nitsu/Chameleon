# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect AF_PACKET socket absence before capture starts in an enrolled Linux namespace."""

from __future__ import annotations

import os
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


class PacketSocketObservationError(LinkTopologyError):
    """The enrolled namespace could not be observed to have an empty AF_PACKET table."""


@dataclass(frozen=True, slots=True)
class PacketSocketAbsence:
    """An empty AF_PACKET table observed inside the recorded host monotonic bracket."""

    namespace: NetworkNamespaceIdentity
    before_ns: int
    after_ns: int


def _read_table_prefix(namespace: PinnedNetworkNamespace) -> bytes:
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
            # Read just the header and one byte to distinguish actual EOF
            # from socket records. A nonblocking read error remains an error.
            data = bytearray()
            for _ in range(_MAX_PREFIX_BYTES):
                byte = os.read(fd, 1)
                if not byte:
                    break
                data.extend(byte)
                if byte == b"\n":
                    data.extend(os.read(fd, 1))
                    break
            if _identity(os.stat("packet", dir_fd=net, follow_symlinks=False)) != _identity(entry):
                raise PacketSocketObservationError("The AF_PACKET table changed during observation")
        finally:
            os.close(fd)
    return bytes(data)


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
    if type(namespace) is not PinnedNetworkNamespace or type(expected) is not NetworkNamespaceIdentity:
        raise PacketSocketObservationError("AF_PACKET inspection requires an exact namespace enrollment and pin")
    if namespace.identity != expected:
        raise PacketSocketObservationError("The AF_PACKET table namespace differs from enrollment")
    before = monotonic_ns()
    try:
        namespace.recheck()
        prefix = _read_table_prefix(namespace)
        header, separator, trailing = prefix.partition(b"\n")
        namespace.recheck()
    except (AttributeError, OSError, HostLinkIdentityError, LinkUpperStateError) as exc:
        raise PacketSocketObservationError("The pinned Linux AF_PACKET table could not be read") from exc
    after = monotonic_ns()
    if not 0 < after - before <= _MAX_OBSERVATION_NS:
        raise PacketSocketObservationError("The AF_PACKET observation exceeded its time bracket")
    if not separator or len(prefix) >= _MAX_PREFIX_BYTES:
        raise PacketSocketObservationError("The AF_PACKET table header is incomplete")
    if tuple(word for word in header.split(b" ") if word) != _HEADER_FIELDS:
        raise PacketSocketObservationError("The AF_PACKET table header is unrecognized")
    if trailing:
        raise PacketSocketObservationError("The AF_PACKET table contains entries or unexpected trailing data")
    return PacketSocketAbsence(expected, before, after)
