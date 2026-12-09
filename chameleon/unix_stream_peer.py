# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify reciprocal Linux Unix stream peers from two held descriptors."""

from __future__ import annotations

import os
import socket
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from math import isfinite
from struct import Struct
from time import monotonic

from .controller import Budget
from .host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity
from .tap_descriptor import _native_abi
from .unix_diag_capability import UnixDiagCapabilityError, hold_unix_diag_capability
from .unix_stream_diag import UnixSocketIdentity, UnixStreamDiagError, query_unix_stream_peer


# Linux x86-64 UAPI in asm-generic/socket.h and linux/netlink.h.
_SO_DOMAIN = 39
_SO_COOKIE = 57
_SO_NETNS_COOKIE = 71
_NETLINK_SOCK_DIAG = 4
_U64 = Struct("=Q")
_QUERY_SECONDS = 1.0


class UnixStreamPeerError(LinkTopologyError):
    """The held streams could not be attributed as open reciprocal peers."""


@dataclass(frozen=True, slots=True)
class UnixStreamPair:
    namespace: NetworkNamespaceIdentity
    namespace_cookie: int
    broker: UnixSocketIdentity
    peer: UnixSocketIdentity


@dataclass(frozen=True, slots=True)
class _ObservedUnixStream:
    identity: UnixSocketIdentity
    device: int
    namespace_cookie: int


def _socket_cookie(channel: socket.socket, option: int) -> int:
    data = channel.getsockopt(socket.SOL_SOCKET, option, _U64.size)
    if type(data) is not bytes or len(data) != _U64.size:
        raise UnixStreamPeerError("Linux returned a malformed socket cookie")
    cookie, = _U64.unpack(data)
    if cookie == 0:
        raise UnixStreamPeerError("Linux did not identify the socket")
    return cookie


def _observe_stream(channel: socket.socket) -> _ObservedUnixStream:
    if not isinstance(channel, socket.socket) or channel.family != socket.AF_UNIX:
        raise UnixStreamPeerError("Peer inspection requires held Unix stream sockets")
    info = os.fstat(channel.fileno())
    if (
        not stat.S_ISSOCK(info.st_mode)
        or channel.getsockopt(socket.SOL_SOCKET, _SO_DOMAIN) != socket.AF_UNIX
        or channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
        or channel.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0
        or not isinstance(channel.getpeername(), (bytes, str))
    ):
        raise UnixStreamPeerError("Peer inspection requires connected Unix streams")
    return _ObservedUnixStream(
        UnixSocketIdentity(info.st_ino, _socket_cookie(channel, _SO_COOKIE)),
        info.st_dev,
        _socket_cookie(channel, _SO_NETNS_COOKIE),
    )


@contextmanager
def _open_query_socket() -> Iterator[socket.socket]:
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_SOCK_DIAG) as channel:
        channel.bind((0, 0))
        yield channel


def inspect_unix_stream_pair(
    broker: socket.socket, peer: socket.socket, *, namespace: PinnedNetworkNamespace,
    budget: Budget, operator_authorized: bool,
) -> UnixStreamPair:
    """Read only socket metadata for an explicitly enrolled pair.

    The operator holds the deployment lease, keeps the two descriptors stable,
    and excludes competing mount, namespace, module and module-helper changes.
    The caller separately verifies which QEMU process and slot own the peer.
    """
    if operator_authorized is not True or not _native_abi():
        raise UnixStreamPeerError("Unix stream peer inspection requires explicit authorization on Linux x86-64")
    if type(namespace) is not PinnedNetworkNamespace or type(budget) is not Budget:
        raise UnixStreamPeerError("Unix stream peer inspection requires a pinned namespace and budget")
    try:
        if type(budget.deadline) not in (int, float) or not isfinite(budget.deadline):
            raise UnixStreamPeerError("Unix stream peer inspection requires a finite monotonic deadline")
        budget.check()
        namespace.recheck()
        first, second = _observe_stream(broker), _observe_stream(peer)
        if (
            first.identity.inode == second.identity.inode or first.identity.cookie == second.identity.cookie
            or first.namespace_cookie != second.namespace_cookie
        ):
            raise UnixStreamPeerError("Expected distinct enrolled Unix sockets in the same namespace")
        with hold_unix_diag_capability(namespace) as capability, _open_query_socket() as channel:
            if _socket_cookie(channel, _SO_NETNS_COOKIE) != first.namespace_cookie:
                raise UnixStreamPeerError("The Unix endpoints differ from the pinned diagnostic namespace")
            deadline = min(budget.deadline, monotonic() + _QUERY_SECONDS)
            peers = []
            for sequence, observed in enumerate((first, second), 1):
                budget.check()
                namespace.recheck()
                capability.recheck()
                peers.append(query_unix_stream_peer(channel, observed.identity, sequence=sequence, deadline=deadline))
            if peers != [second.identity.inode, first.identity.inode]:
                raise UnixStreamPeerError("Linux did not report reciprocal Unix stream peers")
            capability.recheck()
            if (_observe_stream(broker), _observe_stream(peer)) != (first, second):
                raise UnixStreamPeerError("A held Unix endpoint changed during inspection")
            namespace.recheck()
            budget.check()
        return UnixStreamPair(namespace.identity, first.namespace_cookie, first.identity, second.identity)
    except TimeoutError:
        raise
    except (HostLinkIdentityError, UnixDiagCapabilityError, UnixStreamDiagError, OSError, OverflowError) as exc:
        budget.check()
        raise UnixStreamPeerError("Could not safely verify the enrolled Unix stream pair") from exc
