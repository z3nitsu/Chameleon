# SPDX-License-Identifier: GPL-3.0-or-later
"""Exact Linux socket diagnostics for an enrolled AF_UNIX stream endpoint."""

from dataclasses import dataclass
from math import isfinite
import select
import socket
import struct
from time import monotonic


_AF_UNIX = 1
_AF_NETLINK = 16
_NETLINK_SOCK_DIAG = 4
_SOCK_DIAG_BY_FAMILY = 20
_SOCK_STREAM = 1
_TCP_ESTABLISHED = 1
_NLM_F_REQUEST = 1
_MSG_DONTWAIT = 0x40
_UDIAG_SHOW_PEER = 4
_UNIX_DIAG_PEER = 2
_UNIX_DIAG_SHUTDOWN = 6

_U32_MAX = (1 << 32) - 1
_NO_COOKIE = (1 << 64) - 1
_NETLINK_HEADER = struct.Struct("=IHHII")
_UNIX_DIAG_REQUEST = struct.Struct("=BBHIIIII")
_UNIX_DIAG_REPLY = struct.Struct("=BBBBIII")
_ATTRIBUTE_HEADER = struct.Struct("=HH")
_U32 = struct.Struct("=I")
_ATTRIBUTE_EXTENT = 8  # Both reviewed attributes occupy eight aligned bytes.
_REPLY_BYTES = _NETLINK_HEADER.size + _UNIX_DIAG_REPLY.size + 2 * _ATTRIBUTE_EXTENT
_MAX_QUERY_SECONDS = 1.0


class UnixStreamDiagError(ValueError):
    """A complete, matching Unix stream peer observation was unavailable."""


@dataclass(frozen=True)
class UnixSocketIdentity:
    """Live socket inode and the exact SO_COOKIE sampled on its descriptor."""

    inode: int
    cookie: int

    def __post_init__(self) -> None:
        _require_u32(self.inode)
        if type(self.cookie) is not int or not 0 < self.cookie < _NO_COOKIE:
            raise UnixStreamDiagError("A live Unix socket cookie is required.")


def _require_u32(value: int) -> None:
    if type(value) is not int or not 0 < value <= _U32_MAX:
        raise UnixStreamDiagError("Unix socket diagnostic identifiers must be positive 32-bit integers.")


def _cookie_words(identity: UnixSocketIdentity) -> tuple[int, int]:
    if type(identity) is not UnixSocketIdentity:
        raise UnixStreamDiagError("An exact Unix socket identity is required.")
    return identity.cookie & _U32_MAX, identity.cookie >> 32


def build_unix_stream_peer_request(identity: UnixSocketIdentity, *, sequence: int, port_id: int) -> bytes:
    """Encode an exact lookup by inode and cookie with no dump or wildcard."""
    _require_u32(sequence)
    _require_u32(port_id)
    low_cookie, high_cookie = _cookie_words(identity)
    request = _UNIX_DIAG_REQUEST.pack(
        _AF_UNIX, 0, 0, 1 << _TCP_ESTABLISHED, identity.inode, _UDIAG_SHOW_PEER, low_cookie, high_cookie,
    )
    return _NETLINK_HEADER.pack(
        _NETLINK_HEADER.size + len(request), _SOCK_DIAG_BY_FAMILY, _NLM_F_REQUEST, sequence, port_id,
    ) + request


def parse_unix_stream_peer_reply(
    raw: bytes, identity: UnixSocketIdentity, *, sequence: int, port_id: int,
) -> int:
    """Decode one complete matching reply received from an authenticated kernel sender."""
    _require_u32(sequence)
    _require_u32(port_id)
    low_cookie, high_cookie = _cookie_words(identity)
    if type(raw) is not bytes or len(raw) != _REPLY_BYTES:
        raise UnixStreamDiagError("Expected exactly one complete Unix socket diagnostic reply.")
    if _NETLINK_HEADER.unpack_from(raw) != (_REPLY_BYTES, _SOCK_DIAG_BY_FAMILY, 0, sequence, port_id):
        raise UnixStreamDiagError("Unix socket diagnostic reply header does not match the query.")
    if _UNIX_DIAG_REPLY.unpack_from(raw, _NETLINK_HEADER.size) != (
        _AF_UNIX, _SOCK_STREAM, _TCP_ESTABLISHED, 0, identity.inode, low_cookie, high_cookie,
    ):
        raise UnixStreamDiagError("Unix socket diagnostic reply does not match the connected stream.")

    peer: int | None = None
    shutdown_seen = False
    attribute_start = _NETLINK_HEADER.size + _UNIX_DIAG_REPLY.size
    for offset in range(attribute_start, _REPLY_BYTES, _ATTRIBUTE_EXTENT):
        length, kind = _ATTRIBUTE_HEADER.unpack_from(raw, offset)
        value_offset = offset + _ATTRIBUTE_HEADER.size
        if kind == _UNIX_DIAG_PEER and length == 8 and peer is None:
            (peer,) = _U32.unpack_from(raw, value_offset)
        elif kind == _UNIX_DIAG_SHUTDOWN and length == 5 and not shutdown_seen:
            if raw[value_offset:offset + _ATTRIBUTE_EXTENT] != b"\0" * _U32.size:
                raise UnixStreamDiagError("Unix socket diagnostic reply reports shutdown or invalid padding.")
            shutdown_seen = True
        else:
            raise UnixStreamDiagError("Unix socket diagnostic reply contains an unexpected attribute.")
    if peer is None or peer in (0, identity.inode) or not shutdown_seen:
        raise UnixStreamDiagError("Unix socket diagnostic reply omits a distinct live peer.")
    return peer


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise UnixStreamDiagError("Unix socket diagnostic query timed out.")
    return remaining


def query_unix_stream_peer(
    channel: socket.socket, identity: UnixSocketIdentity, *, sequence: int, deadline: float,
) -> int:
    """Read one unicast kernel reply on a private, enrolled diagnostic channel.

    The caller owns the channel exclusively and verifies its namespace and
    that UNIX_DIAG is already available before calling. The result is one
    observed peer inode for the identified socket. Reciprocal identification,
    process ownership, and admission belong to the caller.
    """
    if type(deadline) not in (int, float) or (type(deadline) is float and not isfinite(deadline)):
        raise UnixStreamDiagError("Unix socket diagnostics require a finite monotonic deadline.")
    deadline = min(deadline, monotonic() + _MAX_QUERY_SECONDS)
    try:
        _remaining(deadline)
        if (channel.family, channel.type, channel.proto) != (_AF_NETLINK, socket.SOCK_RAW, _NETLINK_SOCK_DIAG):
            raise UnixStreamDiagError("Unix socket diagnostics require an approved NETLINK_SOCK_DIAG channel.")
        # A positive Python socket timeout would insert its own select before the
        # nonblocking calls and bypass this operation's shared deadline.
        if channel.gettimeout() not in (None, 0.0):
            raise UnixStreamDiagError("Unix socket diagnostics require a channel without a Python timeout.")
        address = channel.getsockname()
        if type(address) is not tuple or len(address) != 2 or address[1] != 0:
            raise UnixStreamDiagError("Unix socket diagnostics require a bound, private unicast channel.")
        port_id = address[0]
        request = build_unix_stream_peer_request(identity, sequence=sequence, port_id=port_id)
        _remaining(deadline)
        if channel.sendto(request, _MSG_DONTWAIT, (0, 0)) != len(request):
            raise UnixStreamDiagError("The complete Unix socket diagnostic query could not be sent.")
        readable, _, _ = select.select((channel,), (), (), _remaining(deadline))
        if not readable:
            raise UnixStreamDiagError("Unix socket diagnostic query timed out.")
        _remaining(deadline)
        raw, ancillary, flags, sender = channel.recvmsg(_REPLY_BYTES, 0, _MSG_DONTWAIT)
        _remaining(deadline)
    except UnixStreamDiagError:
        raise
    except (OSError, ValueError) as exc:
        raise UnixStreamDiagError("The Unix socket diagnostic query was unavailable.") from exc
    if sender != (0, 0) or ancillary or flags:
        raise UnixStreamDiagError("Unix socket diagnostic reply has an unexpected sender or framing.")
    return parse_unix_stream_peer_reply(raw, identity, sequence=sequence, port_id=port_id)
