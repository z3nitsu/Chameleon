# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure wire replies for the fixed fixture in an enrolled network environment."""

import re
from ipaddress import IPv4Address
from struct import Struct
from typing import Literal

from .simulation import FIXTURE_ZONE, HTTP_BODY, HTTP_PORT, HTTP_TARGET

_DNS_HEADER = Struct("!6H")
_DNS_LABELS = FIXTURE_ZONE.encode("ascii").split(b".")
_DNS_QUESTION = b"".join(bytes((len(label),)) + label for label in _DNS_LABELS) + b"\x00\x00\x01\x00\x01"
_DNS_ANSWER_HEADER = b"\xc0\x0c" + Struct("!HHIH").pack(1, 1, 30, 4)
_RECURSION_DESIRED = 0x0100
_AUTHORITATIVE_REPLY = 0x8400
_NXDOMAIN = 3
MAX_DNS_REQUEST_BYTES = _DNS_HEADER.size + len(_DNS_QUESTION)

MAX_HTTP_REQUEST_BYTES = 1024
_HTTP_REQUEST_LINE = f"GET {HTTP_TARGET} HTTP/1.1".encode("ascii")
_HTTP_FIELD_LINE = re.compile(rb"([A-Za-z-]+):([\t\x20-\x7e]*)")
_HTTP_FIELDS = frozenset((b"host", b"connection", b"accept-encoding"))
_HTTP_HOST = FIXTURE_ZONE.encode("ascii")
_HTTP_PORT_SUFFIX = f":{HTTP_PORT}".encode("ascii")
_HTTP_BODY = HTTP_BODY.encode("ascii")
_HTTP_RESPONSE_HEADERS = (
    f"Content-Type: text/plain\r\nContent-Length: {len(_HTTP_BODY)}\r\nConnection: close\r\n\r\n".encode("ascii")
)
_HTTP_REPLIES = {
    200: b"HTTP/1.1 200 OK\r\n" + _HTTP_RESPONSE_HEADERS + _HTTP_BODY,
    503: b"HTTP/1.1 503 Service Unavailable\r\n" + _HTTP_RESPONSE_HEADERS + _HTTP_BODY,
}


def http_response_bytes(status_code: int) -> bytes:
    """Return the fixed fixture bytes for an accepted HTTP request."""
    return _HTTP_REPLIES[status_code]


# This proxy has one local origin. Never parse an arbitrary URI or resolve a supplied host.
PROXY_REQUEST = (
    f"GET http://{FIXTURE_ZONE}{HTTP_TARGET} HTTP/1.1\r\nHost: {FIXTURE_ZONE}\r\nConnection: close\r\n\r\n"
).encode("ascii")


def proxy_response_bytes(status_code: int) -> bytes:
    return http_response_bytes(status_code).replace(b"\r\n", b"\r\nVia: 1.1 chameleon\r\n", 1)


def _canonical_ipv4(value: str | None) -> IPv4Address | None:
    if type(value) is not str or not 7 <= len(value) <= 15:
        return None
    try:
        address = IPv4Address(value)
    except ValueError:
        return None
    return address if str(address) == value else None


def dns_reply(
    request: bytes, *, response: Literal["address", "nxdomain"], answer_address: str | None,
    api: bool = False,
) -> bytes | None:
    """Reply to one complete fixture IN A query using the supplied service policy.

    The caller supplies the admitted frontend address for an A reply or None
    for NXDOMAIN. Unknown questions, other sections, recursion and forwarding
    are outside this responder. The optional request RD bit is only echoed.
    """
    expected = b"\x03api" + _DNS_QUESTION if api else _DNS_QUESTION
    if type(request) is not bytes or len(request) != _DNS_HEADER.size + len(expected):
        return None
    identifier, flags, questions, answers, authority, additional = _DNS_HEADER.unpack_from(request)
    question = request[_DNS_HEADER.size:]
    if (
        flags & ~_RECURSION_DESIRED or (questions, answers, authority, additional) != (1, 0, 0, 0)
        or question.lower() != expected or type(response) is not str
    ):
        return None

    reply_flags = _AUTHORITATIVE_REPLY | flags
    if response == "nxdomain" and answer_address is None:
        return _DNS_HEADER.pack(identifier, reply_flags | _NXDOMAIN, 1, 0, 0, 0) + question
    if response == "address" and (address := _canonical_ipv4(answer_address)) is not None:
        return _DNS_HEADER.pack(identifier, reply_flags, 1, 1, 0, 0) + question + _DNS_ANSWER_HEADER + address.packed
    return None


def http_reply(request: bytes, *, status_code: Literal[200, 503], frontend_address: str) -> bytes | None:
    """Reply to complete HTTP/1.1 headers from the fixed fixture exchange."""
    if (
        type(request) is not bytes or not 0 < len(request) <= MAX_HTTP_REQUEST_BYTES
        or type(status_code) is not int or status_code not in _HTTP_REPLIES
        or _canonical_ipv4(frontend_address) is None
    ):
        return None
    head, terminator, body = request.partition(b"\r\n\r\n")
    if not terminator or body:
        return None
    request_line, *lines = head.split(b"\r\n")
    if request_line != _HTTP_REQUEST_LINE:
        return None

    fields: dict[bytes, bytes] = {}
    for line in lines:
        match = _HTTP_FIELD_LINE.fullmatch(line)
        if match is None:
            return None
        name, value = match.groups()
        name = name.lower()
        if name not in _HTTP_FIELDS or name in fields:
            return None
        fields[name] = value.strip(b" \t").lower()

    host = fields.get(b"host")
    address = frontend_address.encode("ascii")
    if (
        host not in (_HTTP_HOST, _HTTP_HOST + _HTTP_PORT_SUFFIX, address, address + _HTTP_PORT_SUFFIX)
        or fields.get(b"connection", b"close") != b"close"
        or fields.get(b"accept-encoding", b"identity") != b"identity"
    ):
        return None
    return http_response_bytes(status_code)
