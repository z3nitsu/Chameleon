# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and verify the fixed HTTP exchange for simulator readiness."""

import re
from typing import Literal

from .simulation import FIXTURE_ZONE, HTTP_BODY, HTTP_TARGET


HTTP_REPLY_LIMIT = 4096
_BODY = HTTP_BODY.encode("ascii")
_BODY_LENGTH = str(len(_BODY)).encode("ascii")
_STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([0-9]{3}) [\t\x20-\x7e\x80-\xff]*")
_FIELD_LINE = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([\t\x20-\x7e\x80-\xff]*)")
_DISALLOWED_FIELDS = {b"transfer-encoding", b"content-encoding", b"trailer", b"upgrade"}


class SimulatorHttpError(ValueError):
    """The bounded reply differs from the fixed simulator HTTP contract."""


def build_http_readiness_request() -> bytes:
    """Return the fixed origin-form request for the separately enrolled endpoint."""
    return f"GET {HTTP_TARGET} HTTP/1.1\r\nHost: {FIXTURE_ZONE}\r\nConnection: close\r\n\r\n".encode("ascii")


def verify_http_readiness_reply(raw: bytes, *, expected_status: Literal[200, 503]) -> None:
    """Validate the complete reply through EOF, as supplied by a bounded transport."""
    if type(expected_status) is not int or expected_status not in (200, 503):
        raise SimulatorHttpError("Unsupported simulator HTTP readiness status")
    if type(raw) is not bytes or not 0 < len(raw) <= HTTP_REPLY_LIMIT:
        raise SimulatorHttpError("Simulator HTTP reply is missing or exceeds its byte limit")

    head, terminator, body = raw.partition(b"\r\n\r\n")
    if not terminator:
        raise SimulatorHttpError("Simulator HTTP reply has no complete header section")
    status_line, *fields = head.split(b"\r\n")
    status = _STATUS_LINE.fullmatch(status_line)
    if status is None or int(status.group(1)) != expected_status:
        raise SimulatorHttpError("Simulator HTTP reply has an unexpected status line")

    has_length = False
    for field in fields:
        match = _FIELD_LINE.fullmatch(field)
        if match is None:
            raise SimulatorHttpError("Simulator HTTP reply has a malformed header field")
        name, value = match.groups()
        name = name.lower()
        if name in _DISALLOWED_FIELDS:
            raise SimulatorHttpError("Simulator HTTP reply uses unsupported encoding or framing")
        if name == b"content-length":
            if has_length or value.strip(b" \t").lstrip(b"0") != _BODY_LENGTH:
                raise SimulatorHttpError("Simulator HTTP reply must declare the exact body length once")
            has_length = True

    if not has_length or body != _BODY:
        raise SimulatorHttpError("Simulator HTTP reply has an incomplete or unexpected body")
