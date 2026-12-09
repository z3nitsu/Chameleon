# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe fixed DNS and HTTP replies from Chameleon's isolated simulator."""

import http.client
import json
import re
import secrets
import socket
import struct
import sys
from collections.abc import Callable
from time import monotonic


SIMULATOR_ADDRESS = "192.0.2.2"
DNS_PORT = 53
HTTP_PORT = 8080
HTTP_HOST = "fixture.test"
HTTP_PATH = "/fixture"
PROBE_TIMEOUT_SECONDS = 2.0

DNS_HEADER = struct.Struct("!6H")
DNS_QUESTION = b"\x07fixture\x04test\x00\x00\x01\x00\x01"
MAX_DNS_REPLY_BYTES = 512
MAX_HTTP_STATUS_BYTES = 256
HTTP_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [\t\x20-\x7e\x80-\xff]*)?")


class InvalidReply(ValueError):
    """The received bytes did not provide the expected protocol observation."""


def remaining(deadline: float) -> float:
    seconds = deadline - monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def query_dns() -> int:
    transaction = secrets.randbits(16)
    query = DNS_HEADER.pack(transaction, 0, 1, 0, 0, 0) + DNS_QUESTION
    deadline = monotonic() + PROBE_TIMEOUT_SECONDS
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
        link.settimeout(remaining(deadline))
        link.connect((SIMULATOR_ADDRESS, DNS_PORT))
        link.settimeout(remaining(deadline))
        link.sendall(query)
        link.settimeout(remaining(deadline))
        reply = link.recv(MAX_DNS_REPLY_BYTES + 1)
    remaining(deadline)

    question_end = DNS_HEADER.size + len(DNS_QUESTION)
    if not question_end <= len(reply) <= MAX_DNS_REPLY_BYTES:
        raise InvalidReply
    response_id, flags, question_count, _, _, _ = DNS_HEADER.unpack_from(reply)
    is_response = bool(flags & 0x8000)
    has_standard_opcode = not flags & 0x7800
    is_truncated = bool(flags & 0x0200)
    if (
        response_id != transaction or not is_response or not has_standard_opcode or is_truncated
        or question_count != 1 or reply[DNS_HEADER.size:question_end] != DNS_QUESTION
    ):
        raise InvalidReply
    return flags & 0x000F


def read_status(link: socket.socket, deadline: float) -> int:
    prefix = bytearray()
    while len(prefix) < MAX_HTTP_STATUS_BYTES:
        link.settimeout(remaining(deadline))
        chunk = link.recv(MAX_HTTP_STATUS_BYTES - len(prefix))
        if not chunk:
            break
        prefix.extend(chunk)
        line, delimiter, _ = prefix.partition(b"\r\n")
        if delimiter:
            remaining(deadline)
            match = HTTP_STATUS.fullmatch(line)
            if match is None:
                break
            return int(match.group(1))
    raise InvalidReply


def request_http() -> int:
    deadline = monotonic() + PROBE_TIMEOUT_SECONDS
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as link:
        link.settimeout(remaining(deadline))
        link.connect((SIMULATOR_ADDRESS, HTTP_PORT))

        # Use the already connected numeric socket to bypass host resolution.
        connection = http.client.HTTPConnection(SIMULATOR_ADDRESS, HTTP_PORT)
        connection.sock = link
        link.settimeout(remaining(deadline))
        connection.request("GET", HTTP_PATH, headers={"Host": HTTP_HOST, "Connection": "close"})
        return read_status(link, deadline)


def receipt(event: str, **details: str | int) -> None:
    print(json.dumps(
        {
            **details,
            "schema_version": 1,
            "source": "fixture",
            "fixture_id": "network-smoke",
            "event": event,
        },
        sort_keys=True,
    ), flush=True)


def observe(event: str, field: str, probe: Callable[[], int]) -> bool:
    try:
        value = probe()
    except TimeoutError:
        error = "timeout"
    except OSError:
        error = "socket-error"
    except InvalidReply:
        error = "invalid-reply"
    else:
        receipt(event, outcome="observed", **{field: value})
        return True
    receipt(event, outcome="unavailable", error=error)
    return False


def main(arguments: list[str]) -> int:
    if arguments:
        receipt("invalid_arguments", exit_code=2)
        return 2
    dns_observed = observe("dns_reply", "rcode", query_dns)
    http_observed = observe("http_reply", "status_code", request_http)
    exit_code = 0 if dns_observed and http_observed else 1
    receipt("fixture_completed", exit_code=exit_code)
    return exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
