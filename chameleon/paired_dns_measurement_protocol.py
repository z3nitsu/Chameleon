# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared wire schedule and receipt framing for the paired DNS workload."""

import json

from .network_service_wire import _DNS_HEADER, _DNS_QUESTION
from .simulation import ANALYSIS_ADDRESS, DNS_PORT, SIMULATOR_ADDRESS


PROFILE = "paired-dns-measurement-v1"
ATTEMPT_COUNT = 8
ATTEMPT_WINDOW_NS = 650_000_000
WORKLOAD_LIMIT_NS = 9_000_000_000
MAX_TERMINAL_NS = 12_000_000_000
MAX_REPLY_BYTES = 256
FAILURE_STAGES = frozenset({"arguments", "setup", "send", "receive", "reply-size", "workload-deadline"})
TERMINAL_CLIENT_PORT = 21008
TERMINAL_TRANSACTION_ID = 0xC118

_FIRST_CLIENT_PORT = 21000
_FIRST_TRANSACTION_ID = 0xC110


def attempt_identity(index: int) -> tuple[int, int]:
    """Assign disjoint local ports and transaction IDs within one run."""
    if type(index) is not int or not 0 <= index < ATTEMPT_COUNT:
        raise ValueError("The paired DNS attempt is outside the reviewed schedule")
    return _FIRST_CLIENT_PORT + index, _FIRST_TRANSACTION_ID + index


def build_query(transaction: int) -> bytes:
    """Build one fixture.test IN A query with recursion disabled."""
    if type(transaction) is not int or not 0 <= transaction <= 0xFFFF:
        raise ValueError("A DNS transaction requires an unsigned 16-bit integer")
    return _DNS_HEADER.pack(transaction, 0, 1, 0, 0, 0) + _DNS_QUESTION


def encode_line(value: object) -> bytes:
    """Encode one canonical ASCII JSON line for the retained stdout stream."""
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
