# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the reviewed paired DNS workload and signal its endpoint to retire."""

import socket
import sys
from time import monotonic_ns
from typing import BinaryIO

from chameleon.paired_dns_measurement_protocol import (
    ANALYSIS_ADDRESS, DNS_PORT, SIMULATOR_ADDRESS, TERMINAL_CLIENT_PORT, TERMINAL_TRANSACTION_ID, build_query,
)


_TERMINAL_WINDOW_NS = 500_000_000
_NS_PER_SECOND = 1_000_000_000


class _TerminalSendError(ValueError):
    """The fixed terminal query could not be sent under its enrolled scope."""


def _remaining_seconds(deadline_ns: int) -> float:
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise _TerminalSendError("The terminal DNS send deadline elapsed")
    return remaining / _NS_PER_SECOND


def _send_terminal() -> None:
    deadline_ns = monotonic_ns() + _TERMINAL_WINDOW_NS
    local = (ANALYSIS_ADDRESS, TERMINAL_CLIENT_PORT)
    peer = (SIMULATOR_ADDRESS, DNS_PORT)
    query = build_query(TERMINAL_TRANSACTION_ID)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as channel:
        channel.settimeout(_remaining_seconds(deadline_ns))
        channel.bind(local)
        channel.settimeout(_remaining_seconds(deadline_ns))
        channel.connect(peer)
        if channel.getsockname() != local or channel.getpeername() != peer:
            raise _TerminalSendError("The terminal UDP socket differs from its enrolled endpoints")
        channel.settimeout(_remaining_seconds(deadline_ns))
        if channel.send(query) != len(query):
            raise _TerminalSendError("The fixed terminal query was not written in full")
    _remaining_seconds(deadline_ns)


def main(arguments: list[str], *, output: BinaryIO | None = None) -> int:
    """Preserve the reviewed workload's stdout and report terminal send failure by exit status."""
    try:
        from chameleon.paired_dns_guest_workload import main as run_measurement

        status = run_measurement(arguments, output=output)
        if arguments or type(status) is not int or status != 0:
            return 1
        _send_terminal()
    except (ImportError, OSError, _TerminalSendError):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
