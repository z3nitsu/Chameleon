# SPDX-License-Identifier: GPL-3.0-or-later
"""Record bounded DNS attempts against the enrolled paired simulator."""

from base64 import b64encode
from errno import EAGAIN, EMSGSIZE, EWOULDBLOCK
import socket
import sys
from time import monotonic_ns
from typing import BinaryIO

from chameleon.paired_dns_measurement_protocol import (
    ANALYSIS_ADDRESS, ATTEMPT_COUNT, ATTEMPT_WINDOW_NS, DNS_PORT, MAX_REPLY_BYTES, PROFILE, SIMULATOR_ADDRESS,
    WORKLOAD_LIMIT_NS, attempt_identity, build_query, encode_line,
)


_NS_PER_SECOND = 1_000_000_000
_WSAEWOULDBLOCK = 10035
_WSAEMSGSIZE = 10040


class _MeasurementFailure(Exception):
    """A fixture operation failed before a complete observation could be recorded."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _remaining_ns(origin_ns: int, end_ns: int, reason: str) -> int:
    remaining = end_ns - (monotonic_ns() - origin_ns)
    if remaining <= 0:
        raise _MeasurementFailure(reason)
    return remaining


def _receive(
    channel: socket.socket, peer: tuple[str, int], origin_ns: int, cutoff_ns: int,
) -> tuple[int, int, str, str | None]:
    receive_started_ns: int | None = None
    while True:
        try:
            remaining = cutoff_ns - (monotonic_ns() - origin_ns)
            if remaining > 0:
                channel.settimeout(remaining / _NS_PER_SECOND)
            before_ns = monotonic_ns() - origin_ns
            if before_ns >= cutoff_ns:
                if receive_started_ns is None:
                    raise _MeasurementFailure("receive")
                # A short socket timeout can expire just before the cutoff.
                # Check for a queued late datagram without extending the wait.
                channel.setblocking(False)
            elif receive_started_ns is None:
                receive_started_ns = before_ns
        except OSError as exc:
            raise _MeasurementFailure("receive") from exc
        try:
            reply, source = channel.recvfrom(MAX_REPLY_BYTES + 1)
        except TimeoutError:
            observed_ns = monotonic_ns() - origin_ns
            if observed_ns >= cutoff_ns:
                return receive_started_ns, observed_ns, "deadline", None
        except BlockingIOError as exc:
            empty = exc.errno in (EAGAIN, EWOULDBLOCK, _WSAEWOULDBLOCK) or getattr(exc, "winerror", None) == _WSAEWOULDBLOCK
            if before_ns >= cutoff_ns and empty:
                return receive_started_ns, monotonic_ns() - origin_ns, "deadline", None
            raise _MeasurementFailure("receive") from exc
        except OSError as exc:
            oversize = exc.errno in (EMSGSIZE, _WSAEMSGSIZE) or getattr(exc, "winerror", None) == _WSAEMSGSIZE
            raise _MeasurementFailure("reply-size" if oversize else "receive") from exc
        else:
            observed_ns = monotonic_ns() - origin_ns
            if source != peer:
                raise _MeasurementFailure("receive")
            if len(reply) > MAX_REPLY_BYTES:
                raise _MeasurementFailure("reply-size")
            outcome = "datagram" if observed_ns < cutoff_ns else "late"
            return receive_started_ns, observed_ns, outcome, b64encode(reply).decode("ascii")


def _observe_attempt(
    channel: socket.socket, *, index: int, client_port: int, transaction_id: int, peer: tuple[str, int], origin_ns: int,
) -> list[int | str | None]:
    """Send once on an already connected datagram socket and bracket the observations."""
    query = build_query(transaction_id)
    try:
        workload_remaining = _remaining_ns(origin_ns, WORKLOAD_LIMIT_NS, "workload-deadline")
        channel.settimeout(min(ATTEMPT_WINDOW_NS, workload_remaining) / _NS_PER_SECOND)
        send_started_ns = monotonic_ns() - origin_ns
        cutoff_ns = send_started_ns + ATTEMPT_WINDOW_NS
        if cutoff_ns >= WORKLOAD_LIMIT_NS:
            raise _MeasurementFailure("workload-deadline")
        written = channel.send(query)
        send_finished_ns = monotonic_ns() - origin_ns
    except OSError as exc:
        raise _MeasurementFailure("send") from exc
    if written != len(query):
        raise _MeasurementFailure("send")
    if send_finished_ns >= WORKLOAD_LIMIT_NS:
        raise _MeasurementFailure("workload-deadline")
    receive_started_ns, observed_ns, outcome, original = _receive(channel, peer, origin_ns, cutoff_ns)
    if observed_ns >= WORKLOAD_LIMIT_NS:
        raise _MeasurementFailure("workload-deadline")
    return [index, client_port, transaction_id, send_started_ns, send_finished_ns, cutoff_ns,
            receive_started_ns, observed_ns, outcome, original]


def _run_attempt(index: int, origin_ns: int) -> list[int | str | None]:
    client_port, transaction_id = attempt_identity(index)
    local = (ANALYSIS_ADDRESS, client_port)
    peer = (SIMULATOR_ADDRESS, DNS_PORT)
    _remaining_ns(origin_ns, WORKLOAD_LIMIT_NS, "workload-deadline")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as channel:
            channel.settimeout(_remaining_ns(origin_ns, WORKLOAD_LIMIT_NS, "workload-deadline") / _NS_PER_SECOND)
            channel.bind(local)
            channel.connect(peer)
            if channel.getsockname() != local or channel.getpeername() != peer:
                raise _MeasurementFailure("setup")
            return _observe_attempt(channel, index=index, client_port=client_port, transaction_id=transaction_id,
                                    peer=peer, origin_ns=origin_ns)
    except OSError as exc:
        raise _MeasurementFailure("setup") from exc


def _emit(output: BinaryIO, value: dict[str, object] | list[int | str | None]) -> None:
    output.write(encode_line(value))
    output.flush()


def main(arguments: list[str], *, output: BinaryIO | None = None) -> int:
    """Emit the ordered fixed observations and the original fixture termination."""
    if output is None:
        output = sys.stdout.buffer
    origin_ns = monotonic_ns()
    _emit(output, {"profile": PROFILE, "origin_ns": origin_ns})
    attempts = 0
    error = None
    if arguments:
        error = "arguments"
    else:
        try:
            for index in range(ATTEMPT_COUNT):
                row = _run_attempt(index, origin_ns)
                _remaining_ns(origin_ns, WORKLOAD_LIMIT_NS, "workload-deadline")
                _emit(output, row)
                attempts += 1
        except _MeasurementFailure as failure:
            error = failure.reason
    end_ns = monotonic_ns() - origin_ns
    if error is None and end_ns >= WORKLOAD_LIMIT_NS:
        error = "workload-deadline"
    exit_code = int(error is not None)
    _emit(output, {"end_ns": end_ns, "exit_code": exit_code, "attempts": attempts, "error": error})
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
