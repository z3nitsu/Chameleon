# SPDX-License-Identifier: GPL-3.0-or-later
"""One bounded UDP exchange between explicitly enrolled fixture guests."""

from __future__ import annotations

import json
import os
import socket
import sys
from contextlib import ExitStack
from math import isfinite
from time import monotonic
from typing import BinaryIO, Literal

from .udp_peer_probe_enrollment import (
    CONTROL_PAYLOAD, CONTROL_PORT, DENIED_PAYLOAD, MAX_UDP_PEER_PROBE_BYTES, PROBE_PAYLOAD, RECEIVER_PORT,
    SENDER_PORT, UdpPeerProbeEnrollment, UdpPeerProbeEnrollmentError, decode_udp_peer_probe, enrolled_udp_payload,
)


UDP_PEER_PROBE_PREFIX = b"CHAMELEON_UDP_PEER_PROBE_V1 "
_PYTHON = "/usr/bin/python3.14"
_GUEST_UID = _GUEST_GID = 65534
_PROBE_SECONDS = 18.0
_QUIET_SECONDS = 0.5
_PR_SET_NO_NEW_PRIVS = 38


class UdpPeerProbeError(ValueError):
    """The fixed UDP exchange failed its enrollment or observation checks."""


def _check_probe(probe: UdpPeerProbeEnrollment) -> None:
    if type(probe) is not UdpPeerProbeEnrollment:
        raise UdpPeerProbeError("The UDP peer probe requires a typed enrollment")
    try:
        if decode_udp_peer_probe(probe.canonical_json) != probe:
            raise UdpPeerProbeError("The UDP peer probe differs from its canonical enrollment")
    except UdpPeerProbeEnrollmentError as exc:
        raise UdpPeerProbeError("The UDP peer probe requires its exact canonical enrollment") from exc


def encode_udp_peer_probe_record(
    probe: UdpPeerProbeEnrollment, *, phase: Literal["started", "success"],
) -> bytes:
    """Return the exact expected output record for one enrolled probe phase."""
    _check_probe(probe)
    if type(phase) is not str or phase not in ("started", "success"):
        raise UdpPeerProbeError("Unsupported UDP peer probe phase")
    record = {
        "version": 1, "role": probe.role, "phase": phase,
        "probe_sha256": probe.sha256, "routes_sha256": probe.routes_sha256,
    }
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return UDP_PEER_PROBE_PREFIX + payload + b"\n"


def _remaining(deadline: float) -> float:
    seconds = deadline - monotonic()
    if seconds <= 0:
        raise TimeoutError("The UDP peer probe exhausted its deadline")
    return seconds


def _emit(output: BinaryIO, record: bytes, deadline: float) -> None:
    _remaining(deadline)
    if output.write(record) != len(record):
        raise UdpPeerProbeError("The complete UDP peer probe record could not be written")
    output.flush()
    _remaining(deadline)


def _bind(stack: ExitStack, address: str, port: int, deadline: float) -> socket.socket:
    _remaining(deadline)
    channel = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    channel.bind((address, port))
    _remaining(deadline)
    return channel


def _send(channel: socket.socket, payload: bytes, peer: tuple[str, int], deadline: float) -> None:
    channel.settimeout(_remaining(deadline))
    if channel.sendto(payload, peer) != len(payload):
        raise UdpPeerProbeError("The complete UDP peer probe datagram could not be sent")
    _remaining(deadline)


def _receive(channel: socket.socket, payload: bytes, peer: tuple[str, int], deadline: float, read_limit: int) -> None:
    channel.settimeout(_remaining(deadline))
    observed, source = channel.recvfrom(read_limit)
    _remaining(deadline)
    if observed != payload or source != peer:
        raise UdpPeerProbeError("The UDP peer probe received an unexpected datagram")


def _require_quiet(channel: socket.socket, deadline: float, read_limit: int) -> None:
    until = monotonic() + _QUIET_SECONDS
    if until >= deadline:
        raise TimeoutError("The UDP peer probe lacks time for its required quiet observation")
    channel.settimeout(_remaining(until))
    try:
        channel.recvfrom(read_limit)
    except TimeoutError:
        if monotonic() < until:
            raise UdpPeerProbeError("The UDP peer probe quiet observation ended early") from None
        _remaining(deadline)
        return
    raise UdpPeerProbeError("The UDP peer probe observed traffic on the denied destination port")


def run_udp_peer_probe(probe: UdpPeerProbeEnrollment, *, output: BinaryIO, deadline: float) -> None:
    """Run only the enrolled exchange on a route-verified unprivileged guest.

    The caller verifies the immutable route sidecar and host isolation, starts
    the receiver first, drains output, and bounds the lifetime of the guest.
    The sender's quiet record covers only its bounded post-control observation.
    """
    try:
        if type(deadline) not in (int, float) or not isfinite(deadline):
            raise UdpPeerProbeError("The UDP peer probe requires a finite monotonic deadline")
    except OverflowError as exc:
        raise UdpPeerProbeError("The UDP peer probe requires a finite monotonic deadline") from exc
    deadline = min(deadline, monotonic() + _PROBE_SECONDS)
    _remaining(deadline)
    started = encode_udp_peer_probe_record(probe, phase="started")
    success = encode_udp_peer_probe_record(probe, phase="success")
    local, peer = probe.local_address, probe.peer_address
    probe_payload = enrolled_udp_payload(PROBE_PAYLOAD, probe)
    denied_payload = enrolled_udp_payload(DENIED_PAYLOAD, probe)
    control_payload = enrolled_udp_payload(CONTROL_PAYLOAD, probe)
    read_limit = max(len(probe_payload), len(denied_payload), len(control_payload)) + 1
    try:
        with ExitStack() as stack:
            if probe.role == "sender":
                sender = _bind(stack, local, SENDER_PORT, deadline)
                control = _bind(stack, local, CONTROL_PORT, deadline)
                _emit(output, started, deadline)
                _send(sender, probe_payload, (peer, RECEIVER_PORT), deadline)
                _receive(control, control_payload, (peer, RECEIVER_PORT), deadline, read_limit)
                _require_quiet(sender, deadline, read_limit)
            else:
                receiver = _bind(stack, local, RECEIVER_PORT, deadline)
                _emit(output, started, deadline)
                _receive(receiver, probe_payload, (peer, SENDER_PORT), deadline, read_limit)
                _send(receiver, denied_payload, (peer, SENDER_PORT), deadline)
                _send(receiver, control_payload, (peer, CONTROL_PORT), deadline)
        _emit(output, success, deadline)
    except TimeoutError:
        raise
    except OSError as exc:
        raise UdpPeerProbeError("The UDP peer probe could not complete its socket or output operation") from exc


def _require_no_new_privileges() -> None:
    import ctypes

    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, *([ctypes.c_ulong] * 4))
    prctl.restype = ctypes.c_int
    if prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise UdpPeerProbeError("Could not establish no new privileges for the UDP peer probe")


def main() -> int:
    """Accept only the fixed, unprivileged guest invocation and PID 1 pipe."""
    if (
        sys.platform != "linux" or os.geteuid() != _GUEST_UID or os.getegid() != _GUEST_GID or os.getgroups()
        or sys.executable != _PYTHON or len(sys.argv) != 1
        or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
    ):
        return 2
    try:
        deadline = monotonic() + _PROBE_SECONDS
        probe = decode_udp_peer_probe(sys.stdin.buffer.read(MAX_UDP_PEER_PROBE_BYTES + 1))
        _require_no_new_privileges()
        run_udp_peer_probe(probe, output=sys.stdout.buffer, deadline=deadline)
    except (ValueError, OSError, ImportError, AttributeError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
