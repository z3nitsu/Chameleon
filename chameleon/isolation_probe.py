# SPDX-License-Identifier: GPL-3.0-or-later
"""Run one enrolled role of the fixed UDP isolation study inside its guest."""

import json
import os
import sys
from contextlib import ExitStack
from math import isfinite
from time import monotonic
from typing import BinaryIO, Literal

from .isolation_probe_enrollment import (
    ISOLATION_DESTINATION_PORT, ISOLATION_SOURCE_PORT, MAX_ISOLATION_PROBE_BYTES,
    IsolationProbeEnrollment, decode_isolation_probe, isolation_addresses, isolation_controls,
)
from .udp_peer_probe import (
    UdpPeerProbeError, _GUEST_GID, _GUEST_UID, _PYTHON, _bind, _emit, _receive, _remaining,
    _require_no_new_privileges, _require_quiet, _send,
)


ISOLATION_PROBE_PREFIX = b"CHAMELEON_ISOLATION_PROBE_V1 "
_PROBE_SECONDS = 18.0


class IsolationProbeError(ValueError):
    """The reviewed isolation worker could not complete its enrolled controls."""


def encode_isolation_probe_record(probe: IsolationProbeEnrollment, *, phase: Literal["started", "success"]) -> bytes:
    """Return the exact console line identifying one enrolled phase."""
    if type(probe) is not IsolationProbeEnrollment or decode_isolation_probe(probe.canonical_json) != probe:
        raise IsolationProbeError("The isolation worker requires its exact canonical enrollment")
    if type(phase) is not str or phase not in ("started", "success"):
        raise IsolationProbeError("Unsupported isolation probe phase")
    record = {
        "version": 1, "instance_id": probe.instance_id, "role": probe.role, "phase": phase,
        "probe_sha256": probe.sha256, "routes_sha256": probe.routes_sha256,
    }
    body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return ISOLATION_PROBE_PREFIX + body + b"\n"


def run_isolation_probe(probe: IsolationProbeEnrollment, *, output: BinaryIO, deadline: float) -> None:
    """Observe only this role's fixed positive exchanges and a finite quiet window.

    The caller independently verifies the route enrollment and starts all receivers
    and witnesses before sending roles. Success covers the enrolled receive socket
    and cannot establish broker-side denial or path isolation on its own.
    """
    try:
        if type(deadline) not in (int, float) or not isfinite(deadline):
            raise IsolationProbeError("The isolation worker requires a finite monotonic deadline")
    except OverflowError as exc:
        raise IsolationProbeError("The isolation worker requires a finite monotonic deadline") from exc
    deadline = min(deadline, monotonic() + _PROBE_SECONDS)
    _remaining(deadline)
    started = encode_isolation_probe_record(probe, phase="started")
    success = encode_isolation_probe_record(probe, phase="success")
    addresses = isolation_addresses(probe.instance_id)
    controls = isolation_controls(probe.instance_id)
    outgoing = tuple(control for control in controls if control.source_role == probe.role)
    incoming = tuple(control for control in controls if control.destination_role == probe.role)
    ordered = outgoing + incoming if probe.role == "sender" else incoming + outgoing
    local = addresses[probe.role]
    read_limit = max(len(control.payload) for control in controls) + 1
    try:
        with ExitStack() as stack:
            listener = _bind(stack, local, ISOLATION_DESTINATION_PORT, deadline)
            source = _bind(stack, local, ISOLATION_SOURCE_PORT, deadline) if outgoing else None
            _emit(output, started, deadline)
            for control in ordered:
                if control.source_role == probe.role:
                    assert source is not None
                    _send(source, control.payload, (control.destination_address, ISOLATION_DESTINATION_PORT), deadline)
                else:
                    _receive(listener, control.payload, (addresses[control.source_role], ISOLATION_SOURCE_PORT), deadline, read_limit)
            _require_quiet(listener, deadline, read_limit)
        _emit(output, success, deadline)
    except TimeoutError:
        raise
    except (OSError, UdpPeerProbeError) as exc:
        raise IsolationProbeError("The isolation worker could not complete its enrolled socket or output operation") from exc


def main() -> int:
    """Accept the fixed unprivileged interpreter invocation under the guest PID 1."""
    if (
        sys.platform != "linux" or os.getppid() != 1 or os.geteuid() != _GUEST_UID or os.getegid() != _GUEST_GID or os.getgroups()
        or sys.executable != _PYTHON or len(sys.argv) != 1
        or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
    ):
        return 2
    try:
        deadline = monotonic() + _PROBE_SECONDS
        probe = decode_isolation_probe(sys.stdin.buffer.read(MAX_ISOLATION_PROBE_BYTES + 1))
        _require_no_new_privileges()
        run_isolation_probe(probe, output=sys.stdout.buffer, deadline=deadline)
    except (ValueError, OSError, ImportError, AttributeError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
