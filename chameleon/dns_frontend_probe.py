# SPDX-License-Identifier: GPL-3.0-or-later
"""Send one fixed DNS question to a reviewed private guest frontend."""

import os
import sys
from contextlib import ExitStack
from math import isfinite
from time import monotonic
from typing import BinaryIO

from .dns_frontend_probe_console import encode_dns_frontend_result
from .dns_frontend_probe_enrollment import MAX_DNS_FRONTEND_PROBE_BYTES, DnsFrontendProbeEnrollment, decode_dns_frontend_probe
from .simulation import DNS_PORT
from .udp_peer_probe import _GUEST_GID, _GUEST_UID, _PYTHON, _bind, _emit, _remaining, _require_no_new_privileges, _send


_PROBE_SECONDS = 10.0


class DnsFrontendProbeError(ValueError):
    """The fixed guest DNS exchange could not be completed as enrolled."""


def run_dns_frontend_probe(probe: DnsFrontendProbeEnrollment, *, output: BinaryIO, deadline: float) -> None:
    """Run the DNS exchange inside a guest whose routes and worker are already verified."""
    if type(probe) is not DnsFrontendProbeEnrollment or decode_dns_frontend_probe(probe.canonical_json) != probe:
        raise DnsFrontendProbeError("The DNS worker requires its exact canonical probe")
    try:
        if type(deadline) not in (int, float) or not isfinite(deadline):
            raise DnsFrontendProbeError("The DNS worker requires a finite monotonic deadline")
    except OverflowError as exc:
        raise DnsFrontendProbeError("The DNS worker requires a finite monotonic deadline") from exc
    deadline = min(deadline, monotonic() + _PROBE_SECONDS)
    frontend = (probe.frontend_address, DNS_PORT)
    try:
        with ExitStack() as stack:
            channel = _bind(stack, probe.local_address, probe.source_port, deadline)
            _send(channel, probe.query, frontend, deadline)
            channel.settimeout(_remaining(deadline))
            reply, source = channel.recvfrom(len(probe.expected_reply) + 1)
            _remaining(deadline)
            if source != frontend or reply != probe.expected_reply:
                raise DnsFrontendProbeError("The DNS worker received a different source or fixture reply")
        _emit(output, encode_dns_frontend_result(probe, reply), deadline)
    except TimeoutError:
        raise
    except OSError as exc:
        raise DnsFrontendProbeError("The DNS worker could not complete its socket or output operation") from exc


def main() -> int:
    """Accept only the reviewed unprivileged invocation and sidecar from guest PID 1."""
    if (
        sys.platform != "linux" or os.getppid() != 1 or os.geteuid() != _GUEST_UID or os.getegid() != _GUEST_GID or os.getgroups()
        or sys.executable != _PYTHON or len(sys.argv) != 1
        or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
    ):
        return 2
    try:
        deadline = monotonic() + _PROBE_SECONDS
        probe = decode_dns_frontend_probe(sys.stdin.buffer.read(MAX_DNS_FRONTEND_PROBE_BYTES + 1))
        _require_no_new_privileges()
        run_dns_frontend_probe(probe, output=sys.stdout.buffer, deadline=deadline)
    except (ValueError, OSError, ImportError, AttributeError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
