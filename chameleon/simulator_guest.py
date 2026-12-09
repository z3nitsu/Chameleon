# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the simulator boot enrollment from a reviewed Linux guest bootstrap."""

from __future__ import annotations

import os
import select
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from math import ceil, isfinite
from pathlib import Path
from time import monotonic, sleep

from .controller import Budget
from .host_link_identity import pin_network_namespace
from .link_topology import NetworkNamespaceIdentity
from .paired_http_console import (
    MAX_PAIRED_HTTP_BYTES, MAX_PAIRED_HTTP_RECORDS, MAX_PAIRED_HTTP_ROW_BYTES, encode_http_console_limit,
    encode_http_console_row, encode_http_console_source,
)
from .simulator_boot import decode_simulator_boot
from .simulator_supervisor import supervise_simulator


SIMULATOR_WORKSPACE = Path("/run/chameleon/simulator")
SIMULATOR_UID = 10000
SIMULATOR_GID = 10000
_STARTUP_ALLOWANCE_SECONDS = 30
_CHECK_INTERVAL_SECONDS = 0.25
_CONSOLE_WRITE_SECONDS = 3.0
_CONSOLE_POLL_MILLISECONDS = 100
_CONSOLE_FAILURES = select.POLLERR | select.POLLHUP | select.POLLNVAL if sys.platform == "linux" else 0


class SimulatorGuestError(RuntimeError):
    """The simulator guest launch or startup output could not be verified."""


@dataclass(slots=True)
class _HttpConsoleRelay:
    offset: int = 0
    records: int = 0
    limited: bool = False

    def publish(self, prefix: bytes, emit: Callable[[bytes], None]) -> None:
        while not self.limited and self.offset < len(prefix):
            end = min(self.offset + MAX_PAIRED_HTTP_ROW_BYTES, MAX_PAIRED_HTTP_BYTES)
            newline = prefix.find(b"\n", self.offset, end)
            if self.records >= MAX_PAIRED_HTTP_RECORDS or (newline < 0 and len(prefix) >= end):
                emit(encode_http_console_limit(offset=self.offset))
                self.limited = True
                return
            if newline < 0:
                return
            next_offset = newline + 1
            emit(encode_http_console_row(prefix[self.offset:next_offset], offset=self.offset))
            self.offset = next_offset
            self.records += 1


def _console_writer(descriptor: int):
    import fcntl

    if type(descriptor) is not int or descriptor < 3:
        raise SimulatorGuestError("Simulator readiness requires a dedicated output descriptor")
    try:
        mode = os.fstat(descriptor).st_mode
        flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
        if (
            flags & os.O_ACCMODE != os.O_WRONLY or not flags & os.O_NONBLOCK
            or os.get_inheritable(descriptor) or not stat.S_ISCHR(mode) or not os.isatty(descriptor)
        ):
            raise SimulatorGuestError("Simulator readiness requires a private nonblocking write-only console")
        writer = select.poll()
        writer.register(descriptor, select.POLLOUT)
        return writer
    except OSError as exc:
        raise SimulatorGuestError("Could not inspect the simulator startup console") from exc


def _publish_readiness(descriptor: int, writer, frame: bytes, budget: Budget, check_running: Callable[[], None]) -> None:
    _write_console_frame(descriptor, writer, frame, budget, check_running=check_running)


def _write_console_frame(
    descriptor: int, writer, frame: bytes, budget: Budget, *, check_running: Callable[[], None] | None = None,
) -> None:
    output = Budget(budget.run_id, min(budget.deadline, monotonic() + _CONSOLE_WRITE_SECONDS), budget.cancellation)
    remaining = memoryview(frame)
    try:
        while remaining:
            output.check()
            if check_running is not None:
                check_running()
                output.check()
            try:
                written = os.write(descriptor, remaining)
            except BlockingIOError:
                delay = min(_CONSOLE_POLL_MILLISECONDS, max(0, ceil((output.deadline - monotonic()) * 1000)))
                if any(events & _CONSOLE_FAILURES for _, events in writer.poll(delay)):
                    raise SimulatorGuestError("The simulator startup console closed during output")
                continue
            if not 0 < written <= len(remaining):
                raise SimulatorGuestError("The simulator startup console made no write progress")
            remaining = remaining[written:]
    except TimeoutError:
        raise
    except OSError as exc:
        raise SimulatorGuestError("Could not emit simulator startup readiness") from exc
    output.check()


def run_simulator_guest(
    boot_enrollment: bytes, *, console_fd: int, namespace: NetworkNamespaceIdentity,
    budget: Budget, operator_authorized: bool,
) -> None:
    """Run the fixed guest role until cancellation, expiry, or failed observation.

    The trusted bootstrap verifies the immutable enrollment and dedicated
    console provenance, configures the local guest namespace, and drops
    privileges before calling. Its budget uses the guest's monotonic clock.
    The host independently owns the VM stop deadline and isolation.
    """
    if operator_authorized is not True or sys.platform != "linux":
        raise SimulatorGuestError("Simulator guest execution requires authorized Linux guest operation")
    if type(namespace) is not NetworkNamespaceIdentity or type(budget) is not Budget or not isfinite(budget.deadline):
        raise SimulatorGuestError("Simulator guest execution requires a namespace enrollment and finite lifetime")
    budget.check()
    enrollment = decode_simulator_boot(boot_enrollment)
    if budget.deadline > monotonic() + enrollment.world.timeout_seconds + _STARTUP_ALLOWANCE_SECONDS:
        raise SimulatorGuestError("Simulator guest lifetime exceeds the enrolled world limit")
    writer = _console_writer(console_fd)
    with (
        pin_network_namespace(expected=namespace) as pinned,
        supervise_simulator(
            enrollment.world, workspace=SIMULATOR_WORKSPACE, pins=enrollment.pins, pinned=pinned,
            expected_uid=SIMULATOR_UID, expected_gid=SIMULATOR_GID, operator_authorized=True, budget=budget,
        ) as services,
    ):
        if services.plan.world_sha256 != enrollment.world.sha256 or (
            services.plan.configuration_sha256 != enrollment.configuration_sha256
        ):
            raise SimulatorGuestError("Active simulator configuration differs from the boot enrollment")
        relay = _HttpConsoleRelay() if services.plan.http_enabled else None
        readiness_check = services.check_running
        if relay is not None:
            def emit_http(frame: bytes) -> None:
                _write_console_frame(console_fd, writer, frame, budget, check_running=services.check_running)

            def check_empty_http_source() -> None:
                services.check_running()
                if services.http_access_prefix():
                    raise SimulatorGuestError("The simulator HTTP access log was not empty at readiness")

            readiness_check = check_empty_http_source
            _write_console_frame(console_fd, writer, encode_http_console_source(enrollment), budget, check_running=readiness_check)
        _publish_readiness(console_fd, writer, services.readiness_frame, budget, readiness_check)
        while True:
            budget.check()
            sleep(min(_CHECK_INTERVAL_SECONDS, max(0.0, budget.deadline - monotonic())))
            budget.check()
            services.check_running()
            if relay is not None:
                relay.publish(services.http_access_prefix(), emit_http)
