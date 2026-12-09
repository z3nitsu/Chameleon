# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixed startup handoff from the reviewed simulator guest init."""

from __future__ import annotations

import os
import signal
import stat
import sys
from contextlib import ExitStack
from threading import Event
from time import monotonic
from uuid import uuid4

from .boot_artifacts import _check_chain, _directory_chain, _entry_stat, _linux_flags, _state
from .controller import Budget, RunCancelled
from .host_link_identity import pin_network_namespace
from .simulator_boot import MAX_SIMULATOR_BOOT_BYTES, decode_simulator_boot
from .simulator_guest import (
    SIMULATOR_GID, SIMULATOR_UID, SimulatorGuestError, _STARTUP_ALLOWANCE_SECONDS, run_simulator_guest,
)
from .simulator_supervisor import _require_service_credentials


_ENROLLMENT_DIRECTORY = "/etc/chameleon"
_ENROLLMENT_NAME = "simulator-boot.v1.json"
_NAMESPACE_FD = 3
_CONSOLE_FD = 4


def _read_enrollment() -> bytes:
    return _read_boot_record(_ENROLLMENT_NAME, MAX_SIMULATOR_BOOT_BYTES)


def _read_boot_record(name: str, max_bytes: int) -> bytes:
    with ExitStack() as owners:
        directory_flags, file_flags = _linux_flags()
        chain = _directory_chain(_ENROLLMENT_DIRECTORY, 0, directory_flags, owners)
        if any(directory.initial.st_mode & 0o022 for directory in chain):
            raise SimulatorGuestError("Simulator boot enrollment has a writable ancestor")
        directory = chain[-1]
        initial = _entry_stat(name, directory.fd)
        if (
            not stat.S_ISREG(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o444
            or initial.st_uid != 0 or initial.st_nlink != 1 or initial.st_dev != directory.initial.st_dev
            or not 0 < initial.st_size <= max_bytes
        ):
            raise SimulatorGuestError("Simulator boot enrollment does not match the immutable file profile")
        fd = os.open(name, file_flags, dir_fd=directory.fd)
        owners.callback(os.close, fd)
        stream = owners.enter_context(os.fdopen(fd, "rb", closefd=False))
        expected = _state(initial, exact=True)
        if _state(os.fstat(fd), exact=True) != expected:
            raise SimulatorGuestError("Simulator boot enrollment changed while opening")
        raw = stream.read(max_bytes + 1)
        if (
            len(raw) != initial.st_size or _state(os.fstat(fd), exact=True) != expected
            or _state(_entry_stat(name, directory.fd), exact=True) != expected
        ):
            raise SimulatorGuestError("Simulator boot enrollment changed during the read")
        _check_chain(chain)
        return raw


def main() -> int:
    """Start only as the fixed unprivileged child of the reviewed guest init."""
    if sys.platform != "linux" or len(sys.argv) != 1 or os.getppid() != 1 or os.uname().machine != "x86_64":
        return 2

    cancellation = Event()
    requested = False

    def request_stop(*_: object) -> None:
        nonlocal requested
        if not requested:
            requested = True
            cancellation.set()

    try:
        _require_service_credentials(SIMULATOR_UID, SIMULATOR_GID)
        os.set_inheritable(_NAMESPACE_FD, False)
        os.set_inheritable(_CONSOLE_FD, False)
        inherited_namespace = os.fstat(_NAMESPACE_FD)
        with ExitStack() as handlers, pin_network_namespace() as pinned:
            if (inherited_namespace.st_dev, inherited_namespace.st_ino) != (pinned.identity.device, pinned.identity.inode):
                raise SimulatorGuestError("The current guest network namespace differs from the init handoff")
            for signum in (signal.SIGINT, signal.SIGTERM):
                previous = signal.getsignal(signum)
                if previous is None:
                    raise SimulatorGuestError("Could not preserve the simulator shutdown signal handler")
                signal.signal(signum, request_stop)
                handlers.callback(signal.signal, signum, previous)
            raw = _read_enrollment()
            enrollment = decode_simulator_boot(raw)
            budget = Budget(
                uuid4().hex, monotonic() + enrollment.world.timeout_seconds + _STARTUP_ALLOWANCE_SECONDS, cancellation,
            )
            run_simulator_guest(
                raw, console_fd=_CONSOLE_FD, namespace=pinned.identity, budget=budget, operator_authorized=True,
            )
    except RunCancelled:
        return 0
    except (OSError, ValueError, RuntimeError):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
