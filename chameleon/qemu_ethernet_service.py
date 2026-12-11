# SPDX-License-Identifier: GPL-3.0-or-later
"""Serve jointly admitted native QEMU Ethernet environments."""

from collections.abc import Callable

from .controller import Budget
from .ethernet_broker_service import (
    EthernetPortCapture, EthernetServiceResult, _serve_ethernet_batch, require_ethernet_service_budget,
)
from .qemu_ethernet_environment import _QemuEthernetEnvironment


__all__ = [
    "EthernetPortCapture", "EthernetServiceResult", "require_ethernet_service_budget", "serve_qemu_ethernet_environments",
]


def serve_qemu_ethernet_environments(
    runtimes: tuple[_QemuEthernetEnvironment, ...], *, budget: Budget, max_ports: int, max_frames_per_port: int,
    before_traffic: Callable[[], None] | None = None,
) -> tuple[EthernetServiceResult, ...]:
    """Serve a jointly admitted set until the stage ends or each environment retires.

    Each port has one bounded worker and a separate capture limit. This owns
    frame I/O and retires the streams before returning. Completion times share
    one host monotonic clock and an inclusive start, exclusive end window.
    The optional hook runs on the supervisor thread after worker submission and
    before opening the start gate. Its caller is responsible for bounded work.
    The caller holds the admission contexts and verifies VM shutdown separately.
    """
    return _serve_ethernet_batch(
        runtimes, runtime_type=_QemuEthernetEnvironment, budget=budget, max_ports=max_ports,
        max_frames_per_port=max_frames_per_port, before_traffic=before_traffic,
    )
