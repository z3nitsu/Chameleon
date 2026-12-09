# SPDX-License-Identifier: GPL-3.0-or-later
"""Coordinate the paused launch barrier for a jointly admitted Ethernet batch."""

from typing import Protocol

from .controller import Budget, ContainmentRejected, RecoveryRequired
from .network_ethernet import EthernetPort
from .qemu_ethernet_environment import _QemuEthernetEnvironment
from .qemu_ethernet_service import EthernetServiceResult, serve_qemu_ethernet_environments
from .qemu_stream_attachment import QemuStreamAttachment


class PausedQemuBatchControl(Protocol):
    """Trusted provider operations under the caller's exclusive deployment lease."""

    def verify_paused(self, port: EthernetPort, attachment: QemuStreamAttachment, budget: Budget) -> bool:
        """Verify containment and the exact paused provider generation for this admitted stream."""
        ...

    def resume_journaled(self, port: EthernetPort, attachment: QemuStreamAttachment, budget: Budget) -> bool:
        """Resume only that generation with durable intent and return True after durable acknowledgement."""
        ...


def serve_paused_qemu_ethernet_batch(
    runtimes: tuple[_QemuEthernetEnvironment, ...], *, control: PausedQemuBatchControl, budget: Budget,
    max_ports: int, max_frames_per_port: int,
) -> tuple[EthernetServiceResult, ...]:
    """Arm the broker and verify the whole batch before the first guest resume.

    The provider holds the admission contexts and deployment lease. It owns
    stop, reset and recovery for all started guests, including an ambiguous
    resume. Each resume operation enforces the supplied process generation at
    the provider. Broker workers begin frame I/O only after all resumes have
    been acknowledged. An incomplete launch retires the admitted channels.
    """
    def require_paused(port: EthernetPort, attachment: QemuStreamAttachment) -> None:
        budget.check()
        if control.verify_paused(port, attachment, budget) is not True:
            raise ContainmentRejected("An enrolled Ethernet participant failed its paused generation or containment check")
        budget.check()

    def resume_batch() -> None:
        participants = tuple(
            (port, attachment)
            for runtime in runtimes
            for port, attachment in zip(runtime.ports, runtime.attachments, strict=True)
        )
        for port, attachment in participants:
            require_paused(port, attachment)
        for port, attachment in participants:
            require_paused(port, attachment)
            try:
                acknowledged = control.resume_journaled(port, attachment, budget)
            except RecoveryRequired:
                raise
            except Exception as exc:
                raise RecoveryRequired("An enrolled Ethernet participant has an unacknowledged resume") from exc
            if acknowledged is not True:
                raise RecoveryRequired("An enrolled Ethernet participant has an unacknowledged resume")

    return serve_qemu_ethernet_environments(
        runtimes, budget=budget, max_ports=max_ports, max_frames_per_port=max_frames_per_port,
        before_traffic=resume_batch,
    )
