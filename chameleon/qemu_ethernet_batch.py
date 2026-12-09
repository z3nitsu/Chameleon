# SPDX-License-Identifier: GPL-3.0-or-later
"""Coordinate the paused launch barrier for a jointly admitted Ethernet batch."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from .controller import Budget, ContainmentRejected, RecoveryRequired
from .network_environment import MAX_MACHINES
from .network_ethernet import EthernetPort
from .qemu_ethernet_environment import _QemuEthernetEnvironment
from .qemu_ethernet_service import EthernetServiceResult, serve_qemu_ethernet_environments
from .qemu_stream_attachment import QemuStreamAttachment


@dataclass(frozen=True, slots=True)
class QemuBatchStartup:
    """Order exact enrolled ports and observe each durable resume before proceeding."""

    order: tuple[EthernetPort, ...]
    after_resume: Callable[[EthernetPort, Budget], None]

    def __post_init__(self) -> None:
        if (
            type(self.order) is not tuple or not 1 <= len(self.order) <= MAX_MACHINES
            or any(type(port) is not EthernetPort for port in self.order)
            or len(set(self.order)) != len(self.order) or not callable(self.after_resume)
        ):
            raise ContainmentRejected("Ethernet startup requires distinct enrolled ports and a readiness callback")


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
    max_ports: int, max_frames_per_port: int, startup: QemuBatchStartup | None = None,
) -> tuple[EthernetServiceResult, ...]:
    """Arm the broker and verify the whole batch before the first guest resume.

    The provider holds the admission contexts and deployment lease. It owns
    stop, reset and recovery for all started guests, including an ambiguous
    resume. Each resume operation enforces the supplied process generation at
    the provider. Broker workers begin frame I/O only after all resumes have
    been acknowledged and any startup callbacks have completed. The optional
    callback runs on the supervisor thread with the same stage budget and
    must raise if its observation fails. An incomplete launch retires the
    admitted channels.
    """
    if startup is not None and type(startup) is not QemuBatchStartup:
        raise ContainmentRejected("Ethernet startup requires a typed startup plan")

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
        ordered = participants
        if startup is not None:
            attachments = dict(participants)
            if len(startup.order) != len(participants) or set(startup.order) != attachments.keys():
                raise ContainmentRejected("Ethernet startup order differs from the complete admitted ports")
            ordered = tuple((port, attachments[port]) for port in startup.order)
        for port, attachment in participants:
            require_paused(port, attachment)
        for port, attachment in ordered:
            require_paused(port, attachment)
            try:
                acknowledged = control.resume_journaled(port, attachment, budget)
            except RecoveryRequired:
                raise
            except Exception as exc:
                raise RecoveryRequired("An enrolled Ethernet participant has an unacknowledged resume") from exc
            if acknowledged is not True:
                raise RecoveryRequired("An enrolled Ethernet participant has an unacknowledged resume")
            if startup is not None:
                budget.check()
                if startup.after_resume(port, budget) is not None:
                    raise ContainmentRejected("Ethernet startup callback must complete or raise")
                budget.check()

    return serve_qemu_ethernet_environments(
        runtimes, budget=budget, max_ports=max_ports, max_frames_per_port=max_frames_per_port,
        before_traffic=resume_batch,
    )
