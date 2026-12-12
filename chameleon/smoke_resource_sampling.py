# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded host QEMU sampling for single-guest smoke deployments."""

from collections.abc import Callable
from time import monotonic_ns

from .controller import Budget, ContainmentRejected
from .qemu_resource_capture import (
    MAX_QEMU_RESOURCE_SAMPLES, QemuResourceCaptureError, encode_qemu_resource_capture,
)
from .qemu_resources import QemuResourceError, QemuResourceObservation, inspect_qemu_resources
from .smoke_evidence import SmokeResourceWriteError
from .smoke_journal import ProcessGeneration


_RESOURCE_SAMPLE_INTERVAL_NS = 1_000_000_000


def resource_sampler(
    budget: Budget, stage: Callable[[str, bytes], None], *, expected: ProcessGeneration | None = None,
) -> Callable[[ProcessGeneration], None]:
    """Stage growing capture prefixes from confirmed running polls of one admitted guest."""
    if expected is not None and type(expected) is not ProcessGeneration:
        raise ContainmentRejected("QEMU resource sampling requires the admitted process generation")
    samples: list[tuple[int, QemuResourceObservation]] = []
    next_sample_ns: int | None = 0

    def sample(process: ProcessGeneration) -> None:
        nonlocal next_sample_ns
        if expected is not None and (type(process) is not ProcessGeneration or process != expected):
            raise ContainmentRejected("The running QEMU generation differs from paused admission")
        if next_sample_ns is None or len(samples) >= MAX_QEMU_RESOURCE_SAMPLES:
            return
        now = monotonic_ns()
        if now < next_sample_ns:
            return
        next_sample_ns = now + _RESOURCE_SAMPLE_INTERVAL_NS
        try:
            observation = inspect_qemu_resources(pid=process.pid, start_ticks=process.start_ticks)
            entry = (monotonic_ns(), observation)
            if (observation.pid, observation.start_ticks) != (process.pid, process.start_ticks):
                raise QemuResourceError("Resource observation differs from the admitted process generation")
            capture = encode_qemu_resource_capture((*samples, entry), experiment_id=budget.run_id)
        except (QemuResourceError, QemuResourceCaptureError):
            # Optional resource coverage describes only successfully retained samples.
            return
        budget.check()
        try:
            stage(budget.run_id, capture)
        except SmokeResourceWriteError:
            # A replace may have committed despite losing its acknowledgement.
            next_sample_ns = None
            return
        samples.append(entry)

    return sample
