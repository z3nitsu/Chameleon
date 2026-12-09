# SPDX-License-Identifier: GPL-3.0-or-later
"""Serve concurrently admitted private Ethernet ports with bounded retention."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack
from dataclasses import dataclass
from math import inf
from threading import Event, Lock
from time import monotonic
from typing import Literal

from .controller import Budget
from .network_environment import MAX_MACHINES
from .network_ethernet import EthernetPort
from .qemu_ethernet_environment import EthernetExchange, _QemuEthernetEnvironment
from .qemu_stream_network import QemuFrameStreamError
from .worlds import MAX_TIMEOUT_SECONDS


MAX_FRAMES_PER_PORT = 256
_CHECK_INTERVAL_SECONDS = 0.05
_StageStop = Literal["deadline", "cancelled"]
_StopReason = Literal["ports-closed", "deadline", "cancelled", "capture-limit", "io-failure"]


@dataclass(frozen=True, slots=True)
class EthernetPortCapture:
    """Completed broker exchanges in this ingress port's observation order."""

    port: EthernetPort
    exchanges: tuple[EthernetExchange, ...]
    eof: bool


@dataclass(frozen=True, slots=True)
class EthernetServiceResult:
    """Broker results and the reason this environment's channels retired."""

    instance_id: str
    reason: _StopReason
    trigger_port: EthernetPort | None
    captures: tuple[EthernetPortCapture, ...]
    cleanup_failed: bool


class _ServiceEnvironment:
    def __init__(self, runtime: _QemuEthernetEnvironment) -> None:
        self.runtime = runtime
        self.retired = Event()
        self.reason: _StopReason | None = None
        self.trigger_port: EthernetPort | None = None
        self.cleanup_failed = False
        self._lock = Lock()
        self._open_ports = len(runtime.ports)

    def retire(self, reason: _StopReason, port: EthernetPort | None = None) -> None:
        with self._lock:
            if self.retired.is_set():
                return
            self.reason = reason
            self.trigger_port = port
            self.retired.set()
        try:
            self.runtime.close()
        except OSError:
            self.cleanup_failed = True

    def saw_eof(self) -> None:
        with self._lock:
            self._open_ports -= 1
            all_closed = self._open_ports == 0
        if all_closed:
            self.retire("ports-closed")

    def result(self, captures: tuple[EthernetPortCapture, ...]) -> EthernetServiceResult:
        assert self.reason is not None
        return EthernetServiceResult(self.runtime.instance_id, self.reason, self.trigger_port, captures, self.cleanup_failed)


def _stage_stop(budget: Budget) -> _StageStop | None:
    if budget.cancellation is not None and budget.cancellation.is_set():
        return "cancelled"
    if monotonic() >= budget.deadline:
        return "deadline"
    return None


def _serve_port(
    environment: _ServiceEnvironment, port: EthernetPort, start: Event, budget: Budget, limit: int,
) -> EthernetPortCapture:
    start.wait()
    exchanges: list[EthernetExchange] = []
    eof = False
    for _ in range(limit):
        if environment.retired.is_set():
            break
        stop = _stage_stop(budget)
        if stop is not None:
            environment.retire(stop)
            break
        try:
            exchange = environment.runtime._observe_service_frame(port, deadline=budget.deadline)
        except OSError:
            stop = _stage_stop(budget)
            environment.retire(stop or "io-failure", None if stop is not None else port)
            break
        if exchange is None:
            eof = True
            stop = _stage_stop(budget)
            if stop is None:
                environment.saw_eof()
            else:
                environment.retire(stop)
            break
        exchanges.append(exchange)
    else:
        stop = _stage_stop(budget)
        environment.retire(stop or "capture-limit", None if stop is not None else port)
    return EthernetPortCapture(port, tuple(exchanges), eof)


def serve_qemu_ethernet_environments(
    runtimes: tuple[_QemuEthernetEnvironment, ...], *, budget: Budget, max_ports: int, max_frames_per_port: int,
) -> tuple[EthernetServiceResult, ...]:
    """Serve a jointly admitted set until the stage ends or each environment retires.

    Each port has one bounded worker and a separate capture limit. This owns
    frame I/O and retires the streams before returning. The caller holds the
    admission contexts and verifies VM shutdown separately.
    """
    if (
        type(runtimes) is not tuple or not 1 <= len(runtimes) <= MAX_MACHINES
        or any(type(runtime) is not _QemuEthernetEnvironment for runtime in runtimes)
        or len({runtime.instance_id for runtime in runtimes}) != len(runtimes)
        or any(runtime._service_batch is not runtimes[0]._service_batch for runtime in runtimes)
    ):
        raise QemuFrameStreamError("Ethernet service requires distinct environments from one admission batch")
    port_count = sum(len(runtime.ports) for runtime in runtimes)
    if (
        type(max_ports) is not int or not 1 <= port_count <= max_ports <= MAX_MACHINES
        or type(max_frames_per_port) is not int or not 1 <= max_frames_per_port <= MAX_FRAMES_PER_PORT
        or type(budget) is not Budget or type(budget.deadline) not in (int, float)
        or not -inf < budget.deadline <= monotonic() + MAX_TIMEOUT_SECONDS
        or (budget.cancellation is not None and type(budget.cancellation) is not Event)
    ):
        raise QemuFrameStreamError("Ethernet service requires bounded worker, capture and stage budgets")

    environments = tuple(_ServiceEnvironment(runtime) for runtime in runtimes)
    with ExitStack() as claims:
        for runtime in runtimes:
            runtime._claim_service()
            claims.callback(runtime._release_service)
        stop = _stage_stop(budget)
        if stop is not None:
            for environment in environments:
                environment.retire(stop)
            return tuple(
                environment.result(tuple(EthernetPortCapture(port, (), False) for port in environment.runtime.ports))
                for environment in environments
            )
        return _serve_environments(environments, budget, port_count, max_frames_per_port)


def _serve_environments(
    environments: tuple[_ServiceEnvironment, ...], budget: Budget, port_count: int, frame_limit: int,
) -> tuple[EthernetServiceResult, ...]:
    start = Event()
    with ThreadPoolExecutor(max_workers=port_count, thread_name_prefix="chameleon-ethernet") as workers:
        try:
            tasks = tuple(
                tuple(workers.submit(_serve_port, environment, port, start, budget, frame_limit)
                      for port in environment.runtime.ports)
                for environment in environments
            )
            start.set()
            pending = {task for group in tasks for task in group}
            while pending:
                stop = _stage_stop(budget)
                if stop is not None:
                    for environment in environments:
                        environment.retire(stop)
                    break
                delay = max(0.0, min(_CHECK_INTERVAL_SECONDS, budget.deadline - monotonic()))
                done, pending = wait(pending, timeout=delay, return_when=FIRST_COMPLETED)
                for task in done:
                    task.result()
        finally:
            # Revoke the channels before releasing a partial set of workers
            # from the start gate and joining them.
            with ExitStack() as retirement:
                retirement.callback(start.set)
                for environment in environments:
                    retirement.callback(environment.retire, "io-failure")
    return tuple(
        environment.result(tuple(task.result() for task in group))
        for environment, group in zip(environments, tasks, strict=True)
    )
