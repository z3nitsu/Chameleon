# SPDX-License-Identifier: GPL-3.0-or-later
"""Serve concurrently admitted private Ethernet ports with bounded retention."""

from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack
from dataclasses import dataclass
from math import inf
from threading import Event, Lock
from time import monotonic, monotonic_ns
from typing import Literal

from .controller import Budget
from .network_environment import MAX_MACHINES
from .network_ethernet import MAX_FRAMES_PER_PORT, EthernetPort
from .qemu_ethernet_environment import EthernetExchange, _EthernetEnvironment, _QemuEthernetEnvironment
from .qemu_stream_network import QemuFrameStreamError
from .worlds import MAX_TIMEOUT_SECONDS


_CHECK_INTERVAL_SECONDS = 0.05
_StageStop = Literal["deadline", "cancelled"]
_StopReason = Literal["ports-closed", "deadline", "cancelled", "capture-limit", "io-failure"]


@dataclass(frozen=True, slots=True)
class EthernetPortCapture:
    """Broker exchanges in ingress order and their host completion times."""

    port: EthernetPort
    exchanges: tuple[EthernetExchange, ...]
    eof: bool
    completed_ns: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class EthernetServiceResult:
    """Broker results within the shared host-monotonic service window."""

    instance_id: str
    reason: _StopReason
    trigger_port: EthernetPort | None
    captures: tuple[EthernetPortCapture, ...]
    cleanup_failed: bool
    window_start_ns: int
    window_end_ns: int
    environment_sha256: str


class _ServiceEnvironment:
    def __init__(self, runtime: _EthernetEnvironment) -> None:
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

    def result(
        self, captures: tuple[EthernetPortCapture, ...], *, window_start_ns: int, window_end_ns: int,
    ) -> EthernetServiceResult:
        assert self.reason is not None
        return EthernetServiceResult(
            instance_id=self.runtime.instance_id, reason=self.reason, trigger_port=self.trigger_port, captures=captures,
            cleanup_failed=self.cleanup_failed, window_start_ns=window_start_ns, window_end_ns=window_end_ns,
            environment_sha256=self.runtime.environment_sha256,
        )


def _stage_stop(budget: Budget) -> _StageStop | None:
    if budget.cancellation is not None and budget.cancellation.is_set():
        return "cancelled"
    if monotonic() >= budget.deadline:
        return "deadline"
    return None


def require_ethernet_service_budget(budget: Budget, *, port_count: int, max_ports: int, max_frames_per_port: int) -> None:
    """Check limits shared by the managed launch and service stages."""
    if (
        type(max_ports) is not int or not 1 <= port_count <= max_ports <= MAX_MACHINES
        or type(max_frames_per_port) is not int or not 1 <= max_frames_per_port <= MAX_FRAMES_PER_PORT
        or type(budget) is not Budget or type(budget.deadline) not in (int, float)
        or not -inf < budget.deadline <= monotonic() + MAX_TIMEOUT_SECONDS
        or (budget.cancellation is not None and type(budget.cancellation) is not Event)
    ):
        raise QemuFrameStreamError("Ethernet service requires bounded worker, capture and stage budgets")


def _serve_port(
    environment: _ServiceEnvironment, port: EthernetPort, start: Event, budget: Budget, limit: int,
) -> EthernetPortCapture:
    start.wait()
    exchanges: list[EthernetExchange] = []
    completed_ns: list[int] = []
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
        completed_ns.append(monotonic_ns())
        exchanges.append(exchange)
    else:
        stop = _stage_stop(budget)
        environment.retire(stop or "capture-limit", None if stop is not None else port)
    return EthernetPortCapture(port, tuple(exchanges), eof, tuple(completed_ns))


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


def _serve_ethernet_batch(
    runtimes: tuple[_EthernetEnvironment, ...], *, runtime_type: type[_EthernetEnvironment], budget: Budget,
    max_ports: int, max_frames_per_port: int, before_traffic: Callable[[], None] | None = None,
    require_complete: bool = False,
) -> tuple[EthernetServiceResult, ...]:
    if before_traffic is not None and not callable(before_traffic):
        raise QemuFrameStreamError("Ethernet service requires a callable before-traffic hook")
    if (
        type(runtimes) is not tuple or not 1 <= len(runtimes) <= MAX_MACHINES
        or any(type(runtime) is not runtime_type for runtime in runtimes)
        or len({runtime.instance_id for runtime in runtimes}) != len(runtimes)
        or any(runtime._service_batch is not runtimes[0]._service_batch for runtime in runtimes)
    ):
        raise QemuFrameStreamError("Ethernet service requires distinct environments from one admission batch")
    if (require_complete or before_traffic is not None) and any(runtime._service_batch_size != len(runtimes) for runtime in runtimes):
        raise QemuFrameStreamError("Ethernet launch requires the complete admitted batch")
    port_count = sum(len(runtime.ports) for runtime in runtimes)
    require_ethernet_service_budget(
        budget, port_count=port_count, max_ports=max_ports, max_frames_per_port=max_frames_per_port,
    )

    window_start_ns = monotonic_ns()
    environments = tuple(_ServiceEnvironment(runtime) for runtime in runtimes)
    with ExitStack() as claims:
        for runtime in runtimes:
            runtime._claim_service()
            claims.callback(runtime._release_service)
        stop = _stage_stop(budget)
        if stop is not None:
            for environment in environments:
                environment.retire(stop)
            captures = tuple(
                tuple(EthernetPortCapture(port, (), False) for port in environment.runtime.ports)
                for environment in environments
            )
        else:
            captures = _serve_environments(environments, budget, port_count, max_frames_per_port, before_traffic)
    last_completion_ns = max(
        (capture.completed_ns[-1] for group in captures for capture in group if capture.completed_ns),
        default=window_start_ns,
    )
    # A coarse clock can return the final completion value again at stage end.
    window_end_ns = max(monotonic_ns(), last_completion_ns + 1)
    return tuple(
        environment.result(group, window_start_ns=window_start_ns, window_end_ns=window_end_ns)
        for environment, group in zip(environments, captures, strict=True)
    )


def _serve_environments(
    environments: tuple[_ServiceEnvironment, ...], budget: Budget, port_count: int, frame_limit: int,
    before_traffic: Callable[[], None] | None,
) -> tuple[tuple[EthernetPortCapture, ...], ...]:
    start = Event()
    with ThreadPoolExecutor(max_workers=port_count, thread_name_prefix="chameleon-ethernet") as workers:
        try:
            tasks = tuple(
                tuple(workers.submit(_serve_port, environment, port, start, budget, frame_limit)
                      for port in environment.runtime.ports)
                for environment in environments
            )
            if before_traffic is not None:
                budget.check()
                before_traffic()
                budget.check()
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
    return tuple(tuple(task.result() for task in group) for group in tasks)
