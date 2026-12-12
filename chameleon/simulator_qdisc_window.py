# SPDX-License-Identifier: GPL-3.0-or-later
"""Collect simulator queue samples around the reviewed paired DNS fixture."""

from collections.abc import Callable
from subprocess import Popen, TimeoutExpired
from threading import Event
from time import monotonic, sleep

from .controller import Budget
from .host_link_identity import pin_network_namespace
from .network_smoke_enrollment import AnalysisPeerEnrollment, decode_analysis_peer
from .paired_qdisc_console import encode_paired_qdisc_sample
from .simulator_boot import SimulatorBootEnrollment
from .simulator_dns_terminal import open_simulator_dns_terminal
from .simulator_guest import _STARTUP_ALLOWANCE_SECONDS
from .simulator_listeners import require_clean_simulator_listeners
from .simulator_netem import SimulatorNetemObservation
from .simulator_peer import SimulatorPeerNeighborObservation, require_simulator_peer_neighbor
from .simulator_peer_enrollment import SimulatorPeerEnrollment
from .simulator_qdisc_sample import open_simulator_qdisc_sampler


_POLL_SECONDS = 0.05
_TEARDOWN_SECONDS = 5.0
_FINAL_OUTPUT_SECONDS = 5.0
_MIN_HOST_RETIREMENT_SECONDS = 15.0


class SimulatorQdiscWindowError(RuntimeError):
    """The simulator could not complete the bounded DNS queue observation."""


def decode_qdisc_analysis_peer(
    raw: bytes, *, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment,
) -> AnalysisPeerEnrollment:
    """Validate the immutable analysis sidecar before paired network setup."""
    analysis = decode_analysis_peer(raw)
    if (
        boot.pins.dns_sha256 is None or peer.boot_enrollment_sha256 != boot.sha256
        or analysis.link_policy_sha256 != peer.link_policy_sha256 or analysis.analysis_mac == peer.simulator_mac
    ):
        raise SimulatorQdiscWindowError("The simulator DNS queue profile requires the exact distinct analysis peer")
    return analysis


def _wait(seconds: float, cancellation: Event) -> None:
    deadline = monotonic() + seconds
    # PID 1 can receive its stop signal while sleeping. Keep the Event lock out of that wait.
    while not cancellation.is_set() and (remaining := deadline - monotonic()) > 0:
        sleep(min(_POLL_SECONDS, remaining))


def _stop_worker(worker: Popen, *, require_clean_exit: bool) -> None:
    if worker.poll() is not None:
        if require_clean_exit:
            raise SimulatorQdiscWindowError("The simulator worker exited before its terminal shutdown")
        return
    worker.terminate()
    try:
        status = worker.wait(timeout=_TEARDOWN_SECONDS)
    except TimeoutExpired as exc:
        worker.kill()
        worker.wait(timeout=1.0)
        if require_clean_exit:
            raise SimulatorQdiscWindowError("The simulator worker did not complete its terminal shutdown") from exc
        return
    if require_clean_exit and status != 0:
        raise SimulatorQdiscWindowError("The simulator worker did not verify terminal service cleanup")


def run_simulator_qdisc_window(
    *, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment, analysis_enrollment: bytes,
    netem: SimulatorNetemObservation, link_frame: bytes, setup_deadline: float, cancellation: Event,
    start_worker: Callable[[], Popen], emit: Callable[[bytes, Budget], None],
    neighbors: SimulatorPeerNeighborObservation | None = None,
) -> None:
    """Observe terminal ingress, retire service writers, and emit original counters."""
    analysis = decode_qdisc_analysis_peer(analysis_enrollment, boot=boot, peer=peer)
    run_id = peer.sha256[:32]
    setup = Budget(run_id, setup_deadline, cancellation)
    collect_attempts = neighbors is not None
    with (
        pin_network_namespace() as namespace,
        open_simulator_qdisc_sampler(netem, deadline=setup.deadline) as sampler,
        open_simulator_dns_terminal(
            peer, analysis=analysis, namespace=namespace.identity, ifindex=netem.ifindex, budget=setup,
            collect_attempts=collect_attempts,
        ) as receiver,
    ):
        if neighbors is not None:
            if (
                type(neighbors) is not SimulatorPeerNeighborObservation or neighbors.namespace != namespace.identity
                or neighbors.ifindex != netem.ifindex or neighbors.local_mac != peer.simulator_mac
                or neighbors.peer_mac != analysis.analysis_mac
            ):
                raise SimulatorQdiscWindowError("The permanent neighbor does not match the admitted DNS queue link")
            require_simulator_peer_neighbor(neighbors, deadline=setup.deadline)
        emit(link_frame, setup)
        first = sampler.sample(deadline=setup.deadline)
        emit(encode_paired_qdisc_sample(
            "before", boot=boot, peer=peer, observation=netem, sample=first, analysis=analysis,
            ingress=() if collect_attempts else None,
        ), setup)
        work = Budget(run_id, monotonic() + boot.world.timeout_seconds + _STARTUP_ALLOWANCE_SECONDS, cancellation)
        worker = start_worker()
        try:
            while True:
                work.check()
                if worker.poll() is not None:
                    raise SimulatorQdiscWindowError("Simulator services exited before terminal DNS ingress")
                terminal = receiver.poll(budget=work)
                if terminal is not None:
                    break
                sleep(min(_POLL_SECONDS, max(0.0, work.deadline - monotonic())))
            _stop_worker(worker, require_clean_exit=True)
        finally:
            _stop_worker(worker, require_clean_exit=False)

        work.check()
        require_clean_simulator_listeners(namespace)
        # Give packets already queued by the retired services their configured delay.
        if netem.plan is not None and netem.plan.delay_ms:
            _wait(netem.plan.delay_ms / 1000, cancellation)
        work.check()
        final = Budget(run_id, min(work.deadline, monotonic() + _FINAL_OUTPUT_SECONDS), cancellation)
        if neighbors is not None:
            require_simulator_peer_neighbor(neighbors, deadline=final.deadline, after_services=True)
        last = sampler.sample(deadline=final.deadline)
        emit(encode_paired_qdisc_sample(
            "after", boot=boot, peer=peer, observation=netem, sample=last, analysis=analysis, terminal=terminal,
            ingress=receiver.attempts if collect_attempts else None,
        ), final)
    # Keep the generation observable while the controller finishes its handoff.
    _wait(max(_MIN_HOST_RETIREMENT_SECONDS, work.deadline - monotonic()), cancellation)
