# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify simulator readiness while the paired analysis domain stays paused."""

from dataclasses import dataclass, replace
from math import isfinite
from time import monotonic, sleep

from .connected_link_observation import (
    ConnectedLinkDuringCaptureFacts, ConnectedLinkPreCaptureFacts,
    inspect_connected_link_before_capture, inspect_connected_link_during_capture,
)
from .connected_qemu_runtime import ConnectedQemuRuntimeFacts
from .controller import Budget
from .host_link_identity import pin_network_namespace
from .libvirt_control import CommandRunner, _run_virsh
from .link_upper_state import SysfsNetworkView
from .network_smoke_direct_logs import NetworkSmokeDirectProvider
from .network_smoke_paired_observation import PairedNetworkSmokeObserver, PausedPairedNetworkSmokeFacts
from .packet_socket_observation import PacketSocketIdentity
from .paired_admission import (
    PairedAdmissionError, PairedPausedObservation, _read_only_provider, _require_host_continuity, _require_host_scope,
    _require_visible_pair,
)
from .paired_direct_logs import PairedDirectLogPolicy, inspect_paired_direct_provider
from .qemu_console_attachment import DirectConsoleAttachment, inspect_paired_direct_console
from .qemu_diagnostic_log import QemuDiagnosticLog, inspect_qemu_diagnostic_log
from .simulator_paired_observation import PairedSimulatorObserver, PairedSimulatorStartupPoll


class PausedAnalysisChanged(PairedAdmissionError):
    """The analysis role differs from its original paused observation."""


class PausedAnalysisThreadsChanged(PausedAnalysisChanged):
    """Only the paused analysis QEMU thread observations differ."""


class SimulatorWriterChanged(PairedAdmissionError):
    """The running simulator no longer has its admitted console or diagnostics writer."""


class SimulatorReadinessChanged(PairedAdmissionError):
    """A previously accepted readiness record changed or disappeared."""


class PairedProviderChanged(PairedAdmissionError):
    """The provider differs from the one admitted before simulator resume."""


def _require_paused_analysis(
    original: PausedPairedNetworkSmokeFacts, current: PausedPairedNetworkSmokeFacts, *, ready: bool,
) -> None:
    if current == original:
        return
    # The lifecycle journal stores the exception class only. Classify thread
    # changes separately without recording process details or accepting drift.
    when = "after simulator readiness" if ready else "during simulator startup"
    if type(current) is PausedPairedNetworkSmokeFacts and current.qemu.threads != original.qemu.threads:
        runtime = replace(current.qemu, threads=original.qemu.threads)
        if replace(current, attachment=replace(current.attachment, runtime=runtime)) == original:
            raise PausedAnalysisThreadsChanged(f"The paused analysis thread observations changed {when}")
    raise PausedAnalysisChanged(f"The analysis domain changed {when}")


@dataclass(frozen=True, slots=True)
class PairedStartupObservation:
    """A simulator startup prefix and fresh observations of the paused partner."""

    paused: PairedPausedObservation
    simulator: PairedSimulatorStartupPoll
    serial: DirectConsoleAttachment
    diagnostics: QemuDiagnosticLog[ConnectedQemuRuntimeFacts]
    link: ConnectedLinkPreCaptureFacts | ConnectedLinkDuringCaptureFacts


def _stable_runtime(runtime: ConnectedQemuRuntimeFacts) -> tuple[object, ...]:
    # Worker membership can change after resume. Each observation still checks
    # all sampled workers and binds their leader to the original generation.
    return runtime.domain_name, runtime.pid, runtime.start_ticks, runtime.leader_uid, runtime.leader_apparmor_label, runtime.link


def _same_ready_records(previous: PairedSimulatorStartupPoll, current: PairedSimulatorStartupPoll) -> bool:
    first, last = previous.ready, current.ready
    return first is not None and last is not None and current.prefix.data.startswith(previous.prefix.data) and (
        first.link, first.service.readiness, first.service.offset, first.service.length,
    ) == (last.link, last.service.readiness, last.service.offset, last.service.length)


def _observe_startup(
    policy: PairedDirectLogPolicy, paused: PairedPausedObservation, view: SysfsNetworkView, budget: Budget,
    *, runner: CommandRunner, previous: PairedSimulatorStartupPoll | None, socket_identity: PacketSocketIdentity | None,
) -> PairedSimulatorStartupPoll | PairedStartupObservation:
    a, s = paused.analysis.enrollment, paused.simulator.enrollment
    topology, provider = a.topology, paused.logs.provider
    if (
        paused.run_id != budget.run_id or a.run_id != budget.run_id or s.run_id != budget.run_id
        or a.log_policy != policy or s.log_policy != policy or a.log != provider or s.log != provider or s.topology != topology
    ):
        raise PairedAdmissionError("Simulator startup requires the same run, provider and paused domain pair")
    _require_host_scope(paused.paused_link, topology, view, budget)

    def observe_provider(current_budget: Budget) -> NetworkSmokeDirectProvider:
        observed = inspect_paired_direct_provider(
            policy, a.boot_policy, s.boot_policy, current_budget,
            expected_network_namespace=topology.namespace, operator_authorized=True,
        )
        if observed != provider or observed.endpoint.uri != policy.provider.uri:
            raise PairedProviderChanged("The paired provider changed after simulator resume")
        return observed

    read = _read_only_provider(provider.endpoint.uri, runner)
    with pin_network_namespace(expected=topology.namespace) as pinned:
        observe_provider(budget)
        _require_visible_pair(read, topology, budget)
        analysis = PairedNetworkSmokeObserver(read, pinned=pinned, inspect_log=observe_provider, operator_authorized=True)
        simulator = PairedSimulatorObserver(read, pinned=pinned, inspect_log=observe_provider, operator_authorized=True)
        _require_paused_analysis(paused.analysis, analysis.check_paused(a, budget), ready=False)
        poll = simulator.poll_startup(s, paused.simulator, budget, previous=previous)
        if poll.ready is None:
            _require_paused_analysis(paused.analysis, analysis.check_paused(a, budget), ready=False)
            return poll

        serial = inspect_paired_direct_console(
            paused.simulator.active, s.binding, domain_name=paused.simulator.qemu.domain_name,
            boot_policy=s.boot_policy, qemu_policy=s.qemu_policy, topology=topology,
            qemu_sha256=policy.provider.logs.qemu_sha256, output=s.output_identity,
            directory=paused.simulator.directory_identity, budget=budget, operator_authorized=True,
        )
        prior_serial = paused.logs.simulator_serial
        if (
            _stable_runtime(serial.runtime) != _stable_runtime(prior_serial.runtime)
            or replace(serial, runtime=prior_serial.runtime) != prior_serial
        ):
            raise SimulatorWriterChanged("The running simulator's admitted serial writer changed")
        storage = provider.endpoint.diagnostics_storage
        diag = inspect_qemu_diagnostic_log(
            serial.runtime, serial.executable, host_boot_id=storage.host_boot_id, directory_path=storage.directory,
            directory=storage.directory_identity, mount_id=storage.mount_id, serial=serial.output,
            budget=budget, operator_authorized=True,
        )
        prior_diag = paused.logs.simulator_diagnostics
        if (diag.output, diag.mount_id, diag.run_id, diag.host_boot_id, diag.directory) != (
            prior_diag.output, prior_diag.mount_id, prior_diag.run_id, prior_diag.host_boot_id, prior_diag.directory,
        ):
            raise SimulatorWriterChanged("The running simulator's admitted diagnostic writer changed")
        if socket_identity is None:
            link = inspect_connected_link_before_capture(topology, view, budget, operator_authorized=True)
        else:
            link = inspect_connected_link_during_capture(
                topology, view, budget, socket_identity=socket_identity, operator_authorized=True,
            )
        _require_host_scope(link, topology, view, budget, socket_identity=socket_identity)
        _require_host_continuity(paused.paused_link, link)
        observe_provider(budget)
        _require_visible_pair(read, topology, budget)
        simulator._require_running(paused.simulator, budget)
        _require_paused_analysis(paused.analysis, analysis.check_paused(a, budget), ready=True)
        pinned.recheck()
        budget.check()
    return PairedStartupObservation(paused, poll, serial, diag, link)


def observe_paired_startup(
    policy: PairedDirectLogPolicy, paused: PairedPausedObservation, view: SysfsNetworkView, budget: Budget, *,
    operator_authorized: bool, runner: CommandRunner = _run_virsh, first: PairedStartupObservation | None = None,
    socket_identity: PacketSocketIdentity | None = None,
) -> PairedStartupObservation:
    """Wait for the admitted simulator's readiness or recheck the first retained prefix.

    The caller holds the exclusive pair lease and must already have a durable
    acknowledgement of simulator resume. The observations are read-only. The
    caller persists the first accepted prefix before resuming analysis.
    A recheck of that prefix may require the already attributed analysis TAP
    packet socket in both host table observations.
    """
    if (
        operator_authorized is not True or type(paused) is not PairedPausedObservation or type(policy) is not PairedDirectLogPolicy
        or type(view) is not SysfsNetworkView or type(budget) is not Budget or not isfinite(budget.deadline) or not callable(runner)
    ):
        raise PairedAdmissionError("Paired startup requires its authorized paused pair and a finite budget")
    if first is not None and (type(first) is not PairedStartupObservation or first.paused != paused or first.simulator.ready is None):
        raise PairedAdmissionError("The readiness recheck belongs to another run or has no accepted prefix")
    if socket_identity is not None and (
        first is None or type(socket_identity) is not PacketSocketIdentity
        or socket_identity.ifindex != paused.analysis.enrollment.topology.analysis_ifindex
    ):
        raise PairedAdmissionError("Active capture requires the first readiness and attributed analysis TAP socket")
    previous = first.simulator if first is not None else None
    while True:
        budget.check()
        observation = _observe_startup(policy, paused, view, budget, runner=runner, previous=previous, socket_identity=socket_identity)
        if isinstance(observation, PairedStartupObservation):
            if first is not None:
                if not _same_ready_records(first.simulator, observation.simulator):
                    raise SimulatorReadinessChanged("The accepted simulator readiness records changed")
                _require_host_continuity(first.link, observation.link)
            return observation
        if first is not None:
            raise SimulatorReadinessChanged("The accepted simulator readiness records disappeared")
        previous = observation
        sleep(min(0.05, max(0, budget.deadline - monotonic())))
