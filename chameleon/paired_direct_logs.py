# SPDX-License-Identifier: GPL-3.0-or-later
"""Associate both paused domains' log writers with an enrolled direct provider."""

from dataclasses import dataclass
from pathlib import PurePosixPath

from .boot_artifacts import BootArtifactsPolicy
from .connected_qemu_runtime import ConnectedQemuRuntimeFacts
from .controller import Budget
from .direct_log_storage import DirectLogStoragePolicy
from .link_topology import NetworkNamespaceIdentity
from .network_smoke_direct_logs import (
    NetworkSmokeDirectProvider, NetworkSmokeDirectProviderPolicy, _MAX_LOG_INODES, _SERIAL_CAPACITY,
    inspect_network_smoke_direct_provider,
)
from .network_smoke_paired_observation import PausedPairedNetworkSmokeFacts
from .paired_run_journal import require_paired_start_order
from .qemu_console_attachment import (
    DirectConsoleAttachment, PairedNetworkSmokeDirectConsoleAttachment, inspect_network_smoke_paired_direct_console,
    inspect_paired_direct_console,
)
from .qemu_diagnostic_log import QemuDiagnosticLog, inspect_qemu_diagnostic_log
from .simulator_paired_observation import PausedPairedSimulatorFacts
from .virtualization import PreflightError


class PairedDirectLogError(PreflightError):
    """The enrolled paired provider or its two log writer sets could not be verified."""


@dataclass(frozen=True, slots=True)
class PairedDirectLogPolicy:
    """One direct provider, two private serial mounts, and bounded driver diagnostics."""

    provider: NetworkSmokeDirectProviderPolicy
    simulator_serial: DirectLogStoragePolicy

    def __post_init__(self) -> None:
        if type(self.provider) is not NetworkSmokeDirectProviderPolicy or type(self.simulator_serial) is not DirectLogStoragePolicy:
            raise PairedDirectLogError("Paired logging requires its enrolled provider and simulator storage cap")
        simulator = self.simulator_serial
        if simulator.capacity_bytes > _SERIAL_CAPACITY or simulator.inode_capacity > _MAX_LOG_INODES:
            raise PairedDirectLogError("The simulator serial mount exceeds the reviewed allocation limits")
        simulator_path = PurePosixPath(simulator.directory)
        for sink in (self.provider.logs.serial, self.provider.logs.diagnostics):
            path = PurePosixPath(sink.directory)
            if (
                simulator.host_boot_id != sink.host_boot_id or simulator.mount_namespace_identity != sink.mount_namespace_identity
                or simulator.mount_id == sink.mount_id or simulator.directory_identity.device == sink.directory_identity.device
                or simulator_path == path or simulator_path in path.parents or path in simulator_path.parents
            ):
                raise PairedDirectLogError("Paired logging requires three distinct mounts in the same enrolled host path view")


def inspect_paired_direct_provider(
    policy: PairedDirectLogPolicy, analysis_boot: BootArtifactsPolicy, simulator_boot: BootArtifactsPolicy,
    budget: Budget, *, expected_network_namespace: NetworkNamespaceIdentity, operator_authorized: bool,
) -> NetworkSmokeDirectProvider:
    """Check the provider and all three caps before preparing the paired domains."""
    if operator_authorized is not True or type(policy) is not PairedDirectLogPolicy or type(simulator_boot) is not BootArtifactsPolicy:
        raise PairedDirectLogError("Paired direct provider checks require an authorized deployment and boot policies")
    if (
        type(expected_network_namespace) is not NetworkNamespaceIdentity
        or expected_network_namespace.boot_id != policy.provider.logs.serial.host_boot_id
    ):
        raise PairedDirectLogError("Paired direct provider checks require the enrolled link namespace on the same host boot")
    serial = policy.simulator_serial
    if (serial.directory, serial.directory_owner_uid) != (simulator_boot.directory, simulator_boot.directory_owner_uid):
        raise PairedDirectLogError("The simulator storage cap differs from its reviewed boot directory")
    observed = inspect_network_smoke_direct_provider(
        policy.provider, analysis_boot, budget, operator_authorized=True, peer_serial_storage=serial,
        expected_network_namespace=expected_network_namespace,
    )
    if observed.endpoint.peer_serial_storage is None:
        raise PairedDirectLogError("The direct provider observation lacks the simulator storage cap")
    return observed


@dataclass(frozen=True, slots=True)
class PairedDirectLogFacts:
    """The registered provider and separate log sources for both paused generations."""

    provider: NetworkSmokeDirectProvider
    analysis_serial: PairedNetworkSmokeDirectConsoleAttachment
    simulator_serial: DirectConsoleAttachment
    analysis_diagnostics: QemuDiagnosticLog[ConnectedQemuRuntimeFacts]
    simulator_diagnostics: QemuDiagnosticLog[ConnectedQemuRuntimeFacts]


def inspect_paired_direct_logs(
    policy: PairedDirectLogPolicy, provider: NetworkSmokeDirectProvider,
    analysis: PausedPairedNetworkSmokeFacts, simulator: PausedPairedSimulatorFacts, budget: Budget, *,
    operator_authorized: bool,
) -> PairedDirectLogFacts:
    """Bind both sets of live writers to the preceding paired provider observation.

    The caller owns the pair through its exclusive lease and brackets these
    samples with current paused-domain and host link checks. This observer
    issues no libvirt commands and grants no execution authority.
    """
    if (
        operator_authorized is not True or type(policy) is not PairedDirectLogPolicy or type(provider) is not NetworkSmokeDirectProvider
        or type(analysis) is not PausedPairedNetworkSmokeFacts or type(simulator) is not PausedPairedSimulatorFacts
        or type(budget) is not Budget
    ):
        raise PairedDirectLogError("Paired log inspection requires both enrolled paused observations")
    budget.check()
    a, s = analysis.enrollment, simulator.enrollment
    topology = a.topology
    if (
        a.run_id != budget.run_id or s.run_id != budget.run_id or topology != s.topology
        or a.binding.domain_uuid != topology.link.analysis.domain_uuid
        or s.binding.domain_uuid != topology.link.simulator.domain_uuid
        or a.log != provider or s.log != provider or analysis.tap is None or simulator.tap is None
        or analysis.qemu.pid == simulator.qemu.pid or analysis.qemu.domain_name == simulator.qemu.domain_name
        or analysis.active.active_id == simulator.active.active_id
        or a.output_identity == s.output_identity
        or topology.namespace.boot_id != policy.provider.logs.serial.host_boot_id
    ):
        raise PairedDirectLogError("Paired log inspection requires distinct same-run roles and native TAP observations")
    daemon = policy.provider.daemon
    if (
        (provider.endpoint.pid, provider.endpoint.start_ticks) != (daemon.pid, daemon.start_ticks)
        or daemon.pid in (analysis.qemu.pid, simulator.qemu.pid)
    ):
        raise PairedDirectLogError("The enrolled provider daemon must be distinct from both paused QEMU processes")
    try:
        require_paired_start_order(analysis.qemu.start_ticks, simulator.qemu.start_ticks, provider_ticks=daemon.start_ticks)
    except ValueError as exc:
        raise PairedDirectLogError(str(exc)) from exc
    for paused, role, ifindex in (
        (analysis, topology.link.analysis, topology.analysis_ifindex),
        (simulator, topology.link.simulator, topology.simulator_ifindex),
    ):
        descriptor = paused.tap
        if (descriptor.namespace, descriptor.link.name, descriptor.link.ifindex, descriptor.link.master_ifindex) != (
            topology.namespace, role.tap_name, ifindex, topology.link.bridge.ifindex,
        ):
            raise PairedDirectLogError("A paired TAP observation differs from its enrolled role or bridge")

    def observe_provider() -> NetworkSmokeDirectProvider:
        return inspect_paired_direct_provider(
            policy, a.boot_policy, s.boot_policy, budget,
            expected_network_namespace=topology.namespace, operator_authorized=True,
        )

    if observe_provider() != provider:
        raise PairedDirectLogError("The paired provider or log mounts changed before writer inspection")
    analysis_storage = provider.endpoint.serial_storage
    simulator_storage = provider.endpoint.peer_serial_storage
    if simulator_storage is None or (
        analysis.directory_identity, simulator.directory_identity,
    ) != (analysis_storage.directory_identity, simulator_storage.directory_identity):
        raise PairedDirectLogError("Both paused consoles must be in their respective enrolled serial directories")
    qemu_sha256 = policy.provider.logs.qemu_sha256
    a_console = inspect_network_smoke_paired_direct_console(
        analysis.active, a.binding, domain_name=analysis.qemu.domain_name, active_id=analysis.active.active_id,
        boot_policy=a.boot_policy, qemu_policy=a.qemu_policy, topology=topology, qemu_sha256=qemu_sha256,
        output=a.output_identity, directory=analysis.directory_identity, budget=budget, operator_authorized=True,
    )
    s_console = inspect_paired_direct_console(
        simulator.active, s.binding, domain_name=simulator.qemu.domain_name, boot_policy=s.boot_policy,
        qemu_policy=s.qemu_policy, topology=topology, qemu_sha256=qemu_sha256, output=s.output_identity,
        directory=simulator.directory_identity, budget=budget, operator_authorized=True,
    )
    for console, paused, storage in ((a_console, analysis, analysis_storage), (s_console, simulator, simulator_storage)):
        if (console.runtime, console.output, console.mount_id, console.directory) != (
            paused.qemu, paused.enrollment.output_identity, storage.mount_id, storage.directory_identity,
        ) or console.output.device != storage.directory_identity.device:
            raise PairedDirectLogError("A live paired serial writer differs from its paused process or enrolled cap")
    diagnostics = provider.endpoint.diagnostics_storage

    def observe_diagnostics(console: DirectConsoleAttachment | PairedNetworkSmokeDirectConsoleAttachment):
        return inspect_qemu_diagnostic_log(
            console.runtime, console.executable, host_boot_id=diagnostics.host_boot_id,
            directory_path=diagnostics.directory, directory=diagnostics.directory_identity, mount_id=diagnostics.mount_id,
            serial=console.output, budget=budget, operator_authorized=True,
        )

    a_diagnostics = observe_diagnostics(a_console)
    s_diagnostics = observe_diagnostics(s_console)
    if a_diagnostics.output == s_diagnostics.output:
        raise PairedDirectLogError("The two guests share a diagnostic file")
    if observe_provider() != provider:
        raise PairedDirectLogError("The paired provider or log mounts changed during writer inspection")
    budget.check()
    return PairedDirectLogFacts(provider, a_console, s_console, a_diagnostics, s_diagnostics)
