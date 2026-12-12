# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only qualification of a dedicated paired deployment before registration."""

from dataclasses import dataclass, replace
from math import isfinite
import os

from .boot_artifacts import BootArtifactsReceipt, _open_boot_artifacts
from .connected_link_observation import ConnectedLinkPreCaptureFacts, inspect_connected_link_before_capture
from .console_capture import LogIdentity
from .controller import Budget
from .idle_storage import IdleStorageAllocation, observe_idle_storage
from .libvirt_control import BoundLibvirtControl, CommandRunner, _READ_VIRSH, _run_virsh
from .network_smoke_definition import build_network_smoke_definition
from .network_smoke_direct_logs import NetworkSmokeDirectProvider
from .paired_admission import _read_only_provider, _require_host_scope, _require_visible_pair
from .paired_direct_logs import inspect_paired_direct_provider
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .qemu_executable import open_libvirt_qemu_executable
from .simulator_paired_definition import build_paired_simulator_definition
from .storage import StorageReceipt
from .virtualization import LabBinding, PreflightError, _MAX_XML_BYTES


@dataclass(frozen=True, slots=True)
class PairedIdlePreflight:
    """Sampled provider, link and boot facts while the two domains are off."""

    deployment_sha256: str
    provider: NetworkSmokeDirectProvider
    link: ConnectedLinkPreCaptureFacts
    analysis_storage: StorageReceipt
    simulator_storage: StorageReceipt
    analysis_boot: BootArtifactsReceipt
    simulator_boot: BootArtifactsReceipt
    allocation: IdleStorageAllocation | None = None


def inspect_idle_paired_lab(
    lab: PairedNetworkSmokeLab, budget: Budget, *, operator_authorized: bool, runner: CommandRunner = _run_virsh,
    include_storage: bool = False,
) -> PairedIdlePreflight:
    """Check an owned, idle lab without opening lifecycle state or admitting a run.

    The operator excludes other writers for the duration of the observations.
    Authorization covers the connected link inspector's kernel queries. The
    deadline is cooperative. Native qualification still needs separate live
    checks while the domains are paused under the registered controller lease.
    """
    if operator_authorized is not True or type(lab) is not PairedNetworkSmokeLab or not callable(runner):
        raise PreflightError("Idle paired preflight requires explicit authorization and the enrolled lab")
    if type(include_storage) is not bool:
        raise PreflightError("Idle storage selection requires an explicit boolean")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not isfinite(budget.deadline):
        raise PreflightError("Idle paired preflight requires a finite monotonic deadline")
    budget.check()
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        raise PreflightError("Idle paired preflight requires a Linux controller account")
    lab.require_console_directories(geteuid())
    budget.check()
    enrollment = lab.enrollment
    analysis, simulator = lab.analysis, lab.simulator
    log = analysis.log
    uri = log.provider.uri
    read_provider = _read_only_provider(uri, runner)

    def observe_provider() -> NetworkSmokeDirectProvider:
        observed = inspect_paired_direct_provider(
            log, analysis.boot, simulator.boot, budget,
            expected_network_namespace=analysis.topology.namespace, operator_authorized=True,
        )
        if observed.endpoint.uri != uri:
            raise PreflightError("Idle paired preflight observed a different provider endpoint")
        _require_visible_pair(read_provider, analysis.topology, budget)
        return observed

    def snapshot_xml(binding: LabBinding) -> bytes:
        return read_provider((
            *_READ_VIRSH, "snapshot-dumpxml", "--domain", binding.domain_uuid, "--snapshotname", binding.snapshot_name,
        ), _MAX_XML_BYTES, budget)

    with open_libvirt_qemu_executable(log.provider.logs.qemu_sha256, budget) as executable:
        provider = observe_provider()
        a_control = BoundLibvirtControl(analysis.binding, analysis.storage, runner=read_provider)
        s_control = BoundLibvirtControl(simulator.binding, simulator.storage, runner=read_provider)
        analysis_storage, simulator_storage = a_control.inspect_idle(budget), s_control.inspect_idle(budget)

        build_network_smoke_definition(
            analysis.binding, baseline_xml=analysis.baseline_xml, snapshot_xml=snapshot_xml(analysis.binding),
            boot_policy=analysis.boot, run_id=budget.run_id, image=analysis.image,
            link_policy=analysis.topology.link, peer_enrollment=analysis.peer_enrollment,
        )
        build_paired_simulator_definition(
            simulator.binding, baseline_xml=simulator.baseline_xml, snapshot_xml=snapshot_xml(simulator.binding),
            boot_policy=simulator.boot, run_id=budget.run_id, image=simulator.image, link_policy=simulator.topology.link,
            peer_enrollment=simulator.peer_enrollment, simulator_boot=simulator.simulator_boot,
        )

        budget.check()
        with (
            _open_boot_artifacts(analysis.boot, None, check_budget=budget.check) as analysis_pins,
            _open_boot_artifacts(simulator.boot, None, check_budget=budget.check) as simulator_pins,
        ):
            analysis_boot, simulator_boot = analysis_pins.receipt, simulator_pins.receipt
            for role, serial, boot in (
                (analysis, log.provider.logs.serial, analysis_boot),
                (simulator, log.simulator_serial, simulator_boot),
            ):
                if (
                    LogIdentity(boot.directory_filesystem_device, boot.directory_inode) != serial.directory_identity
                    or (boot.initrd.sha256, boot.initrd.file_bytes) != (role.image.archive_sha256, role.image.archive_bytes)
                ):
                    raise PreflightError("The paired boot files differ from the enrolled image or serial mount")

            files = {"analysis": (analysis_storage, analysis_pins), "simulator": (simulator_storage, simulator_pins)}
            allocation = observe_idle_storage(files) if include_storage else None
            link = inspect_connected_link_before_capture(
                analysis.topology, lab.view, budget, taps_attached=False, operator_authorized=True,
            )
            _require_host_scope(link, analysis.topology, lab.view, budget, taps_attached=False)
            for control, earlier in ((a_control, analysis_storage), (s_control, simulator_storage)):
                latest = control.inspect_idle(budget)
                if replace(latest, checked_at_utc=earlier.checked_at_utc) != earlier:
                    raise PreflightError("A paired disk changed during idle preflight")
            if observe_provider() != provider:
                raise PreflightError("The paired provider changed during idle preflight")
            budget.check()
            lab.require_console_directories(geteuid())
            if include_storage and observe_idle_storage(files) != allocation:
                raise PreflightError("The paired boot allocation changed during idle preflight")
            analysis_pins.recheck()
            simulator_pins.recheck()
            executable.recheck()
            budget.check()
    return PairedIdlePreflight(
        enrollment.deployment_sha256, provider, link, analysis_storage, simulator_storage, analysis_boot, simulator_boot,
        allocation,
    )
