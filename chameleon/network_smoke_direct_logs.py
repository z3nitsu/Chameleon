# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind paused network-smoke output descriptors to dedicated storage limits."""

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from .boot_artifacts import BootArtifactsPolicy, MAX_BOOT_ARTIFACT_BYTES
from .console_capture import LogIdentity
from .controller import Budget
from .direct_log_config import DirectLogConfigFacts, inspect_direct_log_config
from .direct_log_provider import (
    DirectLogProviderFacts, DirectLogProviderPolicy, MonolithicDirectLogProviderFacts, MonolithicDirectLogProviderPolicy,
    inspect_direct_log_provider,
)
from .direct_log_storage import DirectLogStorageFacts, DirectLogStoragePolicy, inspect_direct_log_storage
from .link_topology import NetworkNamespaceIdentity
from .qemu_console_attachment import NetworkSmokeDirectConsoleAttachment, inspect_network_smoke_zero_nic_direct_console
from .qemu_diagnostic_log import QemuDiagnosticLog, inspect_qemu_diagnostic_log
from .qemu_runtime import QemuProcessPolicy
from .virtualization import LabBinding, PreflightError


_DIAGNOSTIC_DIRECTORY = "/var/log/libvirt/qemu"
_DIAGNOSTIC_CAPACITY = 8 * 1024 * 1024
_SERIAL_CAPACITY = 2 * MAX_BOOT_ARTIFACT_BYTES + 8 * 1024 * 1024
_MAX_LOG_INODES = 1024
_DIRECT_SOCKET = "/run/libvirt/virtqemud-sock"
_SHA256 = re.compile(r"[0-9a-f]{64}")


class NetworkSmokeDirectLogsError(PreflightError):
    """The direct-file profile lacks matching stream and storage observations."""


@dataclass(frozen=True, slots=True)
class NetworkSmokeDirectLogPolicy:
    """Operator enrollment of the two storage caps and the QEMU executable."""

    serial: DirectLogStoragePolicy
    diagnostics: DirectLogStoragePolicy
    qemu_sha256: str

    def __post_init__(self) -> None:
        if type(self.serial) is not DirectLogStoragePolicy or type(self.diagnostics) is not DirectLogStoragePolicy:
            raise NetworkSmokeDirectLogsError("Direct network smoke requires exact storage enrollments for both logs")
        if (
            type(self.qemu_sha256) is not str or not _SHA256.fullmatch(self.qemu_sha256)
            or self.diagnostics.directory != _DIAGNOSTIC_DIRECTORY or self.diagnostics.directory_owner_uid != 0
            or self.serial.capacity_bytes > _SERIAL_CAPACITY or self.diagnostics.capacity_bytes > _DIAGNOSTIC_CAPACITY
            or max(self.serial.inode_capacity, self.diagnostics.inode_capacity) > _MAX_LOG_INODES
        ):
            raise NetworkSmokeDirectLogsError("Direct logging exceeds the reviewed paths, limits, or executable policy")
        serial, diagnostics = self.serial, self.diagnostics
        serial_path, diagnostic_path = PurePosixPath(serial.directory), PurePosixPath(diagnostics.directory)
        if (
            serial.mount_id == diagnostics.mount_id or serial.directory_identity.device == diagnostics.directory_identity.device
            or serial_path == diagnostic_path or serial_path in diagnostic_path.parents or diagnostic_path in serial_path.parents
            or serial.host_boot_id != diagnostics.host_boot_id
            or serial.mount_namespace_identity != diagnostics.mount_namespace_identity
        ):
            raise NetworkSmokeDirectLogsError("Direct logging requires two separate mounts in one enrolled host path view")


@dataclass(frozen=True, slots=True)
class NetworkSmokeDirectLogStorage:
    """Live allocation limits for the two independently mounted sinks."""

    serial: DirectLogStorageFacts
    diagnostics: DirectLogStorageFacts


@dataclass(frozen=True, slots=True)
class NetworkSmokeDirectProviderPolicy:
    """Dedicated system driver, local endpoint and direct log enrollments."""

    logs: NetworkSmokeDirectLogPolicy
    daemon: DirectLogProviderPolicy
    driver_config_sha256: str

    def __post_init__(self) -> None:
        if (
            type(self.logs) is not NetworkSmokeDirectLogPolicy
            or type(self.daemon) not in (DirectLogProviderPolicy, MonolithicDirectLogProviderPolicy)
            or (type(self.daemon) is DirectLogProviderPolicy and self.daemon.socket_path != _DIRECT_SOCKET)
            or type(self.driver_config_sha256) is not str or not _SHA256.fullmatch(self.driver_config_sha256)
        ):
            raise NetworkSmokeDirectLogsError("Network smoke requires a dedicated write-capable libvirt provider")

    @property
    def uri(self) -> str:
        return self.daemon.uri


@dataclass(frozen=True, slots=True)
class NetworkSmokeDirectProvider:
    """Endpoint, protected config and storage observations before domain startup."""

    endpoint: DirectLogProviderFacts
    config: DirectLogConfigFacts

    @property
    def storage(self) -> NetworkSmokeDirectLogStorage:
        return NetworkSmokeDirectLogStorage(self.endpoint.serial_storage, self.endpoint.diagnostics_storage)


@dataclass(frozen=True, slots=True)
class NetworkSmokeDirectLogs:
    """Serial and standard diagnostics bound to one paused QEMU generation."""

    storage: NetworkSmokeDirectLogStorage
    serial: NetworkSmokeDirectConsoleAttachment
    diagnostics: QemuDiagnosticLog


def _require_boot_directory(policy: NetworkSmokeDirectLogPolicy, boot: BootArtifactsPolicy) -> None:
    if (
        type(policy) is not NetworkSmokeDirectLogPolicy or type(boot) is not BootArtifactsPolicy
        or (policy.serial.directory, policy.serial.directory_owner_uid) != (boot.directory, boot.directory_owner_uid)
    ):
        raise NetworkSmokeDirectLogsError("The serial storage enrollment differs from the reviewed boot directory")


def inspect_network_smoke_direct_provider(
    policy: NetworkSmokeDirectProviderPolicy, boot: BootArtifactsPolicy, budget: Budget, *, operator_authorized: bool,
    peer_serial_storage: DirectLogStoragePolicy | None = None,
    expected_network_namespace: NetworkNamespaceIdentity | None = None,
) -> NetworkSmokeDirectProvider:
    """Check the dedicated provider's endpoint, launch provenance and log path view."""
    if operator_authorized is not True or type(policy) is not NetworkSmokeDirectProviderPolicy:
        raise NetworkSmokeDirectLogsError("Direct provider observation requires its authorized enrollment")
    _require_boot_directory(policy.logs, boot)
    return _inspect_enrolled_direct_provider(
        policy, budget, peer_serial_storage=peer_serial_storage, expected_network_namespace=expected_network_namespace,
    )


def _inspect_enrolled_direct_provider(
    policy: NetworkSmokeDirectProviderPolicy, budget: Budget, *, peer_serial_storage: DirectLogStoragePolicy | None = None,
    expected_network_namespace: NetworkNamespaceIdentity | None = None,
) -> NetworkSmokeDirectProvider:
    daemon = policy.daemon
    monolithic = type(daemon) is MonolithicDirectLogProviderPolicy

    def read_config() -> DirectLogConfigFacts:
        return inspect_direct_log_config(
            pid=daemon.pid, start_ticks=daemon.start_ticks, host_boot_id=policy.logs.serial.host_boot_id,
            config_sha256=policy.driver_config_sha256, budget=budget, operator_authorized=True,
        )

    before = read_config()
    endpoint = inspect_direct_log_provider(
        daemon, serial_storage=policy.logs.serial, diagnostics_storage=policy.logs.diagnostics, budget=budget,
        peer_serial_storage=peer_serial_storage, expected_network_namespace=expected_network_namespace,
    )
    endpoint_type = MonolithicDirectLogProviderFacts if monolithic else DirectLogProviderFacts
    if type(endpoint) is not endpoint_type or endpoint.uri != policy.uri or read_config() != before:
        raise NetworkSmokeDirectLogsError("The direct provider URI or launch configuration differs from enrollment")
    budget.check()
    return NetworkSmokeDirectProvider(endpoint, before)


def inspect_network_smoke_direct_log_storage(
    policy: NetworkSmokeDirectLogPolicy, boot: BootArtifactsPolicy, budget: Budget,
) -> NetworkSmokeDirectLogStorage:
    """Check both cap enrollments in the caller's host path view."""
    _require_boot_directory(policy, boot)
    return NetworkSmokeDirectLogStorage(
        inspect_direct_log_storage(policy.serial, budget), inspect_direct_log_storage(policy.diagnostics, budget),
    )


def inspect_network_smoke_direct_logs(
    policy: NetworkSmokeDirectLogPolicy, storage: NetworkSmokeDirectLogStorage, binding: LabBinding, *,
    boot: BootArtifactsPolicy, qemu: QemuProcessPolicy, domain_name: str, active_id: int, output: LogIdentity,
    directory: LogIdentity, budget: Budget, operator_authorized: bool,
) -> NetworkSmokeDirectLogs:
    """Match live streams to the same caps independently observed before start.

    The caller establishes the dedicated provider's root and mount namespace
    before it opens logs, then brackets this read-only observation with exact
    paused domain state. The caller excludes path, provider, and writer changes
    throughout the run and owns the decision whether to resume.
    """
    if operator_authorized is not True or type(storage) is not NetworkSmokeDirectLogStorage:
        raise NetworkSmokeDirectLogsError("Direct log inspection requires explicit authorization and pre-start storage facts")
    before = inspect_network_smoke_direct_log_storage(policy, boot, budget)
    if before != storage or directory != before.serial.directory_identity:
        raise NetworkSmokeDirectLogsError("The direct log mounts changed after pre-start observation")
    serial = inspect_network_smoke_zero_nic_direct_console(
        binding, domain_name=domain_name, active_id=active_id, boot_policy=boot, qemu_policy=qemu,
        host_boot_id=before.serial.host_boot_id, qemu_sha256=policy.qemu_sha256,
        output=output, directory=directory, budget=budget, operator_authorized=True,
    )
    if (serial.mount_id, serial.output.device) != (before.serial.mount_id, before.serial.directory_identity.device):
        raise NetworkSmokeDirectLogsError("The serial writer is outside the enrolled allocation limit")
    diagnostics = inspect_qemu_diagnostic_log(
        serial.runtime, serial.executable, host_boot_id=before.diagnostics.host_boot_id,
        directory_path=before.diagnostics.directory, directory=before.diagnostics.directory_identity,
        mount_id=before.diagnostics.mount_id, serial=serial.output, budget=budget, operator_authorized=True,
    )
    if inspect_network_smoke_direct_log_storage(policy, boot, budget) != before:
        raise NetworkSmokeDirectLogsError("The direct log mounts changed during writer attribution")
    budget.check()
    return NetworkSmokeDirectLogs(before, serial, diagnostics)
