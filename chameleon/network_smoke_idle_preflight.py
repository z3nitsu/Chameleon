# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect the enrolled zero-NIC deployment without opening lifecycle state."""

from dataclasses import dataclass, replace
from math import isfinite
import os

from .boot_artifacts import BootArtifactsReceipt, _open_boot_artifacts
from .console_capture import LogIdentity
from .controller import Budget
from .idle_storage import IdleStorageAllocation, observe_idle_storage
from .libvirt_control import BoundLibvirtControl, CommandRunner, _READ_VIRSH, _run_virsh
from .network_smoke_control import NetworkSmokeLab
from .network_smoke_definition import build_network_smoke_definition
from .network_smoke_direct_logs import (
    NetworkSmokeDirectProvider, NetworkSmokeDirectProviderPolicy, inspect_network_smoke_direct_provider,
)
from .qemu_executable import open_libvirt_qemu_executable
from .smoke_definition import inspect_smoke_console_directory
from .storage import StorageReceipt
from .virtualization import PreflightError, _MAX_INFO_BYTES, _MAX_XML_BYTES


@dataclass(frozen=True, slots=True)
class NetworkSmokeIdlePreflight:
    """Stable observations of one powered-off zero-NIC deployment."""

    deployment_sha256: str
    fixture_sha256: str
    provider: NetworkSmokeDirectProvider
    storage: StorageReceipt
    boot: BootArtifactsReceipt
    allocation: IdleStorageAllocation | None = None


def inspect_idle_network_smoke_lab(
    lab: NetworkSmokeLab, budget: Budget, *, operator_authorized: bool, runner: CommandRunner = _run_virsh,
    include_storage: bool = False,
) -> NetworkSmokeIdlePreflight:
    """Verify the original offline inputs while the operator excludes competing writers."""
    if (
        operator_authorized is not True or type(lab) is not NetworkSmokeLab
        or type(lab.log) is not NetworkSmokeDirectProviderPolicy or not callable(runner)
    ):
        raise PreflightError("Idle network smoke preflight requires the authorized zero-NIC direct-file enrollment")
    if type(include_storage) is not bool:
        raise PreflightError("Idle storage selection requires an explicit boolean")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not isfinite(budget.deadline):
        raise PreflightError("Idle network smoke preflight requires a finite monotonic deadline")
    budget.check()
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != lab.boot.directory_owner_uid:
        raise PreflightError("The Linux controller account must own the enrolled serial output directory")

    log = lab.log
    serial = log.logs.serial.directory_identity
    uri = log.uri
    binding = lab.binding

    def read_provider(argv: tuple[str, ...], limit: int, stage: Budget) -> bytes:
        if argv[:len(_READ_VIRSH)] != _READ_VIRSH:
            raise PreflightError("Idle network smoke preflight permits only read-only libvirt queries")
        stage.check()
        raw = runner((*argv[:2], uri, *argv[3:]), limit, stage)
        stage.check()
        if type(raw) is not bytes or len(raw) > limit:
            raise PreflightError("The enrolled provider response exceeded its supported format or bound")
        return raw

    def observe_provider() -> NetworkSmokeDirectProvider:
        observed = inspect_network_smoke_direct_provider(log, lab.boot, budget, operator_authorized=True)
        if observed.endpoint.uri != uri:
            raise PreflightError("Idle network smoke preflight observed a different provider endpoint")
        domains = read_provider((*_READ_VIRSH, "list", "--all", "--uuid"), _MAX_INFO_BYTES, budget)
        if domains.split() != [binding.domain_uuid.encode("ascii")]:
            raise PreflightError("The direct logging provider must contain only the enrolled domain")
        return observed

    inspect_smoke_console_directory(lab.boot, serial)
    with (
        _open_boot_artifacts(lab.boot, None, check_budget=budget.check) as pinned,
        open_libvirt_qemu_executable(log.logs.qemu_sha256, budget) as executable,
    ):
        boot = pinned.receipt
        if (
            LogIdentity(boot.directory_filesystem_device, boot.directory_inode) != serial
            or (boot.initrd.sha256, boot.initrd.file_bytes) != (lab.image.archive_sha256, lab.image.archive_bytes)
        ):
            raise PreflightError("The inspected boot files differ from the enrolled image or serial directory")
        provider = observe_provider()
        control = BoundLibvirtControl(binding, lab.storage, runner=read_provider)
        storage = control.inspect_idle(budget)
        files = {"analysis": (storage, pinned)}
        allocation = observe_idle_storage(files) if include_storage else None
        snapshot = read_provider(
            (*_READ_VIRSH, "snapshot-dumpxml", "--domain", binding.domain_uuid, "--snapshotname", binding.snapshot_name),
            _MAX_XML_BYTES, budget,
        )
        build_network_smoke_definition(
            binding, baseline_xml=lab.baseline_xml, snapshot_xml=snapshot, boot_policy=lab.boot,
            run_id=budget.run_id, image=lab.image,
        )
        latest = control.inspect_idle(budget)
        if replace(latest, checked_at_utc=storage.checked_at_utc) != storage:
            raise PreflightError("The enrolled disk changed during idle network smoke preflight")
        if observe_provider() != provider:
            raise PreflightError("The direct logging provider changed during idle network smoke preflight")
        inspect_smoke_console_directory(lab.boot, serial)
        if include_storage and observe_idle_storage(files) != allocation:
            raise PreflightError("The zero-NIC boot allocation changed during idle preflight")
        pinned.recheck()
        executable.recheck()
        budget.check()
    return NetworkSmokeIdlePreflight(lab.sha256, lab.image.fixture_sha256, provider, storage, boot, allocation)
