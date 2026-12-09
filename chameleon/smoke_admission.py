# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only admission observations for an already-paused Blackout smoke VM."""

from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path, PurePosixPath
import re

from .boot_artifacts import BootArtifactsPolicy, BootArtifactsReceipt, inspect_boot_artifacts
from .console_capture import ConsoleCaptureError, LogIdentity, verify_empty_console
from .controller import Budget
from .probe_profile import validate_probe_from_baseline
from .qemu_runtime import QemuProcessPolicy, QemuRuntimeFacts, inspect_qemu_runtime
from .virtlogd import VirtlogdFacts, VirtlogdPolicy, inspect_virtlogd
from .virtualization import (
    LabBinding, PreflightError, _MAX_INFO_BYTES, _MAX_XML_BYTES, _ReadOnlyPreflight, _check_domain_info,
)


@dataclass(frozen=True, slots=True)
class SmokeEnrollment:
    """Trusted records captured before the caller's paused-start mutation."""

    run_id: str
    binding: LabBinding
    baseline_xml: bytes
    inactive_sha256: str
    boot_policy: BootArtifactsPolicy
    boot: BootArtifactsReceipt
    qemu_policy: QemuProcessPolicy
    log_policy: VirtlogdPolicy
    log: VirtlogdFacts
    output_path: str
    output_identity: LogIdentity


@dataclass(frozen=True, slots=True)
class PausedSmokeFacts:
    run_id: str
    binding_sha256: str
    active_xml_sha256: str
    qemu: QemuRuntimeFacts
    boot: BootArtifactsReceipt
    log: VirtlogdFacts
    output_identity: LogIdentity


@dataclass(frozen=True, slots=True)
class _PausedDomain:
    name: str
    active_id: int
    inactive: bytes
    snapshot: bytes
    active: bytes


class PausedSmokeAdmission(_ReadOnlyPreflight):
    """Check the same run and provider generation between two paused observations.

    The caller holds exclusive lab mutation authority. This read-only check
    leaves mutation intent, run recovery and execution authorization to the
    controller. A successful check does not independently attest a cold boot.
    """

    def check(self, enrolled: SmokeEnrollment, budget: Budget) -> PausedSmokeFacts:
        if not isfinite(budget.deadline):
            raise PreflightError("Paused smoke admission requires a finite stage deadline")
        budget.check()
        if not re.fullmatch("[0-9a-f]{32}", enrolled.run_id) or enrolled.run_id != budget.run_id:
            raise PreflightError("Paused smoke admission requires the current durable run enrollment")
        if PurePosixPath(enrolled.output_path).parent != PurePosixPath(enrolled.boot_policy.directory):
            raise PreflightError("The run console must use the reviewed boot artifact directory")

        first = self._paused_domain(enrolled.binding, budget)
        kernel = enrolled.boot_policy.kernel.path
        initrd = enrolled.boot_policy.initrd.path
        validate_probe_from_baseline(
            enrolled.binding, baseline_xml=enrolled.baseline_xml, snapshot_xml=first.snapshot,
            inactive_xml=first.inactive, inactive_sha256=enrolled.inactive_sha256,
            kernel_path=kernel, initrd_path=initrd, output_path=enrolled.output_path,
            active_xml=first.active, active_id=first.active_id,
        )
        runtime = self._qemu(enrolled, first, budget)
        budget.check()
        boot = inspect_boot_artifacts(enrolled.boot_policy)
        if boot != enrolled.boot:
            raise PreflightError("Boot file identities changed after run preparation")
        budget.check()
        log = inspect_virtlogd(enrolled.log_policy)
        if log != enrolled.log:
            raise PreflightError("Virtlogd identity or bounds changed after run preparation")
        budget.check()
        try:
            verify_empty_console(
                Path(enrolled.output_path), expected_identity=enrolled.output_identity,
                directory_identity=LogIdentity(boot.directory_filesystem_device, boot.directory_inode),
                owner_uid=enrolled.boot_policy.directory_owner_uid,
            )
        except ConsoleCaptureError as exc:
            raise PreflightError("The enrolled output-only console is unavailable for paused admission") from exc

        if self._qemu(enrolled, first, budget) != runtime or self._paused_domain(enrolled.binding, budget) != first:
            raise PreflightError("The paused smoke domain or QEMU process changed during admission")
        budget.check()
        return PausedSmokeFacts(
            budget.run_id, enrolled.binding.sha256, sha256(first.active).hexdigest(),
            runtime, boot, log, enrolled.output_identity,
        )

    def _qemu(self, enrolled: SmokeEnrollment, domain: _PausedDomain, budget: Budget) -> QemuRuntimeFacts:
        budget.check()
        return inspect_qemu_runtime(
            enrolled.binding, domain_name=domain.name, active_id=domain.active_id,
            kernel_path=enrolled.boot_policy.kernel.path, initrd_path=enrolled.boot_policy.initrd.path,
            policy=enrolled.qemu_policy,
        )

    def _paused_domain(self, binding: LabBinding, budget: Budget) -> _PausedDomain:
        def collect(command: str, limit: int, *options: str) -> bytes:
            budget.check()
            return self._query((command, "--domain", binding.domain_uuid, *options), limit)

        name, active_id = _check_domain_info(collect("dominfo", _MAX_INFO_BYTES), binding.domain_uuid, state="paused")
        if collect("domstate", _MAX_INFO_BYTES, "--reason").strip() != b"paused (user)":
            raise PreflightError("The smoke domain is outside the reviewed paused state")
        current = collect("snapshot-current", _MAX_INFO_BYTES, "--name")
        expected = binding.snapshot_name.encode("ascii")
        if current not in (expected, expected + b"\n"):
            raise PreflightError("The blank baseline is not the current snapshot during paused admission")
        return _PausedDomain(
            name, int(active_id),
            collect("dumpxml", _MAX_XML_BYTES, "--inactive"),
            collect("snapshot-dumpxml", _MAX_XML_BYTES, "--snapshotname", binding.snapshot_name),
            collect("dumpxml", _MAX_XML_BYTES),
        )
