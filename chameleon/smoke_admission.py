# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only host observations for a paused zero-NIC probe VM."""

from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path, PurePosixPath
import re
from typing import cast

from .boot_artifacts import BootArtifactsPolicy, BootArtifactsReceipt, inspect_paused_boot_artifacts
from .console_capture import ConsoleCaptureError, LogIdentity, verify_empty_console
from .controller import Budget
from .network_smoke_direct_logs import NetworkSmokeDirectProvider
from .probe_profile import validate_probe_from_baseline
from .qemu_runtime import QemuProcessPolicy, QemuRuntimeFacts, inspect_qemu_runtime
from .virtlogd import VirtlogdFacts, VirtlogdPolicy, inspect_virtlogd
from .virtualization import (
    LabBinding, PreflightError, _MAX_INFO_BYTES, _MAX_XML_BYTES, _ReadOnlyPreflight, _check_domain_info,
)


@dataclass(frozen=True, slots=True)
class _ProbeEnrollment[LogPolicyT, LogFactsT]:
    """Trusted records captured before the caller's paused-start mutation."""

    run_id: str
    binding: LabBinding
    baseline_xml: bytes
    inactive_sha256: str
    boot_policy: BootArtifactsPolicy
    boot: BootArtifactsReceipt
    qemu_policy: QemuProcessPolicy
    log_policy: LogPolicyT
    log: LogFactsT
    output_path: str
    output_identity: LogIdentity


@dataclass(frozen=True, slots=True)
class SmokeEnrollment(_ProbeEnrollment[VirtlogdPolicy, VirtlogdFacts]):
    """The enrolled Blackout smoke artifacts and process policy."""


@dataclass(frozen=True, slots=True)
class _PausedProbeFacts[LogFactsT]:
    run_id: str
    binding_sha256: str
    active_xml_sha256: str
    qemu: QemuRuntimeFacts
    boot: BootArtifactsReceipt
    log: LogFactsT
    output_identity: LogIdentity


@dataclass(frozen=True, slots=True)
class PausedSmokeFacts(_PausedProbeFacts[VirtlogdFacts]):
    """Observed paused Blackout smoke profile."""


@dataclass(frozen=True, slots=True)
class _ProbeDomain:
    name: str
    active_id: int
    inactive: bytes
    snapshot: bytes
    active: bytes


class _ProbeObserver(_ReadOnlyPreflight):
    """Check the same run and provider generation between two paused observations.

    The caller holds exclusive lab mutation authority. This read-only check
    leaves mutation intent, run recovery and execution authorization to the
    controller. A successful check does not independently attest a cold boot.
    """

    def _check[LogPolicyT, LogFactsT](
        self, enrolled: _ProbeEnrollment[LogPolicyT, LogFactsT], budget: Budget, *,
        validate_profile: Callable[..., None], inspect_runtime: Callable[..., QemuRuntimeFacts],
        inspect_log: Callable[[Budget], LogFactsT] | None = None,
    ) -> _PausedProbeFacts[LogFactsT]:
        """Check prepared logging identities under the same stage budget as the domain."""
        if not isfinite(budget.deadline):
            raise PreflightError("Paused smoke admission requires a finite stage deadline")
        budget.check()
        if not re.fullmatch("[0-9a-f]{32}", enrolled.run_id) or enrolled.run_id != budget.run_id:
            raise PreflightError("Paused smoke admission requires the current durable run enrollment")
        if PurePosixPath(enrolled.output_path).parent != PurePosixPath(enrolled.boot_policy.directory):
            raise PreflightError("The run console must use the reviewed boot artifact directory")

        first = self._probe_domain(enrolled.binding, budget, state="paused", reason=b"paused (user)")
        kernel = enrolled.boot_policy.kernel.path
        initrd = enrolled.boot_policy.initrd.path
        validate_profile(
            enrolled.binding, baseline_xml=enrolled.baseline_xml, snapshot_xml=first.snapshot,
            inactive_xml=first.inactive, inactive_sha256=enrolled.inactive_sha256,
            kernel_path=kernel, initrd_path=initrd, output_path=enrolled.output_path,
            active_xml=first.active, active_id=first.active_id,
        )
        runtime = self._qemu(enrolled, first, budget, inspect_runtime)
        budget.check()
        boot = inspect_paused_boot_artifacts(enrolled.boot_policy, enrolled.boot, qemu_uid=runtime.uid)
        budget.check()
        if inspect_log is None:
            if not isinstance(enrolled.log_policy, VirtlogdPolicy) or not isinstance(enrolled.log, VirtlogdFacts):
                raise PreflightError("Paused admission requires an observer for the enrolled logging policy")
            log = cast(LogFactsT, inspect_virtlogd(enrolled.log_policy))
            if log != enrolled.log:
                raise PreflightError("Virtlogd identity or bounds changed after run preparation")
        else:
            log = inspect_log(budget)
            if log is None or type(log) is not type(enrolled.log) or log != enrolled.log:
                raise PreflightError("Logging identity or bounds changed after run preparation")
        budget.check()
        try:
            verify_empty_console(
                Path(enrolled.output_path), expected_identity=enrolled.output_identity,
                directory_identity=LogIdentity(boot.directory_filesystem_device, boot.directory_inode),
                owner_uid=enrolled.boot_policy.directory_owner_uid,
                qemu_uid=runtime.uid if type(log) is NetworkSmokeDirectProvider else None,
            )
        except ConsoleCaptureError as exc:
            raise PreflightError("The enrolled output-only console is unavailable for paused admission") from exc

        if (
            self._qemu(enrolled, first, budget, inspect_runtime) != runtime
            or self._probe_domain(enrolled.binding, budget, state="paused", reason=b"paused (user)") != first
        ):
            raise PreflightError("The paused probe domain or QEMU process changed during admission")
        budget.check()
        return _PausedProbeFacts(
            budget.run_id, enrolled.binding.sha256, sha256(first.active).hexdigest(),
            runtime, boot, log, enrolled.output_identity,
        )

    def _qemu(
        self, enrolled: _ProbeEnrollment, domain: _ProbeDomain, budget: Budget,
        inspect_runtime: Callable[..., QemuRuntimeFacts],
    ) -> QemuRuntimeFacts:
        budget.check()
        return inspect_runtime(
            enrolled.binding, domain_name=domain.name, active_id=domain.active_id,
            kernel_path=enrolled.boot_policy.kernel.path, initrd_path=enrolled.boot_policy.initrd.path,
            policy=enrolled.qemu_policy,
        )

    def _probe_domain(self, binding: LabBinding, budget: Budget, *, state: str, reason: bytes) -> _ProbeDomain:
        def collect(command: str, limit: int, *options: str) -> bytes:
            budget.check()
            return self._query((command, "--domain", binding.domain_uuid, *options), limit)

        name, active_id = _check_domain_info(collect("dominfo", _MAX_INFO_BYTES), binding.domain_uuid, state=state)
        if collect("domstate", _MAX_INFO_BYTES, "--reason").strip() != reason:
            raise PreflightError(f"The probe domain is outside the reviewed {state} state")
        current = collect("snapshot-current", _MAX_INFO_BYTES, "--name")
        expected = binding.snapshot_name.encode("ascii")
        if current not in (expected, expected + b"\n"):
            raise PreflightError("The blank baseline is not the current snapshot during probe observation")
        return _ProbeDomain(
            name, int(active_id),
            collect("dumpxml", _MAX_XML_BYTES, "--inactive"),
            collect("snapshot-dumpxml", _MAX_XML_BYTES, "--snapshotname", binding.snapshot_name),
            collect("dumpxml", _MAX_XML_BYTES),
        )


class PausedSmokeAdmission(_ProbeObserver):
    """Check the fixed Blackout smoke profile before a separately controlled resume."""

    def check(self, enrolled: SmokeEnrollment, budget: Budget) -> PausedSmokeFacts:
        observed = self._check(
            enrolled, budget, validate_profile=validate_probe_from_baseline, inspect_runtime=inspect_qemu_runtime,
        )
        return PausedSmokeFacts(
            observed.run_id, observed.binding_sha256, observed.active_xml_sha256,
            observed.qemu, observed.boot, observed.log, observed.output_identity,
        )
