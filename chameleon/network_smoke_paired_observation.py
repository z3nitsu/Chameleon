# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the enrolled paired network-smoke analysis domain while paused."""

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from functools import partial
from math import isfinite
from pathlib import Path

from .boot_artifacts import BootArtifactReceipt, BootArtifactsReceipt, inspect_paused_boot_artifacts
from .connected_qemu_runtime import ConnectedQemuRuntimeFacts, ConnectedQemuTapFacts, inspect_network_smoke_paired_qemu_tap
from .console_capture import ConsoleCaptureError, LogIdentity, verify_empty_console
from .controller import Budget
from .host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from .libvirt_control import CommandRunner, _run_virsh
from .link_topology import LinkTopologyPolicy
from .network_smoke_definition import _enrolled_profile, validate_network_smoke_definition
from .network_smoke_direct_logs import NetworkSmokeDirectProvider
from .network_smoke_enrollment import AnalysisPeerEnrollment, NetworkSmokeBuildReceipt
from .simulator_link import LinkEndpointProjection, LinkRole
from .smoke_admission import _ProbeEnrollment, _ProbeObserver
from .tap_descriptor import TapDescriptorFacts
from .virtualization import PreflightError


class PausedAnalysisConsoleRejected(PreflightError):
    """The reserved output could not be verified empty before analysis resume."""


class AnalysisTapMismatch(PreflightError):
    """The observed QEMU TAP does not match the enrolled analysis endpoint."""


class AnalysisLoggerChanged(PreflightError):
    """The observed logger differs from the enrolled analysis logger."""


class PausedAnalysisSampleChanged(PreflightError):
    """The samples bracketing the analysis boot and console checks disagree."""


class PausedAnalysisSampleThreadsChanged(PausedAnalysisSampleChanged):
    """Only the QEMU thread observations differ between the two samples."""


@dataclass(frozen=True, slots=True)
class PairedNetworkSmokeEnrollment[LogPolicyT, LogFactsT](_ProbeEnrollment[LogPolicyT, LogFactsT]):
    """Prepared analysis boot, logging, and connected-link identities for one run."""

    topology: LinkTopologyPolicy
    peer_enrollment: AnalysisPeerEnrollment
    image: NetworkSmokeBuildReceipt


@dataclass(frozen=True, slots=True)
class PausedPairedNetworkSmokeFacts[LogPolicyT, LogFactsT]:
    """Paused observations scoped to the paired analysis role and run."""

    enrollment: PairedNetworkSmokeEnrollment[LogPolicyT, LogFactsT] = field(repr=False)
    active: LinkEndpointProjection
    attachment: ConnectedQemuTapFacts
    boot: BootArtifactsReceipt
    log: LogFactsT

    @property
    def active_xml_sha256(self) -> str:
        return self.active.domain_xml_sha256

    @property
    def qemu(self) -> ConnectedQemuRuntimeFacts:
        return self.attachment.runtime

    @property
    def tap(self) -> TapDescriptorFacts:
        return self.attachment.descriptor

    @property
    def directory_identity(self) -> LogIdentity:
        return LogIdentity(self.boot.directory_filesystem_device, self.boot.directory_inode)

    def differs_only_in_threads(self, current: "PausedPairedNetworkSmokeFacts") -> bool:
        """Classify a rejected observation without recording process details."""
        if type(current) is not PausedPairedNetworkSmokeFacts or current.qemu.threads == self.qemu.threads:
            return False
        runtime = replace(current.qemu, threads=self.qemu.threads)
        return replace(current, attachment=replace(current.attachment, runtime=runtime)) == self


def _require_archive(image: NetworkSmokeBuildReceipt, boot: BootArtifactsReceipt) -> None:
    if (
        type(boot) is not BootArtifactsReceipt or type(boot.initrd) is not BootArtifactReceipt
        or boot.initrd.sha256 != image.archive_sha256 or boot.initrd.file_bytes != image.archive_bytes
    ):
        raise PreflightError("The analysis boot receipt differs from the enrolled paired image")


class PairedNetworkSmokeObserver[LogFactsT]:
    """Sample the analysis role under a caller-held deployment lease.

    The runner targets the enrolled local provider. The log callback returns
    stable, immutable facts previously observed for this run. The caller owns
    provider routing, hard log bounds, console writer attribution, link
    containment and lifecycle authorization. Keep the namespace pin on its
    original thread and exclude concurrent resource changes through admission.
    """

    def __init__(
        self, runner: CommandRunner = _run_virsh, *, pinned: PinnedNetworkNamespace,
        inspect_log: Callable[[Budget], LogFactsT], operator_authorized: bool,
    ) -> None:
        if (
            operator_authorized is not True or type(pinned) is not PinnedNetworkNamespace
            or not callable(inspect_log) or not callable(runner)
        ):
            raise PreflightError("Paired analysis requires authorized TAP attribution and an enrolled log observer")
        self._runner = runner
        self._pinned = pinned
        self._inspect_log = inspect_log

    def check_paused[LogPolicyT](
        self, enrolled: PairedNetworkSmokeEnrollment[LogPolicyT, LogFactsT], budget: Budget,
    ) -> PausedPairedNetworkSmokeFacts[LogPolicyT, LogFactsT]:
        """Verify the expected paused domain, live TAP, boot, and fresh console."""
        if (
            type(enrolled) is not PairedNetworkSmokeEnrollment or type(enrolled.topology) is not LinkTopologyPolicy
            or type(budget) is not Budget or type(budget.deadline) not in (int, float)
            or (type(budget.deadline) is float and not isfinite(budget.deadline)) or budget.run_id != enrolled.run_id
        ):
            raise PreflightError("Paired analysis requires a finite deadline for the enrolled run")
        budget.check()
        if self._pinned.identity != enrolled.topology.namespace:
            raise PreflightError("The analysis namespace pin differs from the enrolled link")
        output, _ = _enrolled_profile(
            enrolled.binding, enrolled.boot_policy, enrolled.run_id, enrolled.image, enrolled.topology.link,
            enrolled.peer_enrollment,
        )
        if enrolled.output_path != output or type(enrolled.output_identity) is not LogIdentity or enrolled.log is None:
            raise PreflightError("Paired analysis requires the enrolled run's private console and logging facts")
        _require_archive(enrolled.image, enrolled.boot)

        provider = _ProbeObserver(partial(self._runner, budget=budget))
        first = self._sample(enrolled, provider, budget)
        active, attachment, log = first
        boot = inspect_paused_boot_artifacts(enrolled.boot_policy, enrolled.boot, qemu_uid=attachment.runtime.leader_uid)
        _require_archive(enrolled.image, boot)
        paused = PausedPairedNetworkSmokeFacts(enrolled, active, attachment, boot, log)
        budget.check()
        try:
            verify_empty_console(
                Path(output), expected_identity=enrolled.output_identity, directory_identity=paused.directory_identity,
                owner_uid=enrolled.boot_policy.directory_owner_uid,
                qemu_uid=attachment.runtime.leader_uid if type(log) is NetworkSmokeDirectProvider else None,
            )
        except ConsoleCaptureError as exc:
            raise PausedAnalysisConsoleRejected("The paired analysis output-only console could not be verified empty") from exc
        last = self._sample(enrolled, provider, budget)
        if last != first:
            active, attachment, log = last
            current = replace(paused, active=active, attachment=attachment, log=log)
            if paused.differs_only_in_threads(current):
                raise PausedAnalysisSampleThreadsChanged("The analysis QEMU threads changed during paused observation")
            raise PausedAnalysisSampleChanged("The paired analysis domain or QEMU TAP changed during paused observation")
        return paused

    def _recheck_scope(self, budget: Budget) -> None:
        budget.check()
        try:
            self._pinned.recheck()
        except HostLinkIdentityError as exc:
            raise PreflightError("The enrolled analysis host boot or namespace changed during observation") from exc
        budget.check()

    def _sample[LogPolicyT](
        self, enrolled: PairedNetworkSmokeEnrollment[LogPolicyT, LogFactsT], provider: _ProbeObserver, budget: Budget,
    ) -> tuple[LinkEndpointProjection, ConnectedQemuTapFacts, LogFactsT]:
        self._recheck_scope(budget)
        domain = provider._probe_domain(enrolled.binding, budget, state="paused", reason=b"paused (user)")
        definition = validate_network_smoke_definition(
            enrolled.binding, baseline_xml=enrolled.baseline_xml, snapshot_xml=domain.snapshot,
            boot_policy=enrolled.boot_policy, run_id=enrolled.run_id, image=enrolled.image,
            inactive_xml=domain.inactive, inactive_sha256=enrolled.inactive_sha256, active_xml=domain.active,
            active_id=domain.active_id, link_policy=enrolled.topology.link, peer_enrollment=enrolled.peer_enrollment,
        )
        active = definition.active
        if active is None:
            raise PreflightError("Paired analysis requires an active endpoint projection")
        budget.check()
        attachment = inspect_network_smoke_paired_qemu_tap(
            active, enrolled.binding, domain_name=domain.name, kernel_path=enrolled.boot_policy.kernel.path,
            initrd_path=enrolled.boot_policy.initrd.path, policy=enrolled.qemu_policy, topology=enrolled.topology,
            pinned=self._pinned, budget=budget, operator_authorized=True,
        )
        if (
            type(attachment) is not ConnectedQemuTapFacts or attachment.role is not LinkRole.ANALYSIS
            or attachment.run_id != budget.run_id or attachment.binding_sha256 != enrolled.binding.sha256
            or attachment.link_policy_sha256 != enrolled.topology.link.sha256
            or type(attachment.runtime) is not ConnectedQemuRuntimeFacts or type(attachment.descriptor) is not TapDescriptorFacts
            or attachment.runtime.link.arguments.domain_xml_sha256 != active.domain_xml_sha256
            or attachment.descriptor.namespace != enrolled.topology.namespace
            or attachment.descriptor.link.ifindex != enrolled.topology.analysis_ifindex
        ):
            raise AnalysisTapMismatch("The observed QEMU TAP does not belong to the enrolled analysis endpoint")
        budget.check()
        log = self._inspect_log(budget)
        if type(log) is not type(enrolled.log) or log != enrolled.log:
            raise AnalysisLoggerChanged("The paired analysis logging identity or bounds changed after run preparation")
        self._recheck_scope(budget)
        return active, attachment, log
