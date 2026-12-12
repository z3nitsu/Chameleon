# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the enrolled paired simulator before resume and during startup."""

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from functools import partial
from math import isfinite
from pathlib import Path
from typing import Literal

from .boot_artifacts import BootArtifactsReceipt, inspect_paused_boot_artifacts
from .connected_qemu_runtime import (
    ConnectedQemuRuntimeFacts, inspect_enrolled_qemu_tap, inspect_paired_simulator_qemu_runtime,
)
from .console_capture import (
    ActiveConsolePrefix, ConsoleCaptureError, LogIdentity, read_active_console_prefix, verify_empty_console,
)
from .controller import Budget
from .host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace, read_host_boot_id
from .libvirt_control import CommandRunner, _run_virsh
from .link_topology import LinkTopologyPolicy
from .network_smoke_direct_logs import NetworkSmokeDirectProvider
from .simulator_boot import SimulatorBootEnrollment, SimulatorImageReceipt
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_link import LinkEndpointProjection
from .simulator_paired_console import (
    PairedSimulatorConsoleReadiness, SimulatorPairedConsoleError, find_paired_simulator_readiness,
)
from .simulator_paired_definition import _enrolled_output, _require_paired_archive, validate_paired_simulator_definition
from .simulator_peer_enrollment import SimulatorPeerEnrollment
from .smoke_admission import _ProbeEnrollment, _ProbeObserver
from .tap_descriptor import TapDescriptorFacts
from .virtlogd import VirtlogdPolicy, inspect_virtlogd
from .virtualization import PreflightError


class PausedSimulatorConsoleRejected(PreflightError):
    """The reserved output could not be verified empty before simulator resume."""


class PausedSimulatorSampleChanged(PreflightError):
    """The samples bracketing the simulator boot and console checks disagree."""


class PausedSimulatorSampleThreadsChanged(PausedSimulatorSampleChanged):
    """Only the QEMU thread observations differ between the two samples."""


class SimulatorStartupConsoleRejected(PreflightError):
    """The active simulator console prefix could not be read and verified."""


class SimulatorStartupRecordsRejected(PreflightError):
    """The observed prefix failed the simulator startup record checks."""


class SimulatorLoggerChanged(PreflightError):
    """The observed logger differs from the enrolled simulator logger."""


class SimulatorTapChanged(PreflightError):
    """The running simulator's TAP differs from its paused attachment."""


class SimulatorGenerationChanged(PreflightError):
    """The running domain or process no longer matches its paused identity."""


@dataclass(frozen=True, slots=True)
class PairedSimulatorEnrollment(_ProbeEnrollment):
    """Prepared same-run simulator records and the operator's fixed host link policy."""

    topology: LinkTopologyPolicy
    simulator_boot: SimulatorBootEnrollment
    peer_enrollment: SimulatorPeerEnrollment
    image: SimulatorImageReceipt


@dataclass(frozen=True, slots=True)
class PausedPairedSimulatorFacts:
    """Stable paused observations for one simulator and its reserved console."""

    enrollment: PairedSimulatorEnrollment = field(repr=False)
    active: LinkEndpointProjection
    qemu: ConnectedQemuRuntimeFacts
    boot: BootArtifactsReceipt
    tap: TapDescriptorFacts | None = None

    @property
    def directory_identity(self) -> LogIdentity:
        return LogIdentity(self.boot.directory_filesystem_device, self.boot.directory_inode)

    def differs_only_in_threads(self, current: "PausedPairedSimulatorFacts") -> bool:
        """Classify a rejected observation without recording process details."""
        if type(current) is not PausedPairedSimulatorFacts or current.qemu.threads == self.qemu.threads:
            return False
        return replace(current, qemu=replace(current.qemu, threads=self.qemu.threads)) == self


@dataclass(frozen=True, slots=True)
class PairedSimulatorStartupPoll:
    """Retain the original startup prefix with any verified paired records."""

    paused: PausedPairedSimulatorFacts
    prefix: ActiveConsolePrefix
    ready: PairedSimulatorConsoleReadiness | None


def _require_enrollment(enrolled: PairedSimulatorEnrollment, budget: Budget) -> None:
    if (
        type(enrolled) is not PairedSimulatorEnrollment or type(enrolled.topology) is not LinkTopologyPolicy
        or type(budget) is not Budget or not isfinite(budget.deadline) or budget.run_id != enrolled.run_id
    ):
        raise PreflightError("Paired simulator observation requires a finite deadline for the enrolled run")
    budget.check()
    expected = _enrolled_output(
        enrolled.binding, enrolled.boot_policy, enrolled.run_id, enrolled.topology.link,
        enrolled.simulator_boot, enrolled.peer_enrollment, enrolled.image,
    )
    if enrolled.output_path != expected or type(enrolled.output_identity) is not LogIdentity:
        raise PreflightError("Paired simulator observation requires the current run's private console")
    _require_paired_archive(enrolled.image, enrolled.boot)


def _require_host_boot(enrolled: PairedSimulatorEnrollment, budget: Budget) -> None:
    budget.check()
    try:
        boot_id = read_host_boot_id()
    except (OSError, HostLinkIdentityError) as exc:
        raise PreflightError("The enrolled Linux boot identity is unavailable") from exc
    if boot_id != enrolled.topology.namespace.boot_id:
        raise PreflightError("The current Linux boot differs from paired link enrollment")


class PairedSimulatorObserver:
    """Read paired simulator facts under the caller's exclusive deployment lease.

    An explicitly authorized pin adds TAP attribution to both stages. Keep
    the pin on its original thread. The caller establishes durable lifecycle
    acknowledgements, host containment and the provider's exclusive serial
    association. These observations grant no resume authority.
    """

    def __init__(
        self, runner: CommandRunner = _run_virsh, *, pinned: PinnedNetworkNamespace | None = None,
        operator_authorized: bool = False, inspect_log: Callable[[Budget], object] | None = None,
    ) -> None:
        if not (
            (pinned is None and operator_authorized is False)
            or (type(pinned) is PinnedNetworkNamespace and operator_authorized is True)
        ):
            raise PreflightError("Paired TAP attribution requires an explicitly authorized namespace pin")
        if inspect_log is not None and (pinned is None or not callable(inspect_log)):
            raise PreflightError("Alternate paired logger observation requires the same authorized namespace pin")
        self._runner = runner
        self._pinned = pinned
        self._inspect_log = inspect_log

    def check_paused(self, enrolled: PairedSimulatorEnrollment, budget: Budget) -> PausedPairedSimulatorFacts:
        """Observe the selected simulator and empty console before a separately authorized resume."""
        _require_enrollment(enrolled, budget)
        active, qemu, tap = self._sample(enrolled, budget, state="paused")
        boot = inspect_paused_boot_artifacts(enrolled.boot_policy, enrolled.boot, qemu_uid=qemu.leader_uid)
        _require_paired_archive(enrolled.image, boot)
        paused = PausedPairedSimulatorFacts(enrolled, active, qemu, boot, tap)
        budget.check()
        try:
            verify_empty_console(
                Path(enrolled.output_path), expected_identity=enrolled.output_identity,
                directory_identity=paused.directory_identity, owner_uid=enrolled.boot_policy.directory_owner_uid,
                qemu_uid=qemu.leader_uid if type(enrolled.log) is NetworkSmokeDirectProvider else None,
            )
        except ConsoleCaptureError as exc:
            raise PausedSimulatorConsoleRejected(
                "The reserved paired simulator console could not be verified empty"
            ) from exc
        last = self._sample(enrolled, budget, state="paused")
        if last != (active, qemu, tap):
            active, qemu, tap = last
            current = replace(paused, active=active, qemu=qemu, tap=tap)
            message = "The paired simulator changed during the paused observation"
            if paused.differs_only_in_threads(current):
                raise PausedSimulatorSampleThreadsChanged(message)
            raise PausedSimulatorSampleChanged(message)
        return paused

    def poll_startup(
        self, enrolled: PairedSimulatorEnrollment, paused: PausedPairedSimulatorFacts, budget: Budget, *,
        previous: PairedSimulatorStartupPoll | None = None,
    ) -> PairedSimulatorStartupPoll:
        """Observe a startup prefix after an acknowledged same-run simulator resume."""
        _require_enrollment(enrolled, budget)
        if type(paused) is not PausedPairedSimulatorFacts or paused.enrollment != enrolled:
            raise PreflightError("Paired startup requires the same run's paused simulator observation")
        if (paused.tap is None) != (self._pinned is None):
            raise PreflightError("Paired startup requires the same TAP attribution scope as the paused observation")
        _require_paired_archive(enrolled.image, paused.boot)
        if previous is not None and (type(previous) is not PairedSimulatorStartupPoll or previous.paused != paused):
            raise PreflightError("The prior paired startup poll belongs to another paused generation")

        self._require_running(paused, budget)
        try:
            prefix = read_active_console_prefix(
                Path(enrolled.output_path), expected_identity=enrolled.output_identity,
                directory_identity=paused.directory_identity, owner_uid=enrolled.boot_policy.directory_owner_uid,
                max_bytes=MAX_SIMULATOR_STARTUP_BYTES, previous=None if previous is None else previous.prefix,
                qemu_uid=paused.qemu.leader_uid if type(enrolled.log) is NetworkSmokeDirectProvider else None,
            )
            budget.check()
            ready = find_paired_simulator_readiness(
                prefix.data, boot=enrolled.simulator_boot, peer=enrolled.peer_enrollment,
            )
        except ConsoleCaptureError as exc:
            raise SimulatorStartupConsoleRejected("The paired simulator startup console could not be verified") from exc
        except SimulatorPairedConsoleError as exc:
            raise SimulatorStartupRecordsRejected("The paired simulator startup console could not be verified") from exc
        self._require_running(paused, budget)
        return PairedSimulatorStartupPoll(paused, prefix, ready)

    def _sample(
        self, enrolled: PairedSimulatorEnrollment, budget: Budget, *, state: Literal["paused", "running"],
    ) -> tuple[LinkEndpointProjection, ConnectedQemuRuntimeFacts, TapDescriptorFacts | None]:
        _require_host_boot(enrolled, budget)
        reason = b"paused (user)" if state == "paused" else b"running (unpaused)"
        provider = _ProbeObserver(partial(self._runner, budget=budget))
        domain = provider._probe_domain(enrolled.binding, budget, state=state, reason=reason)
        definition = validate_paired_simulator_definition(
            enrolled.binding, baseline_xml=enrolled.baseline_xml, snapshot_xml=domain.snapshot,
            boot_policy=enrolled.boot_policy, run_id=enrolled.run_id, link_policy=enrolled.topology.link,
            simulator_boot=enrolled.simulator_boot, peer_enrollment=enrolled.peer_enrollment, image=enrolled.image,
            inactive_xml=domain.inactive, inactive_sha256=enrolled.inactive_sha256,
            active_xml=domain.active, active_id=domain.active_id,
        )
        active = definition.active
        if active is None:
            raise PreflightError("The paired simulator requires an active endpoint projection")
        budget.check()
        kernel = enrolled.boot_policy.kernel.path
        initrd = enrolled.boot_policy.initrd.path
        tap = None
        if self._pinned is None:
            qemu = inspect_paired_simulator_qemu_runtime(
                active, enrolled.binding, domain_name=domain.name, kernel_path=kernel, initrd_path=initrd,
                policy=enrolled.qemu_policy, after_resume=state == "running",
            )
        else:
            attached = inspect_enrolled_qemu_tap(
                active, enrolled.binding, domain_name=domain.name, kernel_path=kernel, initrd_path=initrd,
                policy=enrolled.qemu_policy, topology=enrolled.topology, pinned=self._pinned, budget=budget,
                operator_authorized=True, after_resume=state == "running",
            )
            qemu, tap = attached.runtime, attached.descriptor
        budget.check()
        if self._inspect_log is None:
            if type(enrolled.log_policy) is not VirtlogdPolicy:
                raise PreflightError("Paired simulator observation requires a qualified observer for its logging policy")
            log = inspect_virtlogd(enrolled.log_policy)
        else:
            log = self._inspect_log(budget)
        if type(log) is not type(enrolled.log) or log != enrolled.log:
            raise SimulatorLoggerChanged("The logger identity or bounds changed during paired simulator observation")
        _require_host_boot(enrolled, budget)
        budget.check()
        return active, qemu, tap

    def _require_running(self, paused: PausedPairedSimulatorFacts, budget: Budget) -> None:
        active, qemu, tap = self._sample(paused.enrollment, budget, state="running")
        if tap != paused.tap:
            raise SimulatorTapChanged("The running simulator's TAP differs from its paused attachment observation")
        previous = paused.qemu
        # Scheduling can create or retire workers after resume. Every sample
        # independently verifies the complete observed group and its leader.
        if active != paused.active or (
            qemu.domain_name, qemu.pid, qemu.start_ticks, qemu.leader_uid, qemu.leader_apparmor_label, qemu.link.identity,
        ) != (
            previous.domain_name, previous.pid, previous.start_ticks, previous.leader_uid,
            previous.leader_apparmor_label, previous.link.identity,
        ):
            raise SimulatorGenerationChanged("The running paired simulator differs from its paused generation")
