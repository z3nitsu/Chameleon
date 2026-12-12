# SPDX-License-Identifier: GPL-3.0-or-later
"""Domain-local lifecycle under one already-registered paired deployment lease."""

from collections.abc import Callable
from dataclasses import asdict, dataclass
from functools import partial
from hashlib import sha256
from math import isfinite
from pathlib import PurePosixPath
from time import monotonic, sleep
from typing import ClassVar

from .boot_artifacts import BootArtifactsPolicy
from .connected_qemu_runtime import (
    ConnectedQemuRuntimeFacts, inspect_network_smoke_paired_qemu_runtime, inspect_paired_simulator_qemu_runtime,
)
from .console_capture import ConsoleCaptureResult, LogIdentity
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .evidence_manifest import canonical_json
from .host_link_identity import HostLinkIdentityError, pin_network_namespace, read_host_boot_id
from .libvirt_control import CommandRunner, _READ_VIRSH, _VIRSH, _run_virsh
from .link_topology import LinkTopologyPolicy
from .network_smoke_definition import (
    network_smoke_console_path, prepare_network_smoke_definition, validate_network_smoke_definition,
)
from .network_smoke_direct_logs import NetworkSmokeDirectProvider
from .network_smoke_enrollment import AnalysisPeerEnrollment, NetworkSmokeBuildReceipt, enroll_analysis_peer
from .network_smoke_paired_observation import (
    AnalysisLoggerChanged, AnalysisTapMismatch, PairedNetworkSmokeEnrollment, PairedNetworkSmokeObserver,
    PausedAnalysisConsoleRejected, PausedAnalysisSampleChanged, PausedAnalysisSampleThreadsChanged, PausedPairedNetworkSmokeFacts,
)
from .paired_direct_logs import PairedDirectLogPolicy, inspect_paired_direct_provider
from .probe_profile import NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
from .qemu_console_attachment import (
    DirectConsoleAttachment, PairedNetworkSmokeDirectConsoleAttachment, inspect_network_smoke_paired_direct_console,
    inspect_paired_direct_console,
)
from .qemu_diagnostic_log import QemuDiagnosticLog, inspect_qemu_diagnostic_log
from .qemu_runtime import QemuProcessPolicy
from .simulator_boot import SimulatorBootEnrollment, SimulatorImageReceipt
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_link import LinkEndpointProjection, LinkRole
from .simulator_paired_definition import prepare_paired_simulator_definition, validate_paired_simulator_definition
from .simulator_paired_observation import (
    PairedSimulatorEnrollment, PairedSimulatorObserver, PausedPairedSimulatorFacts, PausedSimulatorConsoleRejected,
    PausedSimulatorSampleChanged, PausedSimulatorSampleThreadsChanged, SimulatorLoggerChanged,
)
from .simulator_peer_enrollment import SimulatorPeerEnrollment, enroll_simulator_peer
from .simulator_probe_definition import simulator_probe_console_path
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from .smoke_control import _DirectBootLab, _DirectBootLibvirtControl, _define_xml, _generation
from .smoke_definition import _PreparedProbeDefinition, _recover_probe_console
from .smoke_journal import Mutation, MutationIntent, SmokeJournal, SmokeRunIdentity
from .storage import StoragePolicy
from .virtualization import LabBinding, PreflightError, _DIGEST, _MAX_XML_BYTES


class LocalAnalysisConsoleRejected(ContainmentRejected):
    """The domain-local analysis check could not verify an empty console."""


class LocalAnalysisTapMismatch(ContainmentRejected):
    """The analysis TAP differs from its local enrollment."""


class LocalAnalysisLoggerChanged(ContainmentRejected):
    """The analysis logger differs from its local enrollment."""


class LocalAnalysisSampleChanged(ContainmentRejected):
    """The local analysis samples bracketing the boot and console checks disagree."""


class LocalAnalysisSampleThreadsChanged(LocalAnalysisSampleChanged):
    """Only analysis thread observations differ between local samples."""


class LocalSimulatorConsoleRejected(ContainmentRejected):
    """The domain-local simulator check could not verify an empty console."""


class LocalSimulatorLoggerChanged(ContainmentRejected):
    """The simulator logger differs from its local enrollment."""


class LocalSimulatorSampleChanged(ContainmentRejected):
    """The local simulator samples bracketing the boot and console checks disagree."""


class LocalSimulatorSampleThreadsChanged(LocalSimulatorSampleChanged):
    """Only simulator thread observations differ between local samples."""


class LocalAnalysisChanged(ContainmentRejected):
    """The completed local analysis recheck differs from its original pause."""


class LocalAnalysisThreadsChanged(LocalAnalysisChanged):
    """Only analysis thread observations changed since the original pause."""


class LocalSimulatorChanged(ContainmentRejected):
    """The completed local simulator recheck differs from its original pause."""


class LocalSimulatorThreadsChanged(LocalSimulatorChanged):
    """Only simulator thread observations changed since the original pause."""


# Controller diagnostics retain exception types. Only reviewed observations
# get a more specific refusal, without exposing provider text or process data.
_LOCAL_PAUSE_REJECTIONS: dict[type[PreflightError], type[ContainmentRejected]] = {
    PausedAnalysisConsoleRejected: LocalAnalysisConsoleRejected,
    AnalysisTapMismatch: LocalAnalysisTapMismatch,
    AnalysisLoggerChanged: LocalAnalysisLoggerChanged,
    PausedAnalysisSampleChanged: LocalAnalysisSampleChanged,
    PausedAnalysisSampleThreadsChanged: LocalAnalysisSampleThreadsChanged,
    PausedSimulatorConsoleRejected: LocalSimulatorConsoleRejected,
    SimulatorLoggerChanged: LocalSimulatorLoggerChanged,
    PausedSimulatorSampleChanged: LocalSimulatorSampleChanged,
    PausedSimulatorSampleThreadsChanged: LocalSimulatorSampleThreadsChanged,
}


@dataclass(frozen=True, slots=True, kw_only=True)
class _PairedDomainLab(_DirectBootLab[PairedDirectLogPolicy]):
    topology: LinkTopologyPolicy
    peer_boot: BootArtifactsPolicy
    deployment_sha256: str
    role: ClassVar[LinkRole]

    def __post_init__(self) -> None:
        if (
            type(self.binding) is not LabBinding or type(self.storage) is not StoragePolicy
            or type(self.log) is not PairedDirectLogPolicy
            or type(self.topology) is not LinkTopologyPolicy or type(self.boot) is not BootArtifactsPolicy
            or type(self.peer_boot) is not BootArtifactsPolicy or type(self.qemu) is not QemuProcessPolicy
            or type(self.deployment_sha256) is not str or not _DIGEST.fullmatch(self.deployment_sha256)
        ):
            raise PreflightError("Paired control requires typed physical, boot, link and provider enrollment")
        _DirectBootLab.__post_init__(self)
        analysis, simulator = self.boot_policies
        logs = self.log.provider.logs
        endpoint = self.topology.link.analysis if self.role is LinkRole.ANALYSIS else self.topology.link.simulator
        if (
            self.binding.domain_uuid != endpoint.domain_uuid
            or self.topology.namespace.boot_id != logs.serial.host_boot_id
            or (analysis.directory, analysis.directory_owner_uid) != (logs.serial.directory, logs.serial.directory_owner_uid)
            or (simulator.directory, simulator.directory_owner_uid) != (
                self.log.simulator_serial.directory, self.log.simulator_serial.directory_owner_uid,
            )
            or self.storage.filesystem_device in {
                policy.directory_identity.device for policy in (logs.serial, self.log.simulator_serial, logs.diagnostics)
            }
        ):
            raise PreflightError("The domain role, boot paths or storage differ from the paired provider enrollment")

    @property
    def boot_policies(self) -> tuple[BootArtifactsPolicy, BootArtifactsPolicy]:
        return (self.boot, self.peer_boot) if self.role is LinkRole.ANALYSIS else (self.peer_boot, self.boot)

    @property
    def sha256(self) -> str:
        """Identity for the distinct durable mutation journal of this role."""
        return sha256(canonical_json({
            "profile": "paired-domain-control-v1", "role": self.role.value, **self._policy_document(),
            "deployment_sha256": self.deployment_sha256, "topology": asdict(self.topology),
            "peer_boot": asdict(self.peer_boot), "image": self.image.to_dict(), "peer_enrollment_sha256": self.peer_enrollment.sha256,
        })).hexdigest()


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedAnalysisLab(_PairedDomainLab):
    """Fixed paired network-smoke image and its native analysis endpoint."""

    role: ClassVar[LinkRole] = LinkRole.ANALYSIS
    image: NetworkSmokeBuildReceipt
    peer_enrollment: AnalysisPeerEnrollment

    def __post_init__(self) -> None:
        _PairedDomainLab.__post_init__(self)
        if (
            type(self.image) is not NetworkSmokeBuildReceipt or self.image.mode != "paired"
            or self.image.kernel_command_line != NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
            or type(self.peer_enrollment) is not AnalysisPeerEnrollment
            or self.peer_enrollment != enroll_analysis_peer(self.topology.link)
            or self.image.peer_enrollment_sha256 != self.peer_enrollment.sha256
            or self.image.archive_sha256 != self.boot.initrd.sha256
        ):
            raise PreflightError("Paired control requires the enrolled network-smoke analysis image")


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedSimulatorLab(_PairedDomainLab):
    """Fixed paired provider image and its native simulator endpoint."""

    role: ClassVar[LinkRole] = LinkRole.SIMULATOR
    image: SimulatorImageReceipt
    peer_enrollment: SimulatorPeerEnrollment
    simulator_boot: SimulatorBootEnrollment

    def __post_init__(self) -> None:
        _PairedDomainLab.__post_init__(self)
        if (
            type(self.image) is not SimulatorImageReceipt or type(self.simulator_boot) is not SimulatorBootEnrollment
            or type(self.peer_enrollment) is not SimulatorPeerEnrollment
            or self.peer_enrollment != enroll_simulator_peer(self.simulator_boot, self.topology.link)
            or self.image.peer_enrollment_sha256 != self.peer_enrollment.sha256
            or self.image.enrollment_sha256 != self.simulator_boot.sha256
            or self.image.archive_sha256 != self.boot.initrd.sha256
        ):
            raise PreflightError("Paired control requires the enrolled simulator provider image")


type PairedDomainPause = PausedPairedNetworkSmokeFacts[PairedDirectLogPolicy, NetworkSmokeDirectProvider] | PausedPairedSimulatorFacts
type _Enrollment = PairedNetworkSmokeEnrollment[PairedDirectLogPolicy, NetworkSmokeDirectProvider] | PairedSimulatorEnrollment
type _Serial = DirectConsoleAttachment | PairedNetworkSmokeDirectConsoleAttachment


@dataclass(frozen=True, slots=True)
class _LocalPause:
    observed: PairedDomainPause

    @property
    def run_id(self) -> str:
        return self.observed.enrollment.run_id

    @property
    def qemu(self) -> ConnectedQemuRuntimeFacts:
        return self.observed.qemu


@dataclass(frozen=True, slots=True)
class PairedResumeRequest:
    """Exact local paused process and writer identities for the coordinator check."""

    run_id: str
    role: LinkRole
    deployment_sha256: str
    paused: PairedDomainPause
    serial: _Serial
    diagnostics: QemuDiagnosticLog[ConnectedQemuRuntimeFacts]


@dataclass(frozen=True, slots=True)
class PairedResumeAuthorization:
    """Coordinator acknowledgement of its fresh checks for exactly this request."""

    request: PairedResumeRequest


class PairedDomainControl(_DirectBootLibvirtControl[PairedAnalysisLab | PairedSimulatorLab, _Enrollment, _LocalPause]):
    """Operate one of the two enrolled domains under the coordinator's sole lease."""

    def __init__(
        self, lab: PairedAnalysisLab | PairedSimulatorLab, journal: SmokeJournal, *, operator_authorized: bool,
        require_mutation: Callable[[LinkRole, str, Mutation], None], runner: CommandRunner = _run_virsh,
    ) -> None:
        if operator_authorized is not True or type(lab) not in (PairedAnalysisLab, PairedSimulatorLab) or (
            not callable(require_mutation) or not callable(runner)
        ):
            raise ContainmentRejected("Paired control requires explicit authorization and its coordinator's mutation gate")
        endpoint = lab.log.provider.uri

        def run_bound(argv: tuple[str, ...], limit: int, budget: Budget) -> bytes:
            if not any(argv[:len(prefix)] == prefix for prefix in (_READ_VIRSH, _VIRSH)):
                raise ContainmentRejected("Paired control permits only its dedicated local provider")
            return runner((*argv[:2], endpoint, *argv[3:]), limit, budget)

        super().__init__(lab, journal, deployment_sha256=lab.sha256, runner=run_bound,
                         define=partial(_define_xml, connection_uri=endpoint), qemu_sha256=lab.log.provider.logs.qemu_sha256)
        self._definition_operation = (
            Mutation.DEFINE_NETWORK_SMOKE if lab.role is LinkRole.ANALYSIS else Mutation.DEFINE_SIMULATOR_PROBE
        )
        self._require_mutation = require_mutation
        self._expected_provider: NetworkSmokeDirectProvider | None = None
        self._running: PairedResumeRequest | None = None

    @property
    def _paused_operations(self) -> tuple[Mutation, ...]:
        return Mutation.RESTORE, self._definition_operation, Mutation.START_PAUSED

    def _host_boot(self, budget: Budget) -> str:
        if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not isfinite(budget.deadline):
            raise ContainmentRejected("Paired control requires a finite run deadline")
        budget.check()
        try:
            host_boot = read_host_boot_id()
        except (HostLinkIdentityError, OSError) as exc:
            raise ContainmentRejected("The current Linux boot could not be established") from exc
        if host_boot != self.lab.topology.namespace.boot_id:
            raise ContainmentRejected("The Linux boot differs from paired deployment enrollment")
        budget.check()
        return host_boot

    def _require_current_boot(self, budget: Budget) -> None:
        self._journal.require_settled()
        self._journal.require_host_boot(budget.run_id, self._host_boot(budget))

    def _inspect_logger(self, budget: Budget) -> NetworkSmokeDirectProvider:
        self._host_boot(budget)
        provider = inspect_paired_direct_provider(
            self.lab.log, *self.lab.boot_policies, budget,
            expected_network_namespace=self.lab.topology.namespace, operator_authorized=True,
        )
        if provider.endpoint.uri != self.lab.log.provider.uri or (
            self._expected_provider is not None and provider != self._expected_provider
        ):
            rejection = LocalAnalysisLoggerChanged if self.lab.role is LinkRole.ANALYSIS else LocalSimulatorLoggerChanged
            raise rejection("The direct provider differs from the enrolled paired endpoint or pre-start observation")
        return provider

    def _verify_provider(self, budget: Budget) -> None:
        self._inspect_logger(budget)
        link = self.lab.topology.link
        expected = sorted(role.domain_uuid.encode("ascii") for role in (link.analysis, link.simulator))
        if sorted(self._read(("list", "--all", "--uuid"), budget).split()) != expected:
            raise ContainmentRejected("The paired provider inventory differs from the two enrolled domains")

    def _begin_mutation(
        self, operation: Mutation, budget: Budget, *, recheck: Callable[[], None] | None = None,
    ) -> MutationIntent:
        self._require_current_boot(budget)
        self._verify_provider(budget)
        budget.check()
        if self._require_mutation(self.lab.role, budget.run_id, operation) is not None:
            raise ContainmentRejected("The paired coordinator did not acknowledge its mutation gate")
        if recheck is not None:
            recheck()
        budget.check()
        return self._journal.begin(budget.run_id, operation)

    def verify_idle(self, budget: Budget) -> bool:
        self._journal.require_settled()
        self._verify_provider(budget)
        return super().verify_idle(budget)

    def restore(self, budget: Budget) -> None:
        self._prepared = self._running = None
        host_boot = self._host_boot(budget)
        self._journal.require_settled()
        if self._journal.acknowledged_operations(budget.run_id) or self._journal.identity(budget.run_id) is not None:
            raise ContainmentRejected("Paired restore requires a fresh run")
        self._verify_provider(budget)
        self._journal.bind_host_boot(budget.run_id, host_boot)
        super().restore(budget)

    def prepare_start(self, budget: Budget, *, provider: NetworkSmokeDirectProvider) -> PairedDomainPause:
        """Define and start the enrolled role paused under the coordinator's pre-start scope."""
        self._prepared = None
        self._journal.require_settled()
        self._host_boot(budget)
        if type(provider) is not NetworkSmokeDirectProvider or self._journal.acknowledged_operations(budget.run_id) != (Mutation.RESTORE,):
            raise ContainmentRejected("Paired start requires an acknowledged same-run restore and the pre-start provider")
        self._require_current_boot(budget)
        self._expected_provider = provider
        try:
            self._verify_provider(budget)
            return super().prepare_start(budget).observed
        finally:
            self._expected_provider = None

    def resume(
        self, budget: Budget, paused: PairedDomainPause, *,
        authorize: Callable[[PairedResumeRequest, Budget], PairedResumeAuthorization],
    ) -> None:
        """Consume the prepared observation and invoke the coordinator's current checks."""
        accepted: PairedResumeRequest | None = None

        def confirm(current: _LocalPause, current_budget: Budget) -> None:
            nonlocal accepted
            request = self._observe_writers(current.observed, current_budget)
            returned = authorize(request, current_budget)
            if type(returned) is not PairedResumeAuthorization or returned.request != request:
                raise ContainmentRejected("Paired resume requires the coordinator's current exact authorization")
            self._require_current_boot(current_budget)
            self._require_paused_identity(current_budget, current.observed)
            generation = _generation(current.qemu)
            if self._active_runtime(current.qemu.domain_name, generation.active_id, current_budget) != current.qemu:
                raise ContainmentRejected("The paused paired process changed during coordinator authorization")
            accepted = request

        try:
            self._require_current_boot(budget)
            if not callable(authorize) or self._prepared is None or self._prepared[1].observed != paused or (
                self._journal.acknowledged_operations(budget.run_id) != self._paused_operations
            ):
                raise ContainmentRejected("Paired resume requires a fresh, acknowledged same-run pause and authorization")
            self._expected_provider = paused.enrollment.log
            self._verify_provider(budget)
            self._require_paused_identity(budget, paused)
            self._resume(budget, self._prepared[1], authorize=confirm)
        finally:
            self._prepared = self._expected_provider = None
            # Cancellation can arrive after the provider acknowledgement is durable.
            if accepted is not None and self._journal.acknowledged_operations(accepted.run_id) == (
                *self._paused_operations, Mutation.RESUME,
            ):
                self._running = accepted

    def _require_paused_identity(self, budget: Budget, paused: PairedDomainPause) -> None:
        enrolled = paused.enrollment
        generation = _generation(paused.qemu)
        if (
            enrolled.run_id != budget.run_id or enrolled.binding != self.lab.binding
            or self._journal.identity(budget.run_id) != SmokeRunIdentity(
                enrolled.output_identity, paused.directory_identity, enrolled.inactive_sha256, generation,
            )
            or self._status(budget) != (b"paused (user)", paused.qemu.domain_name, generation.active_id)
            or sha256(self._domain(("dumpxml",), budget, _MAX_XML_BYTES)).hexdigest() != paused.active.domain_xml_sha256
        ):
            raise ContainmentRejected("The paused provider domain differs from the enrolled paired generation")

    def _observe_writers(self, paused: PairedDomainPause, budget: Budget) -> PairedResumeRequest:
        self._require_paused_identity(budget, paused)
        provider = self._inspect_logger(budget)
        enrolled = paused.enrollment
        if provider != enrolled.log:
            raise ContainmentRejected("The paused log provider differs from its pre-start observation")
        arguments = dict(
            domain_name=paused.qemu.domain_name, boot_policy=self.lab.boot, qemu_policy=self.lab.qemu,
            topology=self.lab.topology, qemu_sha256=self.lab.log.provider.logs.qemu_sha256,
            output=enrolled.output_identity, directory=paused.directory_identity, budget=budget, operator_authorized=True,
        )
        if self.lab.role is LinkRole.ANALYSIS:
            serial = inspect_network_smoke_paired_direct_console(
                paused.active, enrolled.binding, active_id=paused.active.active_id, **arguments,
            )
            storage = provider.endpoint.serial_storage
        else:
            serial = inspect_paired_direct_console(paused.active, enrolled.binding, **arguments)
            storage = provider.endpoint.peer_serial_storage
        if storage is None or (
            serial.run_id, serial.host_boot_id, serial.binding_sha256, serial.runtime,
            serial.directory, serial.output, serial.mount_id, serial.output.device,
        ) != (
            budget.run_id, storage.host_boot_id, enrolled.binding.sha256, paused.qemu,
            storage.directory_identity, enrolled.output_identity, storage.mount_id, storage.directory_identity.device,
        ):
            raise ContainmentRejected("The paired serial writer differs from the enrolled cap or paused process")
        self._require_started_qemu(serial.executable)
        sink = provider.endpoint.diagnostics_storage
        diagnostics = inspect_qemu_diagnostic_log(
            serial.runtime, serial.executable, host_boot_id=sink.host_boot_id, directory_path=sink.directory,
            directory=sink.directory_identity, mount_id=sink.mount_id, serial=serial.output,
            budget=budget, operator_authorized=True,
        )
        self._require_paused_identity(budget, paused)
        if self._inspect_logger(budget) != provider:
            raise ContainmentRejected("The direct provider changed during paused log attribution")
        return PairedResumeRequest(budget.run_id, self.lab.role, self.lab.deployment_sha256, paused, serial, diagnostics)

    def _admitted_identity(self, run_id: str, paused: PairedDomainPause) -> SmokeRunIdentity | None:
        running = self._running
        if running is None or running.run_id != run_id or running.paused != paused:
            return None
        identity = self._journal.identity(run_id)
        resumed = (*self._paused_operations, Mutation.RESUME)
        if (
            identity != SmokeRunIdentity(paused.enrollment.output_identity, paused.directory_identity,
                                         paused.enrollment.inactive_sha256, _generation(paused.qemu))
            or self._journal.acknowledged_operations(run_id) not in (resumed, (*resumed, Mutation.STOP))
        ):
            return None
        return identity

    def has_admitted_resume(self, run_id: str, paused: PairedDomainPause) -> bool:
        """Check retained writer attribution and the settled role journal without querying libvirt."""
        return self._admitted_identity(run_id, paused) is not None and self._journal.pending() is None

    def _require_admitted(self, budget: Budget, paused: PairedDomainPause) -> SmokeRunIdentity:
        self._require_current_boot(budget)
        identity = self._admitted_identity(budget.run_id, paused)
        if identity is None:
            raise ContainmentRejected("Paired observation requires the same-run acknowledged attributed resume")
        return identity

    def is_naturally_stopped(self, budget: Budget, paused: PairedDomainPause) -> bool:
        """Recognize a settled natural shutdown of the original resumed role."""
        identity = self._require_admitted(budget, paused)
        reason, name, active = self._status(budget)
        if active is not None:
            self._require_running_status(paused, reason, name, active)
            return False
        if name != paused.qemu.domain_name or reason != b"shut off (shutdown)":
            raise ContainmentRejected("The original paired process did not report a natural shutdown")
        self._verify_provider(budget)
        self._verify_stopped_probe(budget, identity)
        if self._status(budget) != (reason, name, None):
            raise ContainmentRejected("The paired process changed during its natural shutdown check")
        self._require_admitted(budget, paused)
        return True

    def wait_for_shutdown(
        self, budget: Budget, paused: PairedDomainPause, *, poll: Callable[[Budget], object] | None = None,
    ) -> bool:
        """Check the admitted generation until the enrolled domain is verified off."""
        identity = self._require_admitted(budget, paused)
        self._verify_provider(budget)
        while True:
            self._require_current_boot(budget)
            try:
                reason, name, active = self._status(budget)
            except PreflightError:
                # A graceful exit may land between domstate and dominfo.
                reason, name, active = self._status(budget)
            if active is None:
                self._verify_stopped_probe(budget, identity)
                self._require_current_boot(budget)
                return reason == b"shut off (shutdown)"
            self._require_running_status(paused, reason, name, active)
            try:
                first = self._active_runtime(name, active, budget)
                self._require_running_runtime(first, paused, identity)
                final, next_name, next_active = self._status(budget)
                if next_active is None:
                    continue
                self._require_running_status(paused, final, next_name, next_active)
                last = self._active_runtime(next_name, next_active, budget)
            except PreflightError:
                if self._status(budget)[2] is None:
                    continue
                raise
            self._require_running_runtime(last, paused, identity)
            if poll is not None:
                poll(budget)
            budget.check()
            sleep(min(0.1, max(0, budget.deadline - monotonic())))

    @staticmethod
    def _require_running_runtime(
        runtime: ConnectedQemuRuntimeFacts, paused: PairedDomainPause, identity: SmokeRunIdentity,
    ) -> None:
        if _generation(runtime) != identity.process or runtime.link.identity != paused.qemu.link.identity:
            raise ContainmentRejected("The running paired process generation or invocation changed")

    @staticmethod
    def _require_running_status(paused: PairedDomainPause, reason: bytes, name: str, active: int) -> None:
        if (name, active) != (paused.qemu.domain_name, paused.active.active_id) or reason not in (
            b"running (unpaused)", b"paused (shutting down)",
        ):
            raise ContainmentRejected("The observed running paired domain differs from the attributed paused run")

    def _untouched(self, budget: Budget) -> bool:
        self._host_boot(budget)
        self._journal.require_settled()
        return not self._journal.acknowledged_operations(budget.run_id) and self._journal.identity(budget.run_id) is None

    def stop(self, budget: Budget) -> None:
        self._prepared = None
        if self._untouched(budget):
            self.verify_idle(budget)
            return
        self._require_current_boot(budget)
        self._verify_provider(budget)
        super().stop(budget)

    def reset(self, budget: Budget) -> None:
        self._prepared = self._running = None
        if self._untouched(budget):
            self.verify_idle(budget)
            return
        self._require_current_boot(budget)
        if self._journal.acknowledged_operations(budget.run_id)[-1:] == (Mutation.RESET,):
            self.verify_idle(budget)
            return
        self._verify_provider(budget)
        super().reset(budget)

    def capture(self, budget: Budget, *, expected_log: object | None = None) -> ConsoleCaptureResult | None:
        raise ContainmentRejected("Paired capture requires the same-run attributed paused observation")

    def capture_admitted(self, budget: Budget, paused: PairedDomainPause) -> ConsoleCaptureResult:
        identity = self._require_admitted(budget, paused)
        self._verify_provider(budget)
        self._verify_stopped_probe(budget, identity)
        captured = super().capture(budget, expected_log=paused.enrollment.log)
        self._verify_stopped_probe(budget, identity)
        self._require_admitted(budget, paused)
        if captured is None or captured.identity != identity.output:
            raise ContainmentRejected("The captured paired console differs from the attributed run inode")
        return captured

    def _profile(self, budget: Budget, snapshot: bytes) -> dict:
        lab = self.lab
        profile = dict(baseline_xml=lab.baseline_xml, snapshot_xml=snapshot, boot_policy=lab.boot, run_id=budget.run_id,
                       link_policy=lab.topology.link, image=lab.image, peer_enrollment=lab.peer_enrollment)
        if isinstance(lab, PairedSimulatorLab):
            profile["simulator_boot"] = lab.simulator_boot
        return profile

    def _prepare_definition(self, budget: Budget, snapshot: bytes) -> _PreparedProbeDefinition:
        prepare = prepare_network_smoke_definition if self.lab.role is LinkRole.ANALYSIS else prepare_paired_simulator_definition
        return prepare(self.lab.binding, **self._profile(budget, snapshot))

    def _check_definition(
        self, budget: Budget, inactive: bytes, snapshot: bytes, digest: str, active_xml: bytes | None = None,
        active_id: int | None = None,
    ) -> LinkEndpointProjection | None:
        validate = validate_network_smoke_definition if self.lab.role is LinkRole.ANALYSIS else validate_paired_simulator_definition
        return validate(
            self.lab.binding, **self._profile(budget, snapshot), inactive_xml=inactive, inactive_sha256=digest,
            active_xml=active_xml, active_id=active_id,
        ).active

    def _digest_definition(self, budget: Budget, inactive: bytes, snapshot: bytes) -> str:
        digest = sha256(inactive).hexdigest()
        self._check_definition(budget, inactive, snapshot, digest)
        return digest

    def _enroll(self, budget: Budget, prepared: _PreparedProbeDefinition, digest: str, logger: object) -> _Enrollment:
        if type(logger) is not NetworkSmokeDirectProvider:
            raise ContainmentRejected("Paired start requires the enrolled native provider observation")
        lab = self.lab
        core = (budget.run_id, lab.binding, lab.baseline_xml, digest, lab.boot, prepared.boot,
                lab.qemu, lab.log, logger, prepared.output_path, prepared.output_identity, lab.topology)
        if isinstance(lab, PairedAnalysisLab):
            return PairedNetworkSmokeEnrollment(*core, lab.peer_enrollment, lab.image)
        return PairedSimulatorEnrollment(*core, lab.simulator_boot, lab.peer_enrollment, lab.image)

    def _observe_paused(self, enrolled: _Enrollment, budget: Budget) -> _LocalPause:
        self._require_current_boot(budget)
        try:
            with pin_network_namespace(expected=self.lab.topology.namespace) as pinned:
                observer = PairedNetworkSmokeObserver if isinstance(enrolled, PairedNetworkSmokeEnrollment) else PairedSimulatorObserver
                paused = observer(
                    self._runner, pinned=pinned, inspect_log=self._inspect_logger, operator_authorized=True,
                ).check_paused(enrolled, budget)
        except PreflightError as exc:
            rejection = _LOCAL_PAUSE_REJECTIONS.get(type(exc))
            if rejection is None:
                raise
            budget.check()
            raise rejection("The paired role failed its local paused observation") from exc
        self._require_current_boot(budget)
        return _LocalPause(paused)

    def _paused_admission_changed(self, previous: _LocalPause, current: _LocalPause) -> ContainmentRejected:
        threads = previous.observed.differs_only_in_threads(current.observed)
        if self.lab.role is LinkRole.ANALYSIS:
            rejection = LocalAnalysisThreadsChanged if threads else LocalAnalysisChanged
        else:
            rejection = LocalSimulatorThreadsChanged if threads else LocalSimulatorChanged
        return rejection("The local paired observation changed before resume")

    def _verify_active_definition(
        self, budget: Budget, inactive: bytes, snapshot: bytes, digest: str, active_xml: bytes, active_id: int,
    ) -> None:
        self._check_definition(budget, inactive, snapshot, digest, active_xml, active_id)

    def _active_runtime(self, name: str, active: int, budget: Budget) -> ConnectedQemuRuntimeFacts:
        self._require_current_boot(budget)
        identity = self._journal.identity(budget.run_id)
        if identity is None or identity.definition_sha256 is None:
            raise RecoveryRequired("The active paired process lacks a pinned run definition")
        projection = self._check_definition(
            budget, self._inactive(budget), self._snapshot(budget), identity.definition_sha256,
            self._domain(("dumpxml",), budget, _MAX_XML_BYTES), active,
        )
        if projection is None:
            raise RecoveryRequired("The active paired provider projection is unavailable")
        inspect = (
            inspect_network_smoke_paired_qemu_runtime if self.lab.role is LinkRole.ANALYSIS else inspect_paired_simulator_qemu_runtime
        )
        budget.check()
        runtime = inspect(
            projection, self.lab.binding, domain_name=name, kernel_path=self.lab.boot.kernel.path,
            initrd_path=self.lab.boot.initrd.path, policy=self.lab.qemu,
            after_resume=self._journal.acknowledged(budget.run_id, Mutation.RESUME),
        )
        budget.check()
        return runtime

    def _recover_console(self, budget: Budget, identity: SmokeRunIdentity) -> ConsoleCaptureResult:
        if self.lab.role is LinkRole.ANALYSIS:
            path = network_smoke_console_path(self.lab.boot, budget.run_id)
            maximum = MAX_SMOKE_CONSOLE_BYTES
        else:
            path = simulator_probe_console_path(self.lab.boot, budget.run_id)
            maximum = MAX_SIMULATOR_STARTUP_BYTES
        return _recover_probe_console(self.lab.boot, PurePosixPath(path), expected_identity=identity.output,
                                     directory_identity=identity.directory, max_bytes=maximum)
