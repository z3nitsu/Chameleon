# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the reviewed connected network fixture under one controller lease."""

from collections.abc import Callable
from contextlib import ExitStack, suppress
from dataclasses import asdict, dataclass
from hashlib import sha256
from time import monotonic, monotonic_ns, sleep
from typing import Literal

from .config import ConfigurationError
from .connected_link_observation import ConnectedLinkPreCaptureFacts, inspect_connected_link_before_capture
from .console_capture import ActiveConsolePrefix, CaptureEnd, ConsoleCaptureResult
from .controller import Budget, ContainmentReceipt, ContainmentRejected, EvidenceStatus, RunRecord, RunSpec, _require_lab_id
from .evidence_manifest import EvidenceError, canonical_json
from .evidence_storage import EvidenceStoragePolicy
from .fixture_receipts import FixtureId
from .host_clock import HostClockSample
from .host_link_identity import pin_network_namespace
from .libvirt_control import CommandRunner, _run_virsh
from .link_upper_state import SysfsNetworkView
from .network_smoke_direct_logs import NetworkSmokeDirectProvider
from .network_smoke_enrollment import (
    NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FIXTURE_SHA256, PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS,
    PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS, _require_paired_measurement_capture,
)
from .network_smoke_paired_observation import PausedPairedNetworkSmokeFacts
from .network_smoke_store import NetworkSmokeEvidenceStore
from .paired_admission import (
    PairedPausedObservation, _read_only_provider, _require_host_continuity, _require_host_scope, _require_visible_pair,
    observe_paused_pair,
)
from .paired_direct_logs import inspect_paired_direct_provider
from .paired_dns_capture import PairedDnsCapture, open_paired_dns_capture
from .paired_dns_capture_evidence import PairedDnsCaptureEvidence, PairedPacketPrefix
from .paired_host_admission import PairedHostAdmission
from .paired_http_evidence import PairedHttpEvidence, PairedHttpEvidenceError, require_paired_http_startup_source
from .paired_domain_control import (
    PairedAnalysisLab, PairedDomainControl, PairedResumeAuthorization, PairedResumeRequest, PairedSimulatorLab,
)
from .paired_launch import VerifiedPairedQualification
from .paired_network_smoke_evidence import PairedNetworkSmokeProvenance, PairedNetworkSmokeRole, require_paired_neighbor_mode
from .paired_paused_links import PAIRED_PAUSED_REPORT_VERSION, link_enrollment_record, link_record
from .paired_qdisc_console import (
    PairedQdiscConsoleError, PairedQdiscObservation, require_paired_qdisc_startup, verify_paired_qdisc_console,
)
from .paired_resource_evidence import PairedResourceCapture, QemuResourceSample
from .paired_run_journal import PairedBeforeStart, PairedRunJournal, PairedSimulatorReady, _facts_sha256
from .paired_startup import PairedStartupObservation, observe_paired_startup
from .paired_state import PairedStateEnrollment
from .paired_tap_features import LiveTapSample, observe_live_tap_features
from .qemu_resource_capture import MAX_QEMU_RESOURCE_SAMPLES, QemuResourceCaptureError, encode_qemu_resource_capture
from .qemu_resources import QemuResourceError, inspect_qemu_resources
from .simulator_link import LinkRole
from .simulator_paired_observation import PairedSimulatorObserver, PairedSimulatorStartupPoll, PausedPairedSimulatorFacts
from .smoke_definition import inspect_smoke_console_directory
from .smoke_evidence import SmokeResourceWriteError
from .smoke_journal import Mutation
from .virtualization import PreflightError
from .worlds import WorldPlan, validate_connected_world_plan


PacketCheckpointObserver = Callable[[PairedPacketPrefix, Budget], None]
TapSampleObserver = Callable[[LiveTapSample], None]
_HTTP_RELAY_GRACE_SECONDS = 0.5
_QDISC_FINAL_WAIT_SECONDS = 12.0
_QDISC_POLL_SECONDS = 0.05


def paired_network_smoke_run_spec(world: WorldPlan, *, fixture_sha256: str = NETWORK_SMOKE_FIXTURE_SHA256) -> RunSpec:
    """Bind the reviewed fixture to the exact enrolled connected world."""
    try:
        world = validate_connected_world_plan(world)
    except ConfigurationError as exc:
        raise ContainmentRejected("Paired network smoke requires a canonical connected world") from exc
    if type(fixture_sha256) is not str or fixture_sha256 not in PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS:
        raise ContainmentRejected("Paired network smoke requires an exact reviewed fixture digest")
    if (
        fixture_sha256 in PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS
        and world.settings()["network"]["dns"]["mode"] != "simulated"
    ):
        raise ConfigurationError("The paired DNS measurement fixture requires an enabled DNS simulator.")
    return RunSpec(FixtureId.NETWORK, fixture_sha256, world.sha256, world.timeout_seconds)


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedNetworkSmokeLab:
    """Exact roles, shared provider, and host link view for one paired deployment."""

    lab_id: str
    analysis: PairedAnalysisLab
    simulator: PairedSimulatorLab
    view: SysfsNetworkView
    evidence_storage: EvidenceStoragePolicy | None = None

    def __post_init__(self) -> None:
        _require_lab_id(self.lab_id)
        if type(self.analysis) is not PairedAnalysisLab or type(self.simulator) is not PairedSimulatorLab:
            raise ContainmentRejected("Pair enrollment requires the two reviewed domain roles")
        if self.evidence_storage is not None and type(self.evidence_storage) is not EvidenceStoragePolicy:
            raise ContainmentRejected("Paired evidence storage requires an exact enrollment policy")
        a, s = self.analysis, self.simulator
        if (
            a.topology != s.topology or type(self.view) is not SysfsNetworkView or self.view.namespace != a.topology.namespace
            or a.log != s.log or a.boot != s.peer_boot or s.boot != a.peer_boot or a.deployment_sha256 != s.deployment_sha256
        ):
            raise ContainmentRejected("The paired roles differ in provider, host link or boot enrollment")
        try:
            require_paired_neighbor_mode(a.image, s.image, a.peer_enrollment, s.peer_enrollment)
        except EvidenceError as exc:
            raise ConfigurationError(str(exc)) from exc
        _ = self.run_spec

    @property
    def blank_definitions(self) -> tuple[str, str]:
        return self.analysis.binding.domain_xml_sha256, self.simulator.binding.domain_xml_sha256

    def require_console_directories(self, controller_uid: int) -> None:
        """Check the single controller account and both private serial parents."""
        analysis, simulator = self.analysis, self.simulator
        if type(controller_uid) is not int or any(
            role.boot.directory_owner_uid != controller_uid for role in (analysis, simulator)
        ):
            raise PreflightError("The paired controller must own both enrolled serial output directories")
        log = analysis.log
        inspect_smoke_console_directory(analysis.boot, log.provider.logs.serial.directory_identity)
        inspect_smoke_console_directory(simulator.boot, log.simulator_serial.directory_identity)

    @property
    def world(self) -> WorldPlan:
        return self.simulator.simulator_boot.world

    @property
    def capture_qdisc(self) -> bool:
        return self.analysis.image.fixture_sha256 == NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256

    @property
    def run_spec(self) -> RunSpec:
        return paired_network_smoke_run_spec(self.world, fixture_sha256=self.analysis.image.fixture_sha256)

    @property
    def sha256(self) -> str:
        payload = {
            "profile": "paired-network-smoke-v1", "lab_id": self.lab_id, "analysis": self.analysis.sha256,
            "simulator": self.simulator.sha256, "view": asdict(self.view),
        }
        if self.evidence_storage is not None:
            payload["evidence_storage"] = asdict(self.evidence_storage)
        return sha256(canonical_json(payload)).hexdigest()

    @property
    def enrollment(self) -> PairedStateEnrollment:
        return PairedStateEnrollment(
            analysis_binding=self.analysis.binding, analysis_storage=self.analysis.storage,
            simulator_binding=self.simulator.binding, simulator_storage=self.simulator.storage, deployment_sha256=self.sha256,
        )

    @property
    def provenance(self) -> PairedNetworkSmokeProvenance:
        a, s = self.analysis, self.simulator
        return PairedNetworkSmokeProvenance(
            deployment_sha256=self.sha256, pair_enrollment_sha256=self.enrollment.sha256,
            analysis=PairedNetworkSmokeRole.from_binding(a.binding, a.boot),
            simulator=PairedNetworkSmokeRole.from_binding(s.binding, s.boot),
            analysis_image=a.image, analysis_peer=a.peer_enrollment, simulator_image=s.image,
            simulator_boot=s.simulator_boot, simulator_peer=s.peer_enrollment,
        )


@dataclass(frozen=True, slots=True)
class _PairedPreparation:
    before_start: PairedBeforeStart
    provider: NetworkSmokeDirectProvider
    link: ConnectedLinkPreCaptureFacts
    analysis: PausedPairedNetworkSmokeFacts
    simulator: PausedPairedSimulatorFacts


class PairedNetworkSmokeBackend:
    """Coordinate the role adapters while the Controller holds their common lease."""

    def __init__(
        self, lab: PairedNetworkSmokeLab, analysis: PairedDomainControl, simulator: PairedDomainControl,
        journal: PairedRunJournal, evidence: NetworkSmokeEvidenceStore, *, operator_authorized: bool,
        runner: CommandRunner = _run_virsh, replay_of: str | None = None, capture_dns: bool = False, capture_tcp: bool = False,
        capture_http: bool = False, capture_resources: bool = False, replay_source_manifest_sha256: str | None = None,
        on_packet_checkpoint: PacketCheckpointObserver | None = None,
        on_tap_sample: TapSampleObserver | None = None,
        launch: VerifiedPairedQualification | None = None,
    ) -> None:
        if (
            operator_authorized is not True or type(capture_dns) is not bool
            or analysis.lab != lab.analysis or simulator.lab != lab.simulator
        ):
            raise ContainmentRejected("Paired execution requires the authorized enrollment and both role adapters")
        if type(capture_tcp) is not bool or (capture_tcp and not capture_dns):
            raise ContainmentRejected("TCP control capture requires the authorized paired packet collector")
        if type(capture_http) is not bool:
            raise ContainmentRejected("Paired HTTP access collection requires an explicit selection")
        if type(capture_resources) is not bool:
            raise ContainmentRejected("Paired QEMU resource collection requires an explicit selection")
        if capture_http and lab.world.settings()["network"]["http"]["enabled"] is not True:
            raise ContainmentRejected("Paired HTTP access collection requires an enabled HTTP simulator")
        if on_packet_checkpoint is not None and (not callable(on_packet_checkpoint) or not capture_dns or replay_of is not None):
            raise ContainmentRejected("A packet checkpoint observer requires an original run with packet capture")
        if on_tap_sample is not None and (not callable(on_tap_sample) or on_packet_checkpoint is None):
            raise ContainmentRejected("Live TAP sampling requires a packet checkpoint observer")
        self._launch = launch
        self._on_packet_checkpoint = on_packet_checkpoint
        self._on_tap_sample = on_tap_sample
        self.lab = lab
        self._analysis = analysis
        self._simulator = simulator
        self._journal = journal
        self._evidence = evidence
        self._runner = runner
        self._replay_of = replay_of
        self._replay_source_manifest_sha256 = replay_source_manifest_sha256
        self._spec = lab.run_spec
        self._qualification_clock: HostClockSample | None = None
        self._qualification_link: ConnectedLinkPreCaptureFacts | None = None
        self._qualification_cleanup: ConnectedLinkPreCaptureFacts | None = None
        self._startup: PairedStartupObservation | None = None
        self._resumed: PausedPairedNetworkSmokeFacts | None = None
        topology = lab.analysis.topology
        self._dns_scope = (topology.namespace, topology.analysis_ifindex) if capture_dns else None
        self._capture_tcp = capture_tcp
        self._dns_stack = ExitStack()
        self._dns: PairedDnsCapture | None = None
        self._dns_result: PairedDnsCaptureEvidence | PairedPacketPrefix | None = None
        self._capture_http = capture_http
        self._http_simulator: PausedPairedSimulatorFacts | None = None
        self._http_result: PairedHttpEvidence | None = None
        self._http_export_rejected = False
        self._capture_resources = capture_resources
        self._qdisc_simulator: PausedPairedSimulatorFacts | None = None
        self._qdisc_capture_prefix: ActiveConsolePrefix | None = None
        self._qdisc_result: ConsoleCaptureResult | None = None

    def validate(self, spec: RunSpec, budget: Budget) -> None:
        budget.check()
        if spec != self._spec:
            raise ContainmentRejected("Requested fixture or world differs from the enrolled paired run")

    def _provider(self, budget: Budget) -> NetworkSmokeDirectProvider:
        a, s = self.lab.analysis, self.lab.simulator
        provider = inspect_paired_direct_provider(
            a.log, a.boot, s.boot, budget, expected_network_namespace=a.topology.namespace, operator_authorized=True,
        )
        if provider.endpoint.uri != a.log.provider.uri:
            raise ContainmentRejected("Paired execution requires the enrolled direct provider endpoint")
        _require_visible_pair(_read_only_provider(provider.endpoint.uri, self._runner), a.topology, budget)
        return provider

    def _link(self, budget: Budget) -> ConnectedLinkPreCaptureFacts:
        link = inspect_connected_link_before_capture(
            self.lab.analysis.topology, self.lab.view, budget, taps_attached=False, operator_authorized=True,
        )
        _require_host_scope(link, self.lab.analysis.topology, self.lab.view, budget, taps_attached=False)
        return link

    def _require_qualified_host(
        self, provider: NetworkSmokeDirectProvider, link: ConnectedLinkPreCaptureFacts, budget: Budget,
    ) -> VerifiedPairedQualification:
        """Match prior negative controls to this deployment and the live link under lease."""
        launch = self._launch
        if type(launch) is not VerifiedPairedQualification:
            raise ContainmentRejected("Missing verified paired host controls")
        if self._journal.before_start(launch.before.run_id) != launch.before:
            raise ContainmentRejected("The enrolled journal no longer contains the qualified paired startup")
        if (
            launch.before.deployment_sha256 != self.lab.sha256 or budget.run_id in launch.run_ids
            or not launch.before.matches_host(provider, link)
        ):
            raise ContainmentRejected("The live paired provider or link differs from the qualified deployment")
        try:
            now = HostClockSample.current(self.lab.analysis.topology.namespace.boot_id)
        except ConfigurationError as exc:
            raise ContainmentRejected("Cannot verify the qualified paired host clock") from exc
        if (
            now.clock != launch.finished.clock
            or launch.finished.observed_at_ns >= link.tap_channels.before.analysis.observed_at_ns
            or link.topology.after_ns > now.observed_at_ns
        ):
            raise ContainmentRejected("The live paired link must follow the controls on the same host clock")
        budget.check()
        return launch

    def verify_idle(self, budget: Budget) -> bool:
        self._qualification_cleanup = None
        self._journal.require_settled()
        provider = self._provider(budget)
        if self._analysis.verify_idle(budget) is not True or self._simulator.verify_idle(budget) is not True:
            raise ContainmentRejected("Both enrolled domains must be idle")
        link = self._link(budget)
        if self._provider(budget) != provider:
            raise ContainmentRejected("The paired provider changed during the idle check")
        if self._launch is not None:
            self._require_qualified_host(provider, link, budget)
        self._journal.verify_cleanup_observations(budget.run_id, provider=provider, link=link)
        paused = self._qualification_link
        if paused is not None and paused.run_id == budget.run_id:
            if any(
                phase[-1:] != (Mutation.RESET,) or Mutation.RESUME in phase
                for phase in self._journal._phases(budget.run_id)
            ):
                raise ContainmentRejected("Both paused roles require a reset without resume")
            _require_host_continuity(paused, link)
            self._qualification_cleanup = link
        return True

    def restore(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._qualification_clock = None
        self._qualification_link = self._qualification_cleanup = None
        self._startup = self._resumed = None
        self._dns_result = None
        self._http_simulator = self._http_result = None
        self._http_export_rejected = False
        self._qdisc_simulator = self._qdisc_capture_prefix = None
        self._qdisc_result = None
        self._provider(budget)
        self._analysis.restore(budget)
        self._simulator.restore(budget)

    def apply_world(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self.verify_idle(budget)

    def prepare_collection(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        _require_paired_measurement_capture(
            spec.fixture_sha256, capture_dns=self._dns_scope is not None, capture_tcp=self._capture_tcp,
        )
        binding = self.lab.analysis.binding
        self._evidence.reserve(
            budget.run_id, spec=spec, world=self.lab.world, lab_binding_sha256=self.lab.sha256,
            vm_uuid=binding.domain_uuid, snapshot_name=binding.snapshot_name, baseline_sha256=binding.snapshot_xml_sha256,
            replay_of=self._replay_of, paired=self.lab.provenance,
            replay_source_manifest_sha256=self._replay_source_manifest_sha256,
            dns_scope=self._dns_scope,
            include_tcp=self._capture_tcp,
            capture_http=self._capture_http,
            capture_resources=self._capture_resources,
            capture_qdisc=self.lab.capture_qdisc,
        )

    def _receipt(self, facts: PairedStartupObservation) -> ContainmentReceipt:
        return ContainmentReceipt(
            facts.paused.run_id, self.lab.lab_id, self.lab.sha256, self._spec.fixture_sha256, self._spec.world_sha256, True,
        )

    def _require_local_resume(
        self, request: PairedResumeRequest, paused: PairedPausedObservation, role: LinkRole, budget: Budget,
    ) -> None:
        if role is LinkRole.ANALYSIS:
            local, serial, diag = paused.analysis, paused.logs.analysis_serial, paused.logs.analysis_diagnostics
            deployment = self.lab.analysis.deployment_sha256
        else:
            local, serial, diag = paused.simulator, paused.logs.simulator_serial, paused.logs.simulator_diagnostics
            deployment = self.lab.simulator.deployment_sha256
        if type(request) is not PairedResumeRequest or (
            request.run_id, request.role, request.deployment_sha256, request.paused, request.serial, request.diagnostics,
        ) != (budget.run_id, role, deployment, local, serial, diag):
            raise ContainmentRejected("Role resume facts differ from the admitted paired generation")

    def _prepare_paired_start(
        self, spec: RunSpec, budget: Budget, *, clock: HostClockSample | None = None,
    ) -> _PairedPreparation:
        self.validate(spec, budget)
        self._startup = None
        provider = self._provider(budget)
        before = self._link(budget)
        qualification = None
        if clock is None:
            launch = self._require_qualified_host(provider, before, budget)
            qualification = launch.record(before.tap_channels.before.analysis.observed_at_ns)
        elif clock.observed_at_ns > before.tap_channels.before.analysis.observed_at_ns:
            raise ContainmentRejected("The pre-start link inspection predates its clock reading")
        if self._dns_scope is not None and self._dns_scope != (before.topology.namespace, before.topology.analysis_ifindex):
            raise ContainmentRejected("The enrolled capture scope differs from the verified pre-start analysis TAP")
        if self._analysis.verify_idle(budget) is not True or self._simulator.verify_idle(budget) is not True:
            raise ContainmentRejected("Pre-start observations require both restored domains to remain idle")
        if self._provider(budget) != provider:
            raise ContainmentRejected("The provider changed during paired pre-start observation")
        s = self.lab.simulator
        before_start = PairedBeforeStart.from_observations(
            budget.run_id, deployment_sha256=self.lab.sha256, provider=provider, link=before,
            boot=s.simulator_boot, peer=s.peer_enrollment, qualification=qualification,
        )
        self._journal.record_before_start(before_start)
        analysis = self._analysis.prepare_start(budget, provider=provider)
        simulator = self._simulator.prepare_start(budget, provider=provider)
        return _PairedPreparation(before_start, provider, before, analysis, simulator)

    def _observe_prepared_pair(self, prepared: _PairedPreparation, budget: Budget) -> PairedPausedObservation:
        observed = observe_paused_pair(
            self.lab.analysis.log, prepared.provider, self.lab.view, prepared.analysis.enrollment,
            prepared.simulator.enrollment, prepared.link, budget, operator_authorized=True, runner=self._runner,
        )
        if (observed.run_id, observed.earlier_link, observed.analysis, observed.simulator) != (
            budget.run_id, prepared.link, prepared.analysis, prepared.simulator,
        ):
            raise ContainmentRejected("A paired process changed after its role-specific paused start")
        self._analysis._require_started_qemu(observed.logs.analysis_serial.executable)
        self._simulator._require_started_qemu(observed.logs.simulator_serial.executable)
        return observed

    def qualify_paused(self, spec: RunSpec, budget: Budget) -> dict[str, object]:
        """Check both paused domains, TAPs, and writers under the caller's lease."""
        self.validate(spec, budget)
        clock = HostClockSample.current(self.lab.analysis.topology.namespace.boot_id)
        try:
            clock.clock.require_link_scope(self.lab.analysis.topology.namespace)
        except ConfigurationError as exc:
            raise ContainmentRejected("The paired host clock conflicts with the enrolled network namespace") from exc
        prepared = self._prepare_paired_start(spec, budget, clock=clock)
        observed = self._observe_prepared_pair(prepared, budget)
        before = prepared.before_start
        self._journal.require_settled()
        analysis = self._journal._observed_identity(observed.analysis)
        simulator = self._journal._observed_identity(observed.simulator)
        if (analysis, simulator) != self._journal._identities(observed.run_id):
            raise ContainmentRejected("The paused pair differs from its durable role identities")
        roles = {
            role.value: {
                "domain_uuid": facts.enrollment.binding.domain_uuid, "state": "paused", "tap_verified": True,
                "serial_writer_verified": True, "diagnostic_writer_verified": True,
                "identity_sha256": _facts_sha256(identity),
            }
            for role, facts, identity in (
                (LinkRole.ANALYSIS, observed.analysis, analysis), (LinkRole.SIMULATOR, observed.simulator, simulator),
            )
        }
        topology, view = self.lab.analysis.topology, self.lab.view
        _require_host_continuity(prepared.link, observed.paused_link)
        earlier = link_record(prepared.link, topology, view, observed.run_id, attached=False)
        paused = link_record(observed.paused_link, topology, view, observed.run_id, attached=True)
        budget.check()
        self._qualification_clock = clock
        self._qualification_link = observed.paused_link
        return {
            "clock_before": asdict(clock),
            "link_enrollment": link_enrollment_record(topology, view),
            "before_start_link": earlier, "paused_link": paused,
            "schema_version": PAIRED_PAUSED_REPORT_VERSION, "scope": "paired-paused-qualification", "run_id": observed.run_id,
            "deployment_sha256": before.deployment_sha256, "world_sha256": before.world_sha256,
            "before_start_sha256": before.sha256, "provider_sha256": before.provider_sha256,
            "link_sha256": before.link_sha256, "paused_link_sha256": _facts_sha256(observed.paused_link), "roles": roles,
        }

    def paused_cleanup_report(self, spec: RunSpec, budget: Budget) -> dict[str, object]:
        """Use only the same-run link from the final idle check after both resets."""
        self.validate(spec, budget)
        link = self._qualification_cleanup
        start = self._qualification_clock
        if link is None or link.run_id != budget.run_id or start is None:
            raise ContainmentRejected("Missing the verified post-reset link for this paused qualification")
        finish = HostClockSample.current(self.lab.analysis.topology.namespace.boot_id)
        if start.clock != finish.clock or finish.observed_at_ns < link.topology.after_ns:
            raise ContainmentRejected("The post-reset observation differs from the paused host clock")
        return {
            "clock_after": asdict(finish),
            "link_sha256": _facts_sha256(link),
            "link": link_record(link, self.lab.analysis.topology, self.lab.view, budget.run_id, attached=False),
        }

    def prepare_start(self, spec: RunSpec, budget: Budget) -> ContainmentReceipt:
        prepared = self._prepare_paired_start(spec, budget)
        paired: PairedPausedObservation | None = None

        def authorize_simulator(request: PairedResumeRequest, current: Budget) -> PairedResumeAuthorization:
            nonlocal paired
            observed = self._observe_prepared_pair(prepared, current)
            self._require_local_resume(request, observed, LinkRole.SIMULATOR, current)
            paired = observed
            return PairedResumeAuthorization(request)

        self._simulator.resume(budget, prepared.simulator, authorize=authorize_simulator)
        if paired is None:
            raise ContainmentRejected("The simulator resume lacks its two-domain paused observation")
        started = observe_paired_startup(
            self.lab.analysis.log, paired, self.lab.view, budget, operator_authorized=True, runner=self._runner,
        )
        if self.lab.capture_qdisc:
            self._require_qdisc_source(started.simulator.prefix.data)
        recorded = self._journal.record_simulator_readiness(
            budget.run_id, analysis_paused=paired.analysis, simulator_startup=started.simulator,
        )
        self._evidence.stage_simulator_readiness(
            budget.run_id, recorded.prefix, host_admission=PairedHostAdmission.from_journal(
                prepared.before_start, recorded, capture_scope=self._dns_scope,
                retain_role_identities=self._capture_resources or self.lab.capture_qdisc,
            ),
        )
        if self.lab.capture_qdisc:
            self._qdisc_simulator = started.paused.simulator
        if self._capture_http:
            self._require_http_source(recorded.prefix)
            self._http_simulator = started.paused.simulator
        self._startup = started
        return self._receipt(started)

    def _require_http_source(self, prefix: bytes) -> None:
        try:
            require_paired_http_startup_source(prefix, provenance=self.lab.provenance)
        except PairedHttpEvidenceError as exc:
            raise ContainmentRejected("The simulator HTTP access relay lacks an empty enrolled source") from exc

    def _require_qdisc_source(self, prefix: bytes) -> None:
        simulator = self.lab.simulator
        try:
            require_paired_qdisc_startup(
                prefix, boot=simulator.simulator_boot, peer=simulator.peer_enrollment, analysis=self.lab.analysis.peer_enrollment,
            )
        except PairedQdiscConsoleError as exc:
            raise ContainmentRejected("The simulator lacks its enrolled initial DNS qdisc observation") from exc

    def observe(self, spec: RunSpec, receipt: ContainmentReceipt, budget: Budget) -> int:
        self.validate(spec, budget)
        first, self._startup = self._startup, None
        if first is None or first.paused.run_id != budget.run_id or receipt != self._receipt(first):
            raise ContainmentRejected("Analysis resume requires the same run's durable simulator readiness")
        a, s = self.lab.analysis, self.lab.simulator
        simulator_prefix = first.simulator

        def authorize_analysis(request: PairedResumeRequest, current: Budget) -> PairedResumeAuthorization:
            nonlocal simulator_prefix
            recorded = self._journal.simulator_readiness(budget.run_id, boot=s.simulator_boot, peer=s.peer_enrollment)
            if recorded is None or recorded.prefix != first.simulator.prefix.data:
                raise ContainmentRejected("The first retained simulator readiness does not match the admitted pair")
            self._require_local_resume(request, first.paused, LinkRole.ANALYSIS, current)
            latest = observe_paired_startup(
                a.log, first.paused, self.lab.view, current, operator_authorized=True, runner=self._runner, first=first,
            )
            if self._dns_scope is not None:
                self._dns = self._dns_stack.enter_context(open_paired_dns_capture(
                    latest, current, operator_authorized=True, include_tcp=self._capture_tcp,
                ))
                socket_facts = self._dns.verify_socket(current)
                latest = observe_paired_startup(
                    a.log, first.paused, self.lab.view, current, operator_authorized=True, runner=self._runner,
                    first=latest, socket_identity=socket_facts.identity,
                )
                self._dns.verify_socket(current)
            if self._capture_http:
                self._require_http_source(latest.simulator.prefix.data)
            if self.lab.capture_qdisc:
                self._require_qdisc_source(latest.simulator.prefix.data)
                simulator_prefix = latest.simulator
            return PairedResumeAuthorization(request)

        analysis = first.paused.analysis
        self._resumed = analysis
        self._analysis.resume(budget, analysis, authorize=authorize_analysis)
        graceful = self._wait_for_analysis(budget, first.paused)
        if self._dns is not None:
            self._finish_dns(budget, observer=self._on_packet_checkpoint if graceful else None)
            self._stage_dns(budget)
        capture = self._analysis.capture_admitted(budget, analysis)
        observed = self._evidence.stage_capture(budget.run_id, capture, interrupted=not graceful)
        if not graceful or observed.exit_code is None:
            raise RuntimeError("Paired network smoke exit could not be confirmed after shutdown")
        if self.lab.capture_qdisc and observed.exit_code == 0:
            self._qdisc_capture_prefix = self._wait_for_qdisc(first, simulator_prefix, budget)
        return observed.exit_code

    def _wait_for_qdisc(
        self, first: PairedStartupObservation, previous: PairedSimulatorStartupPoll, budget: Budget,
    ) -> ActiveConsolePrefix | None:
        paused = self._qdisc_simulator
        if paused is None or paused != first.paused.simulator or not self._simulator.has_admitted_resume(budget.run_id, paused):
            raise ContainmentRejected("Terminal qdisc observation requires the same admitted simulator generation")
        provider = first.paused.logs.provider
        enrolled = paused.enrollment
        window = Budget(budget.run_id, min(budget.deadline, monotonic() + _QDISC_FINAL_WAIT_SECONDS), budget.cancellation)

        def require_provider(current: Budget) -> NetworkSmokeDirectProvider:
            if self._provider(current) != provider:
                raise ContainmentRejected("The simulator provider changed before terminal qdisc observation")
            return provider

        try:
            with pin_network_namespace(expected=enrolled.topology.namespace) as pinned:
                read = _read_only_provider(provider.endpoint.uri, self._runner)
                observer = PairedSimulatorObserver(read, pinned=pinned, inspect_log=require_provider, operator_authorized=True)
                while True:
                    window.check()
                    if self._simulator.is_naturally_stopped(window, paused):
                        require_provider(window)
                        pinned.recheck()
                        window.check()
                        return previous.prefix
                    previous = observer.poll_startup(enrolled, paused, window, previous=previous)
                    try:
                        observed = self._verify_qdisc_console(previous.prefix.data, startup_prefix=first.simulator.prefix.data)
                    except PairedQdiscConsoleError:
                        sleep(min(_QDISC_POLL_SECONDS, max(0.0, window.deadline - monotonic())))
                    else:
                        if observed.after.offset < first.simulator.prefix.observed_size_bytes:
                            return None
                        pinned.recheck()
                        window.check()
                        return previous.prefix
        except TimeoutError:
            if monotonic() < window.deadline:
                raise
            # The optional observation may expire while the execution budget remains live.
            budget.check()
            return None

    def _verify_qdisc_console(self, console: bytes, *, startup_prefix: bytes) -> PairedQdiscObservation:
        simulator = self.lab.simulator
        return verify_paired_qdisc_console(
            console, startup_prefix=startup_prefix, boot=simulator.simulator_boot,
            peer=simulator.peer_enrollment, analysis=self.lab.analysis.peer_enrollment,
        )

    def _wait_for_analysis(self, budget: Budget, paused: PairedPausedObservation) -> bool:
        dns = self._dns
        tap_observer = self._on_tap_sample
        if tap_observer is not None and dns is None:
            raise ContainmentRejected("Live TAP sampling requires the admitted packet collector")
        if not self._capture_resources and tap_observer is None:
            if dns is None:
                return self._analysis.wait_for_shutdown(budget, paused.analysis)
            return self._analysis.wait_for_shutdown(budget, paused.analysis, poll=dns.drain)

        analysis = paused.analysis.qemu
        simulator = paused.simulator.qemu
        pins = ((analysis.pid, analysis.start_ticks), (simulator.pid, simulator.start_ticks))
        samples: tuple[tuple[QemuResourceSample, ...], tuple[QemuResourceSample, ...]] = ((), ())
        next_sample_ns: int | None = 0
        sampled_records: int | None = None

        def poll(current: Budget) -> None:
            nonlocal samples, next_sample_ns, sampled_records
            if dns is not None:
                dns.drain(current)
                if tap_observer is not None:
                    # The final checkpoint runs after shutdown. Sample on the
                    # first running poll and once more if traffic arrives later.
                    checkpoint = dns.checkpoint
                    count = 0 if checkpoint is None else checkpoint.packet_records
                    if sampled_records is None or (sampled_records == 0 and count):
                        if (
                            not self._analysis.has_admitted_resume(current.run_id, paused.analysis)
                            or not self._simulator.has_admitted_resume(current.run_id, paused.simulator)
                        ):
                            raise ContainmentRejected("Live TAP sampling requires both acknowledged resumes")
                        sample = observe_live_tap_features(paused, current, drained_records=count)
                        tap_observer(sample)
                        current.check()
                        sampled_records = count
            if not self._capture_resources or next_sample_ns is None or monotonic_ns() < next_sample_ns:
                return
            prior = samples[0] or samples[1]
            units = (prior[0][1].clock_ticks_per_second, prior[0][1].page_size_bytes) if prior else None
            updated: list[tuple[QemuResourceSample, ...]] = []
            for (pid, start_ticks), retained in zip(pins, samples, strict=True):
                current.check()
                if len(retained) < MAX_QEMU_RESOURCE_SAMPLES:
                    try:
                        observation = inspect_qemu_resources(pid=pid, start_ticks=start_ticks)
                        if (observation.pid, observation.start_ticks) != (pid, start_ticks):
                            raise QemuResourceError("Resource observation differs from the admitted QEMU generation")
                        observed_units = (observation.clock_ticks_per_second, observation.page_size_bytes)
                        if units is not None and observed_units != units:
                            raise QemuResourceError("Resource observation reports inconsistent host counter units")
                        candidate = (*retained, (monotonic_ns(), observation))
                        encode_qemu_resource_capture(candidate, experiment_id=current.run_id)
                        retained = candidate
                        units = observed_units
                    except (QemuResourceError, QemuResourceCaptureError):
                        # A failed read or invalid sample for one role does not affect the other.
                        pass
                updated.append(retained)
            next_sample_ns = monotonic_ns() + 1_000_000_000
            additions = (updated[0], updated[1])
            if additions == samples:
                return
            current.check()
            capture = PairedResourceCapture(
                run_id=current.run_id, deployment_sha256=self.lab.sha256,
                analysis_generation=pins[0], simulator_generation=pins[1],
                analysis_samples=additions[0], simulator_samples=additions[1],
            )
            try:
                self._evidence.stage_resources(current.run_id, capture)
            except SmokeResourceWriteError:
                # An atomic replace can commit before the caller receives its acknowledgement.
                next_sample_ns = None
                return
            samples = additions
            if all(len(series) == MAX_QEMU_RESOURCE_SAMPLES for series in samples):
                next_sample_ns = None

        return self._analysis.wait_for_shutdown(budget, paused.analysis, poll=poll)

    def stop(self, spec: RunSpec, budget: Budget) -> None:
        try:
            self.validate(spec, budget)
            self._startup = None
            self._journal.require_settled()
            provider = self._provider(budget)
            try:
                self._analysis.stop(budget)
            except PreflightError:
                # An acknowledged analysis stop can precede a failed readback.
                # Retire the simulator independently while preserving the original failure.
                with suppress(Exception):
                    self._journal.require_settled()
                    analysis, _ = self._journal._phases(budget.run_id)
                    budget.check()
                    if analysis[-1:] == (Mutation.STOP,) and self._provider(budget) == provider:
                        budget.check()
                        self._simulator.stop(budget)
                raise
            if self._http_simulator is not None and self._resumed is not None and (
                self._analysis.has_admitted_resume(budget.run_id, self._resumed)
            ):
                remaining = max(0.0, budget.deadline - monotonic())
                sleep(min(_HTTP_RELAY_GRACE_SECONDS, remaining / 2))
            self._simulator.stop(budget)
        except BaseException as stop_error:
            capture = self._dns
            try:
                self._close_dns()
            except Exception as close_error:
                stop_error.add_note(f"Packet collector close failed ({type(close_error).__name__})")
            # Recovery may start in a new process. Preserve only bytes already
            # checked during an admitted run, without reading another frame.
            try:
                if capture is not None and self._resumed is not None and (
                    self._analysis.has_admitted_resume(budget.run_id, self._resumed)
                ):
                    self._retain_packet_prefix(capture)
                self._stage_dns(budget)
            except Exception as stage_error:
                raise stop_error from stage_error
            raise

    def _close_dns(self) -> None:
        self._dns = None
        self._dns_stack.close()

    def _retain_packet_prefix(self, capture: PairedDnsCapture) -> None:
        checkpoint = capture.checkpoint
        if checkpoint is not None and self._dns_result is None:
            self._dns_result = PairedPacketPrefix.from_checkpoint(checkpoint, include_tcp=self._capture_tcp)

    def _finish_dns(self, budget: Budget, *, observer: PacketCheckpointObserver | None = None) -> None:
        capture = self._dns
        if capture is None:
            return
        try:
            try:
                if observer is not None:
                    # Only the original execution can observe a bracketed prefix
                    # before final statistics. Cleanup never calls the observer.
                    while capture.drain(budget):
                        budget.check()
                    checkpoint = capture.checkpoint
                    if checkpoint is not None:
                        prefix = PairedPacketPrefix.from_checkpoint(checkpoint, include_tcp=self._capture_tcp)
                        if prefix.run_id != budget.run_id or (
                            prefix.before.namespace, prefix.before.identity.ifindex
                        ) != self._dns_scope:
                            raise ContainmentRejected("The packet checkpoint differs from the admitted run or TAP")
                        prefix.require_peer_frames(self.lab.analysis.peer_enrollment, self.lab.simulator.peer_enrollment)
                        budget.check()
                        observer(prefix, budget)
                        budget.check()
                result = capture.finish(budget)
            finally:
                # Exiting the namespace pin performs the final identity check.
                self._close_dns()
            self._dns_result = PairedDnsCaptureEvidence.from_capture(result, include_tcp=self._capture_tcp)
        except Exception:
            self._retain_packet_prefix(capture)
            raise

    def _stage_dns(self, budget: Budget) -> None:
        if self._dns_result is not None:
            budget.check()
            if isinstance(self._dns_result, PairedPacketPrefix):
                self._evidence.stage_packet_prefix(budget.run_id, self._dns_result)
            else:
                self._evidence.stage_dns_capture(budget.run_id, self._dns_result)
            self._dns_result = None

    def _stage_readiness(self, budget: Budget) -> PairedSimulatorReady | None:
        budget.check()
        simulator = self.lab.simulator
        ready = self._journal.simulator_readiness(budget.run_id, boot=simulator.simulator_boot, peer=simulator.peer_enrollment)
        if ready is not None:
            before_start = self._journal.before_start(budget.run_id)
            if before_start is None:
                raise ContainmentRejected("Paired readiness lacks a durable before-start observation")
            if before_start.qualification is not None:
                scope, retain_roles = self._evidence.reserved_startup_profile(budget.run_id, self.lab.provenance)
                topology = self.lab.analysis.topology
                if scope is not None and scope != (topology.namespace, topology.analysis_ifindex):
                    raise ContainmentRejected("Reserved startup scope differs from the enrolled analysis TAP")
            else:
                # Preserve the exact historical admission format on a legacy retry.
                staged = self._evidence.staged_simulator_host_admission(budget.run_id)
                scope = None if staged is None else staged.capture_scope
                retain_roles = (self._capture_resources or self.lab.capture_qdisc) if staged is None else staged.role_identities is not None
            self._evidence.stage_simulator_readiness(
                budget.run_id, ready.prefix,
                host_admission=PairedHostAdmission.from_journal(
                    before_start, ready, capture_scope=scope, retain_role_identities=retain_roles,
                ),
            )
        budget.check()
        return ready

    def _finish_http(self, budget: Budget, ready: PairedSimulatorReady | None) -> None:
        if self._http_simulator is None:
            return
        if ready is None:
            raise ContainmentRejected("HTTP access evidence requires the same run's durable simulator readiness")
        captured = self._simulator.capture_admitted(budget, self._http_simulator)
        try:
            self._http_result = PairedHttpEvidence.from_capture(
                run_id=budget.run_id, provenance=self.lab.provenance, startup_prefix=ready.prefix, capture=captured,
            )
        except PairedHttpEvidenceError:
            self._http_export_rejected = True
        finally:
            self._http_simulator = None

    def _stage_http(self, budget: Budget) -> None:
        if self._http_result is not None:
            budget.check()
            self._evidence.stage_http_capture(budget.run_id, self._http_result)
            self._http_result = None
        elif self._http_export_rejected:
            budget.check()
            self._evidence.stage_http_export_rejection(budget.run_id)
            self._http_export_rejected = False

    def _finish_qdisc(self, budget: Budget, ready: PairedSimulatorReady | None) -> None:
        prefix, self._qdisc_capture_prefix = self._qdisc_capture_prefix, None
        if prefix is None:
            return
        if ready is None or self._qdisc_simulator is None:
            raise ContainmentRejected("Terminal qdisc capture requires the original admitted simulator readiness")
        captured = self._simulator.capture_admitted(budget, self._qdisc_simulator)
        if (
            captured.end is not CaptureEnd.EOF or captured.identity != prefix.identity
            or captured.size_bytes != len(captured.data) or captured.size_bytes < prefix.observed_size_bytes
            or not captured.data.startswith(prefix.data)
        ):
            return
        try:
            observed = self._verify_qdisc_console(captured.data, startup_prefix=ready.prefix)
        except PairedQdiscConsoleError:
            return
        if observed.after.offset >= ready.observed_size_bytes:
            self._qdisc_result = captured

    def _stage_qdisc(self, budget: Budget) -> None:
        if self._qdisc_result is not None:
            budget.check()
            self._evidence.stage_qdisc_capture(budget.run_id, self._qdisc_result)
            self._qdisc_result = None

    def _finish_packet_socket(self, budget: Budget) -> None:
        analysis = self._resumed
        try:
            if self._dns is not None and analysis is not None and self._analysis.has_admitted_resume(budget.run_id, analysis):
                self._finish_dns(budget)
        finally:
            self._close_dns()

    def _finish_consoles(self, budget: Budget, ready: PairedSimulatorReady | None) -> None:
        analysis = self._resumed
        staged = self._evidence.has_capture(budget.run_id)
        if analysis is None or (staged and self._http_simulator is None):
            return
        if self._analysis.has_admitted_resume(budget.run_id, analysis):
            try:
                self._finish_http(budget, ready)
            finally:
                if not staged:
                    capture = self._analysis.capture_admitted(budget, analysis)
                    self._evidence.stage_capture(budget.run_id, capture, interrupted=True)

    def finalize(self, spec: RunSpec, budget: Budget, *, interrupted: bool) -> EvidenceStatus:
        self.validate(spec, budget)
        # Attempt each independent commit even if a sibling read or write fails.
        # The controller records the error and still owns the reset decision.
        with ExitStack() as pending:
            pending.callback(self._stage_qdisc, budget)
            pending.callback(self._stage_http, budget)
            pending.callback(self._stage_dns, budget)
            try:
                self._finish_packet_socket(budget)
            finally:
                ready = self._stage_readiness(budget)
                pending.callback(self._finish_qdisc, budget, ready)
                self._finish_consoles(budget, ready)
        return self._evidence.observation(budget.run_id, interrupted=interrupted).evidence_status

    def reset(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._close_dns()
        self._journal.require_settled()
        self._provider(budget)
        self._analysis.reset(budget)
        self._simulator.reset(budget)
        self._resumed = None
        self._http_simulator = None
        self._qdisc_simulator = self._qdisc_capture_prefix = None

    def publish_terminal(self, record: RunRecord, budget: Budget) -> Literal[EvidenceStatus.PARTIAL] | None:
        """Keep publication pending until durable readiness reaches the evidence store."""
        if record.run_id != budget.run_id:
            raise ContainmentRejected("Paired publication requires the terminal record's same-run journal")
        ready = self._stage_readiness(budget)
        self._stage_dns(budget)
        self._stage_http(budget)
        self._stage_qdisc(budget)
        generations = None
        if ready is not None:
            analysis, simulator = ready.analysis.process, ready.simulator.process
            generations = (analysis.pid, analysis.start_ticks), (simulator.pid, simulator.start_ticks)
        self._evidence.verify_resource_generations(budget.run_id, generations=generations)
        return self._evidence.publish_terminal(record, budget)
