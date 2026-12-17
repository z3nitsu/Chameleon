# SPDX-License-Identifier: GPL-3.0-or-later
"""Immutable paired qualification enrollment and simulator startup evidence."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
from uuid import UUID

from .boot_artifacts import BootArtifactsPolicy
from .config import ConfigurationError, decode_json_object
from .evidence import EvidenceBundle
from .evidence_manifest import MAX_EVENT_BYTES, EvidenceError, canonical_json
from .events import Collector, RawReference
from .network_smoke_enrollment import (
    AnalysisPeerEnrollment, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FILES_FIXTURE_SHA256,
    NetworkSmokeBuildReceipt, SimulatorNeighborEnrollment,
    decode_analysis_peer, decode_network_smoke_image_receipt,
)
from .paired_host_admission import PairedHostAdmission
from .paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS
from .pcap import PCAP_COLLECTOR
from .probe_profile import NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
from .simulator_boot import SimulatorBootEnrollment, SimulatorBootError, SimulatorImageReceipt, decode_simulator_boot
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_paired_console import PairedSimulatorConsoleReadiness, SimulatorPairedConsoleError, find_paired_simulator_readiness
from .simulator_peer_enrollment import SimulatorPeerEnrollment, decode_simulator_peer
from .smoke_evidence import _DIGEST, _SNAPSHOT
from .tcp_control_observation import TCP_CONTROL_COLLECTOR
from .virtualization import LabBinding
from .worlds import validate_connected_world_plan


PAIRED_ENROLLMENT_COLLECTOR = Collector("paired-enrollment", "1")
PAIRED_STARTUP_COLLECTOR = Collector("paired-simulator-console", "1")
PAIRED_QDISC_COLLECTOR = Collector("paired-simulator-qdisc", "1")
PAIRED_ENROLLMENT_ARTIFACT = "paired-enrollment"
PAIRED_STARTUP_ARTIFACT = "paired-simulator-console"
PAIRED_STARTUP_INDEX = "paired-simulator-startup-index"
MAX_PAIRED_ENROLLMENT_BYTES = 16 * 1024
_MAX_INDEX_BYTES = 4096
MAX_STAGED_STARTUP_BYTES = MAX_SIMULATOR_STARTUP_BYTES + _MAX_INDEX_BYTES


def _is_digest(value: object) -> bool:
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def require_paired_neighbor_mode(
    analysis: NetworkSmokeBuildReceipt, simulator: SimulatorImageReceipt,
    analysis_peer: AnalysisPeerEnrollment, simulator_peer: SimulatorPeerEnrollment,
) -> None:
    """Bind both guest images to the enrolled endpoints and the same neighbor policy."""
    queue = analysis.fixture_sha256 == NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256
    if simulator.dns_qdisc_analysis_peer_sha256 != (analysis_peer.sha256 if queue else None):
        raise EvidenceError("The paired DNS queue images must bind the same analysis peer and profile")
    opposite = SimulatorNeighborEnrollment(simulator_peer.simulator_mac, simulator_peer.link_policy_sha256).sha256
    expected_queue_neighbor = opposite if simulator.dns_qdisc_permanent_neighbors is True else None
    if analysis.dns_qdisc_simulator_neighbor_sha256 != expected_queue_neighbor:
        raise EvidenceError("Paired DNS queue images require matching permanent neighbor enrollment for the exact simulator peer")
    if analysis.simulator_neighbor_sha256 is not None or simulator.analysis_neighbor_sha256 is not None:
        if (
            analysis.fixture_sha256 != NETWORK_SMOKE_FILES_FIXTURE_SHA256
            or analysis.simulator_neighbor_sha256 != opposite or simulator.analysis_neighbor_sha256 != analysis_peer.sha256
        ):
            raise EvidenceError("Permanent v2 neighbors require reciprocal pins for the exact enrolled peers")


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedNetworkSmokeRole:
    """Public role identities without host disk or boot file paths."""

    binding_sha256: str
    vm_uuid: str
    snapshot_name: str
    baseline_sha256: str
    kernel_sha256: str

    def __post_init__(self) -> None:
        if not all(map(_is_digest, (self.binding_sha256, self.baseline_sha256, self.kernel_sha256))):
            raise EvidenceError("Paired evidence requires exact role binding, baseline, and kernel digests")
        try:
            if type(self.vm_uuid) is not str or str(UUID(self.vm_uuid)) != self.vm_uuid or UUID(self.vm_uuid).int == 0:
                raise ValueError
        except ValueError as exc:
            raise EvidenceError("Paired evidence requires canonical role domain UUIDs") from exc
        if type(self.snapshot_name) is not str or not _SNAPSHOT.fullmatch(self.snapshot_name):
            raise EvidenceError("Paired evidence requires each role's original snapshot name")

    @classmethod
    def from_binding(cls, binding: LabBinding, boot_policy: BootArtifactsPolicy) -> PairedNetworkSmokeRole:
        if type(binding) is not LabBinding or type(boot_policy) is not BootArtifactsPolicy:
            raise EvidenceError("Paired evidence requires a typed role and boot policy")
        return cls(
            binding_sha256=binding.sha256, vm_uuid=binding.domain_uuid, snapshot_name=binding.snapshot_name,
            baseline_sha256=binding.snapshot_xml_sha256, kernel_sha256=boot_policy.kernel.sha256,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedNetworkSmokeProvenance:
    """Exact deployment and reviewed boot inputs for the two paired roles."""

    deployment_sha256: str
    pair_enrollment_sha256: str
    analysis: PairedNetworkSmokeRole
    simulator: PairedNetworkSmokeRole
    analysis_image: NetworkSmokeBuildReceipt
    analysis_peer: AnalysisPeerEnrollment
    simulator_image: SimulatorImageReceipt
    simulator_boot: SimulatorBootEnrollment
    simulator_peer: SimulatorPeerEnrollment

    def __post_init__(self) -> None:
        if (
            not _is_digest(self.deployment_sha256) or not _is_digest(self.pair_enrollment_sha256)
            or type(self.analysis) is not PairedNetworkSmokeRole or type(self.simulator) is not PairedNetworkSmokeRole
            or self.analysis.vm_uuid == self.simulator.vm_uuid or self.analysis.binding_sha256 == self.simulator.binding_sha256
        ):
            raise EvidenceError("Paired evidence requires one registered deployment and two distinct roles")
        if (
            type(self.analysis_image) is not NetworkSmokeBuildReceipt or type(self.analysis_peer) is not AnalysisPeerEnrollment
            or type(self.simulator_image) is not SimulatorImageReceipt or type(self.simulator_boot) is not SimulatorBootEnrollment
            or type(self.simulator_peer) is not SimulatorPeerEnrollment
        ):
            raise EvidenceError("Paired evidence requires both reviewed image and peer enrollments")
        try:
            validate_connected_world_plan(self.simulator_boot.world)
            boot = decode_simulator_boot(self.simulator_boot.canonical_json)
        except (ConfigurationError, SimulatorBootError) as exc:
            raise EvidenceError("Paired evidence requires a canonical connected simulator world and boot enrollment") from exc
        if boot != self.simulator_boot:
            raise EvidenceError("The paired simulator boot differs from its canonical enrollment")
        if (
            self.analysis_image.mode != "paired" or self.analysis_image.kernel_command_line != NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
            or self.analysis_image.peer_enrollment_sha256 != self.analysis_peer.sha256
            or self.simulator_image.enrollment_sha256 != self.simulator_boot.sha256
            or self.simulator_image.peer_enrollment_sha256 != self.simulator_peer.sha256
            or self.simulator_peer.boot_enrollment_sha256 != self.simulator_boot.sha256
            or self.analysis_peer.link_policy_sha256 != self.simulator_peer.link_policy_sha256
            or self.analysis_peer.analysis_mac == self.simulator_peer.simulator_mac
        ):
            raise EvidenceError("Paired image or peer enrollment differs from the reviewed pair")
        require_paired_neighbor_mode(self.analysis_image, self.simulator_image, self.analysis_peer, self.simulator_peer)
        if self.simulator_image.runtime_files > 2**31 - 1 or self.simulator_image.runtime_bytes > 2**63 - 1:
            raise EvidenceError("Paired evidence requires a bounded simulator runtime image")

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "deployment_sha256": self.deployment_sha256,
            "pair_enrollment_sha256": self.pair_enrollment_sha256,
            "analysis": asdict(self.analysis),
            "simulator": asdict(self.simulator),
            "analysis_image": self.analysis_image.to_dict(),
            "analysis_peer": decode_json_object(self.analysis_peer.canonical_json),
            "simulator_image": self.simulator_image.to_dict(),
            "simulator_boot": decode_json_object(self.simulator_boot.canonical_json),
            "simulator_peer": decode_json_object(self.simulator_peer.canonical_json),
        }

    def encoded(self) -> bytes:
        return canonical_json(self.to_dict()) + b"\n"

    @classmethod
    def decode(cls, raw: bytes) -> PairedNetworkSmokeProvenance:
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_PAIRED_ENROLLMENT_BYTES:
            raise EvidenceError("Paired provenance requires bounded canonical bytes")
        try:
            data = decode_json_object(raw)
            item = cls(
                deployment_sha256=data["deployment_sha256"], pair_enrollment_sha256=data["pair_enrollment_sha256"],
                analysis=PairedNetworkSmokeRole(**data["analysis"]), simulator=PairedNetworkSmokeRole(**data["simulator"]),
                analysis_image=decode_network_smoke_image_receipt(canonical_json(data["analysis_image"])),
                analysis_peer=decode_analysis_peer(canonical_json(data["analysis_peer"])),
                simulator_image=SimulatorImageReceipt(**data["simulator_image"]),
                simulator_boot=decode_simulator_boot(canonical_json(data["simulator_boot"])),
                simulator_peer=decode_simulator_peer(canonical_json(data["simulator_peer"])),
            )
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise EvidenceError("Paired evidence provenance is invalid") from exc
        if item.encoded() != raw:
            raise EvidenceError("Paired evidence provenance differs from its canonical encoding")
        return item


def read_paired_network_smoke_provenance(bundle: EvidenceBundle) -> PairedNetworkSmokeProvenance:
    """Read the sealed provenance and check its run identity for later preparation."""
    if type(bundle) is not EvidenceBundle:
        raise EvidenceError("Paired provenance requires a verified local bundle")
    manifest = bundle.manifest
    record = next((item for item in manifest.artifacts if item.artifact_id == PAIRED_ENROLLMENT_ARTIFACT), None)
    if record is None or record.collector_id != PAIRED_ENROLLMENT_COLLECTOR.id or not 0 < record.size_bytes <= MAX_PAIRED_ENROLLMENT_BYTES:
        raise EvidenceError("The bundle lacks the reviewed paired provenance artifact")
    paired = PairedNetworkSmokeProvenance.decode(bundle.inspect(RawReference(record.artifact_id, 0, record.size_bytes)))
    metadata = manifest.run.to_dict()
    lab = metadata["lab"]
    if (
        (lab["binding_sha256"], lab["vm_uuid"], lab["snapshot_name"], lab["baseline_sha256"])
        != (paired.deployment_sha256, paired.analysis.vm_uuid, paired.analysis.snapshot_name, paired.analysis.baseline_sha256)
        or metadata["world_sha256"] != paired.simulator_boot.world.sha256
        or metadata["fixture"] != {"id": "network-smoke", "sha256": paired.analysis_image.fixture_sha256}
        or dict(manifest.run.collectors).get(PAIRED_ENROLLMENT_COLLECTOR.id) != PAIRED_ENROLLMENT_COLLECTOR.version
    ):
        raise EvidenceError("The sealed paired provenance differs from the run metadata")
    return paired


def verify_paired_network_smoke_readiness(
    bundle: EvidenceBundle, provenance: PairedNetworkSmokeProvenance,
) -> PairedSimulatorConsoleReadiness:
    """Reparse the sealed guest-local startup and check its canonical raw index.

    The caller checks overall replay eligibility and independently admits any
    new execution. This checks startup bytes bound to the specified paired
    enrollment and experiment. It grants no network coverage.
    """
    return _read_paired_simulator_startup(bundle, provenance).readiness


def read_paired_host_admission(
    bundle: EvidenceBundle, provenance: PairedNetworkSmokeProvenance,
) -> PairedHostAdmission | None:
    """Read the recorded host receipt bound to sealed startup, if present."""
    return _read_paired_simulator_startup(bundle, provenance).host_admission


def _read_paired_simulator_startup(
    bundle: EvidenceBundle, provenance: PairedNetworkSmokeProvenance,
) -> _StagedSimulatorStartup:
    if type(provenance) is not PairedNetworkSmokeProvenance or read_paired_network_smoke_provenance(bundle) != provenance:
        raise EvidenceError("The sealed simulator startup differs from the expected paired provenance")
    manifest = bundle.manifest
    source = PAIRED_STARTUP_COLLECTOR
    if (
        dict(manifest.run.collectors).get(source.id) != source.version
        or any(scope.collector_id == source.id for scope in manifest.coverage)
        or any(collector_id == source.id for collector_id, _ in manifest.run.required_coverage)
    ):
        raise EvidenceError("Paired simulator startup requires the reviewed raw-only collector")
    artifacts = {item.artifact_id: item for item in manifest.artifacts if item.collector_id == source.id}
    if artifacts.keys() != {PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX}:
        raise EvidenceError("The bundle lacks the paired simulator startup prefix and index from the reviewed collector")
    prefix, index = artifacts[PAIRED_STARTUP_ARTIFACT], artifacts[PAIRED_STARTUP_INDEX]
    if not 0 < prefix.size_bytes <= MAX_SIMULATOR_STARTUP_BYTES or not 0 < index.size_bytes <= _MAX_INDEX_BYTES:
        raise EvidenceError("The sealed simulator startup prefix or index exceeds its bound")
    original = b"".join(
        bundle.inspect(RawReference(prefix.artifact_id, offset, min(MAX_EVENT_BYTES, prefix.size_bytes - offset)))
        for offset in range(0, prefix.size_bytes, MAX_EVENT_BYTES)
    )
    recorded = bundle.inspect(RawReference(index.artifact_id, 0, index.size_bytes))
    try:
        startup = _StagedSimulatorStartup.from_index(manifest.run.experiment_id, provenance, original, recorded)
    except SimulatorPairedConsoleError as exc:
        raise EvidenceError("The sealed simulator prefix does not establish paired guest-local readiness") from exc
    collectors = dict(manifest.run.collectors)
    packet_version = collectors.get(PCAP_COLLECTOR.id)
    if packet_version not in (None, PCAP_COLLECTOR.version, TCP_CONTROL_COLLECTOR.version):
        raise EvidenceError("Paired startup has an unsupported packet collector")
    startup.require_collectors(
        packets=packet_version is not None,
        resources=any(item.id in collectors for item in PAIRED_RESOURCE_COLLECTORS),
        qdisc=PAIRED_QDISC_COLLECTOR.id in collectors,
    )
    if startup.readiness.prefix_sha256 != prefix.sha256:
        raise EvidenceError("The sealed simulator startup index differs from the original prefix digest or locators")
    return startup


@dataclass(frozen=True, slots=True)
class _StagedSimulatorStartup:
    prefix: bytes
    readiness: PairedSimulatorConsoleReadiness
    host_admission: PairedHostAdmission | None = None

    def require_collectors(self, *, packets: bool, resources: bool, qdisc: bool) -> None:
        """Check the admission against selections even if collection ended before the first sample."""
        admission = self.host_admission
        if qdisc and (admission is None or admission.role_identities is None):
            raise EvidenceError("Paired qdisc statistics require the admitted simulator output identity")
        if admission is None:
            return
        qualified = admission.before_start.qualification is not None
        # Older admissions can lack scope even when packet collection was selected.
        if admission.capture_scope is not None and not packets:
            raise EvidenceError("Paired capture scope requires the packet collector")
        if qualified and packets and admission.capture_scope is None:
            raise EvidenceError("Qualified capture scope is missing for the selected packet collector")
        if qualified and resources and admission.role_identities is None:
            raise EvidenceError("Qualified resource collection requires both admitted process identities")

    @classmethod
    def from_prefix(
        cls, run_id: str, paired: PairedNetworkSmokeProvenance, prefix: bytes, *,
        host_admission: PairedHostAdmission | None = None,
    ) -> _StagedSimulatorStartup:
        readiness = find_paired_simulator_readiness(prefix, boot=paired.simulator_boot, peer=paired.simulator_peer)
        if readiness is None:
            raise EvidenceError("The simulator prefix does not establish paired guest-local readiness")
        if host_admission is not None:
            if type(host_admission) is not PairedHostAdmission:
                raise EvidenceError("The paired simulator startup requires a typed host admission receipt")
            before = host_admission.before_start
            if (
                before.run_id != run_id or before.deployment_sha256 != paired.deployment_sha256
                or before.world_sha256 != paired.simulator_boot.world.sha256
                or before.simulator_boot_sha256 != paired.simulator_boot.sha256
                or before.simulator_peer_sha256 != paired.simulator_peer.sha256
                or before.link_policy_sha256 != paired.simulator_peer.link_policy_sha256
            ):
                raise EvidenceError("Paired host admission differs from the run or enrolled deployment, world, boot, peer or link")
            link, service = readiness.link, readiness.service
            host_admission.verify_readiness(
                prefix_sha256=readiness.prefix_sha256, prefix_bytes=len(prefix),
                frame_ranges=(link.offset, link.length, service.offset, service.length),
            )
        return cls(prefix, readiness, host_admission)

    def index(self, run_id: str) -> bytes:
        link, service = self.readiness.link, self.readiness.service
        fields = {
            "schema_version": 1,
            "experiment_id": run_id,
            "scope": "simulator-guest-local-startup",
            "prefix_sha256": self.readiness.prefix_sha256,
            "prefix_bytes": len(self.prefix),
            "link": RawReference(PAIRED_STARTUP_ARTIFACT, link.offset, link.length).to_dict(),
            "service": RawReference(PAIRED_STARTUP_ARTIFACT, service.offset, service.length).to_dict(),
        }
        if self.host_admission is not None:
            fields["schema_version"] = 2
            fields["host_admission"] = self.host_admission.to_dict()
        index = canonical_json(fields) + b"\n"
        if len(index) > _MAX_INDEX_BYTES:
            raise EvidenceError("The paired simulator startup index exceeds its bound")
        return index

    def encoded(self, run_id: str) -> bytes:
        return self.index(run_id) + self.prefix

    @classmethod
    def from_index(
        cls, run_id: str, paired: PairedNetworkSmokeProvenance, prefix: bytes, index: bytes,
    ) -> _StagedSimulatorStartup:
        if not 0 < len(index) <= _MAX_INDEX_BYTES:
            raise EvidenceError("The paired simulator startup index exceeds its bound")
        try:
            saved = decode_json_object(index)
        except ConfigurationError as exc:
            raise EvidenceError("The paired simulator startup index is invalid") from exc
        version = saved.get("schema_version")
        if type(version) is not int or version not in (1, 2):
            raise EvidenceError("The paired simulator startup index has an unsupported version")
        admission = PairedHostAdmission.from_mapping(saved.get("host_admission")) if version == 2 else None
        item = cls.from_prefix(run_id, paired, prefix, host_admission=admission)
        if index != item.index(run_id):
            raise EvidenceError("The paired simulator startup index differs from the original prefix digest or locators")
        return item

    @classmethod
    def decode(cls, run_id: str, paired: PairedNetworkSmokeProvenance, data: bytes) -> _StagedSimulatorStartup:
        separator = data.find(b"\n", 0, _MAX_INDEX_BYTES)
        if separator < 0:
            raise EvidenceError("The staged simulator startup index is invalid")
        return cls.from_index(run_id, paired, data[separator + 1:], data[:separator + 1])
