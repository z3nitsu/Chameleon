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
    AnalysisPeerEnrollment, NetworkSmokeBuildReceipt, decode_analysis_peer, decode_network_smoke_image_receipt,
)
from .probe_profile import NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
from .simulator_boot import SimulatorBootEnrollment, SimulatorBootError, SimulatorImageReceipt, decode_simulator_boot
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_paired_console import PairedSimulatorConsoleReadiness, SimulatorPairedConsoleError, find_paired_simulator_readiness
from .simulator_peer_enrollment import SimulatorPeerEnrollment, decode_simulator_peer
from .smoke_evidence import _DIGEST, _SNAPSHOT
from .virtualization import LabBinding
from .worlds import validate_connected_world_plan


PAIRED_ENROLLMENT_COLLECTOR = Collector("paired-enrollment", "1")
PAIRED_STARTUP_COLLECTOR = Collector("paired-simulator-console", "1")
PAIRED_ENROLLMENT_ARTIFACT = "paired-enrollment"
PAIRED_STARTUP_ARTIFACT = "paired-simulator-console"
PAIRED_STARTUP_INDEX = "paired-simulator-startup-index"
MAX_PAIRED_ENROLLMENT_BYTES = 16 * 1024
_MAX_INDEX_BYTES = 2048
MAX_STAGED_STARTUP_BYTES = MAX_SIMULATOR_STARTUP_BYTES + _MAX_INDEX_BYTES


def _is_digest(value: object) -> bool:
    return type(value) is str and _DIGEST.fullmatch(value) is not None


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
        if self.simulator_image.runtime_files > 2**31 - 1 or self.simulator_image.runtime_bytes > 2**63 - 1:
            raise EvidenceError("Paired evidence requires a bounded simulator runtime image")

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "deployment_sha256": self.deployment_sha256,
            "pair_enrollment_sha256": self.pair_enrollment_sha256,
            "analysis": asdict(self.analysis),
            "simulator": asdict(self.simulator),
            "analysis_image": asdict(self.analysis_image),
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
    try:
        startup = _StagedSimulatorStartup.from_prefix(provenance, original)
    except (EvidenceError, SimulatorPairedConsoleError) as exc:
        raise EvidenceError("The sealed simulator prefix does not establish paired guest-local readiness") from exc
    recorded = bundle.inspect(RawReference(index.artifact_id, 0, index.size_bytes))
    if startup.readiness.prefix_sha256 != prefix.sha256 or startup.index(manifest.run.experiment_id) != recorded:
        raise EvidenceError("The sealed simulator startup index differs from the original prefix digest or locators")
    return startup.readiness


@dataclass(frozen=True, slots=True)
class _StagedSimulatorStartup:
    prefix: bytes
    readiness: PairedSimulatorConsoleReadiness

    @classmethod
    def from_prefix(cls, paired: PairedNetworkSmokeProvenance, prefix: bytes) -> _StagedSimulatorStartup:
        readiness = find_paired_simulator_readiness(prefix, boot=paired.simulator_boot, peer=paired.simulator_peer)
        if readiness is None:
            raise EvidenceError("The paired simulator startup prefix lacks complete readiness records")
        return cls(prefix, readiness)

    def index(self, run_id: str) -> bytes:
        link, service = self.readiness.link, self.readiness.service
        return canonical_json({
            "schema_version": 1,
            "experiment_id": run_id,
            "scope": "simulator-guest-local-startup",
            "prefix_sha256": self.readiness.prefix_sha256,
            "prefix_bytes": len(self.prefix),
            "link": RawReference(PAIRED_STARTUP_ARTIFACT, link.offset, link.length).to_dict(),
            "service": RawReference(PAIRED_STARTUP_ARTIFACT, service.offset, service.length).to_dict(),
        }) + b"\n"

    def encoded(self, run_id: str) -> bytes:
        return self.index(run_id) + self.prefix

    @classmethod
    def decode(cls, run_id: str, paired: PairedNetworkSmokeProvenance, data: bytes) -> _StagedSimulatorStartup:
        separator = data.find(b"\n", 0, _MAX_INDEX_BYTES)
        if separator < 0:
            raise EvidenceError("The staged simulator startup index is invalid")
        item = cls.from_prefix(paired, data[separator + 1:])
        if data[:separator + 1] != item.index(run_id):
            raise EvidenceError("The staged simulator startup bytes differ from their committed locators and digest")
        return item
