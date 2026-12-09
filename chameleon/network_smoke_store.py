# SPDX-License-Identifier: GPL-3.0-or-later
"""Durably stage and publish evidence for the enrolled network smoke profiles."""

import os
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
from math import isfinite
from pathlib import Path
from tempfile import mkdtemp
from typing import Literal
from uuid import UUID

from .config import decode_json_object
from .console_capture import ConsoleCaptureResult
from .controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from .evidence import EvidenceBundle, EvidenceWriter, _sync_directory
from .evidence_manifest import MAX_EVENT_BYTES, CoverageRecord, CoverageStatus, EvidenceError, RunMetadata, canonical_json, experiment_id
from .events import Event, EventType, ObservationTime, RawReference
from .fixture_receipts import FixtureId
from .link_topology import NetworkNamespaceIdentity
from .network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from .network_smoke_evidence import (
    NETWORK_SMOKE_COLLECTORS,
    NETWORK_SMOKE_REQUIRED_COVERAGE,
    _NetworkCaptureAssessment,
    _assess_network_smoke_capture,
    _require_capture,
)
from .packet_capture_pcap import MAX_MANAGED_PCAP_BYTES
from .paired_dns_capture_evidence import (
    MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES, PAIRED_TRANSPORT_PCAP_COLLECTOR, PairedDnsCaptureEvidence, PairedDnsCaptureEvidenceError,
    decode_paired_dns_capture_evidence,
)
from .paired_network_smoke_evidence import (
    MAX_PAIRED_ENROLLMENT_BYTES,
    MAX_STAGED_STARTUP_BYTES,
    PAIRED_ENROLLMENT_ARTIFACT,
    PAIRED_ENROLLMENT_COLLECTOR,
    PAIRED_STARTUP_ARTIFACT,
    PAIRED_STARTUP_COLLECTOR,
    PAIRED_STARTUP_INDEX,
    PairedNetworkSmokeProvenance,
    PairedNetworkSmokeRole as PairedNetworkSmokeRole,
    _StagedSimulatorStartup,
    read_paired_network_smoke_provenance as read_paired_network_smoke_provenance,
    verify_paired_network_smoke_readiness,
)
from .pcap import PCAP_COLLECTOR
from .simulator_paired_console import PairedSimulatorConsoleReadiness, SimulatorPairedConsoleError
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from .smoke_evidence import (
    SmokeEvidenceError,
    SmokeEvidenceObservation,
    _DIGEST,
    _MAX_CAPTURE_HEADER,
    _MAX_RESERVATION_BYTES,
    _SNAPSHOT,
    _StagedCapture,
    _bounded_file,
    _commit_once,
    _directory,
    _present,
)
from .worlds import WorldPlan, validate_world


_CAPTURE_BYTES = MAX_SMOKE_CONSOLE_BYTES + _MAX_CAPTURE_HEADER
_PAIRED_RESERVATION_BYTES = _MAX_RESERVATION_BYTES + MAX_PAIRED_ENROLLMENT_BYTES
_DNS_RESERVATION_BYTES = _PAIRED_RESERVATION_BYTES + 512
_STARTUP_STAGE = "simulator-startup.stage"
_DNS_STAGE = "paired-dns.stage"
_DNS_STAGE_BYTES = MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES + MAX_MANAGED_PCAP_BYTES
DNS_PCAP_ARTIFACT = "paired-dns-pcap"
DNS_METADATA_ARTIFACT = "paired-dns-capture-metadata"
TRANSPORT_PCAP_ARTIFACT = "paired-transport-pcap"
TRANSPORT_METADATA_ARTIFACT = "paired-transport-metadata"
_DNS_TYPES = (EventType.DNS_QUERY, EventType.DNS_RESPONSE)
_TCP_TYPES = (EventType.CONNECTION_ATTEMPT, EventType.CONNECTION_OUTCOME)


class NetworkSmokeStoreError(SmokeEvidenceError):
    """Network smoke evidence disagrees with its enrollment or terminal record."""


def _checked_dns_scope(scope: tuple[NetworkNamespaceIdentity, int]) -> tuple[NetworkNamespaceIdentity, int]:
    if (
        type(scope) is not tuple or len(scope) != 2 or type(scope[0]) is not NetworkNamespaceIdentity
        or type(scope[1]) is not int or not 0 < scope[1] < 2**31
    ):
        raise NetworkSmokeStoreError("DNS capture requires the enrolled network namespace and analysis interface index")
    return scope


@dataclass(frozen=True, slots=True)
class _Reservation:
    run_id: str
    spec: RunSpec
    world: WorldPlan
    lab_binding_sha256: str
    vm_uuid: str
    snapshot_name: str
    baseline_sha256: str
    replay_of: str | None
    paired: PairedNetworkSmokeProvenance | None = None
    dns_scope: tuple[NetworkNamespaceIdentity, int] | None = None
    include_tcp: bool = False

    def initial(self) -> dict[str, object]:
        collectors = NETWORK_SMOKE_COLLECTORS
        if self.paired is not None:
            collectors += (PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR)
        if self.dns_scope is not None:
            collectors += (PAIRED_TRANSPORT_PCAP_COLLECTOR if self.include_tcp else PCAP_COLLECTOR,)
        return {
            "experiment_id": self.run_id,
            "fixture": {"id": self.spec.fixture_id, "sha256": self.spec.fixture_sha256},
            "world": self.world.settings(),
            "world_sha256": self.world.sha256,
            "lab": {
                "binding_sha256": self.lab_binding_sha256, "vm_uuid": self.vm_uuid,
                "snapshot_name": self.snapshot_name, "baseline_sha256": self.baseline_sha256,
            },
            "collectors": [collector.to_dict() for collector in collectors],
            "required_coverage": [
                {"collector_id": collector, "event_type": kind.value} for collector, kind in NETWORK_SMOKE_REQUIRED_COVERAGE
            ],
            "replay_of": self.replay_of,
        }

    def encoded(self) -> bytes:
        if self.paired is None:
            return canonical_json({"schema_version": 1, **self.initial()}) + b"\n"
        paired = {"schema_version": 2, **self.initial(), "paired": self.paired.to_dict()}
        if self.dns_scope is not None:
            namespace, ifindex = self.dns_scope
            paired.update(schema_version=4 if self.include_tcp else 3, dns_scope={"namespace": asdict(namespace), "ifindex": ifindex})
        return canonical_json(paired) + b"\n"


def _make_reservation(
    run_id: str, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str,
    vm_uuid: str, snapshot_name: str, baseline_sha256: str, replay_of: str | None,
    paired: PairedNetworkSmokeProvenance | None = None, dns_scope: tuple[NetworkNamespaceIdentity, int] | None = None,
    include_tcp: bool = False,
) -> _Reservation:
    run_id = experiment_id(run_id)
    if (
        type(spec) is not RunSpec or type(world) is not WorldPlan or type(world.canonical_json) is not bytes
        or not 0 < len(world.canonical_json) <= _MAX_RESERVATION_BYTES
    ):
        raise NetworkSmokeStoreError("Network smoke evidence requires bounded controller and world plans")
    try:
        settings = world.settings()
        resolved = validate_world(settings)
    except (ValueError, RecursionError) as exc:
        raise NetworkSmokeStoreError("The reserved world plan is invalid") from exc
    if (
        spec.fixture_id != FixtureId.NETWORK or spec.fixture_sha256 != NETWORK_SMOKE_FIXTURE_SHA256
        or resolved != world or spec.world_sha256 != resolved.sha256
        or spec.timeout_seconds != resolved.timeout_seconds
        or (paired is None and settings["name"] != "blackout")
    ):
        if paired is None:
            raise NetworkSmokeStoreError("Network smoke evidence requires the pinned fixture and effective Blackout world")
        raise NetworkSmokeStoreError("Paired network smoke evidence requires the pinned fixture and effective world")
    if paired is not None and (type(paired) is not PairedNetworkSmokeProvenance or (
        settings["name"] != "ghost-internet" or paired.simulator_boot.world != resolved
        or (lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256)
        != (paired.deployment_sha256, paired.analysis.vm_uuid, paired.analysis.snapshot_name, paired.analysis.baseline_sha256)
        or len(paired.encoded()) > MAX_PAIRED_ENROLLMENT_BYTES
    )):
        raise NetworkSmokeStoreError("Paired evidence requires the exact Ghost Internet world and deployment enrollment")
    if not all(type(value) is str and _DIGEST.fullmatch(value) for value in (lab_binding_sha256, baseline_sha256)):
        raise NetworkSmokeStoreError("Network smoke evidence requires enrolled lab and baseline digests")
    if type(snapshot_name) is not str or not _SNAPSHOT.fullmatch(snapshot_name):
        raise NetworkSmokeStoreError("Network smoke evidence requires an enrolled snapshot name")
    try:
        if type(vm_uuid) is not str or str(UUID(vm_uuid)) != vm_uuid or UUID(vm_uuid).int == 0:
            raise ValueError
    except ValueError as exc:
        raise NetworkSmokeStoreError("Network smoke evidence requires a canonical lab VM UUID") from exc
    if replay_of is not None and experiment_id(replay_of) == run_id:
        raise NetworkSmokeStoreError("A network smoke run cannot replay itself")
    if type(include_tcp) is not bool or (include_tcp and dns_scope is None):
        raise NetworkSmokeStoreError("TCP control capture requires an explicit paired packet scope")
    if dns_scope is not None:
        _checked_dns_scope(dns_scope)
        if paired is None:
            raise NetworkSmokeStoreError("Managed DNS capture evidence requires a paired network smoke reservation")
    return _Reservation(
        run_id, spec, resolved, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of, paired, dns_scope, include_tcp,
    )


def _decode_reservation(payload: bytes) -> _Reservation:
    try:
        saved = decode_json_object(payload)
        world = validate_world(saved["world"])
        fixture, lab = saved["fixture"], saved["lab"]
        spec = RunSpec(fixture["id"], fixture["sha256"], saved["world_sha256"], world.timeout_seconds)
        paired = dns_scope = None
        version = saved["schema_version"]
        if version in (2, 3, 4):
            paired = PairedNetworkSmokeProvenance.decode(canonical_json(saved["paired"]) + b"\n")
            if version in (3, 4):
                scope = saved["dns_scope"]
                dns_scope = (NetworkNamespaceIdentity(**scope["namespace"]), scope["ifindex"])
            elif len(payload) > _PAIRED_RESERVATION_BYTES:
                raise NetworkSmokeStoreError("The paired reservation exceeds its byte limit")
        elif len(payload) > _MAX_RESERVATION_BYTES:
            raise NetworkSmokeStoreError("The zero-NIC reservation exceeds its byte limit")
        reservation = _make_reservation(
            saved["experiment_id"], spec, world, lab["binding_sha256"], lab["vm_uuid"],
            lab["snapshot_name"], lab["baseline_sha256"], saved["replay_of"], paired, dns_scope, version == 4,
        )
        if reservation.encoded() != payload:
            raise NetworkSmokeStoreError("Network smoke reservation differs from its canonical enrollment")
        return reservation
    except NetworkSmokeStoreError:
        raise
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise NetworkSmokeStoreError("Network smoke reservation is invalid") from exc


def _confirm_directory(path: Path) -> None:
    try:
        _sync_directory(path)
    except OSError as exc:
        raise NetworkSmokeStoreError("Could not confirm durable network smoke evidence") from exc


def _capture(directory: Path) -> _StagedCapture | None:
    path = directory / "console.stage"
    return _StagedCapture.decode(_bounded_file(path, _CAPTURE_BYTES)) if _present(path) else None


def _startup(directory: Path, reservation: _Reservation) -> _StagedSimulatorStartup | None:
    path = directory / _STARTUP_STAGE
    if not _present(path):
        return None
    if reservation.paired is None:
        raise NetworkSmokeStoreError("Unexpected simulator startup evidence for a zero-NIC run")
    try:
        return _StagedSimulatorStartup.decode(reservation.run_id, reservation.paired, _bounded_file(path, MAX_STAGED_STARTUP_BYTES))
    except (EvidenceError, SimulatorPairedConsoleError) as exc:
        raise NetworkSmokeStoreError("The staged paired simulator startup is invalid") from exc


def _decode_dns(
    metadata: bytes, raw: bytes, run_id: str, scope: tuple[NetworkNamespaceIdentity, int],
    provenance: PairedNetworkSmokeProvenance, *, include_tcp: bool = False,
) -> PairedDnsCaptureEvidence:
    try:
        evidence = decode_paired_dns_capture_evidence(metadata, raw, expected_run_id=run_id)
        evidence.require_peer_frames(provenance.analysis_peer, provenance.simulator_peer)
    except PairedDnsCaptureEvidenceError as exc:
        raise NetworkSmokeStoreError("The paired DNS capture evidence is invalid") from exc
    if (evidence.before.namespace, evidence.before.identity.ifindex) != scope:
        raise NetworkSmokeStoreError("The paired DNS capture differs from its reserved namespace and interface scope")
    if evidence.include_tcp != include_tcp:
        raise NetworkSmokeStoreError("The paired packet capture differs from its reserved protocol scope")
    return evidence


def _dns_capture(directory: Path, reservation: _Reservation) -> PairedDnsCaptureEvidence | None:
    path = directory / _DNS_STAGE
    if not _present(path):
        return None
    if reservation.dns_scope is None or reservation.paired is None:
        raise NetworkSmokeStoreError("Unexpected DNS capture evidence for a reservation without DNS selection")
    staged = _bounded_file(path, _DNS_STAGE_BYTES)
    separator = staged.find(b"\n", 0, MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES)
    if separator < 0:
        raise NetworkSmokeStoreError("The staged paired DNS capture metadata is incomplete")
    return _decode_dns(
        staged[:separator + 1], staged[separator + 1:], reservation.run_id, reservation.dns_scope, reservation.paired,
        include_tcp=reservation.include_tcp,
    )


def _pcap_artifacts(include_tcp: bool) -> tuple[str, str]:
    return (TRANSPORT_PCAP_ARTIFACT, TRANSPORT_METADATA_ARTIFACT) if include_tcp else (DNS_PCAP_ARTIFACT, DNS_METADATA_ARTIFACT)


def _packet_events(evidence: PairedDnsCaptureEvidence) -> tuple[Event, ...]:
    try:
        return evidence.transport_events(artifact_id=_pcap_artifacts(evidence.include_tcp)[0])
    except PairedDnsCaptureEvidenceError as exc:
        raise NetworkSmokeStoreError("The paired DNS capture could not be normalized") from exc


def _packet_coverage(events: tuple[Event, ...], *, include_tcp: bool) -> tuple[CoverageRecord, ...]:
    def timestamp(event: Event) -> datetime:
        return datetime.fromisoformat(str(event.observed_at.timestamp))

    coverage = []
    kinds = (*_TCP_TYPES, *_DNS_TYPES) if include_tcp else _DNS_TYPES
    pcap_artifact, _ = _pcap_artifacts(include_tcp)
    for kind in kinds:
        observations = [event for event in events if event.event_type is kind]
        if not observations:
            coverage.append(CoverageRecord(PCAP_COLLECTOR.id, kind, CoverageStatus.UNAVAILABLE, None, None, None))
            continue
        first = min(observations, key=timestamp).observed_at
        after = max(map(timestamp, observations)) + timedelta(microseconds=1)
        end = ObservationTime(first.clock_domain, first.basis, after.isoformat())
        coverage.append(CoverageRecord(PCAP_COLLECTOR.id, kind, CoverageStatus.PARTIAL, first, end, pcap_artifact))
    return tuple(coverage)


def _assessment(
    reservation: _Reservation, staged: _StagedCapture | None, startup: _StagedSimulatorStartup | None, *,
    interrupted: bool, dns_capture: PairedDnsCaptureEvidence | None = None,
) -> _NetworkCaptureAssessment:
    if type(interrupted) is not bool:
        raise NetworkSmokeStoreError("Network smoke interruption must be an explicit Boolean")
    paired = reservation.paired
    assessment = _assess_network_smoke_capture(
        reservation.run_id, staged.capture if staged is not None else None,
        interrupted=interrupted or (staged is not None and staged.interrupted)
        or (paired is not None and startup is None and staged is not None),
    )
    if paired is None:
        return assessment
    artifacts = assessment.artifacts + ((PAIRED_ENROLLMENT_ARTIFACT, PAIRED_ENROLLMENT_COLLECTOR.id, paired.encoded()),)
    limitations = assessment.observation.limitations + ("Simulator startup bytes describe guest-local configuration and readiness.",)
    coverage, evidence = assessment.observation.coverage, assessment.observation.evidence
    packet_events: tuple[Event, ...] = ()
    if reservation.dns_scope is None:
        limitations += ("Fixture network receipts are self-reports. Independent packet and server-side HTTP coverage are unavailable.",)
    else:
        limitations += (
            "Fixture network receipts are self-reports. DNS packet coverage is optional and has unknown completeness.",
            "DNS packets describe observations at the enrolled analysis TAP. Timestamps bound the recorded positives only. Peer delivery and server-side HTTP coverage are unavailable.",
        )
        if reservation.include_tcp:
            limitations += (
                "TCP records cover only observed payload-free setup at the analysis TAP. An incomplete handshake leaves the outcome unknown.",
            )
        if dns_capture is None:
            limitations += (("Managed packet capture was selected and no capture was committed."
                             if reservation.include_tcp else "Managed DNS capture was selected and no capture was committed."),)
        else:
            if startup is None:
                raise NetworkSmokeStoreError("Paired DNS capture lacks its earlier simulator startup evidence")
            packet_events = _packet_events(dns_capture)
            pcap_artifact, metadata_artifact = _pcap_artifacts(reservation.include_tcp)
            artifacts += (
                (pcap_artifact, PCAP_COLLECTOR.id, dns_capture.pcap),
                (metadata_artifact, PCAP_COLLECTOR.id, dns_capture.metadata_bytes),
            )
            if packet_events and evidence is EvidenceStatus.UNAVAILABLE:
                evidence = EvidenceStatus.PARTIAL
        coverage += _packet_coverage(packet_events, include_tcp=reservation.include_tcp)
    if startup is None:
        limitations += ("No complete paired simulator startup prefix was committed for this experiment.",)
    else:
        artifacts += (
            (PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_COLLECTOR.id, startup.prefix),
            (PAIRED_STARTUP_INDEX, PAIRED_STARTUP_COLLECTOR.id, startup.index(reservation.run_id)),
        )
    return replace(
        assessment, observation=replace(assessment.observation, limitations=limitations, coverage=coverage, evidence=evidence),
        artifacts=artifacts, additional_events=packet_events,
    )


def _observation(assessment: _NetworkCaptureAssessment) -> SmokeEvidenceObservation:
    item = assessment.observation
    return SmokeEvidenceObservation(item.exit_code, item.evidence, item.coverage, item.limitations)


def read_paired_dns_capture_evidence(
    bundle: EvidenceBundle, *, expected_scope: tuple[NetworkNamespaceIdentity, int], include_tcp: bool = False,
) -> PairedDnsCaptureEvidence:
    """Verify the sealed paired DNS envelope, normalized records and observation extents."""
    scope = _checked_dns_scope(expected_scope)
    provenance = read_paired_network_smoke_provenance(bundle)
    verify_paired_network_smoke_readiness(bundle, provenance)
    manifest = bundle.manifest
    collector = PAIRED_TRANSPORT_PCAP_COLLECTOR if include_tcp else PCAP_COLLECTOR
    if (
        type(include_tcp) is not bool or dict(manifest.run.collectors).get(collector.id) != collector.version
        or any(source == collector.id for source, _ in manifest.run.required_coverage)
    ):
        raise NetworkSmokeStoreError("The bundle does not enroll the reviewed optional DNS capture collector")
    artifacts = {item.artifact_id: item for item in manifest.artifacts if item.collector_id == collector.id}
    pcap_artifact, metadata_artifact = _pcap_artifacts(include_tcp)
    if artifacts.keys() != {pcap_artifact, metadata_artifact}:
        raise NetworkSmokeStoreError("The bundle lacks the two reviewed paired DNS capture artifacts")
    pcap, index = artifacts[pcap_artifact], artifacts[metadata_artifact]
    if not 0 < pcap.size_bytes <= MAX_MANAGED_PCAP_BYTES or not 0 < index.size_bytes <= MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES:
        raise NetworkSmokeStoreError("The retained paired DNS capture artifacts exceed their bounds")
    metadata = bundle.inspect(RawReference(index.artifact_id, 0, index.size_bytes))
    raw = b"".join(
        bundle.inspect(RawReference(pcap.artifact_id, offset, min(MAX_EVENT_BYTES, pcap.size_bytes - offset)))
        for offset in range(0, pcap.size_bytes, MAX_EVENT_BYTES)
    )
    evidence = _decode_dns(metadata, raw, manifest.run.experiment_id, scope, provenance, include_tcp=include_tcp)
    events = _packet_events(evidence)
    if (
        tuple(event for event in bundle.verify() if event.collector.id == collector.id) != events
        or tuple(item for item in manifest.coverage if item.collector_id == collector.id) != _packet_coverage(events, include_tcp=include_tcp)
    ):
        raise NetworkSmokeStoreError("The sealed DNS records or coverage differ from the original paired capture")
    return evidence


class NetworkSmokeEvidenceStore:
    """Keep immutable source bytes under the caller's private root and exclusive lab lease."""

    def __init__(self, root: Path) -> None:
        self._root = _directory(Path(root).absolute(), create=False)
        self._spool = self._root / ".network-smoke"

    def _run_directory(self, run_id: str, *, create: bool = False) -> Path:
        run_id = experiment_id(run_id)
        _directory(self._spool, create=create)
        return _directory(self._spool / run_id, create=create)

    def _reservation(self, run_id: str) -> tuple[Path, _Reservation]:
        directory = self._run_directory(run_id)
        reservation = _decode_reservation(_bounded_file(directory / "reservation.json", _DNS_RESERVATION_BYTES))
        if reservation.run_id != run_id:
            raise NetworkSmokeStoreError("Network smoke reservation belongs to a different experiment")
        return directory, reservation

    def reserve(
        self, run_id: str, *, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str, vm_uuid: str,
        snapshot_name: str, baseline_sha256: str, replay_of: str | None = None, paired: PairedNetworkSmokeProvenance | None = None,
        dns_scope: tuple[NetworkNamespaceIdentity, int] | None = None, include_tcp: bool = False,
    ) -> None:
        reservation = _make_reservation(
            run_id, spec, world, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of, paired, dns_scope, include_tcp,
        )
        if _present(self._root / reservation.run_id):
            directory, existing = self._reservation(reservation.run_id)
            if reservation != existing:
                raise NetworkSmokeStoreError("A published network smoke run has a different reservation")
        else:
            directory = self._run_directory(reservation.run_id, create=True)
            limit = _PAIRED_RESERVATION_BYTES if paired is not None else _MAX_RESERVATION_BYTES
            if dns_scope is not None:
                limit = _DNS_RESERVATION_BYTES
            _commit_once(directory / "reservation.json", reservation.encoded(), limit)
        # An earlier attempt may have created the directories or file before
        # its directory sync was acknowledged. Confirm their bindings on retry.
        for ancestor in (directory, self._spool, self._root):
            _confirm_directory(ancestor)

    def stage_simulator_readiness(self, run_id: str, prefix: bytes) -> PairedSimulatorConsoleReadiness:
        """Durably retain the first verified startup prefix before analysis capture."""
        directory, reservation = self._reservation(run_id)
        if reservation.paired is None:
            raise NetworkSmokeStoreError("Simulator readiness requires a paired network smoke reservation")
        try:
            startup = _StagedSimulatorStartup.from_prefix(reservation.paired, prefix)
        except (EvidenceError, SimulatorPairedConsoleError) as exc:
            raise NetworkSmokeStoreError("The paired simulator console does not establish local readiness") from exc
        path = directory / _STARTUP_STAGE
        if not _present(path) and (_present(directory / "console.stage") or _present(self._root / run_id)):
            raise NetworkSmokeStoreError("Simulator readiness must be staged before paired analysis capture or publication")
        _commit_once(path, startup.encoded(run_id), MAX_STAGED_STARTUP_BYTES)
        _confirm_directory(directory)
        return startup.readiness

    def stage_dns_capture(self, run_id: str, evidence: PairedDnsCaptureEvidence) -> None:
        """Durably retain one completed capture after the pair's startup evidence."""
        directory, reservation = self._reservation(run_id)
        if reservation.dns_scope is None or reservation.paired is None or type(evidence) is not PairedDnsCaptureEvidence:
            raise NetworkSmokeStoreError("Managed DNS staging requires its enrolled paired capture selection")
        if _startup(directory, reservation) is None:
            raise NetworkSmokeStoreError("Managed DNS staging requires the earlier simulator startup evidence")
        path = directory / _DNS_STAGE
        if not _present(path) and _present(self._root / run_id):
            raise NetworkSmokeStoreError("A DNS capture cannot be added after paired evidence publication")
        metadata, pcap = evidence.metadata_bytes, evidence.pcap
        verified = _decode_dns(metadata, pcap, run_id, reservation.dns_scope, reservation.paired, include_tcp=reservation.include_tcp)
        _packet_events(verified)
        _commit_once(path, metadata + pcap, _DNS_STAGE_BYTES)
        _confirm_directory(directory)

    def stage_capture(
        self, run_id: str, capture: ConsoleCaptureResult, *, interrupted: bool = False,
    ) -> SmokeEvidenceObservation:
        directory, reservation = self._reservation(run_id)
        _require_capture(capture, interrupted)
        path = directory / "console.stage"
        if not _present(path) and _present(self._root / run_id):
            raise NetworkSmokeStoreError("A capture cannot be added after network smoke publication")
        startup = _startup(directory, reservation)
        staged = _StagedCapture(capture, interrupted or (reservation.paired is not None and startup is None))
        _commit_once(path, staged.encoded(), _CAPTURE_BYTES)
        _confirm_directory(directory)
        return _observation(_assessment(
            reservation, staged, startup, interrupted=interrupted, dns_capture=_dns_capture(directory, reservation),
        ))

    def observation(self, run_id: str, *, interrupted: bool = False) -> SmokeEvidenceObservation:
        directory, reservation = self._reservation(run_id)
        return _observation(_assessment(
            reservation, _capture(directory), _startup(directory, reservation),
            interrupted=interrupted, dns_capture=_dns_capture(directory, reservation),
        ))

    def has_capture(self, run_id: str) -> bool:
        directory, _ = self._reservation(run_id)
        return _capture(directory) is not None

    def publish_terminal(self, record: RunRecord, budget: Budget) -> Literal[EvidenceStatus.PARTIAL] | None:
        if type(budget) is not Budget or not isfinite(budget.deadline) or record.run_id != budget.run_id:
            raise NetworkSmokeStoreError("Network smoke publication requires its same-run finite budget")
        budget.check()
        run_id = experiment_id(record.run_id)
        if not self._reserved(run_id):
            if record.exit_code is not None or record.evidence is not EvidenceStatus.UNAVAILABLE:
                raise NetworkSmokeStoreError("The terminal network smoke observation has no durable reservation")
            return None
        bundle = self._publish(record, budget.check)
        if record.evidence is EvidenceStatus.UNAVAILABLE and bundle.manifest.evidence_status is EvidenceStatus.PARTIAL:
            return EvidenceStatus.PARTIAL
        return None

    def _reserved(self, run_id: str) -> bool:
        if _present(self._spool) and _present(_directory(self._spool, create=False) / run_id):
            directory = self._run_directory(run_id)
            if _present(directory / "reservation.json"):
                return True
            if any(_present(directory / name) for name in ("console.stage", _STARTUP_STAGE, _DNS_STAGE)):
                raise NetworkSmokeStoreError("A staged network smoke capture has no reservation")
        if _present(self._root / run_id):
            raise NetworkSmokeStoreError("A published network smoke bundle has no reservation")
        return False

    def publish(self, record: RunRecord) -> EvidenceBundle:
        return self._publish(record, lambda: None)

    def _publish(self, record: RunRecord, check: Callable[[], None]) -> EvidenceBundle:
        check()
        directory, reservation = self._reservation(record.run_id)
        if record.outcome is None or record.end_utc is None or record.cleanup is not CleanupStatus.VERIFIED:
            raise NetworkSmokeStoreError("Network smoke publication requires a terminal record with verified cleanup")
        if record.spec != reservation.spec or record.lab_binding_sha256 != reservation.lab_binding_sha256:
            raise NetworkSmokeStoreError("Terminal controller record differs from the network smoke reservation")
        metadata = RunMetadata.from_mapping({**reservation.initial(), "started_at": record.start_utc})
        staged = _capture(directory)
        assessment = _assessment(
            reservation, staged, _startup(directory, reservation),
            interrupted=record.evidence is not EvidenceStatus.COMPLETE or record.outcome not in (Outcome.COMPLETED, Outcome.FAILED),
            dns_capture=_dns_capture(directory, reservation),
        )
        observed = assessment.observation
        if record.evidence is EvidenceStatus.UNAVAILABLE and observed.evidence is EvidenceStatus.PARTIAL:
            record = replace(record, evidence=EvidenceStatus.PARTIAL)
        if observed.evidence is not record.evidence or (
            record.exit_code is not None and record.exit_code != observed.exit_code
        ):
            raise NetworkSmokeStoreError("Staged network smoke observations and terminal controller record disagree")
        check()
        # Confirm a durable claim and any capture left before collection was interrupted.
        _confirm_directory(directory)
        _confirm_directory(self._spool)
        if not _present(self._root / record.run_id):
            self._publish_new(metadata, assessment, record, check)
        bundle = EvidenceBundle.open(self._root, record.run_id)
        self._verify(bundle, metadata, assessment, record)
        check()
        _confirm_directory(self._root)
        check()
        return bundle

    def _publish_new(
        self, metadata: RunMetadata, assessment: _NetworkCaptureAssessment, record: RunRecord, check: Callable[[], None],
    ) -> None:
        try:
            staging = Path(mkdtemp(prefix="publication-", dir=self._spool))
            writer = EvidenceWriter(staging, metadata.to_dict())
            assessment.retain(writer, check)
            writer.seal(
                ended_at=record.end_utc, outcome=record.outcome.value, exit_code=record.exit_code,
                cleanup=record.cleanup.value, coverage=[scope.to_dict() for scope in assessment.observation.coverage],
                limitations=list(assessment.observation.limitations),
            )
            self._verify(EvidenceBundle.open(staging, record.run_id), metadata, assessment, record)
            check()
            destination = self._root / record.run_id
            if not _present(destination):
                os.rename(staging / record.run_id, destination)
                _confirm_directory(self._root)
                _confirm_directory(staging)
                staging.rmdir()
                _confirm_directory(self._spool)
        except OSError as exc:
            raise NetworkSmokeStoreError("Could not publish the sealed network smoke bundle") from exc

    @staticmethod
    def _verify(
        bundle: EvidenceBundle, metadata: RunMetadata, assessment: _NetworkCaptureAssessment, record: RunRecord,
    ) -> None:
        manifest = bundle.manifest
        observed = assessment.observation
        expected_artifacts = {
            artifact: (collector, len(raw), sha256(raw).hexdigest()) for artifact, collector, raw in assessment.artifacts
        }
        artifacts = {item.artifact_id: (item.collector_id, item.size_bytes, item.sha256) for item in manifest.artifacts}
        coverage = tuple(sorted(observed.coverage, key=lambda scope: (scope.collector_id, scope.event_type)))
        if (
            manifest.run != metadata or manifest.outcome is not record.outcome or manifest.ended_at != record.end_utc
            or manifest.exit_code != record.exit_code or manifest.cleanup is not record.cleanup
            or manifest.evidence_status is not record.evidence or artifacts != expected_artifacts
            or manifest.coverage != coverage or manifest.limitations != observed.limitations or bundle.verify() != assessment.events
        ):
            raise NetworkSmokeStoreError("Existing sealed bundle differs from the terminal network smoke experiment")
