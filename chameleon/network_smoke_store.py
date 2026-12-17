# SPDX-License-Identifier: GPL-3.0-or-later
"""Durably stage and publish evidence for the enrolled network smoke profiles."""

from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
from math import isfinite
from pathlib import Path
from typing import Literal
from uuid import UUID

from .config import decode_json_object
from .console_capture import ConsoleCaptureResult
from .controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from .evidence import EvidenceBundle, EvidenceWriter, _sync_directory
from .evidence_manifest import (
    CoverageRecord, CoverageStatus, EvidenceError, RunMetadata, canonical_json, experiment_id, validate_replay_source_manifest,
)
from .events import Event, EventType, ObservationTime
from .fixture_receipts import FixtureId
from .http_log import HTTP_LOG_COLLECTOR
from .link_topology import NetworkNamespaceIdentity
from .managed_evidence import PUBLICATION_DIRECTORY, publish_managed_bundle
from .network_smoke_enrollment import (
    NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FIXTURE_DIGESTS, PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS,
    PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS,
)
from .network_smoke_evidence import (
    NETWORK_SMOKE_CONSOLE_COLLECTOR,
    _NetworkCaptureAssessment,
    _assess_network_smoke_capture,
    _require_capture,
    network_smoke_collection_profile,
)
from .network_smoke_resources import (
    MAX_ZERO_NIC_ADMISSION_BYTES, ZERO_NIC_ADMISSION, ZeroNicResources, ZeroNicResourceScope,
)
from .packet_capture_pcap import MAX_MANAGED_PCAP_BYTES
from .paired_dns_capture_evidence import (
    MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES, PAIRED_TRANSPORT_PCAP_COLLECTOR, PairedDnsCaptureEvidence, PairedDnsCaptureEvidenceError,
    PairedPacketPrefix, decode_paired_packet_sample,
)
from .paired_host_admission import PairedHostAdmission
from .paired_http_console import MAX_PAIRED_HTTP_BYTES
from .paired_http_evidence import (
    MAX_PAIRED_HTTP_INDEX_BYTES, PAIRED_HTTP_CONSOLE_ARTIFACT, PAIRED_HTTP_INDEX, PAIRED_HTTP_LOG_ARTIFACT,
    PairedHttpEvidence, PairedHttpEvidenceError,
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
    _read_paired_simulator_startup,
    read_paired_host_admission,
    read_paired_network_smoke_provenance as read_paired_network_smoke_provenance,
    verify_paired_network_smoke_readiness,
)
from .paired_qdisc_console import MAX_PAIRED_QDISC_CONSOLE_BYTES, PairedQdiscConsoleError, require_paired_qdisc_startup
from .paired_qdisc_evidence import (
    MAX_PAIRED_QDISC_INDEX_BYTES, PAIRED_QDISC_COLLECTOR, PAIRED_QDISC_CONSOLE, PAIRED_QDISC_INDEX,
    PairedQdiscEvidence, PairedQdiscEvidenceError, decode_paired_qdisc_evidence, verify_paired_qdisc_capture,
)
from .paired_resource_evidence import (
    MAX_PAIRED_RESOURCE_BYTES,
    PAIRED_RESOURCE_COLLECTORS,
    PAIRED_RESOURCE_KIND,
    PairedResourceCapture,
    PairedResourceEvidenceError,
    encode_paired_resources,
    normalize_paired_resources,
    read_paired_resources,
)
from .pcap import PCAP_COLLECTOR
from .qemu_resource_capture import MAX_QEMU_RESOURCE_CAPTURE_BYTES, QEMU_RESOURCE_COLLECTOR
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_paired_console import PairedSimulatorConsoleReadiness, SimulatorPairedConsoleError
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from .smoke_evidence import (
    SmokeEvidenceError,
    SmokeEvidenceObservation,
    SmokeResourceWriteError,
    _DIGEST,
    _MAX_CAPTURE_HEADER,
    _MAX_RESERVATION_BYTES,
    _SNAPSHOT,
    _StagedCapture,
    _bounded_file,
    _clear_uncommitted_reservation,
    _commit_once,
    _directory,
    _present,
    _replace_resources,
    _stage_resource_prefix,
)
from .smoke_journal import ProcessGeneration, SmokeRunIdentity
from .worlds import WorldPlan, validate_connected_world_plan, validate_world


_CAPTURE_BYTES = MAX_SMOKE_CONSOLE_BYTES + _MAX_CAPTURE_HEADER
_PAIRED_RESERVATION_BYTES = _MAX_RESERVATION_BYTES + MAX_PAIRED_ENROLLMENT_BYTES
_DNS_RESERVATION_BYTES = _PAIRED_RESERVATION_BYTES + 512
_RESOURCE_RESERVATION_BYTES = _DNS_RESERVATION_BYTES + 256
_QDISC_RESERVATION_BYTES = _RESOURCE_RESERVATION_BYTES + 256
_STARTUP_STAGE = "simulator-startup.stage"
_DNS_STAGE = "paired-dns.stage"
_DNS_STAGE_BYTES = MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES + MAX_MANAGED_PCAP_BYTES
_HTTP_STAGE = "paired-http.stage"
_HTTP_STAGE_BYTES = MAX_PAIRED_HTTP_INDEX_BYTES + 4 + MAX_SIMULATOR_STARTUP_BYTES + MAX_PAIRED_HTTP_BYTES
_HTTP_REJECTION = "paired-http.rejected"
_INVALID_HTTP_EXPORT = b"invalid-http-export\n"
_QDISC_STAGE = "paired-qdisc.stage"
_QDISC_STAGE_BYTES = MAX_PAIRED_QDISC_INDEX_BYTES + MAX_PAIRED_QDISC_CONSOLE_BYTES
_RESOURCE_STAGE = f"{PAIRED_RESOURCE_KIND}.stage"
_ZERO_NIC_ADMISSION_STAGE = f"{ZERO_NIC_ADMISSION}.stage"
_ZERO_NIC_RESOURCE_STAGE = "resources.stage"
_RESOURCE_SAMPLE_FIELDS = ("analysis_samples", "simulator_samples")
PAIRED_RESOURCE_ARTIFACTS = (f"{PAIRED_RESOURCE_KIND}-analysis", f"{PAIRED_RESOURCE_KIND}-simulator")
_RESOURCE_ARTIFACT_COLLECTORS = dict(zip(PAIRED_RESOURCE_ARTIFACTS, PAIRED_RESOURCE_COLLECTORS, strict=True))
DNS_PCAP_ARTIFACT = "paired-dns-pcap"
DNS_METADATA_ARTIFACT = "paired-dns-capture-metadata"
TRANSPORT_PCAP_ARTIFACT = "paired-transport-pcap"
TRANSPORT_METADATA_ARTIFACT = "paired-transport-metadata"
PACKET_PREFIX_PCAP_ARTIFACT = "paired-packet-prefix-pcap"
PACKET_PREFIX_METADATA_ARTIFACT = "paired-packet-prefix-metadata"
_PREFIX_ARTIFACTS = {PACKET_PREFIX_PCAP_ARTIFACT, PACKET_PREFIX_METADATA_ARTIFACT}
_MISSING_STARTUP = "No complete paired simulator startup prefix was committed for this experiment."
_MISSING_DNS_CAPTURE = "Managed DNS capture was selected and no capture was committed."
_MISSING_TRANSPORT_CAPTURE = "Managed packet capture was selected and no capture was committed."
_PREFIX_LIMITATION = (
    "Packet collection was interrupted. Only the last checked prefix is retained for diagnosis. "
    "Final socket statistics, closure verification and packet coverage are unavailable."
)
_PACKET_METADATA_ARTIFACTS = {DNS_METADATA_ARTIFACT, TRANSPORT_METADATA_ARTIFACT}
_PACKET_ARTIFACTS = _PACKET_METADATA_ARTIFACTS | _PREFIX_ARTIFACTS | {DNS_PCAP_ARTIFACT, TRANSPORT_PCAP_ARTIFACT}
_DNS_TYPES = (EventType.DNS_QUERY, EventType.DNS_RESPONSE)
_TCP_TYPES = (EventType.CONNECTION_ATTEMPT, EventType.CONNECTION_OUTCOME)
_HTTP_TYPES = (EventType.HTTP_REQUEST, EventType.HTTP_RESPONSE)
_HTTP_ARTIFACTS = {PAIRED_HTTP_CONSOLE_ARTIFACT, PAIRED_HTTP_LOG_ARTIFACT, PAIRED_HTTP_INDEX}


class NetworkSmokeStoreError(SmokeEvidenceError):
    """Network smoke evidence disagrees with its enrollment or terminal record."""


class PairedDnsScopeRequired(NetworkSmokeStoreError):
    """The sealed capture has no independently qualified analysis TAP scope."""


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
    capture_http: bool = False
    capture_resources: bool = False
    replay_source_manifest_sha256: str | None = None
    capture_qdisc: bool = False

    def initial(self) -> dict[str, object]:
        profile = network_smoke_collection_profile(self.spec.fixture_sha256)
        collectors = profile.collectors
        if self.paired is not None:
            collectors += (PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR)
        if self.dns_scope is not None:
            collectors += (PAIRED_TRANSPORT_PCAP_COLLECTOR if self.include_tcp else PCAP_COLLECTOR,)
        if self.capture_http:
            collectors += (HTTP_LOG_COLLECTOR,)
        if self.capture_resources:
            collectors += PAIRED_RESOURCE_COLLECTORS if self.paired is not None else (QEMU_RESOURCE_COLLECTOR,)
        if self.capture_qdisc:
            collectors += (PAIRED_QDISC_COLLECTOR,)
        result = {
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
                {"collector_id": collector, "event_type": kind.value} for collector, kind in profile.required_coverage
            ],
            "replay_of": self.replay_of,
        }
        if self.replay_source_manifest_sha256 is not None:
            result["replay_source_manifest_sha256"] = self.replay_source_manifest_sha256
        return result

    def encoded(self) -> bytes:
        if self.paired is None:
            return canonical_json({"schema_version": 8 if self.capture_resources else 1, **self.initial()}) + b"\n"
        paired = {"schema_version": 2, **self.initial(), "paired": self.paired.to_dict()}
        if self.dns_scope is not None:
            namespace, ifindex = self.dns_scope
            paired.update(schema_version=4 if self.include_tcp else 3, dns_scope={"namespace": asdict(namespace), "ifindex": ifindex})
        if self.capture_http:
            paired.update(schema_version=5, http_access=True)
        if self.capture_resources:
            paired.update(schema_version=6, resources=True)
        if self.capture_qdisc:
            paired.update(schema_version=7, qdisc_statistics=True)
        if self.include_tcp and (self.capture_http or self.capture_resources or self.capture_qdisc):
            paired["include_tcp"] = True
        return canonical_json(paired) + b"\n"


def _make_reservation(
    run_id: str, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str,
    vm_uuid: str, snapshot_name: str, baseline_sha256: str, replay_of: str | None,
    paired: PairedNetworkSmokeProvenance | None = None, dns_scope: tuple[NetworkNamespaceIdentity, int] | None = None,
    include_tcp: bool = False, capture_http: bool = False, capture_resources: bool = False,
    *, replay_source_manifest_sha256: str | None = None, capture_qdisc: bool = False,
) -> _Reservation:
    run_id = experiment_id(run_id)
    if (
        type(spec) is not RunSpec or type(world) is not WorldPlan or type(world.canonical_json) is not bytes
        or not 0 < len(world.canonical_json) <= _MAX_RESERVATION_BYTES
    ):
        raise NetworkSmokeStoreError("Network smoke evidence requires bounded controller and world plans")
    try:
        resolved = validate_world(world.settings()) if paired is None else validate_connected_world_plan(world)
    except (ValueError, RecursionError) as exc:
        raise NetworkSmokeStoreError("The reserved world plan is invalid") from exc
    settings = resolved.settings()
    reviewed = NETWORK_SMOKE_FIXTURE_DIGESTS if paired is None else PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS
    if (
        spec.fixture_id != FixtureId.NETWORK or spec.fixture_sha256 not in reviewed
        or resolved != world or spec.world_sha256 != resolved.sha256
        or spec.timeout_seconds != resolved.timeout_seconds
        or (paired is None and settings["name"] != "blackout")
    ):
        if paired is None:
            raise NetworkSmokeStoreError("Network smoke evidence requires the pinned fixture and effective Blackout world")
        raise NetworkSmokeStoreError("Paired network smoke evidence requires the pinned fixture and effective world")
    if paired is not None and (type(paired) is not PairedNetworkSmokeProvenance or (
        paired.simulator_boot.world != resolved
        or paired.analysis_image.fixture_sha256 != spec.fixture_sha256
        or (lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256)
        != (paired.deployment_sha256, paired.analysis.vm_uuid, paired.analysis.snapshot_name, paired.analysis.baseline_sha256)
        or len(paired.encoded()) > MAX_PAIRED_ENROLLMENT_BYTES
    )):
        raise NetworkSmokeStoreError("Paired evidence requires the exact enrolled connected world and deployment")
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
    try:
        validate_replay_source_manifest(replay_of, replay_source_manifest_sha256)
    except EvidenceError as exc:
        raise NetworkSmokeStoreError(str(exc)) from exc
    if type(include_tcp) is not bool or (include_tcp and dns_scope is None):
        raise NetworkSmokeStoreError("TCP control capture requires an explicit paired packet scope")
    if spec.fixture_sha256 in PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS and (
        dns_scope is None or include_tcp or settings["network"]["dns"]["mode"] != "simulated"
    ):
        raise NetworkSmokeStoreError("Paired DNS measurements require an enrolled DNS service and DNS-only capture")
    if type(capture_http) is not bool or (capture_http and paired is None):
        raise NetworkSmokeStoreError("HTTP access capture requires an explicit paired simulator enrollment")
    if capture_http and settings["network"]["http"]["enabled"] is not True:
        raise NetworkSmokeStoreError("HTTP access capture requires HTTP enabled in the enrolled simulator world")
    if type(capture_resources) is not bool:
        raise NetworkSmokeStoreError("QEMU resource capture requires an explicit boolean")
    if type(capture_qdisc) is not bool or (capture_qdisc and paired is None):
        raise NetworkSmokeStoreError("Qdisc statistics require an explicit paired simulator enrollment")
    if spec.fixture_sha256 == NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256 and not capture_qdisc:
        raise NetworkSmokeStoreError("The reviewed DNS queue fixture requires reserved simulator counter capture")
    if dns_scope is not None:
        _checked_dns_scope(dns_scope)
        if paired is None:
            raise NetworkSmokeStoreError("Managed DNS capture evidence requires a paired network smoke reservation")
    return _Reservation(
        run_id, spec, resolved, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of,
        paired, dns_scope, include_tcp, capture_http, capture_resources,
        replay_source_manifest_sha256=replay_source_manifest_sha256, capture_qdisc=capture_qdisc,
    )


def _decode_reservation(payload: bytes) -> _Reservation:
    try:
        saved = decode_json_object(payload)
        world = validate_world(saved["world"])
        fixture, lab = saved["fixture"], saved["lab"]
        spec = RunSpec(fixture["id"], fixture["sha256"], saved["world_sha256"], world.timeout_seconds)
        paired = dns_scope = None
        version = saved["schema_version"]
        capture_qdisc = version == 7
        if not capture_qdisc and len(payload) > _RESOURCE_RESERVATION_BYTES:
            raise NetworkSmokeStoreError("The network smoke reservation exceeds its byte limit")
        capture_resources = version in (6, 8) or (capture_qdisc and saved.get("resources") is True)
        capture_http = version == 5 or (version in (6, 7) and saved.get("http_access") is True)
        include_tcp = version == 4 or (version in (5, 6, 7) and saved.get("include_tcp") is True)
        if version in (2, 3, 4, 5, 6, 7):
            paired = PairedNetworkSmokeProvenance.decode(canonical_json(saved["paired"]) + b"\n")
            if version in (3, 4) or (version in (5, 6, 7) and "dns_scope" in saved):
                scope = saved["dns_scope"]
                dns_scope = (NetworkNamespaceIdentity(**scope["namespace"]), scope["ifindex"])
            elif not (capture_resources or capture_qdisc) and len(payload) > _PAIRED_RESERVATION_BYTES:
                raise NetworkSmokeStoreError("The paired reservation exceeds its byte limit")
        elif len(payload) > _MAX_RESERVATION_BYTES:
            raise NetworkSmokeStoreError("The zero-NIC reservation exceeds its byte limit")
        reservation = _make_reservation(
            saved["experiment_id"], spec, world, lab["binding_sha256"], lab["vm_uuid"],
            lab["snapshot_name"], lab["baseline_sha256"], saved["replay_of"], paired, dns_scope, include_tcp,
            capture_http, capture_resources, replay_source_manifest_sha256=saved.get("replay_source_manifest_sha256"),
            capture_qdisc=capture_qdisc,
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


# A read-only verifier supplies files read through pinned directory descriptors.
# Keep the stage decoders identical to the ones used during publication.
_StageSource = Path | Mapping[str, bytes]


def _has_stage(directory: _StageSource, name: str) -> bool:
    return _present(directory / name) if isinstance(directory, Path) else name in directory


def _read_stage(directory: _StageSource, name: str, maximum: int) -> bytes:
    if isinstance(directory, Path):
        return _bounded_file(directory / name, maximum)
    data = directory[name]
    if len(data) > maximum:
        raise NetworkSmokeStoreError("A retained network stage exceeds its format bound")
    return data


def _capture(directory: _StageSource) -> _StagedCapture | None:
    if not _has_stage(directory, "console.stage"):
        return None
    return _StagedCapture.decode(_read_stage(directory, "console.stage", _CAPTURE_BYTES))


def _require_startup_capture_scope(startup: _StagedSimulatorStartup, reservation: _Reservation) -> None:
    admission = startup.host_admission
    if admission is not None and admission.capture_scope not in (None, reservation.dns_scope):
        raise NetworkSmokeStoreError("Paired host admission capture scope differs from the reserved analysis TAP")
    if admission is not None and admission.before_start.qualification is not None:
        if admission.capture_scope != reservation.dns_scope:
            raise NetworkSmokeStoreError("Qualified startup lacks the reserved analysis TAP")
        if reservation.capture_resources and admission.role_identities is None:
            raise NetworkSmokeStoreError("Qualified resource collection requires both admitted process identities")
    if reservation.capture_qdisc and (admission is None or admission.role_identities is None):
        raise NetworkSmokeStoreError("Paired qdisc statistics require the admitted simulator output identity")
    if reservation.spec.fixture_sha256 == NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256:
        provenance = reservation.paired
        try:
            initial = require_paired_qdisc_startup(
                startup.prefix, boot=provenance.simulator_boot, peer=provenance.simulator_peer, analysis=provenance.analysis_peer,
            )
        except PairedQdiscConsoleError as exc:
            raise NetworkSmokeStoreError("The enrolled DNS queue fixture requires an initial simulator counter sample") from exc
        if initial.ingress is not None and provenance.simulator_image.dns_qdisc_permanent_neighbors is not True:
            raise NetworkSmokeStoreError("Scheduled simulator DNS ingress requires the permanent-neighbor profile")


def _startup(directory: _StageSource, reservation: _Reservation) -> _StagedSimulatorStartup | None:
    if not _has_stage(directory, _STARTUP_STAGE):
        return None
    if reservation.paired is None:
        raise NetworkSmokeStoreError("Unexpected simulator startup evidence for a zero-NIC run")
    try:
        startup = _StagedSimulatorStartup.decode(
            reservation.run_id, reservation.paired, _read_stage(directory, _STARTUP_STAGE, MAX_STAGED_STARTUP_BYTES),
        )
    except (EvidenceError, SimulatorPairedConsoleError) as exc:
        raise NetworkSmokeStoreError("The staged paired simulator startup is invalid") from exc
    _require_startup_capture_scope(startup, reservation)
    return startup


def _decode_dns(
    metadata: bytes, raw: bytes, run_id: str, scope: tuple[NetworkNamespaceIdentity, int] | None,
    provenance: PairedNetworkSmokeProvenance, *, include_tcp: bool = False,
) -> PairedDnsCaptureEvidence | PairedPacketPrefix:
    try:
        evidence = decode_paired_packet_sample(metadata, raw, expected_run_id=run_id)
        evidence.require_peer_frames(provenance.analysis_peer, provenance.simulator_peer)
    except PairedDnsCaptureEvidenceError as exc:
        raise NetworkSmokeStoreError("The paired DNS capture evidence is invalid") from exc
    if scope is not None and (evidence.before.namespace, evidence.before.identity.ifindex) != scope:
        raise NetworkSmokeStoreError("The paired DNS capture differs from its reserved namespace and interface scope")
    if evidence.include_tcp != include_tcp:
        raise NetworkSmokeStoreError("The paired packet capture differs from its reserved protocol scope")
    return evidence


def _verify_packet_admission(
    evidence: PairedDnsCaptureEvidence | PairedPacketPrefix, admission: PairedHostAdmission | None,
) -> None:
    if admission is None:
        return
    if evidence.before.namespace.boot_id != admission.before_start.host_boot_id:
        raise NetworkSmokeStoreError("The paired capture boot identity differs from the recorded host admission")
    launch = admission.before_start.qualification
    if launch is not None:
        if admission.capture_scope != (evidence.before.namespace, evidence.before.identity.ifindex):
            raise NetworkSmokeStoreError("Qualified packet capture requires the admitted analysis TAP")
        if evidence.before.before_ns < launch.link_started_ns:
            raise NetworkSmokeStoreError("The paired socket observation predates the qualified link inspection")


def _require_prefix_admission(startup: _StagedSimulatorStartup, reservation: _Reservation) -> None:
    admission = startup.host_admission
    if admission is None or admission.capture_scope is None or admission.capture_scope != reservation.dns_scope:
        raise NetworkSmokeStoreError("An interrupted packet prefix requires the original analysis TAP admission")


def _dns_capture(directory: _StageSource, reservation: _Reservation) -> PairedDnsCaptureEvidence | PairedPacketPrefix | None:
    if not _has_stage(directory, _DNS_STAGE):
        return None
    if reservation.dns_scope is None or reservation.paired is None:
        raise NetworkSmokeStoreError("Unexpected DNS capture evidence for a reservation without DNS selection")
    staged = _read_stage(directory, _DNS_STAGE, _DNS_STAGE_BYTES)
    separator = staged.find(b"\n", 0, MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES)
    if separator < 0:
        raise NetworkSmokeStoreError("The staged paired DNS capture metadata is incomplete")
    return _decode_dns(
        staged[:separator + 1], staged[separator + 1:], reservation.run_id, reservation.dns_scope, reservation.paired,
        include_tcp=reservation.include_tcp,
    )


def _http_capture(
    directory: _StageSource, reservation: _Reservation, startup: _StagedSimulatorStartup | None,
) -> PairedHttpEvidence | None:
    if not _has_stage(directory, _HTTP_STAGE):
        return None
    if not reservation.capture_http or reservation.paired is None or startup is None:
        raise NetworkSmokeStoreError("Staged HTTP access evidence requires its paired reservation and startup prefix")
    staged = _read_stage(directory, _HTTP_STAGE, _HTTP_STAGE_BYTES)
    separator = staged.find(b"\n", 0, MAX_PAIRED_HTTP_INDEX_BYTES)
    if separator < 0 or len(staged) < separator + 5:
        raise NetworkSmokeStoreError("The staged HTTP access evidence has incomplete framing")
    console_start = separator + 5
    console_bytes = int.from_bytes(staged[separator + 1:console_start], "big")
    console_end = console_start + console_bytes
    if not 0 < console_bytes <= MAX_SIMULATOR_STARTUP_BYTES or console_end > len(staged):
        raise NetworkSmokeStoreError("The staged HTTP console exceeds its bounded extent")
    try:
        return PairedHttpEvidence.decode(
            staged[:separator + 1], run_id=reservation.run_id, provenance=reservation.paired, startup_prefix=startup.prefix,
            console=staged[console_start:console_end], raw_log=staged[console_end:],
        )
    except PairedHttpEvidenceError as exc:
        raise NetworkSmokeStoreError("The staged HTTP access evidence is invalid") from exc


def _http_rejected(directory: _StageSource, reservation: _Reservation, startup: _StagedSimulatorStartup | None) -> bool:
    if not _has_stage(directory, _HTTP_REJECTION):
        return False
    if (
        not reservation.capture_http or startup is None or _has_stage(directory, _HTTP_STAGE)
        or _read_stage(directory, _HTTP_REJECTION, len(_INVALID_HTTP_EXPORT)) != _INVALID_HTTP_EXPORT
    ):
        raise NetworkSmokeStoreError("The HTTP export rejection disagrees with its reservation or retained state")
    return True


def _qdisc_capture(
    directory: _StageSource, reservation: _Reservation, startup: _StagedSimulatorStartup | None,
) -> PairedQdiscEvidence | None:
    if not _has_stage(directory, _QDISC_STAGE):
        return None
    if not reservation.capture_qdisc or reservation.paired is None or startup is None:
        raise NetworkSmokeStoreError("Staged qdisc evidence requires the paired reservation and admitted startup")
    staged = _read_stage(directory, _QDISC_STAGE, _QDISC_STAGE_BYTES)
    index, newline, console = staged.partition(b"\n")
    if not newline:
        raise NetworkSmokeStoreError("The staged qdisc evidence index is incomplete")
    try:
        return decode_paired_qdisc_evidence(reservation.run_id, reservation.paired, startup, index + newline, console)
    except PairedQdiscEvidenceError as exc:
        raise NetworkSmokeStoreError("The staged paired qdisc evidence is invalid") from exc


def _resource_capture(
    directory: _StageSource, reservation: _Reservation, startup: _StagedSimulatorStartup | None,
) -> PairedResourceCapture | None:
    if not _has_stage(directory, _RESOURCE_STAGE):
        return None
    if not reservation.capture_resources or reservation.paired is None or startup is None:
        raise NetworkSmokeStoreError("Staged QEMU resource evidence requires its paired reservation and startup prefix")
    capture = _decode_resources(
        _read_stage(directory, _RESOURCE_STAGE, MAX_PAIRED_RESOURCE_BYTES),
        run_id=reservation.run_id, deployment_sha256=reservation.lab_binding_sha256,
    )
    _verify_admitted_resource_generations(capture, startup.host_admission)
    return capture


def _decode_zero_nic_stages(
    directory: _StageSource, reservation: _Reservation, *,
    check_identity: Callable[[str, ProcessGeneration], None] | None = None,
) -> ZeroNicResources | None:
    if not reservation.capture_resources or reservation.paired is not None:
        if _has_stage(directory, _ZERO_NIC_ADMISSION_STAGE) or _has_stage(directory, _ZERO_NIC_RESOURCE_STAGE):
            raise NetworkSmokeStoreError("Unselected zero-NIC resource evidence in the private spool")
        return None
    if not _has_stage(directory, _ZERO_NIC_ADMISSION_STAGE):
        if _has_stage(directory, _ZERO_NIC_RESOURCE_STAGE):
            raise NetworkSmokeStoreError("Zero-NIC resource samples require their original paused admission")
        return ZeroNicResources(None, None)
    scope = ZeroNicResourceScope(reservation.run_id, reservation.lab_binding_sha256, reservation.vm_uuid)
    raw = _read_stage(directory, _ZERO_NIC_ADMISSION_STAGE, MAX_ZERO_NIC_ADMISSION_BYTES)
    process = scope.process(raw)
    if check_identity is not None:
        check_identity(reservation.run_id, process)
    samples = None
    if _has_stage(directory, _ZERO_NIC_RESOURCE_STAGE):
        samples = scope.samples(_read_stage(directory, _ZERO_NIC_RESOURCE_STAGE, MAX_QEMU_RESOURCE_CAPTURE_BYTES), process)
    return ZeroNicResources(raw, samples)


def _decode_resources(raw: bytes, *, run_id: str, deployment_sha256: str) -> PairedResourceCapture:
    try:
        return read_paired_resources(raw, run_id=run_id, deployment_sha256=deployment_sha256)
    except PairedResourceEvidenceError as exc:
        raise NetworkSmokeStoreError("Paired QEMU resource evidence is invalid") from exc


def _verify_admitted_resource_generations(capture: PairedResourceCapture, admission: PairedHostAdmission | None) -> bool:
    if admission is None:
        return False
    expected = admission.resource_generations
    launch = admission.before_start.qualification
    if launch is not None:
        if expected is None:
            raise NetworkSmokeStoreError("Qualified paired QEMU samples without admitted process generations")
        for samples in (capture.analysis_samples, capture.simulator_samples):
            if any(timestamp < launch.link_started_ns for timestamp, _ in samples):
                raise NetworkSmokeStoreError("A paired QEMU sample predates the qualified link inspection")
    if expected is None:
        return False
    if (capture.analysis_generation, capture.simulator_generation) != expected:
        raise NetworkSmokeStoreError("Paired QEMU resource generations differ from the sealed host admission")
    return True


@dataclass(frozen=True, slots=True)
class _ResourceAssessment:
    artifacts: tuple[tuple[str, str, bytes], ...]
    events: tuple[Event, ...]
    coverage: tuple[CoverageRecord, ...]


def _resource_assessment(capture: PairedResourceCapture | None) -> _ResourceAssessment:
    analysis = replace(capture, simulator_samples=()) if capture is not None and capture.analysis_samples else None
    simulator = replace(capture, analysis_samples=()) if capture is not None and capture.simulator_samples else None
    artifacts, events, coverage = [], [], []
    for (artifact, collector), role in zip(_RESOURCE_ARTIFACT_COLLECTORS.items(), (analysis, simulator), strict=True):
        if role is None:
            coverage.append(CoverageRecord(collector.id, EventType.RESOURCE_SAMPLE, CoverageStatus.UNAVAILABLE, None, None, None))
            continue
        try:
            raw = encode_paired_resources(role)
            samples = normalize_paired_resources(role, experiment_id=role.run_id, artifact_id=artifact)
        except PairedResourceEvidenceError as exc:
            raise NetworkSmokeStoreError("Paired QEMU resource samples failed validation") from exc
        first, last = samples[0].observed_at, samples[-1].observed_at
        after = replace(last, timestamp=int(last.timestamp) + 1)
        artifacts.append((artifact, collector.id, raw))
        events.extend(samples)
        coverage.append(CoverageRecord(collector.id, EventType.RESOURCE_SAMPLE, CoverageStatus.PARTIAL, first, after, artifact))
    return _ResourceAssessment(tuple(artifacts), tuple(events), tuple(coverage))


def _pcap_artifacts(include_tcp: bool) -> tuple[str, str]:
    return (TRANSPORT_PCAP_ARTIFACT, TRANSPORT_METADATA_ARTIFACT) if include_tcp else (DNS_PCAP_ARTIFACT, DNS_METADATA_ARTIFACT)


def _packet_events(evidence: PairedDnsCaptureEvidence) -> tuple[Event, ...]:
    try:
        return evidence.transport_events(artifact_id=_pcap_artifacts(evidence.include_tcp)[0])
    except PairedDnsCaptureEvidenceError as exc:
        raise NetworkSmokeStoreError("The paired DNS capture could not be normalized") from exc


def _packet_coverage(events: tuple[Event, ...], *, include_tcp: bool) -> tuple[CoverageRecord, ...]:
    kinds = (*_TCP_TYPES, *_DNS_TYPES) if include_tcp else _DNS_TYPES
    pcap_artifact, _ = _pcap_artifacts(include_tcp)
    return _positive_coverage(events, kinds, collector_id=PCAP_COLLECTOR.id, artifact_id=pcap_artifact)


def _positive_coverage(
    events: tuple[Event, ...], kinds: tuple[EventType, ...], *, collector_id: str, artifact_id: str,
) -> tuple[CoverageRecord, ...]:
    def timestamp(event: Event) -> datetime:
        return datetime.fromisoformat(str(event.observed_at.timestamp))

    coverage = []
    for kind in kinds:
        observations = [event for event in events if event.event_type is kind]
        if not observations:
            coverage.append(CoverageRecord(collector_id, kind, CoverageStatus.UNAVAILABLE, None, None, None))
            continue
        first = min(observations, key=timestamp).observed_at
        after = max(map(timestamp, observations)) + timedelta(microseconds=1)
        end = ObservationTime(first.clock_domain, first.basis, after.isoformat())
        coverage.append(CoverageRecord(collector_id, kind, CoverageStatus.PARTIAL, first, end, artifact_id))
    return tuple(coverage)


def _assessment(
    reservation: _Reservation, staged: _StagedCapture | None, startup: _StagedSimulatorStartup | None, *,
    interrupted: bool, dns_capture: PairedDnsCaptureEvidence | PairedPacketPrefix | None = None,
    http_capture: PairedHttpEvidence | None = None,
    http_rejected: bool = False, resource_capture: PairedResourceCapture | None = None,
    qdisc_capture: PairedQdiscEvidence | None = None, zero_nic: ZeroNicResources | None = None,
) -> _NetworkCaptureAssessment:
    if type(interrupted) is not bool:
        raise NetworkSmokeStoreError("Network smoke interruption must be an explicit Boolean")
    paired = reservation.paired
    assessment = _assess_network_smoke_capture(
        reservation.run_id, staged.capture if staged is not None else None,
        interrupted=interrupted or (staged is not None and staged.interrupted)
        or (paired is not None and startup is None and staged is not None),
        fixture_sha256=reservation.spec.fixture_sha256,
    )
    if paired is None:
        if reservation.capture_resources != (zero_nic is not None):
            raise NetworkSmokeStoreError("Zero-NIC resource observations disagree with the selected policy")
        return zero_nic.include(assessment) if zero_nic is not None else assessment
    artifacts = assessment.artifacts + ((PAIRED_ENROLLMENT_ARTIFACT, PAIRED_ENROLLMENT_COLLECTOR.id, paired.encoded()),)
    limitations = assessment.observation.limitations + ("Simulator startup bytes describe guest-local configuration and readiness.",)
    coverage, evidence = assessment.observation.coverage, assessment.observation.evidence
    packet_events: tuple[Event, ...] = ()
    if reservation.dns_scope is None:
        limitations += (("Fixture network receipts are self-reports. Independent packet coverage is unavailable."
                         if reservation.capture_http else
                         "Fixture network receipts are self-reports. Independent packet and server-side HTTP coverage are unavailable."),)
    else:
        if reservation.spec.fixture_sha256 in PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS:
            limitations += (
                "Paired DNS measurement readback checks guest replies and cutoffs against the enrolled TAP. Packet coverage has unknown completeness.",
            )
        else:
            limitations += (
                "Fixture network receipts are self-reports. DNS packet coverage is optional and has unknown completeness.",
                ("DNS packets describe observations at the enrolled analysis TAP. Timestamps bound the recorded positives only."
                 if reservation.capture_http else
                 "DNS packets describe observations at the enrolled analysis TAP. Timestamps bound the recorded positives only. Peer delivery and server-side HTTP coverage are unavailable."),
            )
        if reservation.include_tcp:
            limitations += (
                "TCP records cover only observed payload-free setup at the analysis TAP. An incomplete handshake leaves the outcome unknown.",
            )
        if dns_capture is None:
            limitations += (_MISSING_TRANSPORT_CAPTURE if reservation.include_tcp else _MISSING_DNS_CAPTURE,)
        else:
            if startup is None:
                raise NetworkSmokeStoreError("Paired DNS capture lacks its earlier simulator startup evidence")
            _verify_packet_admission(dns_capture, startup.host_admission)
            if isinstance(dns_capture, PairedPacketPrefix):
                _require_prefix_admission(startup, reservation)
                limitations += (_PREFIX_LIMITATION,)
                pcap_artifact, metadata_artifact = PACKET_PREFIX_PCAP_ARTIFACT, PACKET_PREFIX_METADATA_ARTIFACT
            else:
                packet_events = _packet_events(dns_capture)
                pcap_artifact, metadata_artifact = _pcap_artifacts(reservation.include_tcp)
            artifacts += (
                (pcap_artifact, PCAP_COLLECTOR.id, dns_capture.pcap),
                (metadata_artifact, PCAP_COLLECTOR.id, dns_capture.metadata_bytes),
            )
            if packet_events and evidence is EvidenceStatus.UNAVAILABLE:
                evidence = EvidenceStatus.PARTIAL
        coverage += _packet_coverage(packet_events, include_tcp=reservation.include_tcp)
    http_events: tuple[Event, ...] = ()
    if reservation.capture_http:
        limitations += ("HTTP access rows describe observations at the simulator. Capture completeness and client delivery remain unknown.",)
        if http_capture is None:
            limitations += (("The stopped simulator console contained an invalid HTTP access export."
                             if http_rejected else "Simulator HTTP access capture was selected and no console export was committed."),)
        else:
            http_events = http_capture.normalize().events
            http_source = HTTP_LOG_COLLECTOR.id
            artifacts += (
                (PAIRED_HTTP_CONSOLE_ARTIFACT, http_source, http_capture.console),
                (PAIRED_HTTP_LOG_ARTIFACT, http_source, http_capture.raw_log),
                (PAIRED_HTTP_INDEX, http_source, http_capture.index_bytes),
            )
            if http_capture.limit_reasons:
                limitations += ("A relay or console limit left the original HTTP access export incomplete.",)
            if http_events and evidence is EvidenceStatus.UNAVAILABLE:
                evidence = EvidenceStatus.PARTIAL
        coverage += _positive_coverage(http_events, _HTTP_TYPES, collector_id=HTTP_LOG_COLLECTOR.id, artifact_id=PAIRED_HTTP_LOG_ARTIFACT)
    resource_events: tuple[Event, ...] = ()
    if reservation.capture_resources:
        resources = _resource_assessment(resource_capture)
        artifacts += resources.artifacts
        coverage += resources.coverage
        resource_events = resources.events
        limitations += ("Host QEMU resource measurements are discrete cumulative CPU and approximate RSS samples for each role.",)
        if resource_events and evidence is EvidenceStatus.UNAVAILABLE:
            evidence = EvidenceStatus.PARTIAL
    if reservation.capture_qdisc:
        if qdisc_capture is None:
            limitations += ("Simulator qdisc collection was selected and no complete observation was committed.",)
        else:
            limitations += ("Simulator qdisc samples measure aggregate egress counters within guest-monotonic brackets.",)
            artifacts += (
                (PAIRED_QDISC_CONSOLE, PAIRED_QDISC_COLLECTOR.id, qdisc_capture.console),
                (PAIRED_QDISC_INDEX, PAIRED_QDISC_COLLECTOR.id, qdisc_capture.index_bytes),
            )
    if startup is None:
        limitations += (_MISSING_STARTUP,)
    else:
        artifacts += (
            (PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_COLLECTOR.id, startup.prefix),
            (PAIRED_STARTUP_INDEX, PAIRED_STARTUP_COLLECTOR.id, startup.index(reservation.run_id)),
        )
    return replace(
        assessment, observation=replace(assessment.observation, limitations=limitations, coverage=coverage, evidence=evidence),
        artifacts=artifacts, additional_events=packet_events + http_events + resource_events,
    )


def _staged_assessment(
    directory: _StageSource, reservation: _Reservation, *, interrupted: bool,
    check_identity: Callable[[str, ProcessGeneration], None] | None = None,
) -> _NetworkCaptureAssessment:
    staged = _capture(directory)
    startup = _startup(directory, reservation)
    return _assessment(
        reservation, staged, startup, interrupted=interrupted,
        zero_nic=_decode_zero_nic_stages(directory, reservation, check_identity=check_identity),
        dns_capture=_dns_capture(directory, reservation),
        http_capture=_http_capture(directory, reservation, startup),
        http_rejected=_http_rejected(directory, reservation, startup),
        resource_capture=_resource_capture(directory, reservation, startup),
        qdisc_capture=_qdisc_capture(directory, reservation, startup),
    )


def _observation(assessment: _NetworkCaptureAssessment) -> SmokeEvidenceObservation:
    item = assessment.observation
    return SmokeEvidenceObservation(item.exit_code, item.evidence, item.coverage, item.limitations)


def read_paired_dns_capture_evidence(
    bundle: EvidenceBundle, *, expected_scope: tuple[NetworkNamespaceIdentity, int] | None = None, include_tcp: bool = False,
) -> PairedDnsCaptureEvidence:
    """Verify the capture against an external scope or the sealed host admission."""
    if expected_scope is not None:
        expected_scope = _checked_dns_scope(expected_scope)
    return _read_verified_paired_packets(
        bundle, expected_scope=expected_scope, include_tcp=include_tcp, verified_events=bundle.verify(),
    )


def _read_verified_paired_packets(
    bundle: EvidenceBundle, *, expected_scope: tuple[NetworkNamespaceIdentity, int] | None, include_tcp: bool,
    verified_events: tuple[Event, ...],
) -> PairedDnsCaptureEvidence:
    sample = _read_verified_packet_sample(
        bundle, expected_scope=expected_scope, include_tcp=include_tcp, verified_events=verified_events,
    )
    if not isinstance(sample, PairedDnsCaptureEvidence):
        raise NetworkSmokeStoreError("An interrupted packet prefix cannot establish a completed capture")
    return sample


def read_paired_packet_prefix(
    bundle: EvidenceBundle, *, expected_scope: tuple[NetworkNamespaceIdentity, int] | None = None,
) -> PairedPacketPrefix:
    """Verify a diagnostic prefix under the same TAP admission and unavailable coverage."""
    sample = read_paired_packet_sample(bundle, expected_scope=expected_scope)
    if not isinstance(sample, PairedPacketPrefix):
        raise NetworkSmokeStoreError("The paired capture is not an interrupted packet prefix")
    return sample


def read_paired_packet_sample(
    bundle: EvidenceBundle, *, expected_scope: tuple[NetworkNamespaceIdentity, int] | None = None,
) -> PairedDnsCaptureEvidence | PairedPacketPrefix:
    """Read retained packets for inspection, preserving the distinction between receipts."""
    if expected_scope is not None:
        expected_scope = _checked_dns_scope(expected_scope)
    collector = PAIRED_TRANSPORT_PCAP_COLLECTOR
    return _read_verified_packet_sample(
        bundle, expected_scope=expected_scope, include_tcp=(collector.id, collector.version) in bundle.manifest.run.collectors,
        verified_events=bundle.verify(),
    )


def _read_verified_packet_sample(
    bundle: EvidenceBundle, *, expected_scope: tuple[NetworkNamespaceIdentity, int] | None, include_tcp: bool,
    verified_events: tuple[Event, ...], allow_unqualified_scope: bool = False,
) -> PairedDnsCaptureEvidence | PairedPacketPrefix:
    manifest = bundle.manifest
    _require_paired_packet_sources(manifest.coverage, verified_events)
    collector = PAIRED_TRANSPORT_PCAP_COLLECTOR if include_tcp else PCAP_COLLECTOR
    if (
        type(include_tcp) is not bool or dict(manifest.run.collectors).get(collector.id) != collector.version
        or any(source == collector.id for source, _ in manifest.run.required_coverage)
    ):
        raise NetworkSmokeStoreError("The bundle does not enroll the reviewed optional DNS capture collector")
    artifacts = {item.artifact_id for item in manifest.artifacts if item.collector_id == collector.id}
    names = {item.artifact_id for item in manifest.artifacts}
    prefix = bool(names & _PREFIX_ARTIFACTS)
    if prefix:
        pcap_artifact, metadata_artifact = PACKET_PREFIX_PCAP_ARTIFACT, PACKET_PREFIX_METADATA_ARTIFACT
    else:
        pcap_artifact, metadata_artifact = _pcap_artifacts(include_tcp)
    if artifacts != {pcap_artifact, metadata_artifact} or names & _PACKET_ARTIFACTS != artifacts:
        raise NetworkSmokeStoreError("The bundle lacks the two reviewed paired DNS capture artifacts")
    if _MISSING_DNS_CAPTURE in manifest.limitations or _MISSING_TRANSPORT_CAPTURE in manifest.limitations:
        raise NetworkSmokeStoreError("Retained packets contradict the recorded no-capture limitation")
    provenance = read_paired_network_smoke_provenance(bundle)
    admission = read_paired_host_admission(bundle, provenance)
    retained_scope = admission.capture_scope if admission is not None else None
    if prefix != (_PREFIX_LIMITATION in manifest.limitations) or (prefix and retained_scope is None):
        raise NetworkSmokeStoreError("An interrupted packet prefix requires sealed TAP admission and a coverage limitation")
    if expected_scope is not None and retained_scope is not None and expected_scope != retained_scope:
        raise NetworkSmokeStoreError("The recorded capture scope differs from the independently supplied scope")
    scope = expected_scope if expected_scope is not None else retained_scope
    if scope is None and not allow_unqualified_scope:
        raise PairedDnsScopeRequired("DNS capture requires an independent analysis TAP scope")
    evidence = _decode_dns(
        _retained_bytes(bundle, metadata_artifact, MAX_PAIRED_DNS_CAPTURE_METADATA_BYTES),
        _retained_bytes(bundle, pcap_artifact, MAX_MANAGED_PCAP_BYTES), manifest.run.experiment_id,
        scope, provenance, include_tcp=include_tcp,
    )
    _verify_packet_admission(evidence, admission)
    if prefix != isinstance(evidence, PairedPacketPrefix):
        raise NetworkSmokeStoreError("The packet receipt type differs from its retained artifact names")
    # A cancelled run can close its socket under a separate cleanup budget.
    # Completed runs finish collection before leaving the execution stage.
    if (
        manifest.outcome is Outcome.COMPLETED and isinstance(evidence, PairedDnsCaptureEvidence)
        and evidence.closed.after_ns > evidence.latest_execution_end_ns(provenance.simulator_boot.world.timeout_seconds)
    ):
        raise NetworkSmokeStoreError("The paired packet capture exceeds the enrolled execution window")
    events = () if isinstance(evidence, PairedPacketPrefix) else _packet_events(evidence)
    if (
        tuple(event for event in verified_events if event.collector.id == collector.id) != events
        or tuple(item for item in manifest.coverage if item.collector_id == collector.id) != _packet_coverage(events, include_tcp=include_tcp)
    ):
        raise NetworkSmokeStoreError("The sealed DNS records or coverage differ from the original paired capture")
    return evidence


def _retained_bytes(bundle: EvidenceBundle, artifact: str, maximum: int) -> bytes:
    record = next((item for item in bundle.manifest.artifacts if item.artifact_id == artifact), None)
    if record is None or not 0 <= record.size_bytes <= maximum:
        raise NetworkSmokeStoreError("The retained evidence artifact is missing or exceeds its bound")
    with bundle.open_artifact(artifact) as stream:
        raw = stream.read(record.size_bytes + 1)
    if len(raw) != record.size_bytes or sha256(raw).hexdigest() != record.sha256:
        raise NetworkSmokeStoreError("The retained evidence artifact changed during inspection")
    return raw


def has_paired_provenance(artifact_names: set[str]) -> bool:
    """Identify retained enrollment or startup material independently of collector declarations."""
    return bool(artifact_names & {PAIRED_ENROLLMENT_ARTIFACT, PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX})


def _claims_paired_run(collectors: dict[str, str], artifact_names: set[str]) -> bool:
    return (
        PAIRED_ENROLLMENT_COLLECTOR.id in collectors or PAIRED_STARTUP_COLLECTOR.id in collectors
        or has_paired_provenance(artifact_names)
    )


def claims_zero_nic_resource_evidence(bundle: EvidenceBundle) -> bool:
    """Distinguish managed sampling from standalone resource and trace imports."""
    manifest = bundle.manifest
    names = {item.artifact_id for item in manifest.artifacts}
    collectors = dict(manifest.run.collectors)
    return ZERO_NIC_ADMISSION in names or (
        QEMU_RESOURCE_COLLECTOR.id in collectors
        and (NETWORK_SMOKE_CONSOLE_COLLECTOR.id in collectors or _claims_paired_run(collectors, names))
    )


def read_paired_startup_evidence(
    bundle: EvidenceBundle,
) -> tuple[PairedNetworkSmokeProvenance, _StagedSimulatorStartup | None]:
    """Reparse a managed pair's startup or confirm explicitly unavailable evidence."""
    manifest = bundle.manifest
    enrollment, console = PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR
    records = {row.artifact_id for row in manifest.artifacts if row.collector_id == enrollment.id}
    if records != {PAIRED_ENROLLMENT_ARTIFACT} or dict(manifest.run.collectors).get(console.id) != console.version:
        raise NetworkSmokeStoreError("Expected paired enrollment and simulator startup collectors")
    provenance = read_paired_network_smoke_provenance(bundle)
    if _MISSING_STARTUP in manifest.limitations:
        if (
            manifest.outcome is Outcome.COMPLETED or manifest.evidence_status is EvidenceStatus.COMPLETE
            or any(row.collector_id == console.id or row.artifact_id in (PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX)
                   for row in manifest.artifacts)
        ):
            raise NetworkSmokeStoreError("The missing simulator startup contradicts the recorded experiment")
        return provenance, None
    return provenance, _read_paired_simulator_startup(bundle, provenance)


def verify_paired_raw_collectors(
    bundle: EvidenceBundle, events: tuple[Event, ...], *, for_replay: bool = False,
) -> tuple[PairedNetworkSmokeProvenance, _StagedSimulatorStartup | None] | None:
    """Verify managed startup even if no optional packet, HTTP or resource collector ran."""
    raw_sources = {PAIRED_ENROLLMENT_COLLECTOR.id, PAIRED_STARTUP_COLLECTOR.id, PAIRED_QDISC_COLLECTOR.id}
    manifest = bundle.manifest
    if (
        any(event.collector.id in raw_sources for event in events)
        or any(scope.collector_id in raw_sources for scope in manifest.coverage)
        or any(source in raw_sources for source, _ in manifest.run.required_coverage)
    ):
        raise NetworkSmokeStoreError("Raw-only paired collectors cannot report events or coverage")
    # Standalone analysis imports can name the paired profile without retaining
    # any host artifacts. They remain inspectable but cannot establish replay inputs.
    names = {item.artifact_id for item in manifest.artifacts}
    if (
        has_paired_provenance(names) or _MISSING_STARTUP in manifest.limitations
        or any(item.collector_id in raw_sources for item in manifest.artifacts)
        or (for_replay and _claims_paired_run(dict(manifest.run.collectors), names))
    ):
        return read_paired_startup_evidence(bundle)
    return None


def _require_paired_packet_sources(coverage: tuple[CoverageRecord, ...], events: tuple[Event, ...]) -> None:
    kinds = (*_DNS_TYPES, *_TCP_TYPES)
    source = PCAP_COLLECTOR.id
    if (
        any(event.event_type in kinds and event.collector.id != source for event in events)
        or any(item.event_type in kinds and item.collector_id != source for item in coverage)
    ):
        raise NetworkSmokeStoreError("Paired DNS and TCP observations and coverage require the reviewed packet collector")


def verify_paired_packet_events(bundle: EvidenceBundle, *, verified_events: tuple[Event, ...]) -> None:
    """Rebuild the managed packet observations or verify explicitly unavailable coverage."""
    manifest = bundle.manifest
    collectors = dict(manifest.run.collectors)
    names = {record.artifact_id for record in manifest.artifacts}
    source = PCAP_COLLECTOR.id
    if _PREFIX_LIMITATION in manifest.limitations and not names & _PREFIX_ARTIFACTS:
        raise NetworkSmokeStoreError("The interrupted packet prefix is missing from the bundle")
    if not (_claims_paired_run(collectors, names) or names & (_PACKET_METADATA_ARTIFACTS | _PREFIX_ARTIFACTS)):
        return
    retained = bool(names & _PACKET_ARTIFACTS) or any(record.collector_id == source for record in manifest.artifacts)
    version = collectors.get(source)
    include_tcp = version == PAIRED_TRANSPORT_PCAP_COLLECTOR.version
    if retained:
        _read_verified_packet_sample(
            bundle, expected_scope=None, include_tcp=include_tcp, verified_events=verified_events, allow_unqualified_scope=True,
        )
        return

    _require_paired_packet_sources(manifest.coverage, verified_events)
    if version is None:
        return
    read_paired_network_smoke_provenance(bundle)
    if (
        version not in (PCAP_COLLECTOR.version, PAIRED_TRANSPORT_PCAP_COLLECTOR.version)
        or any(collector == source for collector, _ in manifest.run.required_coverage)
        or any(event.collector.id == source for event in verified_events)
        or tuple(item for item in manifest.coverage if item.collector_id == source) != _packet_coverage((), include_tcp=include_tcp)
    ):
        raise NetworkSmokeStoreError("The sealed packet coverage must be unavailable without a retained paired capture")


def read_paired_qdisc_evidence(bundle: EvidenceBundle) -> PairedQdiscEvidence | None:
    """Reconstruct verified raw-only qdisc evidence, if committed for this run."""
    manifest = bundle.manifest
    source = PAIRED_QDISC_COLLECTOR
    events = bundle.verify()
    if (
        dict(manifest.run.collectors).get(source.id) != source.version or manifest.cleanup is not CleanupStatus.VERIFIED
        or any(collector == source.id for collector, _ in manifest.run.required_coverage)
        or any(item.collector_id == source.id for item in manifest.coverage)
        or any(event.collector.id == source.id for event in events)
    ):
        raise NetworkSmokeStoreError("The bundle requires the reviewed optional, raw-only qdisc collector")
    provenance = read_paired_network_smoke_provenance(bundle)
    expected = {PAIRED_QDISC_CONSOLE, PAIRED_QDISC_INDEX}
    artifacts = {
        item.artifact_id: item.collector_id for item in manifest.artifacts
        if item.collector_id == source.id or item.artifact_id in expected
    }
    if not artifacts:
        return None
    if artifacts != dict.fromkeys(expected, source.id):
        raise NetworkSmokeStoreError("The sealed qdisc evidence requires its exact console and index attributions")
    startup = _read_paired_simulator_startup(bundle, provenance)
    return decode_paired_qdisc_evidence(
        manifest.run.experiment_id, provenance, startup,
        _retained_bytes(bundle, PAIRED_QDISC_INDEX, MAX_PAIRED_QDISC_INDEX_BYTES),
        _retained_bytes(bundle, PAIRED_QDISC_CONSOLE, MAX_PAIRED_QDISC_CONSOLE_BYTES),
    )


def read_paired_http_evidence(bundle: EvidenceBundle) -> PairedHttpEvidence:
    """Verify HTTP rows and the exact console bytes from which they were exported."""
    return _read_verified_paired_http(bundle, verified_events=None)


def _read_verified_paired_http(
    bundle: EvidenceBundle, *, verified_events: tuple[Event, ...] | None,
) -> PairedHttpEvidence:
    provenance = read_paired_network_smoke_provenance(bundle)
    verify_paired_network_smoke_readiness(bundle, provenance)
    manifest = bundle.manifest
    source = HTTP_LOG_COLLECTOR.id
    if dict(manifest.run.collectors).get(source) != HTTP_LOG_COLLECTOR.version or any(
        collector == source for collector, _ in manifest.run.required_coverage
    ):
        raise NetworkSmokeStoreError("The bundle lacks the reviewed optional simulator HTTP collector")
    artifacts = {record.artifact_id for record in manifest.artifacts if record.collector_id == source}
    if artifacts != _HTTP_ARTIFACTS:
        raise NetworkSmokeStoreError("The bundle lacks the three reviewed simulator HTTP artifacts")
    try:
        evidence = PairedHttpEvidence.decode(
            _retained_bytes(bundle, PAIRED_HTTP_INDEX, MAX_PAIRED_HTTP_INDEX_BYTES),
            run_id=manifest.run.experiment_id, provenance=provenance,
            startup_prefix=_retained_bytes(bundle, PAIRED_STARTUP_ARTIFACT, MAX_SIMULATOR_STARTUP_BYTES),
            console=_retained_bytes(bundle, PAIRED_HTTP_CONSOLE_ARTIFACT, MAX_SIMULATOR_STARTUP_BYTES),
            raw_log=_retained_bytes(bundle, PAIRED_HTTP_LOG_ARTIFACT, MAX_PAIRED_HTTP_BYTES),
        )
        expected = evidence.normalize().events
    except PairedHttpEvidenceError as exc:
        raise NetworkSmokeStoreError("The sealed HTTP access evidence is invalid") from exc
    observed = bundle.verify() if verified_events is None else verified_events
    if (
        tuple(event for event in observed if event.collector.id == source) != expected
        or tuple(item for item in manifest.coverage if item.collector_id == source)
        != _positive_coverage(expected, _HTTP_TYPES, collector_id=source, artifact_id=PAIRED_HTTP_LOG_ARTIFACT)
    ):
        raise NetworkSmokeStoreError("The sealed HTTP observations or coverage differ from the original access rows")
    return evidence


def verify_paired_http_events(bundle: EvidenceBundle, *, verified_events: tuple[Event, ...]) -> None:
    """Verify claimed paired HTTP observations, including the no-capture state."""
    manifest = bundle.manifest
    collectors = dict(manifest.run.collectors)
    names = {record.artifact_id for record in manifest.artifacts}
    source = HTTP_LOG_COLLECTOR.id
    paired = _claims_paired_run(collectors, names)
    if paired and (
        any(event.event_type in _HTTP_TYPES and event.collector.id != source for event in verified_events)
        or any(item.event_type in _HTTP_TYPES and item.collector_id != source for item in manifest.coverage)
    ):
        raise NetworkSmokeStoreError("Paired HTTP observations and coverage require the reviewed HTTP collector")
    claims = bool(names & {PAIRED_HTTP_CONSOLE_ARTIFACT, PAIRED_HTTP_INDEX}) or (
        paired and PAIRED_HTTP_LOG_ARTIFACT in names
    )
    if not claims and not (paired and source in collectors):
        return
    if claims or any(record.collector_id == source for record in manifest.artifacts):
        _read_verified_paired_http(bundle, verified_events=verified_events)
        return

    provenance = read_paired_network_smoke_provenance(bundle)
    if provenance.simulator_boot.world.settings()["network"]["http"]["enabled"] is not True:
        raise NetworkSmokeStoreError("Paired HTTP collection requires HTTP enabled in the enrolled simulator world")
    if (
        collectors[source] != HTTP_LOG_COLLECTOR.version
        or any(collector == source for collector, _ in manifest.run.required_coverage)
        or any(event.collector.id == source for event in verified_events)
        or tuple(item for item in manifest.coverage if item.collector_id == source)
        != _positive_coverage((), _HTTP_TYPES, collector_id=source, artifact_id=PAIRED_HTTP_LOG_ARTIFACT)
    ):
        raise NetworkSmokeStoreError("The sealed HTTP coverage must be unavailable without a retained paired capture")


def read_paired_resource_evidence(bundle: EvidenceBundle) -> PairedResourceCapture | None:
    """Verify selected resource collectors, per-role raw bytes and reconstructed observations."""
    capture, _, _ = _read_verified_paired_resources(bundle)
    return capture


def read_paired_resource_events(bundle: EvidenceBundle, *, verified_events: tuple[Event, ...]) -> tuple[Event, ...]:
    """Return the samples rebuilt from the selected role artifacts."""
    _, events, _ = _read_verified_paired_resources(bundle, verified_events=verified_events)
    return events


def _read_verified_paired_resources(
    bundle: EvidenceBundle, *, verified_events: tuple[Event, ...] | None = None,
) -> tuple[PairedResourceCapture | None, tuple[Event, ...], bool]:
    """Rebuild paired samples and report whether the sealed admission binds their generations."""
    provenance = read_paired_network_smoke_provenance(bundle)
    manifest = bundle.manifest
    collectors = dict(manifest.run.collectors)
    sources = {collector.id for collector in PAIRED_RESOURCE_COLLECTORS}
    if any(collectors.get(collector.id) != collector.version for collector in PAIRED_RESOURCE_COLLECTORS) or any(
        source in sources for source, _ in manifest.run.required_coverage
    ):
        raise NetworkSmokeStoreError("The bundle lacks the reviewed optional paired QEMU resource collectors")
    retained: dict[str, bytes] = {}
    for record in manifest.artifacts:
        expected = _RESOURCE_ARTIFACT_COLLECTORS.get(record.artifact_id)
        if expected is None and record.collector_id not in sources:
            continue
        if expected is None or record.collector_id != expected.id:
            raise NetworkSmokeStoreError("A sealed paired QEMU resource artifact has an unexpected role or collector")
        retained[record.artifact_id] = _retained_bytes(bundle, record.artifact_id, MAX_PAIRED_RESOURCE_BYTES)
    captures = []
    for artifact, field in zip(PAIRED_RESOURCE_ARTIFACTS, _RESOURCE_SAMPLE_FIELDS, strict=True):
        if artifact not in retained:
            continue
        role = _decode_resources(
            retained[artifact], run_id=manifest.run.experiment_id, deployment_sha256=provenance.deployment_sha256,
        )
        if not getattr(role, field) or (role.analysis_samples and role.simulator_samples):
            raise NetworkSmokeStoreError("A sealed paired QEMU resource artifact differs from its declared role")
        captures.append(role)
    capture = captures[0] if captures else None
    if len(captures) == 2:
        analysis, simulator = captures
        if (analysis.analysis_generation, analysis.simulator_generation) != (
            simulator.analysis_generation, simulator.simulator_generation,
        ):
            raise NetworkSmokeStoreError("The sealed paired QEMU resource artifacts disagree on process generations")
        try:
            capture = replace(analysis, simulator_samples=simulator.simulator_samples)
        except PairedResourceEvidenceError as exc:
            raise NetworkSmokeStoreError("The sealed paired QEMU resource roles disagree about their host sample scope") from exc
    admission_bound = False
    if capture is not None:
        admission = read_paired_host_admission(bundle, provenance)
        admission_bound = _verify_admitted_resource_generations(capture, admission)
    expected = _resource_assessment(capture)
    events = bundle.verify() if verified_events is None else verified_events
    if (
        retained != {name: data for name, _, data in expected.artifacts}
        or tuple(event for event in events if event.collector.id in sources) != expected.events
        or tuple(item for item in manifest.coverage if item.collector_id in sources) != expected.coverage
    ):
        raise NetworkSmokeStoreError("The sealed paired QEMU resource observations or coverage differ from the retained samples")
    return capture, expected.events, admission_bound


class NetworkSmokeEvidenceStore:
    """Keep immutable source bytes under the caller's private root and exclusive lab lease."""

    def __init__(
        self, root: Path, *, verify_root: Callable[[], None] | None = None,
        resource_identity: Callable[[str], SmokeRunIdentity | None] | None = None,
    ) -> None:
        self._resource_identity = resource_identity
        self._verify_root = verify_root
        self._require_root()
        self._root = _directory(Path(root).absolute(), create=False)
        self._root_device = self._root.lstat().st_dev if verify_root is not None else None
        self._spool = self._root / ".network-smoke"

    def _require_root(self) -> None:
        if self._verify_root is not None:
            self._verify_root()

    def _storage_directory(self, path: Path, *, create: bool) -> Path:
        directory = _directory(path, create=create)
        if self._root_device is not None and directory.lstat().st_dev != self._root_device:
            raise NetworkSmokeStoreError("The network smoke spool must stay on the enrolled evidence filesystem")
        return directory

    def _run_directory(self, run_id: str, *, create: bool = False) -> Path:
        self._require_root()
        run_id = experiment_id(run_id)
        self._storage_directory(self._spool, create=create)
        return self._storage_directory(self._spool / run_id, create=create)

    def _reservation(self, run_id: str) -> tuple[Path, _Reservation]:
        directory = self._run_directory(run_id)
        reservation = _decode_reservation(_bounded_file(directory / "reservation.json", _QDISC_RESERVATION_BYTES))
        if reservation.run_id != run_id:
            raise NetworkSmokeStoreError("Network smoke reservation belongs to a different experiment")
        return directory, reservation

    def reserve(
        self, run_id: str, *, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str, vm_uuid: str,
        snapshot_name: str, baseline_sha256: str, replay_of: str | None = None, paired: PairedNetworkSmokeProvenance | None = None,
        dns_scope: tuple[NetworkNamespaceIdentity, int] | None = None, include_tcp: bool = False, capture_http: bool = False,
        capture_resources: bool = False, replay_source_manifest_sha256: str | None = None, capture_qdisc: bool = False,
    ) -> None:
        self._require_root()
        reservation = _make_reservation(
            run_id, spec, world, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of,
            paired, dns_scope, include_tcp, capture_http, capture_resources,
            replay_source_manifest_sha256=replay_source_manifest_sha256, capture_qdisc=capture_qdisc,
        )
        if _present(self._root / reservation.run_id):
            directory, existing = self._reservation(reservation.run_id)
            if reservation != existing:
                raise NetworkSmokeStoreError("A published network smoke run has a different reservation")
        else:
            directory = self._run_directory(reservation.run_id, create=True)
            limit = _PAIRED_RESERVATION_BYTES if paired is not None else _MAX_RESERVATION_BYTES
            if reservation.capture_qdisc:
                limit = _QDISC_RESERVATION_BYTES
            elif reservation.capture_resources and paired is not None:
                limit = _RESOURCE_RESERVATION_BYTES
            elif dns_scope is not None:
                limit = _DNS_RESERVATION_BYTES
            _commit_once(directory / "reservation.json", reservation.encoded(), limit)
        # An earlier attempt may have created the directories or file before
        # its directory sync was acknowledged. Confirm their bindings on retry.
        for ancestor in (directory, self._spool, self._root):
            _confirm_directory(ancestor)

    def reserved_startup_profile(
        self, run_id: str, provenance: PairedNetworkSmokeProvenance,
    ) -> tuple[tuple[NetworkNamespaceIdentity, int] | None, bool]:
        """Reconstruct the original startup selection even if staging never committed."""
        _, reservation = self._reservation(run_id)
        if reservation.paired is None or reservation.paired != provenance:
            raise NetworkSmokeStoreError("The startup reservation differs from the enrolled pair")
        return reservation.dns_scope, reservation.capture_resources or reservation.capture_qdisc

    def staged_simulator_host_admission(self, run_id: str) -> PairedHostAdmission | None:
        """Read the immutable staged startup receipt under the caller's lab lease."""
        directory, reservation = self._reservation(run_id)
        startup = _startup(directory, reservation)
        return None if startup is None else startup.host_admission

    def stage_simulator_readiness(
        self, run_id: str, prefix: bytes, *, host_admission: PairedHostAdmission | None = None,
    ) -> PairedSimulatorConsoleReadiness:
        """Durably retain the first verified startup prefix before analysis capture."""
        directory, reservation = self._reservation(run_id)
        if reservation.paired is None:
            raise NetworkSmokeStoreError("Simulator readiness requires a paired network smoke reservation")
        try:
            startup = _StagedSimulatorStartup.from_prefix(run_id, reservation.paired, prefix, host_admission=host_admission)
        except (EvidenceError, SimulatorPairedConsoleError) as exc:
            raise NetworkSmokeStoreError("The paired simulator console does not establish local readiness") from exc
        _require_startup_capture_scope(startup, reservation)
        path = directory / _STARTUP_STAGE
        existing = _startup(directory, reservation)
        if existing is None and (_present(directory / "console.stage") or _present(self._root / run_id)):
            raise NetworkSmokeStoreError("Simulator readiness must be staged before paired analysis capture or publication")
        if existing is not None and existing.host_admission is None and existing.prefix == startup.prefix:
            if host_admission is not None and host_admission.before_start.qualification is not None:
                raise NetworkSmokeStoreError("A qualified startup cannot reuse a guest-only simulator receipt")
            # Keep committed legacy bytes on retry, after validating any supplied receipt.
            startup = existing
        _commit_once(path, startup.encoded(run_id), MAX_STAGED_STARTUP_BYTES)
        _confirm_directory(directory)
        return startup.readiness

    def stage_dns_capture(self, run_id: str, evidence: PairedDnsCaptureEvidence) -> None:
        """Durably retain one completed capture after the pair's startup evidence."""
        if type(evidence) is not PairedDnsCaptureEvidence:
            raise NetworkSmokeStoreError("Managed DNS staging requires its enrolled paired capture selection")
        self._stage_packet_sample(run_id, evidence)

    def stage_packet_prefix(self, run_id: str, prefix: PairedPacketPrefix) -> None:
        """Use the same write-once slot so a diagnostic prefix can never replace a completed capture."""
        if type(prefix) is not PairedPacketPrefix:
            raise NetworkSmokeStoreError("Interrupted packet staging requires a diagnostic prefix")
        self._stage_packet_sample(run_id, prefix)

    def _stage_packet_sample(self, run_id: str, evidence: PairedDnsCaptureEvidence | PairedPacketPrefix) -> None:
        directory, reservation = self._reservation(run_id)
        if reservation.dns_scope is None or reservation.paired is None:
            raise NetworkSmokeStoreError("Managed DNS staging requires its enrolled paired capture selection")
        startup = _startup(directory, reservation)
        if startup is None:
            raise NetworkSmokeStoreError("Managed DNS staging requires the earlier simulator startup evidence")
        path = directory / _DNS_STAGE
        if not _present(path) and _present(self._root / run_id):
            raise NetworkSmokeStoreError("A DNS capture cannot be added after paired evidence publication")
        metadata, pcap = evidence.metadata_bytes, evidence.pcap
        verified = _decode_dns(metadata, pcap, run_id, reservation.dns_scope, reservation.paired, include_tcp=reservation.include_tcp)
        if verified != evidence:
            raise NetworkSmokeStoreError("The supplied packet sample differs from its encoded evidence")
        _verify_packet_admission(verified, startup.host_admission)
        if isinstance(verified, PairedPacketPrefix):
            _require_prefix_admission(startup, reservation)
        else:
            _packet_events(verified)
        _commit_once(path, metadata + pcap, _DNS_STAGE_BYTES)
        _confirm_directory(directory)

    def stage_http_capture(self, run_id: str, evidence: PairedHttpEvidence) -> None:
        """Commit one original stopped simulator console and its bounded HTTP export."""
        directory, reservation = self._reservation(run_id)
        startup = _startup(directory, reservation)
        if (
            not reservation.capture_http or reservation.paired is None or startup is None
            or type(evidence) is not PairedHttpEvidence
        ):
            raise NetworkSmokeStoreError("HTTP access capture requires its paired reservation and startup prefix")
        if _present(directory / _HTTP_REJECTION):
            raise NetworkSmokeStoreError("A rejected HTTP export cannot be replaced by capture evidence")
        path = directory / _HTTP_STAGE
        if not _present(path) and _present(self._root / run_id):
            raise NetworkSmokeStoreError("HTTP access capture cannot be added after paired evidence publication")
        index = evidence.index_bytes
        try:
            verified = PairedHttpEvidence.decode(
                index, run_id=run_id, provenance=reservation.paired, startup_prefix=startup.prefix,
                console=evidence.console, raw_log=evidence.raw_log,
            )
            verified.normalize()
        except PairedHttpEvidenceError as exc:
            raise NetworkSmokeStoreError("The HTTP access capture differs from its paired reservation") from exc
        framed = index + len(verified.console).to_bytes(4, "big") + verified.console + verified.raw_log
        _commit_once(path, framed, _HTTP_STAGE_BYTES)
        _confirm_directory(directory)

    def stage_http_export_rejection(self, run_id: str) -> None:
        """Record optional HTTP unavailability after a stopped console failed to decode."""
        directory, reservation = self._reservation(run_id)
        if not reservation.capture_http or _startup(directory, reservation) is None or _present(directory / _HTTP_STAGE):
            raise NetworkSmokeStoreError("HTTP export rejection requires reserved HTTP collection and no retained capture")
        path = directory / _HTTP_REJECTION
        if not _present(path) and _present(self._root / run_id):
            raise NetworkSmokeStoreError("HTTP export rejection cannot be added after paired evidence publication")
        _commit_once(path, _INVALID_HTTP_EXPORT, len(_INVALID_HTTP_EXPORT))
        _confirm_directory(directory)

    def stage_qdisc_capture(self, run_id: str, capture: ConsoleCaptureResult) -> None:
        """Commit the original admitted simulator console before cleanup publication."""
        directory, reservation = self._reservation(run_id)
        startup = _startup(directory, reservation)
        if not reservation.capture_qdisc or reservation.paired is None or startup is None:
            raise NetworkSmokeStoreError("Qdisc capture requires its explicit paired reservation and admitted startup")
        path = directory / _QDISC_STAGE
        if not _present(path) and _present(self._root / run_id):
            raise NetworkSmokeStoreError("Qdisc capture cannot be added after paired evidence publication")
        try:
            evidence = verify_paired_qdisc_capture(run_id, reservation.paired, startup, capture)
        except PairedQdiscEvidenceError as exc:
            raise NetworkSmokeStoreError(str(exc)) from exc
        _commit_once(path, evidence.index_bytes + evidence.console, _QDISC_STAGE_BYTES)
        _confirm_directory(directory)

    def verify_resource_generations(
        self, run_id: str, *, generations: tuple[tuple[int, int], tuple[int, int]] | None,
    ) -> None:
        """Check any staged samples against independently retained process generation pins."""
        run_id = experiment_id(run_id)
        if not self._reserved(run_id):
            return
        directory, reservation = self._reservation(run_id)
        if not _present(directory / _RESOURCE_STAGE):
            return
        capture = _resource_capture(directory, reservation, _startup(directory, reservation))
        if capture is None:
            raise NetworkSmokeStoreError("The staged QEMU resource evidence disappeared before verification")
        if (
            type(generations) is not tuple or len(generations) != 2
            or any(type(pin) is not tuple or len(pin) != 2 or any(type(value) is not int for value in pin) for pin in generations)
            or generations != (capture.analysis_generation, capture.simulator_generation)
        ):
            raise NetworkSmokeStoreError("Staged QEMU resource evidence differs from the durable paired process generations")

    def _check_zero_nic_identity(self, run_id: str, process: ProcessGeneration) -> None:
        if self._resource_identity is not None:
            identity = self._resource_identity(run_id)
            if type(identity) is not SmokeRunIdentity or identity.process != process:
                raise NetworkSmokeStoreError("Zero-NIC QEMU admission differs from the durable process generation")

    def stage_zero_nic_admission(self, run_id: str, process: ProcessGeneration) -> None:
        """Commit the paused generation before a resource-enabled guest resumes."""
        directory, reservation = self._reservation(run_id)
        if not reservation.capture_resources or reservation.paired is not None:
            raise NetworkSmokeStoreError("The reservation does not enroll zero-NIC resource capture")
        scope = ZeroNicResourceScope(run_id, reservation.lab_binding_sha256, reservation.vm_uuid)
        raw = scope.admission(process)
        self._check_zero_nic_identity(run_id, process)
        path = directory / _ZERO_NIC_ADMISSION_STAGE
        if not _present(path) and (_present(self._root / run_id) or _present(directory / _ZERO_NIC_RESOURCE_STAGE)):
            raise NetworkSmokeStoreError("Zero-NIC admission cannot be added after sampling or publication")
        _commit_once(path, raw, MAX_ZERO_NIC_ADMISSION_BYTES)

    def _zero_nic_resources(self, directory: Path, reservation: _Reservation) -> ZeroNicResources | None:
        return _decode_zero_nic_stages(directory, reservation, check_identity=self._check_zero_nic_identity)

    def stage_zero_nic_resources(self, run_id: str, capture: bytes) -> None:
        """Validate the full sample series and extend its immutable prefix under the lab lease."""
        directory, reservation = self._reservation(run_id)
        previous = self._zero_nic_resources(directory, reservation)
        if previous is None or previous.admission is None:
            raise NetworkSmokeStoreError("Zero-NIC resource sampling requires a selected collector and paused admission")
        scope = ZeroNicResourceScope(run_id, reservation.lab_binding_sha256, reservation.vm_uuid)
        staged = scope.samples(capture, scope.process(previous.admission))
        _stage_resource_prefix(directory, self._root / run_id, staged, previous.samples)

    def stage_resources(self, run_id: str, capture: PairedResourceCapture) -> None:
        """Commit a growing two-role resource prefix under the caller's exclusive lab lease."""
        directory, reservation = self._reservation(run_id)
        startup = _startup(directory, reservation)
        if (
            not reservation.capture_resources or reservation.paired is None or startup is None
            or type(capture) is not PairedResourceCapture or capture.run_id != run_id
            or capture.deployment_sha256 != reservation.lab_binding_sha256
        ):
            raise NetworkSmokeStoreError("QEMU resource capture requires its exact paired run, reservation and startup prefix")
        try:
            raw = encode_paired_resources(capture)
        except PairedResourceEvidenceError as exc:
            raise NetworkSmokeStoreError("Paired QEMU resource evidence is invalid") from exc
        verified = _decode_resources(raw, run_id=run_id, deployment_sha256=reservation.lab_binding_sha256)
        _verify_admitted_resource_generations(verified, startup.host_admission)
        previous = _resource_capture(directory, reservation, startup)
        if previous == verified:
            try:
                _sync_directory(directory)
            except OSError as exc:
                raise SmokeResourceWriteError("Could not durably confirm paired QEMU resource evidence") from exc
            return
        if _present(self._root / run_id):
            raise NetworkSmokeStoreError("QEMU resource capture cannot change a published experiment")
        if previous is not None and (
            (verified.analysis_generation, verified.simulator_generation) != (
                previous.analysis_generation, previous.simulator_generation,
            )
            or verified.analysis_samples[:len(previous.analysis_samples)] != previous.analysis_samples
            or verified.simulator_samples[:len(previous.simulator_samples)] != previous.simulator_samples
        ):
            raise NetworkSmokeStoreError("Paired QEMU resource capture must preserve both generations and earlier samples")
        _replace_resources(directory / _RESOURCE_STAGE, raw)

    def stage_capture(
        self, run_id: str, capture: ConsoleCaptureResult, *, interrupted: bool = False,
    ) -> SmokeEvidenceObservation:
        directory, reservation = self._reservation(run_id)
        _require_capture(capture, interrupted)
        zero_nic = self._zero_nic_resources(directory, reservation)
        if zero_nic is not None and zero_nic.admission is None:
            raise NetworkSmokeStoreError("Guest output requires its selected zero-NIC resource admission")
        path = directory / "console.stage"
        if not _present(path) and _present(self._root / run_id):
            raise NetworkSmokeStoreError("A capture cannot be added after network smoke publication")
        startup = _startup(directory, reservation)
        staged = _StagedCapture(capture, interrupted or (reservation.paired is not None and startup is None))
        _commit_once(path, staged.encoded(), _CAPTURE_BYTES)
        _confirm_directory(directory)
        return _observation(_assessment(
            reservation, staged, startup, interrupted=interrupted, zero_nic=zero_nic,
            dns_capture=_dns_capture(directory, reservation),
            http_capture=_http_capture(directory, reservation, startup),
            http_rejected=_http_rejected(directory, reservation, startup),
            resource_capture=_resource_capture(directory, reservation, startup),
            qdisc_capture=_qdisc_capture(directory, reservation, startup),
        ))

    def observation(self, run_id: str, *, interrupted: bool = False) -> SmokeEvidenceObservation:
        directory, reservation = self._reservation(run_id)
        return _observation(_staged_assessment(
            directory, reservation, interrupted=interrupted, check_identity=self._check_zero_nic_identity,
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
            if (
                record.outcome is None or record.end_utc is None or record.cleanup is not CleanupStatus.VERIFIED
                or record.exit_code is not None or record.evidence is not EvidenceStatus.UNAVAILABLE
            ):
                raise NetworkSmokeStoreError("The terminal network smoke observation has no durable reservation")
            if _present(self._spool) and _present(self._storage_directory(self._spool, create=False) / run_id):
                _clear_uncommitted_reservation(self._run_directory(run_id), _QDISC_RESERVATION_BYTES)
            return None
        bundle = self._publish(record, budget.check)
        if record.evidence is EvidenceStatus.UNAVAILABLE and bundle.manifest.evidence_status is EvidenceStatus.PARTIAL:
            return EvidenceStatus.PARTIAL
        return None

    def _reserved(self, run_id: str) -> bool:
        self._require_root()
        if _present(self._spool) and _present(self._storage_directory(self._spool, create=False) / run_id):
            directory = self._run_directory(run_id)
            if _present(directory / "reservation.json"):
                return True
            if any(_present(directory / name) for name in (
                "console.stage", _STARTUP_STAGE, _DNS_STAGE, _HTTP_STAGE, _HTTP_REJECTION, _RESOURCE_STAGE, _QDISC_STAGE,
                _ZERO_NIC_ADMISSION_STAGE, _ZERO_NIC_RESOURCE_STAGE,
            )):
                raise NetworkSmokeStoreError("A staged network smoke capture has no reservation")
        publication = self._spool / PUBLICATION_DIRECTORY
        if _present(publication) and _present(self._storage_directory(publication, create=False) / run_id):
            raise NetworkSmokeStoreError("A staged network smoke publication has no reservation")
        if _present(self._root / run_id):
            raise NetworkSmokeStoreError("A published network smoke bundle has no reservation")
        return False

    def publish(self, record: RunRecord) -> EvidenceBundle:
        return self._publish(record, lambda: None)

    def _publish(self, record: RunRecord, check: Callable[[], None]) -> EvidenceBundle:
        def guard() -> None:
            check()
            self._require_root()

        guard()
        directory, reservation = self._reservation(record.run_id)
        if record.outcome is None or record.end_utc is None or record.cleanup is not CleanupStatus.VERIFIED:
            raise NetworkSmokeStoreError("Network smoke publication requires a terminal record with verified cleanup")
        if record.spec != reservation.spec or record.lab_binding_sha256 != reservation.lab_binding_sha256:
            raise NetworkSmokeStoreError("Terminal controller record differs from the network smoke reservation")
        metadata = RunMetadata.from_mapping({**reservation.initial(), "started_at": record.start_utc})
        assessment = _staged_assessment(
            directory, reservation, check_identity=self._check_zero_nic_identity,
            interrupted=record.evidence is not EvidenceStatus.COMPLETE or record.outcome not in (Outcome.COMPLETED, Outcome.FAILED),
        )
        observed = assessment.observation
        if record.evidence is EvidenceStatus.UNAVAILABLE and observed.evidence is EvidenceStatus.PARTIAL:
            record = replace(record, evidence=EvidenceStatus.PARTIAL)
        if observed.evidence is not record.evidence or (
            record.exit_code is not None and record.exit_code != observed.exit_code
        ):
            raise NetworkSmokeStoreError("Staged network smoke observations and terminal controller record disagree")
        guard()
        # Confirm a durable claim and any capture left before collection was interrupted.
        _confirm_directory(directory)
        _confirm_directory(self._spool)
        bundle = self._publish_bundle(directory, metadata, assessment, record, guard)
        guard()
        _confirm_directory(self._root)
        guard()
        return bundle

    def _publish_bundle(
        self, directory: Path, metadata: RunMetadata, assessment: _NetworkCaptureAssessment,
        record: RunRecord, check: Callable[[], None],
    ) -> EvidenceBundle:
        def build(staging: Path) -> None:
            writer = EvidenceWriter(staging, metadata.to_dict())
            assessment.retain(writer, check)
            writer.seal(
                ended_at=record.end_utc, outcome=record.outcome.value, exit_code=record.exit_code,
                cleanup=record.cleanup.value, coverage=[scope.to_dict() for scope in assessment.observation.coverage],
                limitations=list(assessment.observation.limitations),
            )

        try:
            return publish_managed_bundle(
                root=self._root, run_directory=directory, run_id=record.run_id, check=check, build=build,
                verify=lambda bundle: self._verify(bundle, metadata, assessment, record),
            )
        except TimeoutError:
            raise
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
