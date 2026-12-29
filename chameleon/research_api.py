# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only analyst operations over operator-enrolled private evidence roots."""

from __future__ import annotations

import os
import stat
from base64 import b64encode
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256
from pathlib import Path
from typing import cast

from .broker_isolation import MAX_BROKER_ISOLATION_PACKET_BYTES, verify_broker_isolation_bytes
from .comparison import (
    MAX_RUNS_PER_COHORT,
    ComparisonError,
    ComparisonLimitError,
    ComparisonReport,
    RepeatedSysmonSelection,
    compare_bundles,
)
from .comparison_verification import ReportVerificationError, _parse_saved_report, _recompute_saved_report
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .controller import CleanupStatus, EvidenceStatus, Outcome
from .controller_status import ControllerStatusError, _operator_path, inspect_controller_status
from .dns_frontend_study_packet import _VerifiedStudy, _read_verified_study
from .enterprise_demo_evidence import MAX_ENTERPRISE_DEMO_PACKET_BYTES, verify_enterprise_demo_bytes
from .events import Event, EventType, EventValidationError, RawReference
from .evidence import EvidenceBundle, EvidenceError
from .evidence_manifest import MAX_EVENTS, CoverageRecord, EvidenceManifest, ImportStatus, _SHA256, artifact_id, experiment_id
from .fixture_network_corroboration import FixtureNetworkCorroborationError, corroborate_fixture_network
from .fixture_profile_report import FIXTURE_RECEIPT_KINDS, _fixture_profile_receipt, report_fixture_profiles
from .isolation_study_packet import (
    IsolationStudyArtifactMissing, IsolationStudyManifestMismatch, IsolationStudySelectionError,
    _IsolationArtifactSelection, _VerifiedIsolationStudy, _read_verified_isolation_study,
)
from .network_attribution import _LOGICAL_ID
from .network_smoke_store import TRANSPORT_PCAP_ARTIFACT, verify_paired_raw_collectors
from .normalization import NormalizationError
from .observation_verification import VerifiedTimeline, read_verified_timeline
from .packet_capture_pcap import MAX_MANAGED_PCAP_RECORDS
from .platform_observations import report_platform_observations
from .paired_packet_inspection import PacketRecordNotFound, inspect_paired_packets
from .process_tree import MAX_PROCESS_PAGE, file_activity_page, process_tree_page
from .replay import ReplayError, ReplayPlan, prepare_bundle_replay
from .replay_verification import replay_source_pin, verify_replay_bundles
from .udp_peer_probe_batch_packet import (
    BATCH_UDP_PROBE_SCOPE, _MAX_BATCH_MARKER_BYTES, _VerifiedUdpProbeBatchPacket, _read_verified_udp_probe_batch_packet,
)
from .udp_peer_probe_files import _read_file
from .udp_peer_probe_packet import _SCOPE as _SINGLE_UDP_PROBE_SCOPE
from .udp_peer_probe_packet import _COMPLETE, _VerifiedUdpProbePacket, _read_verified_udp_probe_packet
from .world_repeatability import study_requirements_met, verify_world_repeatability
from .world_repeatability_plan import decode_world_repeatability_plan
from .worlds import WorldPlan, validate_recorded_world

MAX_INVENTORY_ENTRIES = 512
MAX_RUN_PAGE = 20
MAX_EVENT_PAGE = 64
_UDP_OUTCOMES = frozenset({"probe-forwarded", "reply-denied", "control-forwarded"})


class ResearchProblem(StrEnum):
    INVALID_REQUEST = "invalid_request"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"
    LIMIT_EXCEEDED = "limit_exceeded"
    INCOMPATIBLE = "incompatible"


class ResearchAPIError(ValueError):
    """A safe client-facing diagnostic without local paths or evidence contents."""

    def __init__(self, problem: ResearchProblem, message: str) -> None:
        super().__init__(message)
        self.problem = problem


class RunAvailability(StrEnum):
    SEALED = "sealed"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class RunSummary:
    experiment_id: str
    availability: RunAvailability
    fixture_id: str | None = None
    world: str | None = None
    world_sha256: str | None = None
    started_at: str | None = None
    ended_at: str | None = None
    outcome: Outcome | ImportStatus | None = None
    cleanup: CleanupStatus | ImportStatus | None = None
    evidence_status: EvidenceStatus | None = None
    event_count: int | None = None
    artifact_count: int | None = None
    exit_code: int | None = None
    replay_of: str | None = None
    manifest_sha256: str | None = None
    replay_source_manifest_sha256: str | None = None
    collectors: tuple[tuple[str, str], ...] = ()

    @classmethod
    def _sealed(cls, manifest: EvidenceManifest) -> RunSummary:
        metadata = manifest.run.to_dict()
        world = cast(dict[str, object], metadata["world"])
        return cls(
            experiment_id=manifest.run.experiment_id,
            availability=RunAvailability.SEALED,
            fixture_id=manifest.run.fixture_id,
            world=cast(str, world["name"]),
            world_sha256=cast(str, metadata["world_sha256"]),
            started_at=manifest.run.started_at,
            ended_at=manifest.ended_at,
            outcome=manifest.outcome,
            cleanup=manifest.cleanup,
            evidence_status=manifest.evidence_status,
            event_count=manifest.event_count,
            artifact_count=len(manifest.artifacts),
            exit_code=manifest.exit_code,
            replay_of=cast(str | None, metadata["replay_of"]),
            manifest_sha256=manifest.sha256,
            replay_source_manifest_sha256=manifest.run.replay_source_manifest_sha256,
            collectors=manifest.run.collectors,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "experiment_id": self.experiment_id,
            "availability": self.availability.value,
            "fixture_id": self.fixture_id,
            "world": self.world,
            "world_sha256": self.world_sha256,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "outcome": None if self.outcome is None else self.outcome.value,
            "cleanup": None if self.cleanup is None else self.cleanup.value,
            "evidence_status": None if self.evidence_status is None else self.evidence_status.value,
            "event_count": self.event_count,
            "artifact_count": self.artifact_count,
            "exit_code": self.exit_code,
            "replay_of": self.replay_of,
            "manifest_sha256": self.manifest_sha256,
            "replay_source_manifest_sha256": self.replay_source_manifest_sha256,
            "collectors": [{"id": key, "version": version} for key, version in self.collectors],
        }


@dataclass(frozen=True, slots=True)
class RunPage:
    runs: tuple[RunSummary, ...]
    next_cursor: str | None

    def to_dict(self) -> dict[str, object]:
        return {
            "runs": [run.to_dict() for run in self.runs],
            "next_cursor": self.next_cursor,
            "verification": "manifest-only",
        }


@dataclass(frozen=True, slots=True)
class EventPage:
    experiment_id: str
    events: tuple[Event, ...]
    next_cursor: int | None
    matching_count: int
    outcome: Outcome | ImportStatus
    cleanup: CleanupStatus | ImportStatus
    evidence_status: EvidenceStatus
    coverage: tuple[CoverageRecord, ...]
    collectors: tuple[tuple[str, str], ...]
    observed_absence: tuple[CoverageRecord, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "experiment_id": self.experiment_id,
            "events": [event.to_dict() for event in self.events],
            "next_cursor": self.next_cursor,
            "matching_count": self.matching_count,
            "outcome": self.outcome.value,
            "cleanup": self.cleanup.value,
            "evidence_status": self.evidence_status.value,
            "coverage": [record.to_dict() for record in self.coverage],
            "observed_absence": [record.to_dict() for record in self.observed_absence],
            "collectors": [{"id": identifier, "version": version} for identifier, version in self.collectors],
        }


@dataclass(frozen=True, slots=True)
class EventWindow:
    experiment_id: str
    anchor_event_id: str
    events: tuple[Event, ...]
    start_index: int
    matching_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "experiment_id": self.experiment_id,
            "anchor_event_id": self.anchor_event_id,
            "events": [event.to_dict() for event in self.events],
            "start_index": self.start_index,
            "matching_count": self.matching_count,
        }


@dataclass(frozen=True, slots=True)
class RecordedWorld:
    experiment_id: str
    world: WorldPlan

    @property
    def world_sha256(self) -> str:
        return self.world.sha256

    def to_dict(self) -> dict[str, object]:
        return {
            "experiment_id": self.experiment_id,
            "world": self.world.settings(),
            "world_sha256": self.world_sha256,
        }


@dataclass(frozen=True, slots=True)
class RawInspection:
    experiment_id: str
    event_id: str
    raw_ref: RawReference
    data: str

    def to_dict(self) -> dict[str, object]:
        return {
            "experiment_id": self.experiment_id,
            "event_id": self.event_id,
            "raw_ref": self.raw_ref.to_dict(),
            "encoding": "base64",
            "data": self.data,
        }


def _plain_directory(info: os.stat_result) -> bool:
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return stat.S_ISDIR(info.st_mode) and not reparse


def _bounded_integer(value: int, minimum: int, maximum: int, label: str) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ResearchAPIError(
            ResearchProblem.INVALID_REQUEST, f"{label} must be an integer from {minimum} to {maximum}."
        )


def _run_id(value: str) -> str:
    try:
        return experiment_id(value)
    except EvidenceError:
        raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid experiment ID.") from None


def _evidence_id(value: str, label: str) -> str:
    try:
        # Evidence artifact, event, and collector IDs use the same canonical grammar.
        return artifact_id(value)
    except EvidenceError:
        raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, f"Invalid {label}.") from None


def _contains_text(value: object, query: str) -> bool:
    """Match one decoded field at a time, without searching serialized JSON delimiters."""
    if isinstance(value, dict):
        return any(query in key.casefold() or _contains_text(item, query) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return any(_contains_text(item, query) for item in value)
    return query in str(value).casefold()


def _matches_text(event: Event, query: str) -> bool:
    return (query in event.event_id.casefold() or query in event.event_type.value.casefold()
            or query in event.collector.id.casefold() or _contains_text(event.to_dict()["payload"], query))


def _verified_timeline(bundle: EvidenceBundle) -> VerifiedTimeline:
    try:
        return read_verified_timeline(bundle)
    except EvidenceError:
        raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Experiment evidence failed verification.") from None


class _EvidenceRoot:
    def __init__(self, root: Path) -> None:
        try:
            supplied = Path(root)
            declared = supplied.lstat()
        except (OSError, ValueError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.") from None
        if not _plain_directory(declared):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.")
        try:
            self.path = supplied.resolve(strict=True)
            resolved = self.path.lstat()
        except (OSError, RuntimeError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.") from None
        self._identity = (declared.st_dev, declared.st_ino)
        if not _plain_directory(resolved) or (resolved.st_dev, resolved.st_ino) != self._identity:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.")

    def check(self) -> None:
        try:
            info = self.path.lstat()
            if (
                _plain_directory(info)
                and (info.st_dev, info.st_ino) == self._identity
                and self.path.resolve(strict=True) == self.path
            ):
                return
        except (OSError, RuntimeError):
            pass
        raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.")

    def require_run(self, run_id: str) -> None:
        self.check()
        path = self.path / run_id
        try:
            info = path.lstat()
        except FileNotFoundError:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "Experiment was not found.") from None
        except OSError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Experiment evidence is unavailable.") from None
        try:
            if _plain_directory(info) and path.resolve(strict=True).name == run_id:
                return
        except (OSError, RuntimeError):
            pass
        raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Experiment evidence is unavailable.")

    def scan_run_ids(self, cursor: str, *, completion_marker: str | None = None) -> list[str]:
        """List bounded direct run identities with an optional ordinary marker."""
        self.check()
        run_ids: list[str] = []
        try:
            with os.scandir(self.path) as entries:
                for count, entry in enumerate(entries, 1):
                    if count > MAX_INVENTORY_ENTRIES:
                        raise ResearchAPIError(ResearchProblem.LIMIT_EXCEEDED, "Evidence inventory exceeds its scan limit.")
                    if entry.name <= cursor or len(entry.name) != 32:
                        continue
                    try:
                        run_id = experiment_id(entry.name)
                    except EvidenceError:
                        continue
                    try:
                        if not _plain_directory(entry.stat(follow_symlinks=False)):
                            continue
                        if completion_marker is not None:
                            marker = (self.path / run_id / completion_marker).lstat()
                            if (
                                not stat.S_ISREG(marker.st_mode) or marker.st_nlink != 1
                                or getattr(marker, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                            ):
                                continue
                    except (FileNotFoundError, NotADirectoryError):
                        continue
                    run_ids.append(run_id)
        except OSError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence inventory is unavailable.") from None
        self.check()
        return sorted(run_ids)

    def open(self, run_id: str, *, manifest_sha256: str | None = None) -> EvidenceBundle:
        if manifest_sha256 is not None and (
            type(manifest_sha256) is not str or len(manifest_sha256) != 64
            or any(ch not in "0123456789abcdef" for ch in manifest_sha256)
        ):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid experiment manifest digest.")
        self.require_run(run_id)
        try:
            bundle = EvidenceBundle.open(self.path, run_id)
        except EvidenceError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Sealed experiment evidence is unavailable.") from None
        if manifest_sha256 is not None and bundle.manifest.sha256 != manifest_sha256:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "The experiment manifest no longer matches the requested digest.")
        return bundle


def _packet_page(root: _EvidenceRoot | None, *, after_run_id: str | None, limit: int) -> dict[str, object]:
    _bounded_integer(limit, 1, MAX_RUN_PAGE, "Packet page limit")
    cursor = "" if after_run_id is None else _run_id(after_run_id)
    ids = [] if root is None else root.scan_run_ids(cursor, completion_marker=_COMPLETE)
    return {
        "configured": root is not None, "run_ids": ids[:limit],
        "next_after_run_id": ids[limit - 1] if len(ids) > limit else None,
    }


def _enroll_controller_state(path: Path) -> _EvidenceRoot:
    try:
        absolute = path.absolute()
        state = _EvidenceRoot(absolute)
        if state.path == absolute and _operator_path(absolute.lstat()):
            state.check()
            return state
    except (OSError, RuntimeError, ValueError):
        pass
    raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Controller state directory is unavailable or unsafe.")


def _cohort_ids(
    baseline: list[str] | tuple[str, ...], candidate: list[str] | tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if any(not isinstance(group, (list, tuple)) or not group for group in (baseline, candidate)):
        raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Two nonempty experiment ID lists are required.")
    if len(baseline) > MAX_RUNS_PER_COHORT or len(candidate) > MAX_RUNS_PER_COHORT:
        raise ResearchAPIError(ResearchProblem.LIMIT_EXCEEDED, "Comparison exceeds the run limit per cohort.")
    ids = tuple(_run_id(value) for group in (baseline, candidate) for value in group)
    if len(set(ids)) != len(ids):
        raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Comparison requires distinct experiment IDs.")
    return ids[:len(baseline)], ids[len(baseline):]


def _inspect_reference(root: _EvidenceRoot, bundle: EvidenceBundle, event_id: str, reference: RawReference) -> RawInspection:
    try:
        payload = bundle.inspect(reference)
    except EvidenceError:
        raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Raw evidence failed verification.") from None
    root.check()
    return RawInspection(bundle.manifest.run.experiment_id, event_id, reference, b64encode(payload).decode("ascii"))


class ResearchAPI:
    """Bounded operations on existing local roots chosen by the operator.

    The caller keeps the roots, their ancestors and writers under trusted
    local control. Clients select enrolled sources by name.
    """

    def __init__(
        self, root: Path, *, candidate_root: Path | None = None, controller_state: Path | None = None,
        udp_packet_root: Path | None = None, dns_study_root: Path | None = None, isolation_study_root: Path | None = None,
        campaign_root: Path | None = None, campaign_plan_sha256: str | None = None,
    ) -> None:
        self._primary = _EvidenceRoot(root)
        self._candidate = self._primary if candidate_root is None else _EvidenceRoot(candidate_root)
        self._controller_state = None if controller_state is None else _enroll_controller_state(controller_state)
        self._udp_packets = None if udp_packet_root is None else _EvidenceRoot(udp_packet_root)
        self._dns_studies = None if dns_study_root is None else _EvidenceRoot(dns_study_root)
        self._isolation_studies = None if isolation_study_root is None else _EvidenceRoot(isolation_study_root)
        if self._dns_studies is not None and self._udp_packets is not None and self._dns_studies._identity == self._udp_packets._identity:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "DNS study and UDP probe packets require distinct evidence roots.")
        if self._isolation_studies is not None and any(
            other is not None and self._isolation_studies._identity == other._identity
            for other in (self._primary, self._candidate, self._udp_packets, self._dns_studies)
        ):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Isolation study packets require a separate evidence root.")
        self._campaign = None
        if campaign_root is not None or campaign_plan_sha256 is not None:
            from .campaign_research import CampaignReader

            self._campaign = CampaignReader(
                campaign_root, campaign_plan_sha256, self._primary, self._candidate, self._controller_state,
                self._udp_packets, self._dns_studies, self._isolation_studies,
            )

    def campaign_status(self) -> dict:
        """Return provisional progress without acquiring the controller's publication leases."""
        return {"configured": False} if self._campaign is None else self._campaign.read()

    def verify_campaign(self, campaign_sha256: str) -> dict:
        """Recompute one reviewed campaign from local evidence for each request."""
        if self._campaign is None or campaign_sha256 is None:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "A campaign and its digest are required.")
        return self._campaign.read(campaign_sha256)

    def controller_status(self) -> dict[str, object]:
        """Read only the current status of the operator-enrolled controller."""
        state = self._controller_state
        if state is None:
            return {"configured": False}
        try:
            state.check()
            status = inspect_controller_status(state.path)
            state.check()
        except (ControllerStatusError, ResearchAPIError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Controller status is unavailable.") from None
        return {"configured": True, **status.to_dict()}

    def _source(self, source: str) -> _EvidenceRoot:
        if type(source) is str:
            if source == "primary":
                return self._primary
            if source == "candidate":
                return self._candidate
        raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid evidence source.")

    def list_udp_probe_packets(self, *, after_run_id: str | None = None, limit: int = MAX_RUN_PAGE) -> dict[str, object]:
        """Page candidate packet IDs; opening a packet verifies its full evidence."""
        return _packet_page(self._udp_packets, after_run_id=after_run_id, limit=limit)

    def _read_udp_probe_packet(self, run_id: str) -> _VerifiedUdpProbePacket | _VerifiedUdpProbeBatchPacket:
        run_id = _run_id(run_id)
        root = self._udp_packets
        if root is None:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "UDP packet storage is not configured.")
        root.require_run(run_id)
        try:
            directory = root.path / run_id
            if directory.resolve(strict=True) != directory:
                raise EvidenceError("UDP probe packet path changed")
            marker = _read_file(directory / _COMPLETE, _MAX_BATCH_MARKER_BYTES, "UDP probe packet complete marker")
            scope = decode_json_object(marker).get("scope")
            if scope == BATCH_UDP_PROBE_SCOPE:
                packet = _read_verified_udp_probe_batch_packet(directory)
            elif scope == _SINGLE_UDP_PROBE_SCOPE:
                packet = _read_verified_udp_probe_packet(directory)
            else:
                raise EvidenceError("Unknown UDP probe packet scope")
            if packet.report["manifest_sha256"] != sha256(marker).hexdigest():
                raise EvidenceError("The UDP probe packet changed during format selection")
        except (ConfigurationError, EvidenceError, OSError, RuntimeError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "UDP probe packet failed verification.") from None
        root.check()
        return packet

    def udp_probe_packet(self, run_id: str) -> dict[str, object]:
        """Verify one retained packet and return its recorded observations."""
        return self._read_udp_probe_packet(run_id).report

    def inspect_udp_probe_workload_resources(self, run_id: str, *, manifest_sha256: str) -> dict[str, object]:
        """Return original workload bytes from one fully verified UDP batch snapshot."""
        if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid UDP probe manifest digest.")
        try:
            packet = self._read_udp_probe_packet(run_id)
        except ResearchAPIError as exc:
            if exc.problem is not ResearchProblem.UNAVAILABLE:
                raise
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "UDP probe packet failed verification.") from None
        if packet.report["manifest_sha256"] != manifest_sha256:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "The UDP probe packet changed. Open it again before inspection.")
        if not isinstance(packet, _VerifiedUdpProbeBatchPacket) or packet.workload is None:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "UDP probe workload resources were not retained.")
        summary = cast(dict[str, object], packet.report["workload_resources"])
        return {
            "run_id": run_id, "manifest_sha256": manifest_sha256,
            "artifact": summary["artifact"], "artifact_sha256": summary["artifact_sha256"],
            "data": b64encode(packet.workload).decode("ascii"),
        }

    def inspect_udp_probe_exchange(
        self, run_id: str, outcome: str, *, manifest_sha256: str, instance_id: str | None = None,
    ) -> dict[str, object]:
        """Return the original broker row at a locator on the selected manifest."""
        if type(outcome) is not str or outcome not in _UDP_OUTCOMES:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid UDP probe exchange.")
        if (
            type(manifest_sha256) is not str or len(manifest_sha256) != 64
            or any(ch not in "0123456789abcdef" for ch in manifest_sha256)
        ):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid UDP probe manifest digest.")
        if instance_id is not None and (type(instance_id) is not str or not _LOGICAL_ID.fullmatch(instance_id)):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid UDP probe environment instance.")
        packet = self._read_udp_probe_packet(run_id)
        if packet.report["manifest_sha256"] != manifest_sha256:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "The UDP probe packet changed. Open it again before inspection.")
        if isinstance(packet, _VerifiedUdpProbeBatchPacket):
            if instance_id is None:
                raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "UDP batch exchanges require an environment instance.")
            selected = packet.pairs.get(instance_id)
            if selected is None:
                raise ResearchAPIError(ResearchProblem.NOT_FOUND, "UDP probe environment instance was not found.")
            evidence, broker_trace = selected
            artifact = f"{instance_id}.broker.jsonl"
        else:
            if instance_id is not None:
                raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Single UDP probes do not accept an environment instance.")
            evidence, broker_trace, artifact = packet.evidence, packet.broker_trace, "broker.jsonl"
        exchange = next(item for item in evidence.exchanges if item.outcome == outcome)
        row = broker_trace[exchange.offset:exchange.offset + exchange.length]
        document: dict[str, object] = {
            "run_id": run_id, "manifest_sha256": manifest_sha256, "outcome": outcome, "artifact": artifact,
            "offset": exchange.offset, "length": exchange.length, "text": row.decode("utf-8"),
        }
        if instance_id is not None:
            document["instance_id"] = instance_id
        return document

    def list_dns_frontend_studies(self, *, after_run_id: str | None = None, limit: int = MAX_RUN_PAGE) -> dict[str, object]:
        """Page candidate study IDs from the dedicated packet root."""
        return _packet_page(self._dns_studies, after_run_id=after_run_id, limit=limit)

    def _read_dns_frontend_study(self, run_id: str) -> _VerifiedStudy:
        run_id = _run_id(run_id)
        root = self._dns_studies
        if root is None:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "DNS study packet storage is not configured.")
        root.require_run(run_id)
        try:
            study = _read_verified_study(root.path / run_id)
        except EvidenceError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "DNS study packet failed verification.") from None
        root.check()
        return study

    def dns_frontend_study(self, run_id: str) -> dict[str, object]:
        """Return verified observations with exact decimal strings for browser clocks."""
        report = self._read_dns_frontend_study(run_id).report
        environments = cast(list[dict[str, object]], report["environments"])
        resumes = cast(list[dict[str, object]], report["resume_ack_ns"])
        return {
            **report,
            "window_start_ns": str(report["window_start_ns"]), "window_end_ns": str(report["window_end_ns"]),
            "resume_ack_ns": [{**row, "monotonic_ns": str(row["monotonic_ns"])} for row in resumes],
            "environments": [
                {**environment, "exchanges": [
                    {**row, "completed_ns": str(row["completed_ns"])}
                    for row in cast(list[dict[str, object]], environment["exchanges"])
                ]}
                for environment in environments
            ],
        }

    def inspect_dns_frontend_study_artifact(
        self, run_id: str, kind: str, *, manifest_sha256: str, instance_id: str, machine_id: str,
    ) -> dict[str, object]:
        """Return one broker row or console receipt from the verified packet snapshot."""
        if type(kind) is not str or kind not in ("broker", "console"):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid DNS study artifact kind.")
        if any(type(item) is not str or not _LOGICAL_ID.fullmatch(item) for item in (instance_id, machine_id)):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid DNS study environment or machine ID.")
        if (
            type(manifest_sha256) is not str or len(manifest_sha256) != 64
            or any(ch not in "0123456789abcdef" for ch in manifest_sha256)
        ):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid DNS study manifest digest.")
        study = self._read_dns_frontend_study(run_id)
        if manifest_sha256 != study.report["manifest_sha256"]:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "The DNS study packet changed. Open it again before inspection.")
        artifact = study.inspect_artifact(instance_id=instance_id, machine_id=machine_id, kind=kind)
        if artifact is None:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "DNS study client artifact was not found.")
        return artifact

    def list_isolation_studies(self, *, after_run_id: str | None = None, limit: int = MAX_RUN_PAGE) -> dict[str, object]:
        """Page candidate isolation packet IDs from the dedicated root."""
        return _packet_page(self._isolation_studies, after_run_id=after_run_id, limit=limit)

    def _read_isolation_study(self, run_id: str, *, manifest_sha256: str | None = None) -> _VerifiedIsolationStudy:
        run_id = _run_id(run_id)
        root = self._isolation_studies
        if root is None:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "Isolation study packet storage is not configured.")
        root.require_run(run_id)
        try:
            packet = _read_verified_isolation_study(root.path / run_id, expected_manifest_sha256=manifest_sha256)
        except IsolationStudyManifestMismatch:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "The isolation packet changed. Open it again before inspection.") from None
        except EvidenceError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Isolation study packet failed verification.") from None
        root.check()
        return packet

    def isolation_study(self, run_id: str) -> dict[str, object]:
        """Return exact decimal strings for clocks and wide counters in the browser."""
        report = self._read_isolation_study(run_id).report
        exits = []
        for row in cast(list[dict[str, object]], report["recorded_clean_exits"]):
            generation = cast(dict[str, object], row["generation"])
            exits.append({**row, "generation": {**generation, "start_ticks": str(generation["start_ticks"])}})
        document = {
            **report,
            **{key: str(report[key]) for key in ("window_start_ns", "window_end_ns", "listener_barrier_ns")},
            "resume_ack_ns": [
                {**row, "monotonic_ns": str(row["monotonic_ns"])} for row in cast(list[dict[str, object]], report["resume_ack_ns"])
            ],
            "controls": [
                {**row, "completed_ns": str(row["completed_ns"])} for row in cast(list[dict[str, object]], report["controls"])
            ],
            "recorded_clean_exits": exits,
        }
        if "listener_startup" in report:
            document["listener_startup"] = [
                {**row, "monotonic_ns": str(row["monotonic_ns"])} for row in cast(list[dict[str, object]], report["listener_startup"])
            ]
        workload = cast(dict[str, object] | None, report.get("workload_resources"))
        if workload is not None:
            fields = ("window_start_ns", "window_end_ns", "cpu_usage_delta_usec",
                      "memory_peak_before_bytes", "lifetime_memory_peak_bytes")
            counters = workload | {key: str(workload[key]) for key in fields}
            memory = cast(dict[str, object] | None, workload.get("memory_control"))
            if memory is not None:
                events = cast(dict[str, int], memory["events_delta"])
                counters["memory_control"] = {
                    "limit_bytes": None if memory["limit_bytes"] is None else str(memory["limit_bytes"]),
                    "events_delta": {key: str(value) for key, value in events.items()},
                }
            namespaces = cast(dict[str, dict[str, int]] | None, workload.get("observer_namespaces"))
            if namespaces is not None:
                counters["observer_namespaces"] = {
                    name: {key: str(value) for key, value in identity.items()} for name, identity in namespaces.items()
                }
            document["workload_resources"] = counters
        return document

    def inspect_isolation_study_artifact(
        self, run_id: str, kind: str, *, manifest_sha256: str, instance_id: str | None = None,
        case: str | None = None, role: str | None = None, phase: str | None = None,
    ) -> dict[str, object]:
        """Return an exact broker row, console record, or whole workload artifact."""
        try:
            selection = _IsolationArtifactSelection(kind, manifest_sha256, instance_id, case, role, phase)
        except IsolationStudySelectionError as exc:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, str(exc)) from None
        packet = self._read_isolation_study(run_id, manifest_sha256=manifest_sha256)
        try:
            return packet.inspect_artifact(selection)
        except IsolationStudyArtifactMissing as exc:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, str(exc)) from None

    def list_runs(self, *, after_run_id: str | None = None, limit: int = MAX_RUN_PAGE, source: str = "primary") -> RunPage:
        """Page direct, canonical run directories by ascending experiment ID.

        Validate sealed manifests and initial metadata. The event log and raw
        artifacts are verified by the operations that read them. Pagination
        reflects the current directory contents at each call.
        """
        _bounded_integer(limit, 1, MAX_RUN_PAGE, "Run page limit")
        cursor = "" if after_run_id is None else _run_id(after_run_id)
        root = self._source(source)
        run_ids = root.scan_run_ids(cursor)
        summaries = []
        for run_id in run_ids[:limit]:
            try:
                summary = RunSummary._sealed(root.open(run_id).manifest)
            except ResearchAPIError:
                summary = RunSummary(run_id, RunAvailability.UNAVAILABLE)
            summaries.append(summary)
        root.check()
        next_cursor = run_ids[limit - 1] if len(run_ids) > limit else None
        return RunPage(tuple(summaries), next_cursor)

    def events(
        self,
        run_id: str,
        *,
        event_type: str | EventType | None = None,
        collector_id: str | None = None,
        after: int = 0,
        limit: int = 32,
        source: str = "primary",
        manifest_sha256: str | None = None,
        text: str | None = None,
    ) -> EventPage:
        """Page verified observations in stored order. Text filters never narrow coverage."""
        run_id = _run_id(run_id)
        if text is not None and (manifest_sha256 is None or type(text) is not str
                                 or not 1 <= len(text) <= 256 or not text.strip() or not text.isprintable()):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST,
                                   "Search requires a manifest digest and 1 to 256 printable characters.")
        query = text.casefold() if text is not None else None
        _bounded_integer(after, 0, MAX_EVENTS, "Event cursor")
        _bounded_integer(limit, 1, MAX_EVENT_PAGE, "Event page limit")
        if event_type is not None and (not isinstance(event_type, str) or len(event_type) > 32):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid event type.")
        try:
            kind = None if event_type is None else EventType(event_type)
        except ValueError:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid event type.") from None
        if collector_id is not None:
            collector_id = _evidence_id(collector_id, "collector ID")
        root = self._source(source)
        bundle = root.open(run_id, manifest_sha256=manifest_sha256)
        timeline = _verified_timeline(bundle)
        matched = [
            event for event in timeline.events
            if (kind is None or kind is event.event_type)
            and (collector_id is None or collector_id == event.collector.id)
            and (query is None or _matches_text(event, query))
        ]
        end = after + limit
        manifest = bundle.manifest
        coverage = tuple(
            record for record in manifest.coverage
            if (kind is None or kind is record.event_type)
            and (collector_id is None or collector_id == record.collector_id)
        )
        root.check()
        return EventPage(
            experiment_id=run_id,
            events=tuple(matched[after:end]),
            next_cursor=end if end < len(matched) else None,
            matching_count=len(matched),
            outcome=manifest.outcome,
            cleanup=manifest.cleanup,
            evidence_status=manifest.evidence_status,
            coverage=coverage,
            observed_absence=tuple(scope for scope in timeline.observed_absence if scope in coverage),
            collectors=manifest.run.collectors,
        )

    def event_window(
        self, run_id: str, anchor_event_id: str, *, limit: int = MAX_EVENT_PAGE, source: str = "primary",
        manifest_sha256: str | None = None,
    ) -> EventWindow:
        """Return stored context for the anchor's exact collector and clock."""
        run_id = _run_id(run_id)
        anchor_event_id = _evidence_id(anchor_event_id, "anchor event ID")
        _bounded_integer(limit, 1, MAX_EVENT_PAGE, "Event window limit")
        root = self._source(source)
        events = _verified_timeline(root.open(run_id, manifest_sha256=manifest_sha256)).events
        root.check()
        anchor = next((event for event in events if event.event_id == anchor_event_id), None)
        if anchor is None:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "Anchor event was not found in this experiment.")
        matched = [event for event in events if (
            event.collector == anchor.collector
            and event.observed_at.basis is anchor.observed_at.basis
            and event.observed_at.clock_domain == anchor.observed_at.clock_domain
        )]
        index = next(index for index, event in enumerate(matched) if event.event_id == anchor_event_id)
        start = min(max(0, index - limit // 2), max(0, len(matched) - limit))
        return EventWindow(run_id, anchor_event_id, tuple(matched[start:start + limit]), start, len(matched))

    def recorded_world(self, run_id: str, *, source: str = "primary") -> RecordedWorld:
        """Return the effective configuration recorded in a verified sealed bundle."""
        run_id = _run_id(run_id)
        root = self._source(source)
        bundle = root.open(run_id)
        _verified_timeline(bundle)
        metadata = bundle.manifest.run.to_dict()
        try:
            world = validate_recorded_world(metadata["world"])
        except ConfigurationError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Recorded world failed verification.") from None
        if world.sha256 != metadata["world_sha256"]:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Recorded world failed verification.")
        root.check()
        return RecordedWorld(run_id, world)

    def _pinned_bundle(
        self, run_id: str, *, manifest_sha256: str, source: str,
    ) -> tuple[_EvidenceRoot, EvidenceBundle]:
        run_id = _run_id(run_id)
        if manifest_sha256 is None:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "An exact lowercase manifest SHA-256 digest is required.")
        root = self._source(source)
        return root, root.open(run_id, manifest_sha256=manifest_sha256)

    def process_tree(
        self, run_id: str, *, manifest_sha256: str, source: str = "primary",
        after: int = 0, limit: int = MAX_PROCESS_PAGE,
    ) -> dict[str, object]:
        """Resolve process links across the full verified timeline before paging nodes."""
        return self._activity_page(run_id, manifest_sha256, source, after, limit, files=False)

    def file_activity(
        self, run_id: str, *, manifest_sha256: str, source: str = "primary",
        after: int = 0, limit: int = MAX_PROCESS_PAGE,
    ) -> dict[str, object]:
        """Page file observations with process starts resolved from the complete verified stream."""
        return self._activity_page(run_id, manifest_sha256, source, after, limit, files=True)

    def _activity_page(
        self, run_id: str, manifest_sha256: str, source: str, after: int, limit: int, *, files: bool,
    ) -> dict[str, object]:
        label = "File activity" if files else "Process"
        project = file_activity_page if files else process_tree_page
        _bounded_integer(after, 0, MAX_EVENTS, f"{label} cursor")
        _bounded_integer(limit, 1, MAX_PROCESS_PAGE, f"{label} page limit")
        root, bundle = self._pinned_bundle(run_id, manifest_sha256=manifest_sha256, source=source)
        timeline = _verified_timeline(bundle)
        try:
            report = project(
                timeline.events, experiment_id=run_id, manifest_sha256=manifest_sha256, after=after, limit=limit,
            )
        except ValueError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, f"{label} evidence failed verification.") from None
        root.check()
        return {**report, "source": source}

    def paired_startup(self, run_id: str, *, manifest_sha256: str, source: str = "primary") -> dict[str, object]:
        """Inspect the sealed startup index without opening the host journals or operator files."""
        root, bundle = self._pinned_bundle(run_id, manifest_sha256=manifest_sha256, source=source)
        try:
            retained = verify_paired_raw_collectors(bundle, bundle.verify())
        except (OSError, ValueError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Paired startup evidence failed verification.") from None
        root.check()
        if retained is None:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "The run has no retained paired enrollment.")
        provenance, startup = retained
        status = "unavailable"
        index = None
        if startup is not None:
            # The reader already required byte equality with this canonical encoding.
            index = startup.index(run_id)
            admission = startup.host_admission
            status = "guest-only" if admission is None else (
                "qualified" if admission.before_start.qualification is not None else "admitted"
            )
        return {
            "schema_version": 1, "scope": "sealed-paired-startup", "status": status, "source": source,
            "experiment_id": run_id, "manifest_sha256": manifest_sha256,
            "deployment_sha256": provenance.deployment_sha256, "world_sha256": provenance.simulator_boot.world.sha256,
            "index_json": index.decode("ascii") if index is not None else None,
            "index_sha256": sha256(index).hexdigest() if index is not None else None,
            "reports_verified": False, "journals_verified": False, "live_containment_verified": False,
        }

    def paired_packets(
        self, run_id: str, *, manifest_sha256: str, source: str = "primary", record: int | None = None,
    ) -> dict[str, object]:
        """Verify the sealed TAP capture and expose original bytes only for a selected record."""
        if record is not None:
            _bounded_integer(record, 1, MAX_MANAGED_PCAP_RECORDS, "PCAP record number")
        root, bundle = self._pinned_bundle(run_id, manifest_sha256=manifest_sha256, source=source)
        try:
            report = inspect_paired_packets(
                bundle, manifest_sha256=manifest_sha256, record=record, include_raw=record is not None,
            )
        except PacketRecordNotFound:
            root.check()
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "PCAP record was not found in this capture.") from None
        except (OSError, ValueError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Paired packet evidence could not be verified.") from None
        root.check()
        return {**report, "source": source}

    def network_corroboration(self, run_id: str, *, manifest_sha256: str, source: str = "primary") -> dict[str, object]:
        """Corroborate one pinned run using the independently retained capture scope."""
        _, _, report = self._verified_network(run_id, manifest_sha256=manifest_sha256, source=source)
        return report

    def _verified_network(
        self, run_id: str, *, manifest_sha256: str, source: str,
    ) -> tuple[_EvidenceRoot, EvidenceBundle, dict[str, object]]:
        root, bundle = self._pinned_bundle(run_id, manifest_sha256=manifest_sha256, source=source)
        try:
            report = corroborate_fixture_network(bundle, manifest_sha256=manifest_sha256)
        except (FixtureNetworkCorroborationError, EvidenceError, OSError) as exc:
            if isinstance(exc.__cause__, ComparisonLimitError):
                raise ResearchAPIError(ResearchProblem.LIMIT_EXCEEDED, "Network corroboration exceeds its supported budget.") from None
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Network corroboration evidence could not be verified.") from None
        root.check()
        return root, bundle, report

    def inspect_tcp_syn_ack(self, run_id: str, *, manifest_sha256: str, source: str = "primary") -> RawInspection:
        """Resolve the non-event setup packet from this revision's verified transport capture."""
        root, bundle, report = self._verified_network(run_id, manifest_sha256=manifest_sha256, source=source)
        tap = report["tcp_tap"]
        packet = tap.get("syn_ack") if isinstance(tap, dict) else None
        if packet is None:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "No unique verified SYN-ACK is available for this experiment.")
        try:
            reference = RawReference.from_mapping(packet["raw_ref"])
        except (EventValidationError, KeyError, TypeError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "The SYN-ACK locator is invalid.") from None
        if reference.artifact_id != TRANSPORT_PCAP_ARTIFACT:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "The SYN-ACK locator is outside the transport capture.")
        return _inspect_reference(root, bundle, "syn-ack", reference)

    def inspect(
        self, run_id: str, event_id: str, *, source: str = "primary", manifest_sha256: str | None = None,
    ) -> RawInspection:
        """Return the original bytes selected by a verified event's recorded span."""
        run_id = _run_id(run_id)
        event_id = _evidence_id(event_id, "event ID")
        root = self._source(source)
        bundle = root.open(run_id, manifest_sha256=manifest_sha256)
        event = next((event for event in _verified_timeline(bundle).events if event.event_id == event_id), None)
        if event is None:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "Event was not found in this experiment.")
        return _inspect_reference(root, bundle, event_id, event.raw_ref)

    def inspect_fixture_receipt(
        self, run_id: str, kind: str, *, source: str = "primary", manifest_sha256: str | None = None,
    ) -> RawInspection:
        """Return the exact verified stdout span selected by a fixture receipt kind."""
        run_id = _run_id(run_id)
        if type(kind) is not str or kind not in FIXTURE_RECEIPT_KINDS:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid fixture receipt kind.")
        root = self._source(source)
        bundle = root.open(run_id, manifest_sha256=manifest_sha256)
        _verified_timeline(bundle)
        try:
            receipt = _fixture_profile_receipt(bundle, kind)
        except ComparisonLimitError:
            raise ResearchAPIError(ResearchProblem.LIMIT_EXCEEDED, "Fixture receipt evidence exceeds its supported budget.") from None
        except ComparisonError:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "The experiment does not use the reviewed network fixture.") from None
        except EvidenceError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Fixture receipt evidence could not be verified.") from None
        if receipt is None:
            root.check()
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "Fixture receipt was not found in this experiment.")
        return _inspect_reference(root, bundle, kind, receipt.raw_ref)

    def compare(
        self, baseline: list[str] | tuple[str, ...], candidate: list[str] | tuple[str, ...]
    ) -> ComparisonReport:
        """Compare bounded cohorts using the existing verification and normalization rules."""
        before, after = _cohort_ids(baseline, candidate)
        root = self._primary
        before_bundles = tuple(root.open(run_id) for run_id in before)
        after_bundles = tuple(root.open(run_id) for run_id in after)
        try:
            report = compare_bundles(before_bundles, after_bundles)
        except ComparisonLimitError:
            raise ResearchAPIError(ResearchProblem.LIMIT_EXCEEDED, "Comparison exceeds its supported budget.") from None
        except RepeatedSysmonSelection as exc:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, str(exc)) from None
        except ComparisonError as exc:
            if isinstance(exc.__cause__, (EvidenceError, NormalizationError)):
                raise ResearchAPIError(
                    ResearchProblem.UNAVAILABLE, "Comparison evidence could not be verified and normalized."
                ) from None
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "The experiments could not be compared.") from None
        root.check()
        return report

    def fixture_profiles(
        self, baseline: list[str] | tuple[str, ...], candidate: list[str] | tuple[str, ...],
    ) -> dict[str, object]:
        """Describe recorded observations in the enrolled baseline and candidate sources."""
        return self._descriptive_report(baseline, candidate, report_fixture_profiles, "Fixture profile")

    def platform_observations(
        self, baseline: list[str] | tuple[str, ...], candidate: list[str] | tuple[str, ...],
    ) -> dict[str, object]:
        """Describe supervised Linux runs and selected Sysmon processes separately."""
        return self._descriptive_report(baseline, candidate, report_platform_observations, "Platform observation")

    def _descriptive_report(
        self, baseline: list[str] | tuple[str, ...], candidate: list[str] | tuple[str, ...],
        describe: Callable[[Sequence[EvidenceBundle], Sequence[EvidenceBundle]], dict[str, object]], label: str,
    ) -> dict[str, object]:
        before, after = _cohort_ids(baseline, candidate)
        before_bundles = tuple(self._primary.open(run_id) for run_id in before)
        after_bundles = tuple(self._candidate.open(run_id) for run_id in after)
        try:
            report = describe(before_bundles, after_bundles)
        except ComparisonLimitError:
            raise ResearchAPIError(ResearchProblem.LIMIT_EXCEEDED, f"{label} report exceeds its supported budget.") from None
        except RepeatedSysmonSelection as exc:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, str(exc)) from None
        except ComparisonError:
            raise ResearchAPIError(
                ResearchProblem.INCOMPATIBLE, f"The experiments are incompatible with {label.lower()} reporting."
            ) from None
        except (EvidenceError, EventValidationError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, f"{label} evidence could not be verified.") from None
        self._primary.check()
        self._candidate.check()
        return report

    def verify_world_study(
        self, raw: bytes, *, plan_sha256: str, connected_source: str = "primary",
        require_resource_intervals: bool = False,
    ) -> dict[str, object]:
        """Verify a pinned five-world plan against enrolled evidence, keeping Blackout on primary."""
        if type(require_resource_intervals) is not bool:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Expected a boolean resource interval requirement.")
        connected = self._source(connected_source)
        if type(plan_sha256) is not str or _SHA256.fullmatch(plan_sha256) is None:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid world study plan digest.")
        if type(raw) is not bytes:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Expected world study plan bytes.")
        if len(raw) > MAX_CONFIG_BYTES:
            raise ResearchAPIError(ResearchProblem.LIMIT_EXCEEDED, "World study plan exceeds its byte limit.")
        try:
            plan = decode_world_repeatability_plan(decode_json_object(raw))
        except ConfigurationError:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid world study plan.") from None
        if plan.sha256 != plan_sha256:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "World study plan does not match its pinned digest.")

        roots = {}
        for world in plan.worlds:
            root = self._primary if world.name == "blackout" else connected
            for run in world.runs:
                root.require_run(run.experiment_id)
            roots[world.name] = root.path
        try:
            report = verify_world_repeatability(
                plan, roots, include_resources=True, include_timing=True,
                require_resource_intervals=require_resource_intervals,
            )
        except (OSError, ValueError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "World study evidence could not be verified.") from None
        self._primary.check()
        if connected is not self._primary:
            connected.check()
        met = study_requirements_met(
            report, require_resource_intervals=require_resource_intervals, require_separated_commands=False,
        )
        return {"ok": met, **report}

    def verify_saved_report(self, raw: bytes, *, candidate_source: str | None = None) -> dict[str, object]:
        """Reopen a saved comparison against only the service's enrolled evidence roots."""
        if candidate_source is not None:
            self._source(candidate_source)
        try:
            saved = _parse_saved_report(raw)
            selection = saved.verification
            if candidate_source is None:
                candidate_source = "primary" if selection.kind == "strict" else "candidate"
            report = _recompute_saved_report(saved, self._primary, self._source(candidate_source)).for_analysis()
        except ReportVerificationError as exc:
            problem = {
                "format": ResearchProblem.INVALID_REQUEST,
                "limit": ResearchProblem.LIMIT_EXCEEDED,
                "evidence": ResearchProblem.INCOMPATIBLE,
            }[exc.reason]
            raise ResearchAPIError(problem, str(exc)) from None
        return {
            "kind": selection.kind,
            "report_sha256": selection.report_sha256,
            "candidate_source": candidate_source,
            "report": report,
        }

    def verify_broker_isolation(self, raw: bytes) -> dict[str, object]:
        """Inspect original controls in one uploaded fixed broker isolation packet."""
        if type(raw) is bytes and len(raw) > MAX_BROKER_ISOLATION_PACKET_BYTES:
            raise ResearchAPIError(ResearchProblem.LIMIT_EXCEEDED, "Broker isolation packet exceeds its byte limit.")
        try:
            report = verify_broker_isolation_bytes(raw, include_raw_rows=True)
        except ConfigurationError:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "The broker isolation packet could not be verified.") from None
        return {
            **report,
            "window_start_ns": str(report["window_start_ns"]),
            "window_end_ns": str(report["window_end_ns"]),
        }

    def verify_enterprise_demo(self, raw: bytes) -> dict[str, object]:
        """Verify an uploaded local demonstration and expose the original port observations."""
        if type(raw) is bytes and len(raw) > MAX_ENTERPRISE_DEMO_PACKET_BYTES:
            raise ResearchAPIError(ResearchProblem.LIMIT_EXCEEDED, "Enterprise demo packet exceeds its byte limit.")
        try:
            report = verify_enterprise_demo_bytes(raw, include_frames=True)
        except ConfigurationError:
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "The enterprise demo packet could not be verified.") from None
        for instance in cast(list[dict[str, object]], report["instances"]):
            for port in cast(list[dict[str, object]], instance["ports"]):
                for exchange in cast(list[dict[str, object]], port["exchanges"]):
                    exchange["completed_ns"] = str(exchange["completed_ns"])
        return {**report, "ok": True, "window_start_ns": str(report["window_start_ns"]),
                "window_end_ns": str(report["window_end_ns"])}

    def prepare_replay(self, run_id: str, *, manifest_sha256: str | None = None) -> ReplayPlan:
        """Prepare recorded replay inputs for a later controller admission."""
        run_id = _run_id(run_id)
        root = self._primary
        bundle = root.open(run_id, manifest_sha256=manifest_sha256)
        try:
            plan = prepare_bundle_replay(bundle)
        except ReplayError:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "The experiment is ineligible for replay.") from None
        except EvidenceError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Replay source evidence is unavailable.") from None
        root.check()
        return plan

    def verify_replay(
        self, run_id: str, *, manifest_sha256: str | None = None, source: str | None = None,
    ) -> dict[str, object]:
        """Verify a retained successor and its original source using their recorded pins."""
        run_id = _run_id(run_id)
        source_root = self._source("primary" if source is None else source)
        replay = self._primary.open(run_id, manifest_sha256=manifest_sha256)
        try:
            source_id, source_digest = replay_source_pin(replay, manifest_sha256=manifest_sha256)
            original = source_root.open(source_id, manifest_sha256=source_digest)
            report = verify_replay_bundles(original, replay)
        except ReplayError:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "The retained experiments do not establish a verified replay lineage.") from None
        except (EvidenceError, EventValidationError, OSError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Retained replay evidence failed verification.") from None
        self._primary.check()
        if source_root is not self._primary:
            source_root.check()
        return report
