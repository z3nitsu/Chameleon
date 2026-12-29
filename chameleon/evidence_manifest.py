# SPDX-License-Identifier: GPL-3.0-or-later
"""Version-one run metadata, integrity records, and declared observation coverage."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from hashlib import sha256
from uuid import UUID

from .config import MAX_CONFIG_BYTES, ConfigurationError
from .controller import CleanupStatus, EvidenceStatus, Outcome
from .events import Collector, EventType, ObservationTime
from .worlds import validate_recorded_world

_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_RUN_ID = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SNAPSHOT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MAX_ARTIFACTS = 128
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_RAW_BYTES = 256 * 1024 * 1024
MAX_EVENTS = 25_000
MAX_EVENT_BYTES = 32 * 1024
MAX_EVENT_LOG_BYTES = 32 * 1024 * 1024
MAX_COVERAGE = 256
MAX_MANIFEST_BYTES = 1024 * 1024

WINDOWS_FIXTURE = "windows-observations"
WINDOWS_TRACE = "windows-trace"
WINDOWS_CONTEXT = "windows-context"
SYSMON_COLLECTOR = Collector(WINDOWS_TRACE, "2")
WINDOWS_NOTICE = (
    "Offline Windows observations. Guest identity, execution, containment and cleanup are unverified. "
    "Missing observations cannot establish absence."
)

MAX_WINDOWS_TRACE_BYTES = 4 * 1024 * 1024
MAX_WINDOWS_TRACE_EVENTS = 4096
WINDOWS_KINDS = (
    EventType.PROCESS_START, EventType.PROCESS_EXIT,
    EventType.FILE_CREATE, EventType.FILE_MODIFY, EventType.FILE_DELETE,
    EventType.REGISTRY_KEY_CREATE, EventType.REGISTRY_KEY_DELETE,
    EventType.REGISTRY_VALUE_SET, EventType.REGISTRY_VALUE_DELETE,
    EventType.CONNECTION_ATTEMPT, EventType.CONNECTION_OUTCOME,
)
SYSMON_KINDS = (
    EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FILE_CREATE_OR_OVERWRITE, EventType.FILE_DELETE,
    EventType.REGISTRY_KEY_CREATE, EventType.REGISTRY_KEY_DELETE,
    EventType.REGISTRY_VALUE_SET, EventType.REGISTRY_VALUE_DELETE,
    EventType.CONNECTION_ATTEMPT, EventType.CONNECTION_INBOUND,
)
_WINDOWS_LIMITS = {WINDOWS_CONTEXT: MAX_CONFIG_BYTES, WINDOWS_TRACE: MAX_WINDOWS_TRACE_BYTES}

SYNTHETIC_COMPARISON_NOTICE = (
    "Synthetic teaching data. All observations, timestamps, identities and cleanup results are examples. "
    "No application or VM ran."
)


class EvidenceError(ValueError):
    """An evidence operation failed validation or integrity checks."""


class ImportStatus(StrEnum):
    """An offline observation carries no controller result."""

    UNVERIFIED = "unverified"


class CoverageStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"


def canonical_json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _fields(value: object, label: str, keys: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != keys:
        raise EvidenceError(f"Invalid {label} fields")
    return value


def _matching(value: object, label: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise EvidenceError(f"Invalid {label}")
    return value


def experiment_id(value: object) -> str:
    return _matching(value, "experiment ID", _RUN_ID)


def validate_replay_source_manifest(replay_of: str | None, digest: str | None) -> None:
    """Validate a recorded replay source digest when one was supplied."""
    if digest is None:
        return
    if replay_of is None:
        raise EvidenceError("A replay source manifest requires a replay source experiment")
    experiment_id(replay_of)
    _matching(digest, "replay source manifest digest", _SHA256)


def artifact_id(value: object) -> str:
    return _matching(value, "artifact ID", _ID)


def _unsigned(value: object, label: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise EvidenceError(f"Invalid {label}")
    return value


def _items(value: object, label: str, limit: int) -> list[object]:
    if not isinstance(value, list) or len(value) > limit:
        raise EvidenceError(f"Invalid {label} list")
    return value


def _utc(value: object) -> str:
    try:
        time = ObservationTime.from_mapping({"clock_domain": "controller", "basis": "utc", "timestamp": value})
    except ValueError as exc:
        raise EvidenceError("Invalid controller timestamp") from exc
    return str(time.timestamp)


def clock_key(time: ObservationTime) -> int | datetime:
    if isinstance(time.timestamp, int):
        return time.timestamp
    return datetime.fromisoformat(time.timestamp)


@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    artifact_id: str
    collector_id: str
    size_bytes: int
    sha256: str

    @classmethod
    def from_mapping(cls, value: object) -> ArtifactRecord:
        data = _fields(value, "artifact", {"artifact_id", "collector_id", "size_bytes", "sha256"})
        return cls(
            artifact_id(data["artifact_id"]),
            _matching(data["collector_id"], "artifact collector ID", _ID),
            _unsigned(data["size_bytes"], "artifact size", MAX_ARTIFACT_BYTES),
            _matching(data["sha256"], "artifact digest", _SHA256),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "artifact_id": self.artifact_id,
            "collector_id": self.collector_id,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        }


@dataclass(frozen=True, slots=True)
class CoverageRecord:
    collector_id: str
    event_type: EventType
    status: CoverageStatus
    window_start: ObservationTime | None
    window_end: ObservationTime | None
    artifact_id: str | None

    @classmethod
    def from_mapping(cls, value: object) -> CoverageRecord:
        data = _fields(
            value, "coverage", {"collector_id", "event_type", "status", "window_start", "window_end", "artifact_id"}
        )
        try:
            event_type = EventType(data["event_type"])
            status = CoverageStatus(data["status"])
        except ValueError as exc:
            raise EvidenceError("Invalid coverage status or event type") from exc
        source = _matching(data["collector_id"], "coverage collector ID", _ID)
        if status in (CoverageStatus.UNAVAILABLE, CoverageStatus.UNSUPPORTED):
            if any(data[key] is not None for key in ("window_start", "window_end", "artifact_id")):
                raise EvidenceError("Unavailable or unsupported coverage cannot claim an observed window")
            return cls(source, event_type, status, None, None, None)
        try:
            start = ObservationTime.from_mapping(data["window_start"])
            end = ObservationTime.from_mapping(data["window_end"])
        except ValueError as exc:
            raise EvidenceError("Invalid observation window") from exc
        if start.clock_domain != end.clock_domain or start.basis != end.basis or clock_key(start) >= clock_key(end):
            raise EvidenceError("Coverage requires an increasing window in one clock domain")
        return cls(source, event_type, status, start, end, artifact_id(data["artifact_id"]))

    def to_dict(self) -> dict[str, object]:
        return {
            "collector_id": self.collector_id,
            "event_type": self.event_type.value,
            "status": self.status.value,
            "window_start": self.window_start.to_dict() if self.window_start is not None else None,
            "window_end": self.window_end.to_dict() if self.window_end is not None else None,
            "artifact_id": self.artifact_id,
        }


@dataclass(frozen=True, slots=True)
class RunMetadata:
    experiment_id: str
    fixture_id: str
    started_at: str
    collectors: tuple[tuple[str, str], ...]
    required_coverage: tuple[tuple[str, EventType], ...]
    _canonical: bytes
    replay_source_manifest_sha256: str | None = None

    @classmethod
    def from_mapping(cls, value: object) -> RunMetadata:
        fields = {"experiment_id", "fixture", "world", "world_sha256", "lab", "started_at",
                  "collectors", "required_coverage", "replay_of"}
        if isinstance(value, dict) and "replay_source_manifest_sha256" in value:
            fields.add("replay_source_manifest_sha256")
        data = _fields(value, "run metadata", fields)
        run_id = experiment_id(data["experiment_id"])
        fixture = _fields(data["fixture"], "fixture", {"id", "sha256"})
        fixture_id = _matching(fixture["id"], "fixture ID", _ID)
        _matching(fixture["sha256"], "fixture digest", _SHA256)
        lab = _fields(data["lab"], "lab", {"binding_sha256", "vm_uuid", "snapshot_name", "baseline_sha256"})
        _matching(lab["binding_sha256"], "lab binding digest", _SHA256)
        _matching(lab["baseline_sha256"], "baseline digest", _SHA256)
        _matching(lab["snapshot_name"], "snapshot name", _SNAPSHOT)
        try:
            vm = lab["vm_uuid"]
            if not isinstance(vm, str) or str(UUID(vm)) != vm or UUID(vm).int == 0:
                raise ValueError
        except ValueError as exc:
            raise EvidenceError("Invalid lab VM UUID") from exc
        try:
            world = validate_recorded_world(data["world"])
        except ConfigurationError as exc:
            raise EvidenceError("Invalid recorded world") from exc
        if world.sha256 != data["world_sha256"]:
            raise EvidenceError("World digest does not match the effective configuration")
        replay_of = None if data["replay_of"] is None else experiment_id(data["replay_of"])
        if replay_of == run_id:
            raise EvidenceError("An experiment cannot replay itself")
        source_manifest = data.get("replay_source_manifest_sha256")
        if "replay_source_manifest_sha256" in data and not isinstance(source_manifest, str):
            raise EvidenceError("Invalid replay source manifest digest")
        validate_replay_source_manifest(replay_of, source_manifest)
        sources: dict[str, str] = {}
        for entry in _items(data["collectors"], "collector", MAX_ARTIFACTS):
            try:
                collector = Collector.from_mapping(entry)
            except ValueError as exc:
                raise EvidenceError("Invalid collector identity") from exc
            if collector.id in sources:
                raise EvidenceError("Duplicate collector ID")
            sources[collector.id] = collector.version
        if data["world"]["version"] in (2, 3) and (
            fixture_id != "application-guest" or sources != {"application-trace": "4"}
        ):
            raise EvidenceError("Recorded service worlds require a shared application response trace")
        required = set()
        for entry in _items(data["required_coverage"], "required coverage", MAX_COVERAGE):
            scope = _fields(entry, "required coverage", {"collector_id", "event_type"})
            source = _matching(scope["collector_id"], "required collector ID", _ID)
            try:
                key = (source, EventType(scope["event_type"]))
            except ValueError as exc:
                raise EvidenceError("Invalid required event type") from exc
            if key in required or source not in sources:
                raise EvidenceError("Duplicate required scope or unknown required collector")
            required.add(key)
        if fixture_id == WINDOWS_FIXTURE or WINDOWS_TRACE in sources:
            if (
                fixture_id != WINDOWS_FIXTURE or len(sources) != 1 or sources.get(WINDOWS_TRACE) not in ("1", "2")
                or required or replay_of is not None
            ):
                raise EvidenceError("Invalid offline Windows observation identity")
        start = _utc(data["started_at"])
        ordered = tuple(sorted(sources.items()))
        scopes = tuple(sorted(required))
        canonical = canonical_json({
            **data,
            "world": world.settings(),
            "collectors": [{"id": key, "version": version} for key, version in ordered],
            "required_coverage": [{"collector_id": source, "event_type": kind.value} for source, kind in scopes],
        })
        return cls(run_id, fixture_id, start, ordered, scopes, canonical, source_manifest)

    def to_dict(self) -> dict[str, object]:
        return json.loads(self._canonical)


@dataclass(frozen=True, slots=True)
class EvidenceManifest:
    run: RunMetadata
    ended_at: str
    outcome: Outcome | ImportStatus
    exit_code: int | None
    cleanup: CleanupStatus | ImportStatus
    limitations: tuple[str, ...]
    artifacts: tuple[ArtifactRecord, ...]
    coverage: tuple[CoverageRecord, ...]
    events: ArtifactRecord
    event_count: int

    @property
    def sha256(self) -> str:
        """Hash the canonical sealed manifest JSON and its final LF."""
        return sha256(canonical_json(self.to_dict()) + b"\n").hexdigest()

    @property
    def evidence_status(self) -> EvidenceStatus:
        """Summarize declared coverage under the collector policy captured before the run."""
        complete = {
            (record.collector_id, record.event_type)
            for record in self.coverage if record.status is CoverageStatus.COMPLETE
        }
        if self.run.required_coverage and complete.issuperset(self.run.required_coverage):
            return EvidenceStatus.COMPLETE
        if self.event_count or any(record.artifact_id is not None for record in self.coverage):
            return EvidenceStatus.PARTIAL
        return EvidenceStatus.UNAVAILABLE

    @classmethod
    def from_mapping(cls, value: object) -> EvidenceManifest:
        data = _fields(value, "evidence manifest", {
            "schema_version", "run", "ended_at", "outcome", "exit_code", "cleanup", "limitations", "artifacts", "coverage", "events"
        })
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise EvidenceError("Unsupported evidence schema version")
        run = RunMetadata.from_mapping(data["run"])
        ended_at = _utc(data["ended_at"])
        if datetime.fromisoformat(ended_at) < datetime.fromisoformat(run.started_at):
            raise EvidenceError("Run ended before its recorded start")
        try:
            if run.fixture_id == WINDOWS_FIXTURE:
                outcome = ImportStatus(data["outcome"])
                cleanup = ImportStatus(data["cleanup"])
            else:
                outcome = Outcome(data["outcome"])
                cleanup = CleanupStatus(data["cleanup"])
        except ValueError as exc:
            raise EvidenceError("Invalid execution or cleanup status") from exc
        exit_code = data["exit_code"]
        if exit_code is not None and (type(exit_code) is not int or not -(2**31) <= exit_code < 2**31):
            raise EvidenceError("Invalid fixture exit code")
        if outcome is Outcome.COMPLETED and (cleanup is not CleanupStatus.VERIFIED or exit_code is None):
            raise EvidenceError("A completed experiment requires an observed exit code and verified cleanup")
        limitations = _items(data["limitations"], "limitation", 64)
        if any(not isinstance(text, str) or not text.strip() or len(text) > 512 for text in limitations):
            raise EvidenceError("Invalid known limitation")

        sources = dict(run.collectors)
        artifacts: dict[str, ArtifactRecord] = {}
        for entry in _items(data["artifacts"], "artifact", MAX_ARTIFACTS):
            artifact = ArtifactRecord.from_mapping(entry)
            if artifact.artifact_id in artifacts or artifact.collector_id not in sources:
                raise EvidenceError("Duplicate artifact or unknown artifact collector")
            artifacts[artifact.artifact_id] = artifact
        if sum(artifact.size_bytes for artifact in artifacts.values()) > MAX_RAW_BYTES:
            raise EvidenceError("Total raw evidence exceeds the bundle limit")

        coverage: dict[tuple[str, EventType], CoverageRecord] = {}
        for entry in _items(data["coverage"], "coverage", MAX_COVERAGE):
            record = CoverageRecord.from_mapping(entry)
            key = (record.collector_id, record.event_type)
            if key in coverage or record.collector_id not in sources:
                raise EvidenceError("Duplicate coverage scope or unknown coverage collector")
            if record.artifact_id is not None:
                artifact = artifacts.get(record.artifact_id)
                if artifact is None or artifact.collector_id != record.collector_id:
                    raise EvidenceError("Coverage must refer to an artifact from the stated collector")
            start, end = record.window_start, record.window_end
            if start is not None and end is not None and start.clock_domain == "controller" and start.basis == "utc":
                if clock_key(start) < datetime.fromisoformat(run.started_at) or clock_key(end) > datetime.fromisoformat(ended_at):
                    raise EvidenceError("Controller coverage extends outside the experiment")
            coverage[key] = record

        event_data = _fields(data["events"], "event log", {"count", "size_bytes", "sha256"})
        events = ArtifactRecord(
            "events", "chameleon", _unsigned(event_data["size_bytes"], "event log size", MAX_EVENT_LOG_BYTES),
            _matching(event_data["sha256"], "event log digest", _SHA256)
        )
        count = _unsigned(event_data["count"], "event count", MAX_EVENTS)
        if (count == 0) != (events.size_bytes == 0):
            raise EvidenceError("Event log size and count disagree")
        manifest = cls(
            run, ended_at, outcome, exit_code, cleanup, tuple(limitations),
            tuple(artifacts[key] for key in sorted(artifacts)),
            tuple(coverage[key] for key in sorted(coverage)), events, count
        )
        if run.fixture_id == WINDOWS_FIXTURE:
            _validate_windows_manifest(manifest)
        elif {WINDOWS_CONTEXT, WINDOWS_TRACE}.intersection(artifacts):
            raise EvidenceError("Windows trace artifacts require the offline Windows profile")
        if outcome is Outcome.COMPLETED and manifest.evidence_status is not EvidenceStatus.COMPLETE:
            raise EvidenceError("A completed experiment requires verified coverage for all required scopes")
        return manifest

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "run": self.run.to_dict(),
            "ended_at": self.ended_at,
            "outcome": self.outcome.value,
            "exit_code": self.exit_code,
            "cleanup": self.cleanup.value,
            "limitations": list(self.limitations),
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
            "coverage": [record.to_dict() for record in self.coverage],
            "events": {"count": self.event_count, "sha256": self.events.sha256, "size_bytes": self.events.size_bytes},
        }


def _validate_windows_manifest(manifest: EvidenceManifest) -> None:
    """Reject impossible claims before even a manifest-only inventory can show them."""
    expected = set(WINDOWS_KINDS)
    sysmon = manifest.run.collectors == ((WINDOWS_TRACE, "2"),)
    present = {row.event_type for row in manifest.coverage if row.status is not CoverageStatus.UNAVAILABLE}
    if sysmon:
        expected.update(present.intersection(SYSMON_KINDS))
    if (
        manifest.exit_code is not None or manifest.limitations != (WINDOWS_NOTICE,)
        or not 1 <= manifest.event_count <= MAX_WINDOWS_TRACE_EVENTS
        or len(present) > manifest.event_count
        or {a.artifact_id for a in manifest.artifacts} != _WINDOWS_LIMITS.keys()
        or any(not 0 < a.size_bytes <= _WINDOWS_LIMITS[a.artifact_id] for a in manifest.artifacts)
        or {row.event_type for row in manifest.coverage} != expected
    ):
        raise EvidenceError("Invalid offline Windows evidence inventory")
    if sysmon and (EventType.PROCESS_START not in present or not present.issubset(SYSMON_KINDS)):
        raise EvidenceError("Invalid Sysmon observation coverage")
    for row in manifest.coverage:
        if row.status is CoverageStatus.UNAVAILABLE:
            continue
        if (
            row.status is not CoverageStatus.PARTIAL or row.artifact_id != WINDOWS_TRACE
            or row.window_start is None or row.window_start.basis != "utc"
            or row.window_start.clock_domain != "windows-guest"
        ):
            raise EvidenceError("Offline Windows coverage must be partial or unavailable")
