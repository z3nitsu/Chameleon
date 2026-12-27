# SPDX-License-Identifier: GPL-3.0-or-later
"""Seal offline Windows observations and reproduce their claims from the original bytes."""

from datetime import datetime, timedelta
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .events import Event, EventType
from .evidence import EvidenceWriter
from .evidence_manifest import (
    MAX_EVENT_BYTES, MAX_EVENT_LOG_BYTES, WINDOWS_CONTEXT, WINDOWS_FIXTURE, WINDOWS_NOTICE, WINDOWS_TRACE,
    CoverageRecord, CoverageStatus,
    EvidenceError, EvidenceManifest, ImportStatus, RunMetadata, _utc,
)
from .local_input import local_evidence_root
from .windows_trace import MAX_TRACE_BYTES, MAX_TRACE_EVENTS, WINDOWS_KINDS, parse_windows_trace
from .worlds import validate_world


_CONTEXT_FIELDS = {
    "schema_version", "experiment_id", "application_sha256", "lab", "world", "started_at", "ended_at", "trace_sha256",
}
_LIMITS = {WINDOWS_CONTEXT: MAX_CONFIG_BYTES, WINDOWS_TRACE: MAX_TRACE_BYTES}


def _coverage(events: tuple[Event, ...]) -> tuple[CoverageRecord, ...]:
    # Only bound the observations actually retained. The controller interval
    # describes a different clock and cannot supply a guest collection window.
    extents: dict[EventType, tuple[datetime, datetime]] = {}
    for event in events:
        instant = datetime.fromisoformat(str(event.observed_at.timestamp))
        first, last = extents.get(event.event_type, (instant, instant))
        extents[event.event_type] = min(first, instant), max(last, instant)

    def clock(t: datetime) -> dict[str, str]:
        return {"basis": "utc", "clock_domain": "windows-guest", "timestamp": t.isoformat()}

    rows = []
    for kind in sorted(WINDOWS_KINDS):
        if kind not in extents:
            rows.append(CoverageRecord(WINDOWS_TRACE, kind, CoverageStatus.UNAVAILABLE, None, None, None))
            continue
        start, last = extents[kind]
        try:
            end = last + timedelta(microseconds=1)
        except OverflowError as exc:
            raise EvidenceError("Windows observation has no representable exclusive endpoint") from exc
        rows.append(CoverageRecord.from_mapping({
            "collector_id": WINDOWS_TRACE, "event_type": kind.value, "status": "partial",
            "window_start": clock(start), "window_end": clock(end), "artifact_id": WINDOWS_TRACE,
        }))
    return tuple(rows)


def _project(
    context: bytes, trace: bytes, context_sha256: str,
) -> tuple[RunMetadata, str, tuple[Event, ...], tuple[CoverageRecord, ...]]:
    if type(context) is not bytes or not 0 < len(context) <= MAX_CONFIG_BYTES:
        raise EvidenceError("Invalid Windows context size")
    if type(context_sha256) is not str or sha256(context).hexdigest() != context_sha256:
        raise EvidenceError("Windows context does not match the expected SHA-256")
    try:
        data = decode_json_object(context)
        if data.keys() != _CONTEXT_FIELDS or type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise EvidenceError("Invalid Windows context fields or version")
        world = validate_world(data["world"])
    except ConfigurationError as exc:
        raise EvidenceError("Invalid Windows context or world configuration") from exc
    run = RunMetadata.from_mapping({
        "experiment_id": data["experiment_id"], "started_at": data["started_at"], "lab": data["lab"],
        "fixture": {"id": WINDOWS_FIXTURE, "sha256": data["application_sha256"]},
        "world": world.settings(), "world_sha256": world.sha256, "replay_of": None,
        "collectors": [{"id": WINDOWS_TRACE, "version": "1"}], "required_coverage": [],
    })
    ended = _utc(data["ended_at"])
    if datetime.fromisoformat(ended) < datetime.fromisoformat(run.started_at):
        raise EvidenceError("Windows context ends before its recorded start")
    events = parse_windows_trace(trace, sha256_pin=data["trace_sha256"], experiment_id=run.experiment_id)
    return run, ended, events, _coverage(events)


def validate_windows_manifest(manifest: EvidenceManifest) -> None:
    """Reject impossible claims before even a manifest-only inventory can show them."""
    if (
        manifest.exit_code is not None or manifest.limitations != (WINDOWS_NOTICE,)
        or not 1 <= manifest.event_count <= MAX_TRACE_EVENTS
        or {a.artifact_id for a in manifest.artifacts} != _LIMITS.keys()
        or any(not 0 < a.size_bytes <= _LIMITS[a.artifact_id] for a in manifest.artifacts)
        or {row.event_type for row in manifest.coverage} != set(WINDOWS_KINDS)
    ):
        raise EvidenceError("Invalid offline Windows evidence inventory")
    for row in manifest.coverage:
        if row.status is CoverageStatus.UNAVAILABLE:
            continue
        if (
            row.status is not CoverageStatus.PARTIAL or row.artifact_id != WINDOWS_TRACE
            or row.window_start is None or row.window_start.basis != "utc"
            or row.window_start.clock_domain != "windows-guest"
        ):
            raise EvidenceError("Offline Windows coverage must be partial or unavailable")


def verify_windows_records(
    manifest: EvidenceManifest, events: tuple[Event, ...], records: dict[str, bytes],
) -> None:
    """Check the exact records read through the caller's verified descriptors."""
    pins = {a.artifact_id: a.sha256 for a in manifest.artifacts}
    trace = records[WINDOWS_TRACE]
    if sha256(trace).hexdigest() != pins[WINDOWS_TRACE]:
        raise EvidenceError("Windows trace changed during verification")
    run, ended, expected, coverage = _project(records[WINDOWS_CONTEXT], trace, pins[WINDOWS_CONTEXT])
    if run != manifest.run or ended != manifest.ended_at or expected != events or coverage != manifest.coverage:
        raise EvidenceError("Windows evidence disagrees with the retained context or trace")


def import_windows_trace(
    root: Path, context: bytes, trace: bytes, *, context_sha256: str,
) -> EvidenceManifest:
    """Validate both sources before allocating a new evidence directory."""
    run, ended, events, coverage = _project(context, trace, context_sha256)
    sizes = [len(event.canonical_json()) + 1 for event in events]
    if max(sizes) > MAX_EVENT_BYTES or sum(sizes) > MAX_EVENT_LOG_BYTES:
        raise EvidenceError("Normalized Windows observations exceed the evidence size limits")
    with local_evidence_root(root) as directory:
        writer = EvidenceWriter(directory, run.to_dict())
        writer.add_artifact(WINDOWS_CONTEXT, WINDOWS_TRACE, BytesIO(context))
        writer.add_artifact(WINDOWS_TRACE, WINDOWS_TRACE, BytesIO(trace))
        for event in events:
            writer.add_event(event.to_dict())
        return writer.seal(
            ended_at=ended, outcome=ImportStatus.UNVERIFIED, cleanup=ImportStatus.UNVERIFIED, exit_code=None,
            coverage=[row.to_dict() for row in coverage], limitations=[WINDOWS_NOTICE],
        )
