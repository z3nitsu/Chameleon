# SPDX-License-Identifier: GPL-3.0-or-later
"""Seal offline Windows observations and reproduce their claims from the original bytes."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .events import Event, EventType
from .evidence import EvidenceBundle, EvidenceWriter
from .evidence_manifest import (
    MAX_EVENT_BYTES, MAX_EVENT_LOG_BYTES, WINDOWS_CONTEXT, WINDOWS_FIXTURE, WINDOWS_KINDS, WINDOWS_NOTICE, WINDOWS_TRACE,
    CoverageRecord, CoverageStatus,
    EvidenceError, EvidenceManifest, ImportStatus, RunMetadata, _SHA256, _utc, canonical_json,
)
from .local_input import local_evidence_root, read_local_input
from .windows_sysmon import (
    COLLECTOR_POLICY, INITIAL_PAIR_POLICY, PROFILE_POLICY, CollectorWindow, Prelaunch, validate_collector_pin,
)
from .windows_trace import (
    EVTX_POLICY, EVTX_VALUE_POLICY, MAX_TRACE_BYTES, parse_windows_trace, read_windows_invocation, selected_record,
)
from .worlds import validate_world


_CONTEXT_FIELDS = {
    "schema_version", "experiment_id", "application_sha256", "lab", "world", "started_at", "ended_at", "trace_sha256",
}
_SYSMON_FIELDS = _CONTEXT_FIELDS | {"source_format", "computer", "root_process_guid", "registry_views"}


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
    # Add Sysmon-only scopes only when observed so older manifests stay byte-identical.
    # A missing scope does not support an absence claim.
    for kind in sorted(set(WINDOWS_KINDS) | extents.keys()):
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


def _context(
    context: bytes, context_sha256: str, *, archive: bool = False,
) -> tuple[dict, RunMetadata, str]:
    if type(context) is not bytes or not 0 < len(context) <= MAX_CONFIG_BYTES:
        raise EvidenceError("Invalid Windows context size")
    if type(context_sha256) is not str or sha256(context).hexdigest() != context_sha256:
        raise EvidenceError("Windows context does not match the expected SHA-256")
    try:
        data = decode_json_object(context)
        version = data.get("schema_version")
        fields = data.keys()
        if "collector_window" in fields:
            if not archive or data["collector_window"] not in (COLLECTOR_POLICY, PROFILE_POLICY, INITIAL_PAIR_POLICY):
                raise EvidenceError("Unsupported Windows archive collector window")
            fields = fields - {"collector_window"}
            if data["collector_window"] in (PROFILE_POLICY, INITIAL_PAIR_POLICY):
                validate_collector_pin(data.get("collector_config_sha256"))
                fields = fields - {"collector_config_sha256"}
                if "prelaunch" in fields:
                    Prelaunch.from_mapping(data["prelaunch"])
                    fields = fields - {"prelaunch"}
        if type(version) is not int or not (
            not archive and version == 1 and data.keys() == _CONTEXT_FIELDS
            or version == 2 and fields in (_SYSMON_FIELDS, _SYSMON_FIELDS | {"registry_value_names"})
            and data["source_format"] == ("sysmon-evtx" if archive else "sysmon-xml")
        ):
            raise EvidenceError("Invalid Windows context fields or version")
        world = validate_world(data["world"])
    except ConfigurationError as exc:
        raise EvidenceError("Invalid Windows context or world configuration") from exc
    run = RunMetadata.from_mapping({
        "experiment_id": data["experiment_id"], "started_at": data["started_at"], "lab": data["lab"],
        "fixture": {"id": WINDOWS_FIXTURE, "sha256": data["application_sha256"]},
        "world": world.settings(), "world_sha256": world.sha256, "replay_of": None,
        "collectors": [{"id": WINDOWS_TRACE, "version": str(version)}], "required_coverage": [],
    })
    ended = _utc(data["ended_at"])
    if datetime.fromisoformat(ended) < datetime.fromisoformat(run.started_at):
        raise EvidenceError("Windows context ends before its recorded start")
    return data, run, ended


def check_sysmon_application(run: RunMetadata, path: Path, expected_sha256: str) -> dict[str, object]:
    """Match a reviewed file to the application digest required in the selected process start."""
    from .windows_application import inspect_application

    if run.fixture_id != WINDOWS_FIXTURE or run.collectors != ((WINDOWS_TRACE, "2"),):
        raise EvidenceError("Application checks require a Sysmon version 2 trace")
    if run.to_dict()["fixture"]["sha256"] != expected_sha256:
        raise EvidenceError("Sysmon application identity differs from the reviewed SHA-256")
    return inspect_application(path, sha256_pin=expected_sha256)


def check_import_application(
    context: bytes, context_sha256: str, path: Path, expected_sha256: str, *, archive: bool,
) -> dict[str, object]:
    """Check the original pinned context before opening the trace or allocating evidence."""
    _, run, _ = _context(context, context_sha256, archive=archive)
    return check_sysmon_application(run, path, expected_sha256)


def _read_invocation(data: dict, path: Path, expected_sha256: str) -> dict[str, str]:
    if data["schema_version"] != 2:
        raise EvidenceError("Invocation checks require a Sysmon version 2 trace")
    return read_windows_invocation(data["application_sha256"], path, expected_sha256)


def _invocation_receipt(start: Event, expected_sha256: str) -> dict[str, object]:
    return {
        "invocation_sha256": expected_sha256, "start_event_id": start.event_id, "raw_ref": start.raw_ref.to_dict(),
    }


def _import_checks(start: Event, invocation: tuple[Path, str] | None) -> dict[str, object]:
    if invocation is None:
        return {}
    return {"invocation_check": _invocation_receipt(start, invocation[1])}


def check_sysmon_invocation(
    context: bytes, trace: bytes, context_sha256: str, path: Path, expected_sha256: str,
) -> dict[str, object]:
    """Check a standalone selection and its start before any evidence is written."""
    _, _, events, _ = _project(context, trace, context_sha256, (path, expected_sha256))
    return _invocation_receipt(events[0], expected_sha256)


def check_retained_invocation(
    bundle: EvidenceBundle, path: Path, expected_sha256: str, *, verified_start: Event | None = None,
) -> dict[str, object]:
    """Check the raw start located by the verified timeline, including fields omitted from comparison."""
    start, _, _ = retained_invocation_inputs(bundle, path, expected_sha256, verified_start=verified_start)
    return _invocation_receipt(start, expected_sha256)


def retained_sysmon_context(bundle: EvidenceBundle) -> dict:
    """Read the pinned selection context. Verify the underlying trace separately."""
    if bundle.manifest.run.fixture_id != WINDOWS_FIXTURE or bundle.manifest.run.collectors != ((WINDOWS_TRACE, "2"),):
        raise EvidenceError("Selection checks require a Sysmon version 2 trace")
    pins = {a.artifact_id: a.sha256 for a in bundle.manifest.artifacts}
    with bundle.open_artifact(WINDOWS_CONTEXT) as context:
        data, run, ended = _context(context.read(MAX_CONFIG_BYTES + 1), pins[WINDOWS_CONTEXT])
    if run != bundle.manifest.run or ended != bundle.manifest.ended_at or data["trace_sha256"] != pins[WINDOWS_TRACE]:
        raise EvidenceError("Sysmon context does not belong to the selected experiment")
    return data


def retained_invocation_inputs(
    bundle: EvidenceBundle, path: Path, expected_sha256: str, *, verified_start: Event | None = None,
) -> tuple[Event, dict, dict[str, str]]:
    """Return the checked event, context and private launch fields for local analysis only."""
    from .windows_sysmon import check_start_record

    data = retained_sysmon_context(bundle)
    start = bundle.verify()[0] if verified_start is None else verified_start
    if start.experiment_id != bundle.manifest.run.experiment_id or start.raw_ref.artifact_id != WINDOWS_TRACE:
        raise EvidenceError("Sysmon start does not belong to the selected experiment")
    required = _read_invocation(data, path, expected_sha256)
    user = check_start_record(bundle.inspect(start.raw_ref), start, data, required)
    # User is a guest observation, independent of the supplied invocation.
    return start, data, required if user is None else required | {"User": user}


@dataclass(frozen=True)
class ProcessSelection:
    """Derived v2 input and the information needed to repeat the selection."""

    context: bytes
    trace: bytes
    source_ranges: dict[int, tuple[int, int]]
    source_records: int
    source_context_sha256: str
    source_trace_sha256: str
    rendered_xml_sha256: str | None = None
    include_registry_values: bool = False
    collector_window: dict[str, object] | None = None

    def receipt(self, sequence: int | None) -> dict[str, object]:
        rendered = self.rendered_xml_sha256 is not None
        selection = {
            "schema_version": 1, "policy": EVTX_POLICY if rendered else "sysmon-process-guid",
            "source_context_sha256": self.source_context_sha256, "source_trace_sha256": self.source_trace_sha256,
            "source_records": self.source_records, "selected_records": len(self.source_ranges),
            "excluded_records": self.source_records - len(self.source_ranges),
        }
        if rendered:
            selection["rendered_xml_sha256"] = self.rendered_xml_sha256
            if self.include_registry_values:
                selection["policy"] = EVTX_VALUE_POLICY
            if self.collector_window is not None:
                selection["collector_window"] = self.collector_window
        result: dict[str, object] = {"selection": selection}
        if sequence is not None:
            if type(sequence) is not int or sequence not in self.source_ranges:
                raise EvidenceError("Requested record is outside the selected process")
            offset, length = self.source_ranges[sequence]
            result["rendered_xml_ref" if rendered else "source_ref"] = {"offset": offset, "length": length}
        return result


def select_windows_process(context: bytes, trace: bytes, *, context_sha256: str) -> ProcessSelection:
    """Derive a single-process document without persisting the mixed source."""
    data, _, _ = _context(context, context_sha256)
    if data["schema_version"] != 2:
        raise EvidenceError("Process selection requires a Sysmon XML context")
    return _selection(data, trace, context_sha256)


def select_saved_archive(
    context: bytes, archive: Path, *, context_sha256: str, planned_trial: str | None = None,
) -> ProcessSelection:
    """Keep binary input pins separate from rendered XML and retained artifact pins."""
    from .windows_evtx import render_archive
    from .windows_sysmon import validate_selection_context

    data, run, _ = _context(context, context_sha256, archive=True)
    if planned_trial is not None and (run.experiment_id != planned_trial or "collector_window" not in data):
        raise EvidenceError("The original archive context must identify the planned trial and Sysmon collector window")
    validate_selection_context(data)
    # Older contexts must reproduce their original query, rendered bytes and offsets.
    xml = render_archive(
        archive, sha256_pin=data["trace_sha256"], include_registry_values="registry_value_names" in data,
        include_collector_events="collector_window" in data,
    )
    return _selection(data, xml, context_sha256)


def select_source(context: bytes, source: Path, *, context_sha256: str, archive: bool) -> ProcessSelection:
    """Use the same local input checks and projection for import and later reproduction."""
    if archive:
        return select_saved_archive(context, source, context_sha256=context_sha256)
    raw = read_local_input(source, limit=MAX_TRACE_BYTES, label="Windows trace")
    return select_windows_process(context, raw, context_sha256=context_sha256)


def _selection(data: dict, trace: bytes, context_sha256: str) -> ProcessSelection:
    from .windows_sysmon import select_process

    rendered = sha256(trace).hexdigest() if data["source_format"] == "sysmon-evtx" else None
    xml_context = data | {"source_format": "sysmon-xml", "trace_sha256": rendered or data["trace_sha256"]}
    # Query policy belongs to the pinned source. The sealed projection contains process records only.
    window = None
    policy = xml_context.pop("collector_window", None)
    if policy is not None:
        window = CollectorWindow(
            collector_config_sha256=xml_context.pop("collector_config_sha256", None),
            accept_initial_pair=policy == INITIAL_PAIR_POLICY,
            prelaunch=Prelaunch.from_mapping(xml_context.pop("prelaunch")) if "prelaunch" in xml_context else None,
        )
    selected, ranges, total = select_process(trace, xml_context, window=window)
    derived = canonical_json(xml_context | {"trace_sha256": sha256(selected).hexdigest()})
    return ProcessSelection(
        derived, selected, ranges, total, context_sha256, data["trace_sha256"], rendered,
        include_registry_values=rendered is not None and "registry_value_names" in data,
        collector_window=window.receipt() if window is not None else None,
    )


def check_sysmon_source(
    manifest: EvidenceManifest, events: tuple[Event, ...], context_path: Path, context_sha256: str, source: Path,
    *, rendered_xml_sha256: str | None, sequence: int | None, planned_archive: bool = False,
) -> dict[str, object]:
    """Reproduce the two artifacts of an already verified Sysmon timeline from an independent source."""
    if manifest.run.fixture_id != WINDOWS_FIXTURE or manifest.run.collectors != ((WINDOWS_TRACE, "2"),):
        raise EvidenceError("Source verification requires a Sysmon version 2 trace")
    if rendered_xml_sha256 is not None and (
        type(rendered_xml_sha256) is not str or not _SHA256.fullmatch(rendered_xml_sha256)
    ):
        raise EvidenceError("Invalid rendered Windows XML SHA-256")
    context = read_local_input(context_path, limit=MAX_CONFIG_BYTES, label="Windows context")
    if planned_archive:
        if rendered_xml_sha256 is None:
            raise EvidenceError("Planned Windows archive review requires a rendered XML digest")
        selected = select_saved_archive(
            context, source, context_sha256=context_sha256, planned_trial=manifest.run.experiment_id,
        )
    else:
        selected = select_source(context, source, context_sha256=context_sha256, archive=rendered_xml_sha256 is not None)
    if selected.rendered_xml_sha256 != rendered_xml_sha256:
        raise EvidenceError("Rendered Windows XML differs from the original query result")
    # The original context and mixed source are intentionally external. Both derived
    # artifacts must match, even if an alternate projection yields identical events.
    if {a.artifact_id: a.sha256 for a in manifest.artifacts} != {
        WINDOWS_CONTEXT: sha256(selected.context).hexdigest(), WINDOWS_TRACE: sha256(selected.trace).hexdigest(),
    }:
        raise EvidenceError("Windows source does not reproduce the sealed context and trace")
    result = selected.receipt(sequence)
    if sequence is not None:
        event = next((e for e in events if e.source_sequence == sequence), None)
        if event is None:
            raise EvidenceError("Selected record is missing from the verified timeline")
        result["selected_ref"] = event.raw_ref.to_dict()
    return result


def _project(
    context: bytes, trace: bytes, context_sha256: str, invocation: tuple[Path, str] | None = None,
) -> tuple[RunMetadata, str, tuple[Event, ...], tuple[CoverageRecord, ...]]:
    data, run, ended = _context(context, context_sha256)
    required = _read_invocation(data, *invocation) if invocation is not None else None
    if data["schema_version"] == 2:
        from .windows_sysmon import parse_sysmon

        events = parse_sysmon(trace, data, invocation=required)
    else:
        events = parse_windows_trace(trace, sha256_pin=data["trace_sha256"], experiment_id=run.experiment_id)
    sizes = [len(event.canonical_json()) + 1 for event in events]
    if max(sizes) > MAX_EVENT_BYTES or sum(sizes) > MAX_EVENT_LOG_BYTES:
        raise EvidenceError("Normalized Windows observations exceed the evidence size limits")
    return run, ended, events, _coverage(events)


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


def preview_windows_import(
    context: bytes, trace: bytes, *, context_sha256: str, sequence: int | None = None,
    invocation: tuple[Path, str] | None = None,
) -> dict[str, object]:
    """Validate a complete import without allocating evidence or inferring missing activity."""
    run, _, events, coverage = _project(context, trace, context_sha256, invocation)
    counts = Counter(event.event_type for event in events)
    first, last = events[0].source_sequence, events[-1].source_sequence
    return {
        "schema_version": 1, "mode": "offline-windows-preview", "experiment_id": run.experiment_id,
        "collector_version": run.collectors[0][1], "context_sha256": context_sha256,
        "trace_sha256": sha256(trace).hexdigest(), "event_count": len(events),
        "first_sequence": first, "last_sequence": last, "gaps_between_records": last - first + 1 - len(events),
        "coverage": {
            row.event_type.value: {"count": counts[row.event_type], "status": row.status.value}
            for row in coverage
        },
        "limitations": [WINDOWS_NOTICE, "Gaps count intervening sequence numbers. They cannot establish event loss."],
        **selected_record(trace, events, sequence),
        **_import_checks(events[0], invocation),
    }


def import_windows_trace(
    root: Path, context: bytes, trace: bytes, *, context_sha256: str,
) -> EvidenceManifest:
    """Validate both sources before allocating a new evidence directory."""
    manifest, _ = seal_windows_import(root, context, trace, context_sha256=context_sha256)
    return manifest


def seal_windows_import(
    root: Path, context: bytes, trace: bytes, *, context_sha256: str, invocation: tuple[Path, str] | None = None,
) -> tuple[EvidenceManifest, dict[str, object]]:
    """Return optional checks separately so private launch inputs never enter the manifest."""
    run, ended, events, coverage = _project(context, trace, context_sha256, invocation)
    with local_evidence_root(root) as directory:
        writer = EvidenceWriter(directory, run.to_dict())
        writer.add_artifact(WINDOWS_CONTEXT, WINDOWS_TRACE, BytesIO(context))
        writer.add_artifact(WINDOWS_TRACE, WINDOWS_TRACE, BytesIO(trace))
        for event in events:
            writer.add_event(event.to_dict())
        manifest = writer.seal(
            ended_at=ended, outcome=ImportStatus.UNVERIFIED, cleanup=ImportStatus.UNVERIFIED, exit_code=None,
            coverage=[row.to_dict() for row in coverage], limitations=[WINDOWS_NOTICE],
        )
    return manifest, _import_checks(events[0], invocation)
