# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare verified evidence from repeated, compatible experiments."""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import chain
from typing import cast

from .blackout_observation_evidence import (
    BlackoutObservationEvidenceError, claims_managed_blackout_observations, verify_blackout_comparison_root,
    verify_blackout_observation_events,
)
from .broker_comparison_measurements import summarize_broker_measurements
from .controller import SYNTHETIC_COMPARISON_FIXTURE, Outcome
from .ethernet_broker_inventory import verify_ethernet_broker_observations
from .evidence import EvidenceBundle, EvidenceError
from .evidence_manifest import (
    SYNTHETIC_COMPARISON_NOTICE, WINDOWS_FIXTURE, WINDOWS_NOTICE, WINDOWS_TRACE,
    CoverageRecord, CoverageStatus, EvidenceManifest, canonical_json,
)
from .events import ClockBasis, Event, EventType, ResourceSample
from .network_smoke_analysis_evidence import verify_ordinary_network_smoke_analysis
from .network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from .network_smoke_evidence import NetworkSmokeTraceLimitError, network_smoke_collection_profile, verify_network_smoke_trace
from .network_smoke_store import verify_paired_http_events, verify_paired_packet_events, verify_paired_raw_collectors
from .normalization import BLACKOUT_NORMALIZATION_VERSION, NORMALIZATION_VERSION, NormalizationError, normalize_events
from .paired_dns_measurement_evidence import claims_paired_dns_measurement, verify_paired_dns_measurement_evidence
from .resource_qualification import ResourceQualificationError, verify_qemu_resource_events

MAX_RUNS_PER_COHORT = 8
MAX_COMPARISON_EVENTS = 20_000
MAX_COMPARISON_LOG_BYTES = 32 * 1024 * 1024
MAX_COMPARISON_RAW_BYTES = 512 * 1024 * 1024
MAX_REPORT_BYTES = 2 * 1024 * 1024
MAX_FINDINGS = 256
MAX_SCOPE_REPORTS = 128
MAX_RESOURCE_REPORTS = 128
MAX_BROKER_REPORTS = 128
MAX_EVENT_REFERENCES = 2
MAX_RUN_LIMITATIONS = 4
MAX_LIMITATION_CHARS = 256

_RESOURCE_METRICS = ("cpu_time_ns", "memory_bytes", "read_bytes", "written_bytes")
_REPORT_LIMITATIONS = (
    "Results describe observations and baseline variability for the supplied runs.",
    "Absence requires completed runs, matching complete controller UTC windows, and matchable observations.",
    "Collection scope and clock labels are recorded declarations. Integrity checks cover the stored bytes.",
    "Recorded wall durations include the experiment lifecycle and can be affected by host clock changes.",
)

Scope = tuple[str, EventType]
Group = tuple[Scope, str]
Window = tuple[int, int]
_PROCESS_FIELD = ((None, "process"),)
_OPTIONAL_FIELDS = {
    EventType.FILE_CREATE: _PROCESS_FIELD,
    EventType.FILE_CREATE_OR_OVERWRITE: _PROCESS_FIELD,
    EventType.FILE_MODIFY: _PROCESS_FIELD,
    EventType.FILE_DELETE: _PROCESS_FIELD,
    EventType.REGISTRY_KEY_CREATE: _PROCESS_FIELD,
    EventType.REGISTRY_KEY_DELETE: _PROCESS_FIELD,
    EventType.REGISTRY_VALUE_SET: _PROCESS_FIELD,
    EventType.REGISTRY_VALUE_DELETE: _PROCESS_FIELD,
    EventType.DNS_RESPONSE: ((None, "answers"),),
    EventType.HTTP_REQUEST: ((None, "host"),),
    EventType.HTTP_RESPONSE: (("request", "host"),),
    EventType.CONNECTION_ATTEMPT: _PROCESS_FIELD,
    EventType.CONNECTION_INBOUND: _PROCESS_FIELD,
    EventType.CONNECTION_OUTCOME: ((None, "process"), (None, "error"), ("attempt", "process")),
    EventType.LIFECYCLE: ((None, "error"),),
}


class ComparisonError(ValueError):
    """The supplied bundles cannot be compared under the current policy."""


class ComparisonLimitError(ComparisonError):
    """The comparison or its summary exceeds a supported budget."""


class RepeatedSysmonSelection(ComparisonError):
    """More than one import refers to the same selected process identity."""

    def __init__(self) -> None:
        super().__init__("Choose only one Windows selection per computer and process GUID.")


def _repeated_sysmon_selection(bundles: Iterable[EvidenceBundle]) -> bool:
    from .windows_bundle import retained_sysmon_context
    from .windows_sysmon import validate_selection_context

    # Overlapping exports of the same process can have different run IDs,
    # XML digests and event counts. Read each verified selection's own context.
    seen = set()
    for bundle in bundles:
        computer, guid = validate_selection_context(retained_sysmon_context(bundle))
        key = computer.casefold(), guid.casefold()
        if key in seen:
            return True
        seen.add(key)
    return False


@dataclass(frozen=True, slots=True)
class ComparisonReport:
    _canonical: bytes

    def to_dict(self) -> dict[str, object]:
        return json.loads(self._canonical)


def _event_ref(event: Event) -> dict[str, object]:
    return {
        "experiment_id": event.experiment_id,
        "event_id": event.event_id,
        "observed_at": event.observed_at.to_dict(),
        "raw_ref": event.raw_ref.to_dict(),
    }


@dataclass(frozen=True, slots=True)
class _KeyPattern:
    shape: bytes
    optional: tuple[bytes | None, ...]

    @property
    def known(self) -> int:
        return sum(1 << position for position, value in enumerate(self.optional) if value is not None)

    def project(self, mask: int) -> tuple[bytes | None, ...]:
        return tuple(value for position, value in enumerate(self.optional) if mask & (1 << position))


def _key_pattern(event_type: EventType, key: str) -> _KeyPattern | None:
    if event_type is EventType.PROCESS_EXIT:
        # A signal and exit code are conflicting measurements of the same outcome.
        payload = json.loads(key)
        result = {field: payload.pop(field) for field in ("exit_code", "signal") if field in payload}
        return _KeyPattern(canonical_json(payload), (canonical_json(result) if result else None,))
    fields = _OPTIONAL_FIELDS.get(event_type)
    if fields is None:
        return None
    payload = json.loads(key)
    values = []
    for parent, name in fields:
        container = payload if parent is None else payload[parent]
        value = container.pop(name, None)
        values.append(canonical_json(value) if value is not None else None)
    return _KeyPattern(canonical_json(payload), tuple(values))


@dataclass
class _PatternIndex:
    masks: set[int] = field(default_factory=set)
    projections: set[tuple[int, int, tuple[bytes | None, ...]]] = field(default_factory=set)

    def add(self, pattern: _KeyPattern) -> None:
        known = pattern.known
        self.masks.add(known)
        for mask in range(1 << len(pattern.optional)):
            if mask & known == mask:
                self.projections.add((known, mask, pattern.project(mask)))

    def overlaps_incomplete_key(self, pattern: _KeyPattern) -> bool:
        # Each schema has at most three optional slots. Compare only shared facts.
        known = pattern.known
        return any(
            other != known and (other, other & known, pattern.project(other & known)) in self.projections
            for other in self.masks
        )


@dataclass
class _Occurrences:
    count: int = 0
    references: list[dict[str, object]] = field(default_factory=list)

    def add(self, event: Event) -> None:
        self.count += 1
        if len(self.references) < MAX_EVENT_REFERENCES:
            self.references.append(_event_ref(event))


@dataclass
class _ObservedMetric:
    count: int
    minimum: int
    maximum: int
    min_event: Event
    max_event: Event

    def add(self, value: int, event: Event) -> None:
        self.count += 1
        if value < self.minimum:
            self.minimum = value
            self.min_event = event
        if value > self.maximum:
            self.maximum = value
            self.max_event = event


@dataclass
class _Run:
    bundle: EvidenceBundle
    coverage: dict[Scope, CoverageRecord]
    groups: dict[Group, _Occurrences] = field(default_factory=dict)
    unmatchable: dict[Scope, _Occurrences] = field(default_factory=dict)
    limitations: dict[Scope, set[str]] = field(default_factory=dict)
    key_patterns: dict[tuple[Scope, bytes], _PatternIndex] = field(default_factory=dict)
    missing_optional: dict[Scope, int] = field(default_factory=dict)
    resources: dict[tuple[str, str, str], _ObservedMetric] = field(default_factory=dict)
    process_resource_samples: int = 0
    broker_measurements: tuple[dict[str, object], ...] = ()

    @property
    def experiment_id(self) -> str:
        return self.bundle.manifest.run.experiment_id

    def observe_key(self, scope: Scope, key: str, event: Event) -> None:
        group = (scope, key)
        occurrences = self.groups.get(group)
        if occurrences is None:
            pattern = _key_pattern(scope[1], key)
            if pattern is not None:
                self.key_patterns.setdefault((scope, pattern.shape), _PatternIndex()).add(pattern)
                if None in pattern.optional:
                    self.missing_optional[scope] = self.missing_optional.get(scope, 0) + 1
            occurrences = self.groups[group] = _Occurrences()
        occurrences.add(event)

    def has_incomplete_match(self, scope: Scope, pattern: _KeyPattern | None) -> bool:
        if pattern is None:
            return False
        index = self.key_patterns.get((scope, pattern.shape))
        return index is not None and index.overlaps_incomplete_key(pattern)

    def observe_resource(self, payload: ResourceSample, event: Event) -> None:
        # Only the verified application journal binds exactly one supervised process and one wait4 sample.
        if payload.scope == "process" and self.bundle.manifest.run.fixture_id != "application-guest":
            self.process_resource_samples += 1
            return
        for name in _RESOURCE_METRICS:
            value = getattr(payload, name)
            if value is None:
                continue
            key = (event.collector.id, payload.scope, name)
            metric = self.resources.get(key)
            if metric is None:
                self.resources[key] = _ObservedMetric(1, value, value, event, event)
            else:
                metric.add(value, event)


def _timeout(metadata: dict[str, object]) -> int:
    world = cast(dict[str, object], metadata["world"])
    experiment = cast(dict[str, int], world["experiment"])
    return experiment["timeout_seconds"]


def _check_cohort_limits(
    baseline: Sequence[EvidenceBundle], candidate: Sequence[EvidenceBundle],
) -> list[EvidenceManifest]:
    if not 1 <= len(baseline) <= MAX_RUNS_PER_COHORT or not 1 <= len(candidate) <= MAX_RUNS_PER_COHORT:
        raise ComparisonError(f"Each cohort requires between one and {MAX_RUNS_PER_COHORT} evidence bundles")
    manifests = [bundle.manifest for group in (baseline, candidate) for bundle in group]
    if len({manifest.run.experiment_id for manifest in manifests}) != len(manifests):
        raise ComparisonError("Cohorts contain a duplicate experiment ID")
    if (
        sum(manifest.event_count for manifest in manifests) > MAX_COMPARISON_EVENTS
        or sum(manifest.events.size_bytes for manifest in manifests) > MAX_COMPARISON_LOG_BYTES
    ):
        raise ComparisonLimitError("Comparison exceeds the combined event log budget")
    if sum(artifact.size_bytes for manifest in manifests for artifact in manifest.artifacts) > MAX_COMPARISON_RAW_BYTES:
        raise ComparisonLimitError("Comparison exceeds the combined raw evidence budget")
    return manifests


def _check_compatibility(
    baseline: Sequence[EvidenceBundle], candidate: Sequence[EvidenceBundle],
) -> tuple[dict[str, object], str, str]:
    manifests = _check_cohort_limits(baseline, candidate)
    reference = manifests[0].run.to_dict()
    timeout = _timeout(reference)
    world_hashes = []
    for group in (baseline, candidate):
        hashes = set()
        for bundle in group:
            metadata = bundle.manifest.run.to_dict()
            for key in ("fixture", "lab", "collectors", "required_coverage"):
                if metadata[key] != reference[key]:
                    raise ComparisonError(f"Experiments have incompatible {key.replace('_', ' ')}")
            if _timeout(metadata) != timeout:
                raise ComparisonError("Experiments have incompatible configured timeouts")
            hashes.add(cast(str, metadata["world_sha256"]))
        if len(hashes) != 1:
            raise ComparisonError("Each cohort must use one effective world configuration")
        world_hashes.append(hashes.pop())
    identity = {key: reference[key] for key in ("fixture", "lab", "collectors", "required_coverage")}
    identity["timeout_seconds"] = timeout
    return identity, world_hashes[0], world_hashes[1]


def _read_run(bundle: EvidenceBundle, *, include_broker_measurements: bool = True, use_blackout_root: bool = False) -> _Run:
    manifest = bundle.manifest
    try:
        events = bundle.verify()
        inventory = verify_ethernet_broker_observations(bundle, events)
        broker_measurements = (
            summarize_broker_measurements(events, inventory, event_reference=_event_ref) if include_broker_measurements else ()
        )
        if claims_paired_dns_measurement(manifest.run):
            verify_paired_dns_measurement_evidence(bundle, events)
        else:
            verify_paired_raw_collectors(bundle, events)
            verify_paired_packet_events(bundle, verified_events=events)
        verify_paired_http_events(bundle, verified_events=events)
    except EvidenceError as exc:
        raise ComparisonError(f"Evidence verification failed for experiment {manifest.run.experiment_id}") from exc
    blackout_root = None
    try:
        if use_blackout_root:
            blackout_root = verify_blackout_comparison_root(bundle, events)
        elif claims_managed_blackout_observations(manifest.run):
            verify_blackout_observation_events(bundle, events)
        else:
            verify_qemu_resource_events(bundle, events)
    except BlackoutObservationEvidenceError as exc:
        raise ComparisonError(f"Blackout observation verification failed for experiment {manifest.run.experiment_id}") from exc
    except ResourceQualificationError as exc:
        raise ComparisonError(f"QEMU resource verification failed for experiment {manifest.run.experiment_id}") from exc
    fixture = cast(dict[str, str], manifest.run.to_dict()["fixture"])
    if manifest.run.fixture_id == "network-smoke" and fixture["sha256"] == NETWORK_SMOKE_FILES_FIXTURE_SHA256:
        profile = network_smoke_collection_profile(fixture["sha256"])
        reviewed = [event for event in events if event.collector == profile.trace and event.event_type in profile.kinds]
        if reviewed:
            try:
                verify_network_smoke_trace(bundle, reviewed, profile=profile)
            except NetworkSmokeTraceLimitError as exc:
                raise ComparisonLimitError(str(exc)) from exc
            except EvidenceError as exc:
                raise ComparisonError(f"Trace verification failed for experiment {manifest.run.experiment_id}") from exc
    try:
        verify_ordinary_network_smoke_analysis(bundle, events)
    except EvidenceError as exc:
        raise ComparisonError(f"Network smoke analysis verification failed for experiment {manifest.run.experiment_id}") from exc
    try:
        observations = normalize_events(
            events, manifest.run.fixture_id, fixture_sha256=fixture["sha256"], verified_blackout_root=blackout_root,
        )
    except NormalizationError as exc:
        raise ComparisonError(f"Evidence normalization failed for experiment {manifest.run.experiment_id}") from exc
    run = _Run(bundle, {(record.collector_id, record.event_type): record for record in manifest.coverage},
               broker_measurements=broker_measurements)
    for observation in observations:
        event = observation.event
        scope = (event.collector.id, event.event_type)
        if isinstance(event.payload, ResourceSample):
            run.observe_resource(event.payload, event)
        elif observation.comparable:
            run.observe_key(scope, observation.key, event)
        else:
            run.unmatchable.setdefault(scope, _Occurrences()).add(event)
            run.limitations.setdefault(scope, set()).update(observation.limitations)
    return run


def _microseconds(duration: timedelta) -> int:
    return duration // timedelta(microseconds=1)


def _fixture_completed(run: _Run) -> bool:
    return run.bundle.manifest.outcome is Outcome.COMPLETED


def _controller_window(run: _Run, scope: Scope) -> Window | None:
    coverage = run.coverage.get(scope)
    if coverage is None or coverage.status is not CoverageStatus.COMPLETE or not _fixture_completed(run):
        return None
    start, end = coverage.window_start, coverage.window_end
    if start is None or end is None or start.clock_domain != "controller" or start.basis is not ClockBasis.UTC:
        return None
    origin = datetime.fromisoformat(run.bundle.manifest.run.started_at)
    start_utc = datetime.fromisoformat(cast(str, start.timestamp))
    end_utc = datetime.fromisoformat(cast(str, end.timestamp))
    return _microseconds(start_utc - origin), _microseconds(end_utc - start_utc)


def _matched_window(baseline: Sequence[_Run], candidate: Sequence[_Run], scope: Scope) -> Window | None:
    baseline_windows = {window for run in baseline if (window := _controller_window(run, scope)) is not None}
    candidate_windows = {window for run in candidate if (window := _controller_window(run, scope)) is not None}
    if baseline_windows == candidate_windows and len(baseline_windows) == 1:
        return baseline_windows.pop()
    return None


def _coverage_reason(run: _Run, scope: Scope, matched_window: Window | None) -> str | None:
    record = run.coverage.get(scope)
    if record is None:
        return "coverage-missing"
    if record.status is not CoverageStatus.COMPLETE:
        return f"coverage-{record.status.value}"
    if not _fixture_completed(run):
        return "fixture-completion-unconfirmed"
    if _controller_window(run, scope) is None:
        return "clock-domain-unqualified"
    if matched_window is None:
        return "observation-window-mismatch"
    if scope in run.unmatchable:
        return "unmatchable-observations"
    return None


def _run_summary(run: _Run) -> dict[str, object]:
    manifest = run.bundle.manifest
    elapsed = datetime.fromisoformat(manifest.ended_at) - datetime.fromisoformat(manifest.run.started_at)
    limitations = manifest.limitations[:MAX_RUN_LIMITATIONS]
    return {
        "experiment_id": run.experiment_id,
        "manifest_sha256": manifest.sha256,
        "outcome": manifest.outcome.value,
        "exit_code": manifest.exit_code,
        "evidence_status": manifest.evidence_status.value,
        "cleanup": manifest.cleanup.value,
        "started_at": manifest.run.started_at,
        "ended_at": manifest.ended_at,
        "recorded_wall_duration_us": _microseconds(elapsed),
        "limitations": [text[:MAX_LIMITATION_CHARS] for text in limitations],
        "omitted_limitations": len(manifest.limitations) - len(limitations),
        "shortened_limitations": sum(len(text) > MAX_LIMITATION_CHARS for text in limitations),
        "process_resource_samples_not_aggregated": run.process_resource_samples,
    }


def _scope_report(runs: Sequence[_Run], scope: Scope, matched_window: Window | None) -> dict[str, object]:
    entries = []
    for run in runs:
        unmatched = run.unmatchable.get(scope)
        coverage = run.coverage.get(scope)
        entries.append({
            "experiment_id": run.experiment_id,
            "coverage": coverage.to_dict() if coverage is not None else None,
            "absence_blocked_by": _coverage_reason(run, scope, matched_window),
            "unmatchable_event_count": unmatched.count if unmatched is not None else 0,
            "unmatchable_examples": unmatched.references if unmatched is not None else [],
            "omitted_unmatchable_references": unmatched.count - len(unmatched.references) if unmatched else 0,
            "normalization_limitations": sorted(run.limitations.get(scope, ())),
            "distinct_keys_with_unknown_optional_fields": run.missing_optional.get(scope, 0),
        })
    return {
        "collector_id": scope[0],
        "event_type": scope[1].value,
        "matched_controller_window_us": (
            {"start_offset": matched_window[0], "duration": matched_window[1]} if matched_window is not None else None
        ),
        "runs": entries,
    }


def _cohort_finding(
    runs: Sequence[_Run], group: Group, pattern: _KeyPattern | None, matched_window: Window | None
) -> dict[str, object]:
    observed = absent = indeterminate = 0
    complete_observed = 0
    complete_counts = []
    observations = []
    for run in runs:
        occurrence = run.groups.get(group)
        reason = _coverage_reason(run, group[0], matched_window)
        if reason is None and run.has_incomplete_match(group[0], pattern):
            reason = "possible-match-with-unknown-fields"
        count = occurrence.count if occurrence is not None else 0
        if count:
            observed += 1
            status = "observed"
        elif reason is None:
            absent += 1
            status = "observed-absence"
        else:
            indeterminate += 1
            status = "indeterminate"
        if reason is None:
            complete_counts.append(count)
            complete_observed += bool(count)
        references = occurrence.references if occurrence is not None else []
        observations.append({
            "experiment_id": run.experiment_id,
            "status": status,
            "observed_count": count if occurrence is not None or reason is None else None,
            "count_complete": reason is None,
            "comparison_limited_by": reason,
            "coverage_artifact_id": run.coverage[group[0]].artifact_id if reason is None else None,
            "references": references,
            "omitted_references": count - len(references),
        })
    return {
        "total_runs": len(runs),
        "observed_runs": observed,
        "observed_absence_runs": absent,
        "indeterminate_runs": indeterminate,
        "complete_count_runs": len(complete_counts),
        "complete_observed_runs": complete_observed,
        "observed_count_variability": len(set(complete_counts)) > 1 if len(complete_counts) > 1 else None,
        "runs": observations,
    }


def _finding(
    baseline: Sequence[_Run], candidate: Sequence[_Run], group: Group, matched_window: Window | None
) -> dict[str, object]:
    scope, key = group
    pattern = _key_pattern(scope[1], key)
    baseline_match = _cohort_finding(baseline, group, pattern, matched_window)
    candidate_match = _cohort_finding(candidate, group, pattern, matched_window)
    if baseline_match["observed_runs"] and candidate_match["observed_runs"]:
        classification = "observed-in-both"
    elif baseline_match["observed_absence_runs"] == len(baseline) and candidate_match["complete_observed_runs"]:
        classification = "candidate-only"
    elif candidate_match["observed_absence_runs"] == len(candidate) and baseline_match["complete_observed_runs"]:
        classification = "baseline-only"
    else:
        classification = "indeterminate"
    return {
        "collector_id": scope[0],
        "event_type": scope[1].value,
        "normalized": json.loads(key),
        "classification": classification,
        "matched_controller_window_us": (
            {"start_offset": matched_window[0], "duration": matched_window[1]} if matched_window is not None else None
        ),
        "baseline": baseline_match,
        "candidate": candidate_match,
    }


def _application_network(runs: Sequence[_Run], layer: str) -> dict | None:
    from .application_trace import network_measurement

    try:
        observations = [network_measurement(run.bundle) for run in runs]
    except EvidenceError as exc:
        raise ComparisonError("Could not reproduce application network measurements") from exc
    policy = observations[0][0]
    rows = [row for _, row in observations]
    # Preserve the exact report for journals predating pre-dispatch session binding.
    if all(row["tls_starts"] is None for row in rows):
        return None
    if len({row["session"] for row in rows}) != len(rows):
        raise ComparisonError("A shared application session cannot count as multiple independent runs")
    return {"version": 1, "layer": layer, "environment": policy.environment, "machine": policy.machine, "runs": rows}


def _application_responses(before: Sequence[_Run], after: Sequence[_Run]) -> list[dict]:
    """Pair positive observations by request. An empty side cannot establish absence."""
    pairs: dict[tuple[str, bytes], dict[str, dict[int, list[dict]]]] = {}
    for side, cohort in (("baseline", before), ("candidate", after)):
        for run in cohort:
            for ((_, kind), key), occurrences in run.groups.items():
                if kind == EventType.DNS_RESPONSE:
                    data = json.loads(key)
                    request = {"name": data["name"], "query_type": data["query_type"]}
                    code = data["response_code"]
                elif kind == EventType.HTTP_RESPONSE:
                    data = json.loads(key)
                    request, code = data["request"], data["status_code"]
                else:
                    continue
                pair = pairs.setdefault((kind.value, canonical_json(request)), {"baseline": {}, "candidate": {}})
                pair[side].setdefault(code, []).append({
                    "experiment_id": run.experiment_id, "observations": occurrences.count,
                    "example": occurrences.references[0],
                })
    results = []
    for (kind, request_bytes), pair in sorted(pairs.items()):
        left, right = pair["baseline"], pair["candidate"]
        results.append({
            "event_type": kind, "request": json.loads(request_bytes),
            "observed_codes_differ": left.keys() != right.keys() if left and right else None,
            **{side: [{"code": code, "runs": values[code]} for code in sorted(values)]
               for side, values in pair.items()},
        })
    return results


def _resource_reports(runs: Sequence[_Run]) -> Iterable[dict[str, object]]:
    for run in runs:
        for (collector, scope, name), summary in sorted(run.resources.items()):
            yield {
                "experiment_id": run.experiment_id,
                "collector_id": collector,
                "scope": scope,
                "metric": name,
                "observed_samples": summary.count,
                "minimum_observed": summary.minimum,
                "minimum_reference": _event_ref(summary.min_event),
                "maximum_observed": summary.maximum,
                "maximum_reference": _event_ref(summary.max_event),
            }


def _retain(
    entries: Iterable[dict[str, object]], limit: int, budget: int
) -> tuple[list[dict[str, object]], int]:
    visible = []
    for entry in entries:
        if len(visible) >= limit:
            break
        size = len(canonical_json(entry)) + 1
        if size > budget:
            break
        visible.append(entry)
        budget -= size
    return visible, budget


def compare_bundles(
    baseline: Sequence[EvidenceBundle], candidate: Sequence[EvidenceBundle], *, report_schema_version: int | None = None,
    normalization_version: int | None = None,
) -> ComparisonReport:
    """Produce a reproducible description from sealed local evidence."""
    report, repeated = _reproduce_strict(
        baseline, candidate, report_schema_version=report_schema_version, normalization_version=normalization_version,
    )
    if repeated:
        raise RepeatedSysmonSelection()
    return report


def _reproduce_strict(
    baseline: Sequence[EvidenceBundle], candidate: Sequence[EvidenceBundle], *, report_schema_version: int | None,
    normalization_version: int | None,
) -> tuple[ComparisonReport, bool]:
    """Preserve historical bytes for verification while flagging repeated process selections."""
    if report_schema_version is not None and (type(report_schema_version) is not int or report_schema_version not in (1, 2)):
        raise ComparisonError("Unsupported strict comparison schema version")
    identity, baseline_world, candidate_world = _check_compatibility(baseline, candidate)
    # Cohorts share their fixture and collector roster. Select the same key
    # semantics for both sides, including a side with no retained trace.
    managed_blackout = claims_managed_blackout_observations(baseline[0].manifest.run)
    if normalization_version is None:
        normalization_version = BLACKOUT_NORMALIZATION_VERSION if managed_blackout else NORMALIZATION_VERSION
    if type(normalization_version) is not int or normalization_version not in (NORMALIZATION_VERSION, BLACKOUT_NORMALIZATION_VERSION):
        raise ComparisonError("Unsupported comparison normalization version")
    use_blackout_root = normalization_version == BLACKOUT_NORMALIZATION_VERSION
    if use_blackout_root and not managed_blackout:
        raise ComparisonError("Blackout normalization requires the managed Blackout fixture and collectors")
    include_broker_measurements = report_schema_version != 1

    def cohort(bundles: Sequence[EvidenceBundle]) -> list[_Run]:
        runs = (_read_run(bundle, include_broker_measurements=include_broker_measurements, use_blackout_root=use_blackout_root)
                for bundle in bundles)
        return sorted(runs, key=lambda run: run.experiment_id)

    before, after = cohort(baseline), cohort(candidate)
    runs = before + after
    broker_measurement_count = sum(len(run.broker_measurements) for run in runs)
    version = report_schema_version if report_schema_version is not None else (2 if broker_measurement_count else 1)
    limitations = list(_REPORT_LIMITATIONS)
    repeated = False
    if baseline[0].manifest.run.fixture_id == "application-guest":
        if baseline[0].manifest.run.collectors == (("application-trace", "7"),):
            limitations.append("Fork observation omits per-process resources. File notifications have no writer identity.")
        else:
            limitations.append("Each process sample reports total CPU time and peak resident bytes for one supervised child.")
        limitations.append("Guest file observations cover only top-level /tmp notifications and can be coalesced.")
    elif baseline[0].manifest.run.fixture_id == WINDOWS_FIXTURE:
        limitations.insert(0, WINDOWS_NOTICE)
        if baseline[0].manifest.run.collectors == ((WINDOWS_TRACE, "2"),):
            try:
                repeated = _repeated_sysmon_selection(run.bundle for run in runs)
            except EvidenceError as exc:
                raise ComparisonError("Could not verify the Windows process selections") from exc
            limitations.append(
                "Sysmon selections match the recorded application image, without its parent lineage. "
                "Record IDs can skip unselected activity. Registry views come from the pinned context."
            )
            if any((WINDOWS_TRACE, EventType.CONNECTION_INBOUND) in run.coverage for run in runs):
                limitations.append(
                    "Inbound Sysmon events report Initiated=false. They cannot establish packet delivery, "
                    "acceptance by the application or a link to an outbound attempt."
                )
    else:
        limitations.append("Resource summaries contain measured sample extrema for guest and host scopes.")
    if baseline[0].manifest.run.fixture_id == SYNTHETIC_COMPARISON_FIXTURE:
        limitations.insert(0, SYNTHETIC_COMPARISON_NOTICE)
    if use_blackout_root:
        limitations.append(
            "Complete verified Blackout traces use the reviewed fixture launch as the lineage root. "
            "The process that launched the fixture remains unobserved."
        )
    if version == 2:
        limitations.append("Broker counts and waits describe retained observations. Delivery requires receiver evidence.")
    groups = {group for run in runs for group in run.groups}
    scopes = {scope for run in runs for scope in run.coverage.keys() | run.unmatchable.keys()}
    scopes.update(scope for scope, _ in groups)
    scopes.update(runs[0].bundle.manifest.run.required_coverage)
    scopes.update((collector, EventType.RESOURCE_SAMPLE) for run in runs for collector, _, _ in run.resources)
    matched = {scope: _matched_window(before, after, scope) for scope in scopes}
    report = {
        "schema_version": version,
        "normalization_version": normalization_version,
        "comparison_identity": identity,
        "baseline": {
            "world_sha256": baseline_world,
            "world": before[0].bundle.manifest.run.to_dict()["world"],
            "runs": [_run_summary(run) for run in before],
        },
        "candidate": {
            "world_sha256": candidate_world,
            "world": after[0].bundle.manifest.run.to_dict()["world"],
            "runs": [_run_summary(run) for run in after],
        },
        "limitations": limitations,
        "findings": [],
        "scopes": [],
        "resource_measurements": [],
    }
    collectors = baseline[0].manifest.run.collectors
    if collectors in {(("application-trace", v),) for v in ("3", "4", "5")}:
        if collectors[0][1] == "3":
            limitations.append("Response codes describe sends inside the guest. Missing replies do not establish absence.")
        else:
            limitations.append("Response codes describe simulator writes to private channels. Guest delivery is unverified.")
            network = _application_network(runs, "packet" if collectors[0][1] == "5" else "response")
            if network:
                report["application_network"] = network
                limitations.append("Each session identifies a separate launch. Check the group plans for changes to other guests.")
        report["application_responses"] = _application_responses(before, after)
    if version == 2:
        report["broker_measurements"] = []
    # Retain bounded deterministic prefixes. Reserve space for truncation counts.
    budget = MAX_REPORT_BYTES - len(canonical_json(report)) - 1024
    findings, budget = _retain(
        (_finding(before, after, group, matched[group[0]]) for group in sorted(groups)), MAX_FINDINGS, budget
    )
    coverage, budget = _retain(
        (_scope_report(runs, scope, matched[scope]) for scope in sorted(scopes)), MAX_SCOPE_REPORTS, budget
    )
    resources, budget = _retain(_resource_reports(runs), MAX_RESOURCE_REPORTS, budget)
    report.update(
        findings=findings,
        scopes=coverage,
        resource_measurements=resources,
        omitted_findings=len(groups) - len(findings),
        omitted_scopes=len(scopes) - len(coverage),
        omitted_resource_measurements=sum(len(run.resources) for run in runs) - len(resources),
    )
    if version == 2:
        by_port = sorted(
            chain.from_iterable(run.broker_measurements for run in runs),
            key=lambda row: (cast(str, row["environment_id"]), cast(str, row["ingress_machine"]), cast(str, row["experiment_id"])),
        )
        broker, _ = _retain(by_port, MAX_BROKER_REPORTS, budget)
        report.update(broker_measurements=broker, omitted_broker_measurements=broker_measurement_count - len(broker))
    encoded = canonical_json(report)
    if len(encoded) > MAX_REPORT_BYTES:
        raise ComparisonLimitError("Comparison summary exceeds the report budget")
    return ComparisonReport(encoded), repeated
