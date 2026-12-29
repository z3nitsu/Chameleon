# SPDX-License-Identifier: GPL-3.0-or-later
"""Describe positive observations in independent Linux and Windows cohorts."""

from collections.abc import Sequence

from .comparison import MAX_REPORT_BYTES, ComparisonError, ComparisonLimitError, _check_cohort_limits, _event_ref
from .events import Event, EventType, ProcessExit, ProcessStart
from .evidence import EvidenceBundle
from .evidence_manifest import SYSMON_COLLECTOR, WINDOWS_FIXTURE, WINDOWS_NOTICE, EvidenceError, canonical_json
from .windows_bundle import retained_sysmon_context
from .windows_sysmon import validate_selection_context


_OPERATIONS = {
    "root-start": EventType.PROCESS_START,
    "root-exit": EventType.PROCESS_EXIT,
    "file-removal": EventType.FILE_DELETE,
}
_LIMITATIONS = (
    "The Linux application and the selected Windows process have separate identities. "
    "Review their tasks and inputs independently. Runs of the same Windows binary can use different arguments.",
    "Counts describe runs with positive observations. Missing records are unknown and cannot establish absence.",
    "Each process is identified within its own run. Process IDs, clocks, paths and exit statuses are not matched.",
    "Linux observes only top-level /tmp notifications. They can coalesce, include moves out of /tmp "
    "as removals and lack writer attribution. "
    "Windows deletions are attributed to the selected Sysmon process.",
    WINDOWS_NOTICE,
)
_SELECTION_NOTICE = (
    "Each Windows selection has a distinct computer and process GUID pair within this report. "
    "Distinct pairs cannot establish independent executions."
)


class RepeatedSysmonSelection(ComparisonError):
    """More than one import refers to the same selected process identity."""

    def __init__(self) -> None:
        super().__init__("Choose only one Windows selection per computer and process GUID.")


def _examples(events: tuple[Event, ...], *, linux: bool) -> dict[EventType, Event]:
    # Both collectors reconstruct the start from the original record. A Linux
    # fork can contribute a second start and an exit before the supervised one.
    starts = [event for event in events if isinstance(event.payload, ProcessStart)
              and (not linux or event.payload.parent_pid == 1)]
    if len(starts) != 1:
        raise EvidenceError("Expected one supervised or selected process start")
    root = starts[0]
    examples = {EventType.PROCESS_START: root}
    for event in events:
        if isinstance(event.payload, ProcessExit) and event.payload.pid == root.payload.pid:
            examples[EventType.PROCESS_EXIT] = event
        elif event.event_type == EventType.FILE_DELETE:
            examples.setdefault(EventType.FILE_DELETE, event)
    return examples


def _run(bundle: EvidenceBundle, *, linux: bool) -> dict:
    manifest = bundle.manifest
    examples = _examples(bundle.verify(), linux=linux)
    coverage = {item.event_type: item.status.value for item in manifest.coverage}
    observations = {}
    for name, kind in _OPERATIONS.items():
        event = examples.get(kind)
        observations[name] = {
            "coverage": coverage[kind],
            "status": "observed" if event else "unknown",
            "example": None if event is None else {
                **_event_ref(event), "source_sequence": event.source_sequence, "event_type": kind.value,
            },
        }
    return {
        "experiment_id": manifest.run.experiment_id, "manifest_sha256": manifest.sha256,
        "outcome": manifest.outcome.value, "cleanup": manifest.cleanup.value, "observations": observations,
    }


def _cohort(group: Sequence[EvidenceBundle], *, linux: bool) -> dict:
    first = group[0].manifest.run
    if linux:
        if (first.fixture_id != "application-guest" or len(first.collectors) != 1
                or first.collectors[0][0] != "application-trace"):
            raise ComparisonError("The baseline requires Linux application traces")
    elif first.fixture_id != WINDOWS_FIXTURE or first.collectors != ((SYSMON_COLLECTOR.id, SYSMON_COLLECTOR.version),):
        raise ComparisonError("The candidate requires Windows Sysmon process selections")

    identity = first.to_dict()
    for bundle in group[1:]:
        current = bundle.manifest.run.to_dict()
        if any(current[key] != identity[key] for key in
               ("fixture", "lab", "collectors", "required_coverage", "world_sha256")):
            raise ComparisonError("Keep application, deployment, collectors, coverage requirements and world fixed per platform")
    runs = [_run(bundle, linux=linux) for bundle in sorted(group, key=lambda b: b.manifest.run.experiment_id)]
    return {
        "platform": "linux" if linux else "windows", "application_sha256": identity["fixture"]["sha256"],
        "lab_binding_sha256": identity["lab"]["binding_sha256"], "collector": identity["collectors"][0],
        "world": identity["world"]["name"], "world_sha256": identity["world_sha256"], "runs": runs,
        "summary": {
            name: {
                "observed_runs": sum(run["observations"][name]["status"] == "observed" for run in runs),
                "total_runs": len(runs),
            } for name in _OPERATIONS
        },
    }


def report_platform_observations(
    baseline: Sequence[EvidenceBundle], candidate: Sequence[EvidenceBundle],
) -> dict[str, object]:
    """Recheck both original sources before summarizing each platform separately."""
    return _reproduce_platform_observations(baseline, candidate, schema_version=2)


def _reproduce_platform_observations(
    baseline: Sequence[EvidenceBundle], candidate: Sequence[EvidenceBundle], *, schema_version: int,
) -> dict[str, object]:
    """Reserve the original run-ID-only semantics for reproducing saved version 1 reports."""
    if type(schema_version) is not int or schema_version not in (1, 2):
        raise ComparisonError("Unsupported platform observation schema")
    _check_cohort_limits(baseline, candidate)
    linux = _cohort(baseline, linux=True)
    windows = _cohort(candidate, linux=False)
    limitations = list(_LIMITATIONS)
    if schema_version == 2:
        # A process can be selected from multiple overlapping exports. Neither
        # the experiment ID nor the trace digest distinguishes those launches.
        seen = set()
        for bundle in candidate:
            computer, guid = validate_selection_context(retained_sysmon_context(bundle))
            key = computer.casefold(), guid.casefold()
            if key in seen:
                raise RepeatedSysmonSelection()
            seen.add(key)
        limitations.append(_SELECTION_NOTICE)
    report = {
        "schema_version": schema_version, "scope": "descriptive-platform-observations",
        "baseline": linux, "candidate": windows, "limitations": limitations,
    }
    if len(canonical_json(report)) > MAX_REPORT_BYTES:
        raise ComparisonLimitError("Platform observations exceed the comparison report budget")
    return report
