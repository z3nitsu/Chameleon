# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a manifest-pinned network smoke study across the reviewed worlds."""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from .comparison import MAX_COMPARISON_EVENTS, MAX_COMPARISON_LOG_BYTES, MAX_COMPARISON_RAW_BYTES, MAX_REPORT_BYTES
from .controller import CleanupStatus, Outcome
from .evidence import EvidenceBundle, EvidenceError
from .evidence_manifest import canonical_json
from .fixture_profile_report import _cohort_identity
from .network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from .world_repeatability_observations import assess_world_repeatability_run
from .world_repeatability_plan import (
    RepeatabilityRun, RepeatabilityWorld, WorldRepeatabilityPlan, _require_cohort_size, _run_identifier,
    decode_world_repeatability_plan,
)
from .worlds import WORLD_NAMES, WorldPlan, validate_world


_LIMITATIONS = (
    "This review covers the selected sealed runs and their recorded protocol observations.",
    "The worlds can use different enrolled deployments. Code agreement describes the retained observations.",
    "Verify external isolation, capture completeness, wire delay and loss, and recovery independently on the intended lab.",
)
_RESOURCE_LIMITATIONS = (
    "Resource summaries include every selected run, including runs with unmet outcomes. Check per-run generation binding.",
    "CPU deltas span each role's sample window. Sampled RSS can include shared pages and can miss a higher peak.",
    "Retained bytes cover raw artifacts and normalized events. They exclude metadata and filesystem allocation.",
    "The unpaired network fixture has no QEMU resource collector. An empty set of roles supplies no measurement.",
)


class WorldRepeatabilityError(ValueError):
    """The study inputs could not be opened, pinned, or compared."""


@dataclass(frozen=True, slots=True)
class _WorldEvidence:
    selection: RepeatabilityWorld
    world: WorldPlan
    identity: dict[str, object]
    runs: tuple[tuple[RepeatabilityRun, EvidenceBundle], ...]


def _open_run(root: Path, world: str, experiment_id: str) -> EvidenceBundle:
    try:
        return EvidenceBundle.open(root, experiment_id)
    except EvidenceError as exc:
        raise WorldRepeatabilityError(f"{world} run {experiment_id} could not be opened: {exc}") from exc


def _world_evidence(selection: RepeatabilityWorld, bundles: Iterable[EvidenceBundle]) -> _WorldEvidence:
    runs = []
    for pin, bundle in zip(selection.runs, bundles, strict=True):
        manifest = bundle.manifest
        if manifest.sha256 != pin.manifest_sha256:
            raise WorldRepeatabilityError(f"{selection.name} run {pin.experiment_id} differs from its pinned manifest")
        metadata = manifest.run.to_dict()
        world = cast(dict[str, object], metadata["world"])
        if world["name"] != selection.name or metadata["world_sha256"] != selection.world_sha256:
            raise WorldRepeatabilityError(f"{selection.name} run {pin.experiment_id} differs from its pinned world")
        if metadata["fixture"] != {"id": "network-smoke", "sha256": NETWORK_SMOKE_FILES_FIXTURE_SHA256}:
            raise WorldRepeatabilityError(f"{selection.name} run {pin.experiment_id} requires the reviewed network-smoke v2 fixture")
        runs.append((pin, bundle))
    try:
        identity = _cohort_identity(tuple(bundle for _, bundle in runs))
    except ValueError as exc:
        raise WorldRepeatabilityError(f"{selection.name} runs are incompatible: {exc}") from exc
    return _WorldEvidence(selection, validate_world(identity["world"]), identity, tuple(runs))


def _require_study_budget(worlds: tuple[_WorldEvidence, ...]) -> None:
    manifests = tuple(bundle.manifest for cohort in worlds for _, bundle in cohort.runs)
    if (
        sum(manifest.event_count for manifest in manifests) > MAX_COMPARISON_EVENTS
        or sum(manifest.events.size_bytes for manifest in manifests) > MAX_COMPARISON_LOG_BYTES
        or sum(item.size_bytes for manifest in manifests for item in manifest.artifacts) > MAX_COMPARISON_RAW_BYTES
    ):
        raise WorldRepeatabilityError("The repeatability study exceeds the combined evidence verification budget")


def _require_study_roots(roots: Mapping[str, Path]) -> None:
    if roots.keys() != set(WORLD_NAMES) or any(not isinstance(root, Path) for root in roots.values()):
        raise WorldRepeatabilityError("Supply one local evidence root for each reviewed world")


def _study_timeout(cohorts: tuple[_WorldEvidence, ...]) -> int:
    _require_study_budget(cohorts)
    timeout = cohorts[0].world.timeout_seconds
    if any(cohort.world.timeout_seconds != timeout for cohort in cohorts):
        raise WorldRepeatabilityError("All worlds in a repeatability study require the same configured execution timeout")
    return timeout


def prepare_world_repeatability(
    roots: Mapping[str, Path], run_ids: Mapping[str, Sequence[str]], *, dns_scopes: Mapping[str, object] | None = None,
) -> WorldRepeatabilityPlan:
    """Pin the opened manifests and check compatibility of the explicit cohorts."""
    _require_study_roots(roots)
    if run_ids.keys() != set(WORLD_NAMES):
        raise WorldRepeatabilityError("Select experiment IDs for each reviewed world")
    selected: set[str] = set()
    for name in WORLD_NAMES:
        identifiers = run_ids[name]
        _require_cohort_size(name, len(identifiers), len(selected))
        for value in identifiers:
            identifier = _run_identifier(value)
            if identifier in selected:
                raise WorldRepeatabilityError("Repeatability runs must have globally distinct experiment IDs")
            selected.add(identifier)

    scopes = {} if dns_scopes is None else dns_scopes
    if not scopes.keys() <= selected:
        raise WorldRepeatabilityError("DNS scopes must name selected repeatability runs")
    bundles = {
        name: {identifier: _open_run(roots[name], name, identifier) for identifier in run_ids[name]}
        for name in WORLD_NAMES
    }
    document = {
        name: {"world_sha256": next(iter(roster.values())).manifest.run.to_dict()["world_sha256"], "runs": [
            {"experiment_id": identifier, "manifest_sha256": bundle.manifest.sha256, "dns_scope": scopes.get(identifier)}
            for identifier, bundle in roster.items()
        ]}
        for name, roster in bundles.items()
    }
    plan = decode_world_repeatability_plan({"version": 1, "worlds": document})
    cohorts = tuple(
        _world_evidence(cohort, (bundles[cohort.name][pin.experiment_id] for pin in cohort.runs))
        for cohort in plan.worlds
    )
    _study_timeout(cohorts)
    return plan


def _dns_tap_summary(reports: list[dict[str, object]]) -> dict[str, object]:
    deltas: list[int] = []
    fixture_runs = timeouts = retained_queries = retained_replies = 0
    for report in reports:
        receipts = cast(dict[str, object], report["fixture_receipts"])
        terminal = cast(dict[str, object] | None, receipts["terminal"])
        expected_exit = report["expected_exit_code"]
        if (
            report["outcome"] != Outcome.COMPLETED or report["cleanup"] != CleanupStatus.VERIFIED
            or expected_exit is None or terminal is None or terminal["event"] != "fixture_completed"
            or terminal["exit_code"] != expected_exit or report["recorded_exit_code"] != expected_exit
            or report["supervisor_wait"] is None or report["trace_exit"] is None
        ):
            continue
        fixture_runs += 1

        dns = cast(dict[str, object], report["dns"])
        tap = cast(dict[str, object] | None, dns.get("tap_observation"))
        if tap is not None and dns["status"] == "corroborated" and tap["status"] == "paired-timestamps":
            delta = tap["timestamp_delta_ns"]
            if type(delta) is int and delta > 0:
                deltas.append(delta)
        receipt = cast(dict[str, object] | None, dns["fixture_receipt"])
        if receipt is not None and receipt.get("outcome") == "unavailable" and receipt.get("error") == "timeout":
            timeouts += 1
            if tap is not None:
                retained_queries += tap["request"] is not None
                retained_replies += tap["response"] is not None

    return {
        "timestamp_pairs": len(deltas), "minimum_timestamp_delta_ns": min(deltas, default=None),
        "maximum_timestamp_delta_ns": max(deltas, default=None), "completed_fixture_runs": fixture_runs,
        "fixture_timeouts": timeouts, "timeouts_with_retained_query": retained_queries,
        "timeouts_with_retained_reply": retained_replies,
    }


def _resource_summary(reports: list[dict[str, object]]) -> dict[str, object]:
    """Summarize the selected samples without combining different QEMU roles or CPU windows."""
    runs = [cast(dict[str, Any], report["qemu_resources"]) for report in reports]
    roles = {}
    for role in runs[0]["resources"]:
        samples = [run["resources"][role] for run in runs]
        peaks = [sample["peak_sampled_rss_bytes"] for sample in samples]
        peak = max((value for value in peaks if value is not None), default=None)
        roles[role] = {
            "status_counts": {
                status: sum(sample["status"] == status for sample in samples)
                for status in ("sampled", "unavailable", "not-selected")
            },
            "sample_count": sum(sample["sample_count"] for sample in samples),
            "interval_runs": sum(sample["cpu_counter_delta_ns"] is not None for sample in samples),
            "peak_sampled_rss_bytes": peak,
            "peak_rss_runs": [
                run["experiment_id"] for run, value in zip(runs, peaks, strict=True) if value is not None and value == peak
            ],
        }
    return {
        "roles": roles,
        "generation_verification_counts": {
            status: sum(run.get("paired_generation_verification") == status for run in runs)
            for status in ("admission-bound", "legacy-unbound")
        },
        "retained_bytes": {
            name: sum(run["retained_bytes"][name] for run in runs) for name in ("raw_artifacts", "normalized_events")
        },
    }


def _review_world(cohort: _WorldEvidence, *, include_resources: bool) -> dict[str, object]:
    name = cohort.selection.name
    reports = []
    for pin, bundle in cohort.runs:
        try:
            report = assess_world_repeatability_run(
                bundle, world=cohort.world, manifest_sha256=pin.manifest_sha256, dns_scope=pin.dns_scope,
                include_resources=include_resources,
            )
        except ValueError as exc:
            raise WorldRepeatabilityError(f"{name} run {pin.experiment_id} could not be verified: {exc}") from exc
        reports.append(report)

    paired_enrollments = {row["paired_enrollment_artifact_sha256"] for row in reports
                          if row["paired_enrollment_artifact_sha256"] is not None}
    if len(paired_enrollments) > 1:
        raise WorldRepeatabilityError(f"{name} runs require matching sealed paired enrollment")

    protocols = {}
    issues = []
    for protocol in ("dns", "http"):
        observations = [cast(dict[str, object], report[protocol]) for report in reports]
        expected = observations[0]["expected_code"]
        counts = {
            status: sum(observation["status"] == status for observation in observations)
            for status in ("corroborated", "expected-unavailable", "recorded-timeout", "not-met")
        }
        protocols[protocol] = {"expected_code": expected, "counts": counts}
        if expected is not None and counts["corroborated"] == 0:
            issues.append(f"{protocol.upper()} needs at least one corroborated reply in this world")

    return {
        "name": name,
        "world_sha256": cohort.selection.world_sha256,
        "world": cohort.world.settings(),
        "lab": cohort.identity["lab"],
        "collectors": cohort.identity["collectors"],
        "required_coverage": cohort.identity["required_coverage"],
        "recorded_outcomes_met": not issues and all(report["matches"] is True for report in reports),
        "issues": issues,
        "protocols": protocols,
        "dns_tap": _dns_tap_summary(reports),
        **({"resource_summary": _resource_summary(reports)} if include_resources else {}),
        "runs": reports,
    }


def verify_world_repeatability(
    plan: WorldRepeatabilityPlan, roots: Mapping[str, Path], *, include_resources: bool = False,
) -> dict[str, object]:
    """Open each selected run, check cohort compatibility, and review recorded outcomes."""
    _require_study_roots(roots)
    if type(include_resources) is not bool:
        raise WorldRepeatabilityError("Resource selection requires a boolean")
    if type(plan) is not WorldRepeatabilityPlan:
        raise WorldRepeatabilityError("Supply a validated version 1 repeatability plan")
    try:
        checked = decode_world_repeatability_plan(plan.to_dict())
    except (AttributeError, TypeError, ValueError) as exc:
        raise WorldRepeatabilityError("The repeatability plan has an invalid selection") from exc
    if checked != plan:
        raise WorldRepeatabilityError("The repeatability plan selection or digest differs from its canonical form")
    cohorts = tuple(
        _world_evidence(selection, (_open_run(roots[selection.name], selection.name, pin.experiment_id) for pin in selection.runs))
        for selection in plan.worlds
    )
    timeout = _study_timeout(cohorts)
    results = [_review_world(cohort, include_resources=include_resources) for cohort in cohorts]
    report = {
        "schema_version": 2 if include_resources else 1,
        "scope": "recorded-world-repeatability",
        "plan_sha256": plan.sha256,
        "fixture": {"id": "network-smoke", "sha256": NETWORK_SMOKE_FILES_FIXTURE_SHA256},
        "timeout_seconds": timeout,
        "recorded_outcomes_met": all(result["recorded_outcomes_met"] is True for result in results),
        "worlds": results,
        "limitations": list(_LIMITATIONS + (_RESOURCE_LIMITATIONS if include_resources else ())),
    }
    if len(canonical_json(report)) > MAX_REPORT_BYTES:
        raise WorldRepeatabilityError("The repeatability review exceeds the report budget")
    return report
