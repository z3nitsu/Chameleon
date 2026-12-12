# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare two pinned five-world studies with one independently recorded replacement cohort."""

from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from .comparison import MAX_REPORT_BYTES
from .evidence_manifest import canonical_json
from .fixture_profile_report import _differences
from .world_repeatability import (
    WorldRepeatabilityError, _LIMITATIONS, _WorldEvidence, _open_run, _resource_limitations,
    _require_canonical_plan, _require_study_roots, _review_world, _study_timeout, _world_evidence,
)
from .world_repeatability_plan import RepeatabilityWorld, WorldRepeatabilityPlan


def _replacement(
    baseline: WorldRepeatabilityPlan, candidate: WorldRepeatabilityPlan,
) -> tuple[RepeatabilityWorld, RepeatabilityWorld]:
    _require_canonical_plan(baseline)
    _require_canonical_plan(candidate)
    changed = []
    for before, after in zip(baseline.worlds, candidate.worlds, strict=True):
        if before.world_sha256 != after.world_sha256:
            raise WorldRepeatabilityError("The two plans must retain the same effective world hashes")
        if before != after:
            changed.append((before, after))
    if len(changed) != 1:
        raise WorldRepeatabilityError("Replace exactly one world cohort and retain all control pins and DNS scopes")
    before, after = changed[0]
    if {pin.experiment_id for pin in before.runs} & {pin.experiment_id for pin in after.runs}:
        raise WorldRepeatabilityError("The replacement cohort requires entirely distinct experiment IDs")
    return before, after


def _open_cohort(selection: RepeatabilityWorld, root: Path) -> _WorldEvidence:
    return _world_evidence(selection, (_open_run(root, selection.name, pin.experiment_id) for pin in selection.runs))


def _observations(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, object]]:
    # Keep missing values as their own group. Every denominator includes all
    # selected runs, regardless of completion, cleanup or evidence coverage.
    groups: dict[tuple[str, object], tuple[list[str], list[str]]] = {}
    for side, cohort in enumerate((before, after)):
        for run in cohort["runs"]:
            recorded = {
                "outcome": run["outcome"],
                "cleanup": run["cleanup"],
                "evidence_status": run["evidence_status"],
                "recorded_exit_code": run["recorded_exit_code"],
                "paired_enrollment_artifact_sha256": run["paired_enrollment_artifact_sha256"],
                "enrolled_neighbor_mode": (run["paired_readiness"] or {}).get("enrolled_neighbor_mode"),
                "dns.status": run["dns"]["status"],
                "http.status": run["http"]["status"],
            }
            for item in recorded.items():
                groups.setdefault(item, ([], []))[side].append(run["experiment_id"])
    return [
        {
            "field": field, "value": value,
            "baseline": {"count": len(left), "runs": left}, "candidate": {"count": len(right), "runs": right},
            "fraction_changed": len(left) * len(after["runs"]) != len(right) * len(before["runs"]),
        }
        for (field, value), (left, right) in groups.items()
    ]


def compare_world_repeatability(
    baseline: WorldRepeatabilityPlan, candidate: WorldRepeatabilityPlan, roots: Mapping[str, Path], *, candidate_root: Path,
) -> dict[str, object]:
    """Review all distinct records once and show each study's separate outcome."""
    _require_study_roots(roots)
    if not isinstance(candidate_root, Path):
        raise WorldRepeatabilityError("Supply the local evidence root for the replacement cohort")
    original, replacement = _replacement(baseline, candidate)
    controls = tuple(
        _open_cohort(world, roots[world.name]) for world in baseline.worlds if world.name != original.name
    )
    left = _open_cohort(original, roots[original.name])
    right = _open_cohort(replacement, candidate_root)
    timeout = _study_timeout((*controls, left, right))
    common = [_review_world(cohort, include_resources=True) for cohort in controls]
    controls_met = all(world["recorded_outcomes_met"] is True for world in common)
    shared_runs = sum(len(world.runs) for world in controls)
    before = _review_world(left, include_resources=True)
    after = _review_world(right, include_resources=True)

    def side(plan: WorldRepeatabilityPlan, result: dict[str, object]) -> dict[str, object]:
        return {
            "plan_sha256": plan.sha256,
            "recorded_outcomes_met": controls_met and result["recorded_outcomes_met"] is True,
            "run_count": len(cast(list[object], result["runs"])), "cohort": result,
        }

    report = {
        "schema_version": 1, "scope": "recorded-world-cohort-comparison", "fixture": left.identity["fixture"],
        "timeout_seconds": timeout, "replaced_world": original.name,
        "shared_run_count": shared_runs, "distinct_run_count": shared_runs + len(left.runs) + len(right.runs),
        "controls": common, "baseline": side(baseline, before), "candidate": side(candidate, after),
        "configuration_differences": _differences(left.identity, right.identity),
        "observations": _observations(before, after),
        "limitations": [
            *_LIMITATIONS, *_resource_limitations((*controls, left, right)),
            "Controls are the same recordings in both plans. A shared run is not an independent repeat.",
            "Fractions describe selected runs. Missing observations remain unknown. Changes do not establish causation.",
        ],
    }
    if len(canonical_json(report)) > MAX_REPORT_BYTES:
        raise WorldRepeatabilityError("The world cohort comparison exceeds the report budget")
    return report
