# SPDX-License-Identifier: GPL-3.0-or-later
"""Descriptive statistics for findings in a recomputed strict comparison."""


def _cohort(cohort: dict) -> dict:
    complete: dict[int, list[int]] = {}
    limited = []
    for index, run in enumerate(cohort["runs"]):
        if run["count_complete"]:
            complete.setdefault(run["observed_count"], []).append(index)
        else:
            limited.append(index)
    return {
        "total_runs": cohort["total_runs"],
        "observed_runs": cohort["observed_runs"],
        "observed_absence_runs": cohort["observed_absence_runs"],
        "indeterminate_runs": cohort["indeterminate_runs"],
        "complete_count_runs": cohort["complete_count_runs"],
        "counts": [{"count": count, "run_indexes": complete[count]} for count in sorted(complete)],
        "limited_run_indexes": limited,
    }


def _presence_change(before: dict, after: dict) -> dict:
    """Bound the change in presence across supplied runs, without imputing unknowns."""
    n, m = before["total_runs"], after["total_runs"]
    # Incomplete positive counts still establish presence. Only indeterminate
    # runs can move between the two extremes of the observed fraction.
    minimum = after["observed_runs"] * n - (before["observed_runs"] + before["indeterminate_runs"]) * m
    maximum = (after["observed_runs"] + after["indeterminate_runs"]) * n - before["observed_runs"] * m
    if minimum > 0:
        direction = "higher"
    elif maximum < 0:
        direction = "lower"
    elif minimum == maximum == 0:
        direction = "equal"
    else:
        direction = "unresolved"
    return {"lower": minimum, "upper": maximum, "denominator": n * m, "direction": direction}


def finding_variability(report: dict) -> dict:
    """Keep the source order so each bin links back to the original run records."""
    findings = []
    for index, finding in enumerate(report["findings"]):
        findings.append({
            "source": f"/findings/{index}",
            "collector_id": finding["collector_id"],
            "event_type": finding["event_type"],
            "normalized": finding["normalized"],
            "baseline": _cohort(finding["baseline"]),
            "candidate": _cohort(finding["candidate"]),
            "presence_change": _presence_change(finding["baseline"], finding["candidate"]),
        })
    return {
        "version": 1,
        "scope": "retained-strict-findings",
        "interpretation": [
            "Presence change is the candidate fraction minus the baseline fraction among the supplied runs.",
            "Bounds cover indeterminate observations only. They do not estimate population uncertainty or causality.",
            "Count distributions use complete counts only. Limited runs may still establish presence.",
            "Follow each source pointer and the zero-based cohort run indexes in the pinned comparison.",
        ],
        "omitted_findings": report["omitted_findings"],
        "findings": findings,
    }
