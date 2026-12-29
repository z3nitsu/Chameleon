# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce one strict comparison and check its Windows observation trials."""

from pathlib import Path
from typing import cast

from .comparison import MAX_REPORT_BYTES
from .comparison_verification import ReportVerificationError, _parse_saved_report, _read_report, _reproduce
from .evidence_manifest import EvidenceError, _SHA256, canonical_json
from .windows_observation import _BASE, _CHANGE, _review_trial


_OPERATIONS = _BASE + _CHANGE + ("process-exit", "loopback-inbound", "unresolved-attempt")
_LIMIT = "Windows observation study exceeds the report byte limit"


def review_study(
    root: Path, *, comparison: tuple[Path, str], application: tuple[Path, str],
    control: tuple[Path, str], changed: tuple[Path, str], user_sid_sha256: str,
) -> dict[str, object]:
    """Count trials with a recorded operation. Missing observations cannot establish absence."""
    if any(not isinstance(pin, str) or not _SHA256.fullmatch(pin)
           for pin in (comparison[1], application[1], control[1], changed[1], user_sid_sha256)):
        raise EvidenceError("Invalid Windows study digest")
    try:
        saved = _parse_saved_report(_read_report(comparison[0]))
        pins = saved.verification
        if pins.report_sha256 != comparison[1]:
            raise EvidenceError("The Windows study comparison differs from the pinned digest")
        if pins.kind != "strict" or len(pins.baseline) < 2:
            raise EvidenceError("Use a strict comparison with at least two Windows controls and one changed trial")
        report = _reproduce(saved, root, None).for_analysis()
    except ReportVerificationError as exc:
        raise EvidenceError(str(exc)) from exc
    world = cast(dict, report["baseline"])["world_sha256"]
    if world != cast(dict, report["candidate"])["world_sha256"]:
        raise EvidenceError("Keep the same world for Windows control and changed trials")

    settings = set()
    statuses = set()
    cohorts = {}
    remaining = MAX_REPORT_BYTES
    for condition, group, invocation in (("control", pins.baseline, control), ("changed", pins.candidate, changed)):
        counts = dict.fromkeys(_OPERATIONS, 0)
        trials = []
        for run in group:
            trial = _review_trial(
                root, run.experiment_id, manifest_sha256=run.manifest_sha256, application=application[0],
                application_sha256=application[1], invocation=invocation[0], invocation_sha256=invocation[1],
                condition=condition, user_sid_sha256=user_sid_sha256,
            )
            settings.add(trial.setting)
            if len(settings) != 1:
                raise EvidenceError("Keep the same computer, image, directory and command quoting across the study")
            remaining -= len(canonical_json(trial.receipt))
            if remaining < 0:
                raise EvidenceError(_LIMIT)
            trials.append(trial.receipt)
            statuses.add(trial.receipt["profile_status"])
            for operation in trial.operations:
                if operation in counts:
                    counts[operation] += 1
        cohorts[condition] = {"trials": trials, "observed_runs": counts}
    status = "divergent" if "divergent" in statuses else "incomplete" if "incomplete" in statuses else "matching"
    result = {
        "schema_version": 1, "mode": "offline-windows-study", "report_sha256": pins.report_sha256,
        "application_sha256": application[1], "user_sid_sha256": user_sid_sha256, "world_sha256": world,
        "profile_status": status, "cohorts": cohorts, "evidence_status": "partial",
        "outcome": "unverified", "cleanup": "unverified", "containment": "unverified", "execution_allowed": False,
        "limitations": [
            "Counts describe trials with recorded operations. Zero cannot establish absence.",
            "Distinct process selections cannot establish independent executions or a causal effect.",
        ],
    }
    if len(canonical_json({"ok": True, **result})) + 1 > MAX_REPORT_BYTES:
        raise EvidenceError(_LIMIT)
    return result
