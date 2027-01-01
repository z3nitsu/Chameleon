# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce one strict comparison and check its Windows observation trials."""

from pathlib import Path
from typing import Sequence, cast

from .comparison import MAX_REPORT_BYTES
from .comparison_verification import ReportVerificationError, _parse_saved_report, _read_report, _reproduce
from .evidence_manifest import EvidenceError, _SHA256, canonical_json
from .windows_observation import TrialArchive, _BASE, _CHANGE, _review_trial
from .windows_observation_plan import check_collector_policy, computer_digest, read_observation_plan
from .windows_study_capture import TrialCapture, index_captures, index_preflights
from .windows_study_export import StudyApproval, StudyExport, index_approvals, index_exports
from .windows_study_trial import StudyTrialPin


_OPERATIONS = _BASE + _CHANGE + ("process-exit", "loopback-inbound", "unresolved-attempt")
_LIMIT = "Windows observation study exceeds the report byte limit"


def _by_trial(plan: dict | None, archives: Sequence[TrialArchive]) -> dict[str, TrialArchive]:
    if plan is None:
        raise EvidenceError("Windows archive review requires a pinned study plan")
    expected = set(plan["control_ids"] + plan["changed_ids"])
    indexed = {}
    for item in archives:
        if item.experiment_id not in expected or item.experiment_id in indexed:
            raise EvidenceError("Duplicate or unplanned Windows archive trial")
        if any(type(pin) is not str or not _SHA256.fullmatch(pin)
               for pin in (item.context_sha256, item.rendered_xml_sha256)):
            raise EvidenceError("Invalid Windows study archive digest")
        indexed[item.experiment_id] = item
    if indexed.keys() != expected:
        raise EvidenceError("Supply one archive for every planned Windows trial")
    if len({item.rendered_xml_sha256 for item in archives}) != len(indexed):
        raise EvidenceError("Each planned Windows trial requires a distinct archive rendering")
    return indexed


def review_study(
    root: Path, *, comparison: tuple[Path, str], application: tuple[Path, str],
    control: tuple[Path, str], changed: tuple[Path, str], user_sid_sha256: str,
    study_plan: tuple[Path, str] | None = None,
    archives: Sequence[TrialArchive] | None = None,
    captures: Sequence[TrialCapture] | None = None,
    exports: Sequence[StudyExport] | None = None,
    approvals: Sequence[StudyApproval] | None = None,
    preflights: Sequence[tuple[str, str]] | None = None,
    collector_files: tuple[Path, Path] | None = None,
) -> dict[str, object]:
    """Count trials with a recorded operation. Missing observations cannot establish absence."""
    if any(not isinstance(pin, str) or not _SHA256.fullmatch(pin)
           for pin in (comparison[1], application[1], control[1], changed[1], user_sid_sha256)):
        raise EvidenceError("Invalid Windows study digest")
    plan = None if study_plan is None else read_observation_plan(*study_plan)
    sources = {} if archives is None else _by_trial(plan, archives)
    decisions = {}
    if exports is not None:
        if captures is not None or preflights is None:
            raise EvidenceError("Review Windows exports with all preflight digests and without separate captures")
        observations = index_exports(plan, sources, exports)
        if approvals is not None:
            decisions = index_approvals(observations, approvals)
    else:
        if approvals is not None:
            raise EvidenceError("Review site approvals with the corresponding Windows exports")
        observations = {} if captures is None else index_captures(plan, set(sources), captures)
    if (preflights is None) != (collector_files is None) or (
        collector_files is not None and (
            not isinstance(collector_files, tuple) or len(collector_files) != 2
            or not all(isinstance(path, Path) for path in collector_files)
        )
    ):
        raise EvidenceError("Supply the reviewed Windows collector files together with all preflight digests")
    reviews = {} if preflights is None else index_preflights(set(observations), preflights)
    if plan is not None:
        if "collector_window" in plan and archives is None:
            raise EvidenceError("Supply every planned Windows archive to verify the recorded Sysmon profile")
        inputs = plan["inputs"]
        if (inputs["application_sha256"] != application[1] or inputs["user_sid_sha256"] != user_sid_sha256
                or inputs["control_invocation_sha256"] != control[1] or inputs["changed_invocation_sha256"] != changed[1]):
            raise EvidenceError("Application, account or invocation differs from the Windows study plan")
    try:
        saved = _parse_saved_report(_read_report(comparison[0]))
        pins = saved.verification
        if pins.report_sha256 != comparison[1]:
            raise EvidenceError("The Windows study comparison differs from the pinned digest")
        if pins.kind != "strict" or len(pins.baseline) < 2:
            raise EvidenceError("Use a strict comparison with at least two Windows controls and one changed trial")
        if plan is not None and (
            [run.experiment_id for run in pins.baseline] != plan["control_ids"]
            or [run.experiment_id for run in pins.candidate] != plan["changed_ids"]
        ):
            raise EvidenceError("Control or changed trials differ from the Windows study plan")
        report = _reproduce(saved, root, None).for_analysis()
    except ReportVerificationError as exc:
        raise EvidenceError(str(exc)) from exc
    world = cast(dict, report["baseline"])["world_sha256"]
    if world != cast(dict, report["candidate"])["world_sha256"]:
        raise EvidenceError("Keep the same world for Windows control and changed trials")
    if plan is not None and (
        world != plan["world_sha256"] or cast(dict, report["comparison_identity"])["lab"] != plan["lab"]
    ):
        raise EvidenceError("World or lab identity differs from the Windows study plan")

    inventories = {item.experiment_id: item.inventory() for item in observations.values() if isinstance(item, StudyExport)}
    decision_files = {run: item.inventory() for run, item in decisions.items()}
    settings = set()
    statuses = set()
    cohorts = {}
    selections = {}
    guest_captures = {}
    archive_digests = set()
    collector_policies = set()
    archive_queries = set()
    remaining = MAX_REPORT_BYTES
    for condition, group, invocation in (("control", pins.baseline, control), ("changed", pins.candidate, changed)):
        counts = dict.fromkeys(_OPERATIONS, 0)
        trials = []
        for run in group:
            trial = _review_trial(
                root, run.experiment_id, manifest_sha256=run.manifest_sha256, application=application[0],
                application_sha256=application[1], invocation=invocation[0], invocation_sha256=invocation[1],
                condition=condition, user_sid_sha256=user_sid_sha256,
                archive=sources.get(run.experiment_id),
            )
            settings.add(trial.setting)
            if plan is not None and computer_digest(trial.setting[0]) != plan["inputs"]["computer_sha256"]:
                raise EvidenceError("Recorded computer differs from the Windows study plan")
            if len(settings) != 1:
                raise EvidenceError("Keep the same computer, image, directory, command quoting, recorded launch user "
                                    "and integrity level across the study")
            remaining -= len(canonical_json(trial.receipt))
            if trial.selection is not None:
                if plan is None:
                    raise EvidenceError("Windows archive review requires a pinned study plan")
                window = trial.selection["collector_window"]
                check_collector_policy(plan, window["policy"], window.get("collector_config_sha256"),
                                       has_prelaunch="prelaunch" in window)
                collector_policies.add((window["policy"], "prelaunch" in window))
                if len(collector_policies) != 1:
                    raise EvidenceError("Use the same Sysmon collector window policy and prelaunch checks for every trial")
                archive_queries.add(trial.selection["policy"])
                if len(archive_queries) != 1:
                    raise EvidenceError("Use the same Sysmon archive query for every trial")
                digest = trial.selection["source_trace_sha256"]
                if digest in archive_digests:
                    raise EvidenceError("Each planned Windows trial requires a distinct archive")
                archive_digests.add(digest)
                selections[run.experiment_id] = trial.selection
                remaining -= len(canonical_json(trial.selection))
                if observations and study_plan is not None:
                    observation = observations[run.experiment_id]
                    preflight = None
                    if collector_files is not None:
                        if trial.setting[4] != "medium":
                            raise EvidenceError("Windows preflight review requires a recorded Medium integrity launch")
                        prepared = StudyTrialPin(
                            study_plan=study_plan, experiment_id=run.experiment_id, trial_sha256=observation.trial_sha256,
                            application=application[0], control=control[0], changed=changed[0],
                            collector=collector_files[0], collector_config=collector_files[1],
                        )
                        preflight = (prepared, reviews[run.experiment_id])
                    if isinstance(observation, StudyExport):
                        if preflight is None:
                            raise EvidenceError("Missing Windows export preflight")
                        capture = observation.reproduce(
                            trial=preflight[0], preflight_sha256=preflight[1],
                            computer=trial.computer, selection=trial.selection,
                            approval=decisions.get(run.experiment_id),
                        )
                    else:
                        capture = observation.reproduce(
                            study_plan=study_plan, application=application, computer=trial.computer,
                            inputs=plan["inputs"], selection=trial.selection, preflight=preflight,
                        )
                    guest_captures[run.experiment_id] = capture
                    remaining -= len(canonical_json(capture))
            if remaining < 0:
                raise EvidenceError(_LIMIT)
            trials.append(trial.receipt)
            statuses.add(trial.receipt["profile_status"])
            for operation in trial.operations:
                if operation in counts:
                    counts[operation] += 1
        cohorts[condition] = {"trials": trials, "observed_runs": counts}
    status = "divergent" if "divergent" in statuses else "incomplete" if "incomplete" in statuses else "matching"
    window_limit = (
        "Collector windows remain unverified. Reproduce each archive selection from its pinned source."
        if archives is None else
        "Reproduced archive selections cannot establish uninterrupted delivery, active policy or guest identity."
    )
    result = {
        "schema_version": 1, "mode": "offline-windows-study", "report_sha256": pins.report_sha256,
        "application_sha256": application[1], "user_sid_sha256": user_sid_sha256, "world_sha256": world,
        "profile_status": status, "cohorts": cohorts, "evidence_status": "partial",
        "outcome": "unverified", "cleanup": "unverified", "containment": "unverified", "execution_allowed": False,
        "limitations": [
            "Counts describe trials with recorded operations. Zero cannot establish absence.",
            "Distinct process selections cannot establish independent executions or a causal effect.",
            window_limit,
        ],
    }
    if study_plan is not None:
        result.update(schema_version=2, plan_sha256=study_plan[1])
    if archives is not None:
        if selections.keys() != sources.keys():
            raise EvidenceError("Incomplete Windows study archive verification")
        result.update(schema_version=3, archive_selections=selections)
    if captures is not None:
        if guest_captures.keys() != sources.keys():
            raise EvidenceError("Incomplete Windows study guest capture verification")
        result.update(schema_version=4, guest_captures=guest_captures)
        result["limitations"].append(
            "Guest observations cannot authenticate the service instance, preparation, restore or capture time."
        )
    if preflights is not None:
        result.update(schema_version=5)
        result["limitations"].append(
            "Reproduced preflight reports cannot prove file custody, actual account privileges or launch identity."
        )
    if exports is not None:
        if guest_captures.keys() != sources.keys():
            raise EvidenceError("Incomplete Windows study export verification")
        if any(observations[run].inventory() != original for run, original in inventories.items()):
            raise EvidenceError("A retained Windows session changed during study review")
        # A later archive render can overlap an in-place edit without a visible metadata change.
        for run, decision in decisions.items():
            decision.read_pinned(guest_captures[run]["approval_sha256"])
        if any(decisions[run].inventory() != original for run, original in decision_files.items()):
            raise EvidenceError("A Windows site decision changed during study review")
        reported = sum("dispatch_sha256" in capture for capture in guest_captures.values())
        if reported not in (0, len(guest_captures)):
            raise EvidenceError("Use Windows dispatch reports for every trial or none")
        result.update(schema_version=7 if reported else 6, guest_exports=guest_captures)
        if reported:
            result["limitations"].append(
                "Matching guest dispatch and Sysmon records cannot independently prove application success."
            )
        if decisions:
            result.update(schema_version=8)
            result["limitations"].append(
                "Matching site records cannot establish caller identity, delivery of approval or exclusive use."
            )
        result["limitations"].append(
            "Reproduced exports cannot authenticate the sender, transfer time, service instance or live deployment."
        )
    if len(canonical_json({"ok": True, **result})) + 1 > MAX_REPORT_BYTES:
        raise EvidenceError(_LIMIT)
    return result
