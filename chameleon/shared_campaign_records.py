# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind repeated shared sessions to their group plans and per-machine comparisons."""

from collections.abc import Callable, Sequence
from pathlib import Path
import re
from threading import Event

from .application_campaign import ReportSink, _comparison, _digest, _inventory, _publish_report, _read, _verify_report
from .application_roster import _report, validate_group_plan
from .application_trace import _artifact_bytes, shared_template
from .comparison import MAX_RUNS_PER_COHORT
from .config import ConfigurationError, decode_json_object
from .controller import RunCancelled
from .evidence import EvidenceBundle
from .evidence_manifest import canonical_json

# At most eight 16-member group plans and 64 complete session summaries.
PLAN_LIMIT = 2 * 1024 * 1024
INDEX_LIMIT = 2 * 1024 * 1024
_ID = re.compile("[0-9a-f]{32}")
_FIELDS = ("run_id", "receipt_sha256", "run_ok", "outcome", "cleanup", "service_complete")


def check_counts(groups: Sequence, repeat: int) -> None:
    if not 2 <= len(groups) <= 8 or type(repeat) is not int or not 2 <= repeat <= MAX_RUNS_PER_COHORT:
        raise ConfigurationError("Require 2 to 8 shared groups and 2 to 8 sessions per group")


def campaign_plan(groups: list[dict], repeat: int) -> dict:
    """Fix the machine roster and all non-network inputs across policy changes."""
    if type(groups) is not list:
        raise ConfigurationError("Expected an ordered list of shared groups")
    check_counts(groups, repeat)
    baseline = None
    policies = set()
    for group in groups:
        machines = validate_group_plan(group)["machines"]
        if (group["version"] == 4) != (groups[0]["version"] == 4):
            raise ConfigurationError("Use version four for every group with individual service responses")
        identities = {name: shared_template(entry["plan"]) for name, entry in machines.items()}
        if baseline is None:
            baseline = identities
        if identities != baseline:
            raise ConfigurationError("Keep the same roster, guest inputs, environment, certificate and shaping layer")
        policy = canonical_json({name: entry["plan"]["service"] for name, entry in machines.items()})
        if policy in policies:
            raise ConfigurationError("Each group must change at least one network policy. Use repeats for controls")
        policies.add(policy)
    plan = {"schema_version": 1, "kind": "shared", "groups": groups, "repeat": repeat}
    if len(canonical_json(plan)) > PLAN_LIMIT:
        raise ConfigurationError("Shared campaign plan exceeds its size limit")
    return plan


def group_preview(group: dict) -> bytes:
    """Keep each plan directly usable by the existing roster and recovery commands."""
    return canonical_json({"ok": True, "execution_allowed": False, "plan": group,
                           "plan_sha256": _digest(canonical_json(group))})


def checkpoint(result: dict) -> dict:
    """Preserve available receipt pins before checking the barrier or exporting anything."""
    machines = {}
    for name, member in result["machines"].items():
        machines[name] = {key: member.get(key) for key in _FIELDS}
        machines[name]["run_ok"] = member["ok"]
    return {"plan_sha256": result["plan_sha256"], "session": result["session"], "machines": machines}


def roster(group: dict, attempt: dict, records: list[tuple[dict, bytes, str]]) -> dict:
    """Check the whole barrier and the association of each receipt with its named machine."""
    pin = _digest(canonical_json(group))
    binding = {"version": 1, "session": attempt["session"], "group_sha256": pin}
    if (not _ID.fullmatch(attempt["session"]) or attempt["plan_sha256"] != pin
            or attempt["machines"].keys() != group["machines"].keys()
            or any(receipt.get("service_session") != binding for receipt, _, _ in records)):
        raise ConfigurationError("Shared campaign session does not match its enrollment")
    report = _report(group, pin, records)
    expected = {}
    for name, member in report["machines"].items():
        if (member["cleanup"] != "retired" or not member["service_complete"]
                or member["outcome"] not in ("completed", "guest-nonzero", "guest-signal")):
            raise ConfigurationError("Shared campaign requires retired guests and complete service observations")
        expected[name] = {key: member[key] for key in _FIELDS}
    if canonical_json(attempt["machines"]) != canonical_json(expected) or report["session"] != attempt["session"]:
        raise ConfigurationError("Shared campaign checkpoint disagrees with the guest journals")
    return report


def _load_session(group: dict, raw: bytes, evidence: Path, runs: set[str]) -> tuple[dict, dict[str, EvidenceBundle]]:
    attempt = decode_json_object(raw)
    if (attempt.keys() != {"plan_sha256", "session", "machines"} or canonical_json(attempt) != raw
            or type(attempt["machines"]) is not dict or attempt["machines"].keys() != group["machines"].keys()):
        raise ConfigurationError("Incomplete shared session checkpoint")
    bundles, records = {}, []
    for name, item in attempt["machines"].items():
        run = item["run_id"]
        if not _ID.fullmatch(run) or run in runs:
            raise ConfigurationError("Shared campaign requires distinct application runs")
        runs.add(run)
        bundle = EvidenceBundle.open(evidence, run)
        # Membership checks consume nested admission and service facts. Verify
        # their journal structure and console projection before reading them.
        bundle.verify()
        artifacts = {a.artifact_id: a for a in bundle.manifest.artifacts}
        receipt = _artifact_bytes(bundle, artifacts["application-receipt"])
        plan = _artifact_bytes(bundle, artifacts["application-plan"])
        record = decode_json_object(receipt)
        if record["run_id"] != run or plan != canonical_json(group["machines"][name]["plan"]):
            raise ConfigurationError("Shared trace belongs to a different machine or run")
        records.append((record, plan, _digest(receipt)))
        bundles[name] = bundle
    report = roster(group, attempt, records)
    for name, bundle in bundles.items():
        report["machines"][name]["manifest_sha256"] = bundle.manifest.sha256
    return report, bundles


def assemble_shared(output: Path, evidence: Path, evidence_fd: int | Path, plan: dict, emit: ReportSink,
                    *, published: list[dict] | None = None, cancel: Event | None = None,
                    read_checkpoint: Callable[[Path], bytes] = _read) -> tuple[dict, set[str]]:
    """Reconstruct ordered rosters before comparing each machine across independent sessions."""
    raw = canonical_json(plan)
    if _read(output / "plan.json", PLAN_LIMIT) != raw:
        raise ConfigurationError("Shared campaign plan changed")
    files = {"plan.json"}
    runs, seen = set(), set()
    sessions, cohorts = [], []
    for number, group in enumerate(plan["groups"], 1):
        preview = f"group-{number:02}.json"
        files.add(preview)
        if _read(output / preview, 256 * 1024) != group_preview(group):
            raise ConfigurationError("Shared group recovery plan changed")
        cohort = {name: [] for name in sorted(group["machines"])}
        for _ in range(plan["repeat"]):
            if cancel is not None and cancel.is_set():
                raise RunCancelled("Shared campaign verification cancelled")
            path = f"session-{len(sessions) + 1:02}.json"
            files.add(path)
            report, bundles = _load_session(group, read_checkpoint(output / path), evidence, runs)
            if report["session"] in seen:
                raise ConfigurationError("Repeated shared service session identity")
            seen.add(report["session"])
            sessions.append(report)
            for name, bundle in bundles.items():
                cohort[name].append(bundle)
        cohorts.append(cohort)
    if published is not None and canonical_json(published) != canonical_json(sessions):
        raise ConfigurationError("Shared evidence changed after export")
    _inventory(evidence_fd, runs)
    comparisons = []
    baseline = cohorts[0]
    for number, cohort in enumerate(cohorts[1:], 2):
        for name in baseline:
            if cancel is not None and cancel.is_set():
                raise RunCancelled("Shared campaign comparison cancelled")
            # A machine can have several Slow Internet variants in one campaign.
            stem = f"comparison-{number:02}-{name}"
            pins = _comparison(output / stem, baseline[name], cohort[name], emit=emit)
            files.update((stem + ".json", stem + ".html"))
            comparisons.append({"machine": name, "baseline_group": 1, "candidate_group": number, **pins})
    return {"schema_version": 1, "kind": "shared", "plan_sha256": _digest(raw),
            "sessions": sessions, "comparisons": comparisons}, files


def campaign_index(output: Path, evidence: Path, reports_fd: int | Path, evidence_fd: int | Path, plan: dict,
                   *, published: list[dict] | None = None, cancel: Event | None = None,
                   inspect_json: Callable[[bytes], None] | None = None) -> dict:
    def verify(path: Path, content: bytes) -> None:
        _verify_report(path, content)
        if inspect_json is not None and path.suffix == ".json":
            # Project the reproduced bytes while both roots are locked. Never
            # reopen a report path after it has passed verification.
            inspect_json(content)

    emit = verify if published is None else _publish_report
    index, files = assemble_shared(output, evidence, evidence_fd, plan, emit, published=published, cancel=cancel)
    if published is None:
        files.add("campaign.json")
    _inventory(reports_fd, files)
    return index
