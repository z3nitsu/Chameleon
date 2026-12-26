# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect a stopped campaign under its directory leases. Never publish or dispatch."""

from contextlib import ExitStack
import os
from pathlib import Path
import sys

from . import boot_artifacts as boot
from .application_campaign import _ERRORS, _digest, _distinct, _read, load_attempt
from .application_capacity import MAX_GUESTS
from .application_deadline import DEFAULT_TIMEOUT, Deadline
from .application_integrity import StorageQuarantined
from .application_recovery import lock_root
from .application_storage import ReadOnlyJournal, journal_capacity
from .campaign_journals import inspect_journals
from .campaign_progress import _DIGEST, checked_plan, needs_attention, present, read_checkpoints, sessions_for_plan
from .config import ConfigurationError
from .evidence_manifest import canonical_json
from .operator_files import private_path
from .shared_campaign_records import PLAN_LIMIT, _load_session, group_preview


def _exports(checkpoints: list[bytes], evidence: Path, directory: int, sessions: list[dict], plans: list[dict],
             shared: bool) -> list[dict]:
    expected = {m["run_id"] for s in sessions for m in s["members"] if m["run_id"] is not None}
    found = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name not in expected or not entry.is_dir(follow_symlinks=False):
                raise ConfigurationError("Unexpected evidence directory entry")
            found.add(entry.name)
    results = []
    seen = set()
    for row, raw in zip(sessions, checkpoints, strict=True):
        missing = [m["machine"] for m in row["members"] if m["run_id"] not in found]
        if missing:
            # Never certify a partial roster from the available subset.
            state = "missing" if len(missing) == len(row["members"]) else "partial"
        else:
            plan = plans[row["group"] - 1]
            try:
                if shared:
                    _load_session(plan, raw, evidence, seen)
                else:
                    _, bundle = load_attempt(evidence, plan, raw, seen)
                    bundle.verify()
                state = "matched"
            except (*_ERRORS, AttributeError):
                state = "unverifiable"
        results.append({**row, "evidence": state, "missing_machines": missing, "attention": needs_attention(row, shared)})
    return results


def _group_status(output: Path, groups: list[dict]) -> list[dict]:
    result = []
    for number, group in enumerate(groups, 1):
        path = output / f"group-{number:02}.json"
        state = "missing"
        if present(path):
            state = "matched" if _read(path, 256 * 1024) == group_preview(group) else "mismatch"
        result.append({"group": number, "group_sha256": _digest(canonical_json(group)), "preview": state})
    return result


def _correlate(journals: list[dict], sessions: list[dict]) -> None:
    # The same reviewed plan can be launched more than once. Never assign an
    # uncheckpointed active run to this invocation by plan or machine alone.
    by_run = {m["run_id"]: (s, m) for s in sessions for m in s["members"] if m["run_id"]}
    by_session = {s["session"]: s for s in sessions if s["session"]}
    for row in journals:
        if not row["active"]:
            continue
        match = by_run.get(row["run_id"])
        checkpoint = by_session.get(row["session"])
        if match:
            saved, member = match
            # The controller moves a finalized journal out of active before
            # returning its receipt. Only a dispatched, unconfirmed run stays.
            if (member["machine"] != row["machine"] or saved["group"] != row["group"]
                    or saved["session"] != row["session"] or member["cleanup"] != "unconfirmed"
                    or row["stage"] in ("start", "retired")):
                raise ConfigurationError("Active guest contradicts the campaign checkpoint")
        elif checkpoint:
            member = next(m for m in checkpoint["members"] if m["machine"] == row["machine"])
            if (checkpoint["group"] != row["group"] or member["run_id"] is not None
                    or member["outcome"] != "unresolved" or member["cleanup"] != "unconfirmed"):
                raise ConfigurationError("Active session contradicts the campaign checkpoint")
        row["checkpoint"] = match[0]["number"] if match else None


def _inspect(output: Path, evidence: Path, pin: str, journals: dict[str, Path]) -> dict:
    with ExitStack() as stack:
        reports, _, _ = lock_root(stack, output)
        bundles, _, _ = lock_root(stack, evidence)
        _distinct([reports, bundles])
        raw = _read(output / "plan.json", PLAN_LIMIT)
        plan = checked_plan(raw, pin)
        shared = "groups" in plan
        plans, repeat = plan["groups" if shared else "guests"], plan["repeat"]
        total = len(plans) * repeat
        checkpoints = read_checkpoints(output, shared, total)
        sessions = sessions_for_plan(plans, repeat, shared, checkpoints)
        prefix = "session" if shared else "attempt"
        expected = {f"{prefix}-{i + 1:02}.json" for i in range(len(sessions))}
        with os.scandir(reports[-1].fd) as entries:
            for count, item in enumerate(entries, 1):
                # At most 8 previews, 64 sessions and 112 pairs of reports.
                if count > 320 or (item.name.startswith(("session-", "attempt-")) and item.name not in expected):
                    raise ConfigurationError("Unexpected campaign inventory")
        groups = _group_status(output, plans) if shared else []
        exports = _exports(checkpoints, evidence, bundles[-1].fd, sessions, plans, shared)
        published = present(output / "campaign.json")
        active, storage = None, None
        if journals:
            active = inspect_journals(stack, journals, plan, [reports, bundles])
            _correlate(active, sessions)
            # Estimate one roster in isolation. Sampling or reserving slots
            # through the launch controller would change coordination state.
            try:
                storage = journal_capacity([journals[name].absolute() for name in sorted(journals)])
            except ReadOnlyJournal:
                storage = {"fits": None, "reason": "read-only"}
            except StorageQuarantined:
                storage = {"fits": None, "reason": "quarantined"}
            except ConfigurationError:
                storage = {"fits": None}
        if (_read(output / "plan.json", PLAN_LIMIT) != raw or read_checkpoints(output, shared, total) != checkpoints
                or (shared and _group_status(output, plans) != groups)):
            raise ConfigurationError("Campaign records changed")
        for chain in (reports, bundles):
            boot._check_chain(chain)
        issues = []
        if any(g["preview"] != "matched" for g in groups):
            issues.append("group-preview")
        if active and any(row["active"] for row in active):
            issues.append("active-journal")
        if storage is not None and storage["fits"] is not True:
            issues.append("journal-capacity-unavailable" if storage["fits"] is None else "insufficient-journal-capacity")
        if any(row["attention"] for row in exports):
            issues.append("guest-or-service-incomplete")
        if any(row["evidence"] != "matched" for row in exports):
            issues.append("evidence-incomplete")
        if len(sessions) < total:
            issues.append("missing-checkpoints")
        if not published:
            issues.append("index-absent")
        return {
            "schema_version": 1, "ok": True, "execution_allowed": False, "campaign_verified": False,
            "plan_sha256": pin, "kind": "shared" if shared else "standalone",
            "scheduled_sessions": total, "recorded_sessions": len(sessions), "index_present": published,
            "first_unrecorded": None if len(sessions) == total else {
                "number": len(sessions) + 1, "group": len(sessions) // repeat + 1,
            },
            "issues": issues, "groups": groups, "sessions": exports, "journals": active, "journal_capacity": storage,
        }


def diagnose_campaign(output: Path, evidence: Path, plan_sha256: str, *,
                      journals: list[tuple[str, str]] | None = None, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Bound all campaign and optional journal I/O in one read-only worker."""
    if sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Campaign diagnosis requires an unprivileged Linux operator")
    if type(plan_sha256) is not str or not _DIGEST.fullmatch(plan_sha256):
        raise ConfigurationError("Require the reviewed campaign plan SHA-256")
    if journals and (len(journals) > MAX_GUESTS or len({name for name, _ in journals}) != len(journals)):
        raise ConfigurationError("Supply each enrolled machine once")

    def inspect(_grant) -> dict:
        try:
            roots = {name: Path(path) for name, path in journals or ()}
            return _inspect(private_path(output, "reports"), private_path(evidence, "evidence"), plan_sha256, roots)
        except BlockingIOError:
            raise ConfigurationError("Campaign or journal directories are busy. Check the controller before retrying") from None
        except (*_ERRORS, AttributeError):
            raise ConfigurationError("Cannot diagnose campaign. Check the plan pin, private directories, checkpoints "
                                     "and journal membership") from None

    try:
        deadline = Deadline(timeout, timeout)
        return deadline.report(deadline.run(inspect))
    except OSError:
        raise ConfigurationError("Campaign diagnosis supervision failed") from None
