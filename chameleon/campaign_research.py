# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only projections of an operator-enrolled campaign, including partial runs."""

import os
from pathlib import Path
import re
import stat
import sys
from time import sleep

from .application_campaign import _ERRORS, _digest, _index, _read, reviewed_plan
from .config import decode_json_object
from .evidence_manifest import canonical_json
from .research_api import ResearchAPIError, ResearchProblem, _EvidenceRoot
from .shared_campaign_records import INDEX_LIMIT, PLAN_LIMIT, campaign_index, campaign_plan

_ID = re.compile("[0-9a-f]{32}")
_DIGEST = re.compile("[0-9a-f]{64}")
_OBSERVED = {"completed", "guest-nonzero", "guest-signal"}
_OUTCOMES = _OBSERVED | {
    "guest-refused", "guest-timeout", "guest-error", "invalid-console", "cancelled",
    "deadline", "provider-error", "incomplete", "unresolved", "interrupted",
}
_COMMON = {"run_id", "receipt_sha256", "run_ok", "outcome", "cleanup"}


def _present(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError
    return True


def _policies(plans: list[dict], shared: bool) -> list[dict]:
    result = []
    for number, plan in enumerate(plans, 1):
        machines = []
        if shared:
            for name, item in sorted(plan["machines"].items()):
                guest = item["plan"]
                fields = {k: guest["service"][k] for k in ("delay_ms", "loss_percent", "broken", "seed")}
                machines.append({"machine": name, "world": guest["world"], **fields})
        else:
            machines.append({"machine": "application", "world": plan["world"]})
        result.append({"number": number, "machines": machines})
    return result


def _unique(value: str, seen: set[str]) -> None:
    if not _ID.fullmatch(value) or value in seen:
        raise ValueError
    seen.add(value)


def _member(name: str, item: dict, shared: bool, runs: set[str], verified: bool) -> dict:
    outcome, cleanup = item["outcome"], item["cleanup"]
    if (outcome not in _OUTCOMES or cleanup not in ("not-started", "retired", "unconfirmed")
            or item["run_ok"] is not (outcome == "completed")
            or (outcome in _OBSERVED and cleanup != "retired")):
        raise ValueError
    if item["run_id"] is None and item["receipt_sha256"] is None:
        if verified or not shared or cleanup == "retired" or outcome not in ("unresolved", "cancelled"):
            raise ValueError
    else:
        _unique(item["run_id"], runs)
        if not _DIGEST.fullmatch(item["receipt_sha256"]):
            raise ValueError
    service = item.get("service_complete")
    if shared and type(service) is not bool and not (service is None and item["run_id"] is None):
        raise ValueError
    member = {"machine": name, "run_id": item["run_id"], "run_ok": item["run_ok"],
              "outcome": outcome, "cleanup": cleanup, "service_complete": service}
    if verified:
        member["manifest_sha256"] = item["manifest_sha256"]
        if shared:
            member["observations"] = item["observations"]
            if "packet_queue" in item:
                member["packet_queue"] = item["packet_queue"]
    return member


def _sessions(output: Path, plans: list[dict], repeat: int, shared: bool, index: dict | None) -> list[dict]:
    sessions = []
    runs, origins = set(), set()
    prefix = "session" if shared else "attempt"
    records = None if index is None else index["sessions" if shared else "runs"]
    for position in range(len(plans) * repeat):
        group = position // repeat
        plan = plans[group]
        if records is None:
            path = output / f"{prefix}-{position + 1:02}.json"
            if not _present(path):
                if any(_present(output / f"{prefix}-{i:02}.json")
                       for i in range(position + 2, len(plans) * repeat + 1)):
                    raise ValueError
                break
            raw = _read(path)
            record = decode_json_object(raw)
            if canonical_json(record) != raw or record["plan_sha256"] != _digest(canonical_json(plan)):
                raise ValueError
            if shared:
                if (record.keys() != {"session", "machines", "plan_sha256"}
                        or record["machines"].keys() != plan["machines"].keys()
                        or any(item.keys() != _COMMON | {"service_complete"} for item in record["machines"].values())):
                    raise ValueError
            elif record.keys() != _COMMON | {"plan_sha256", "world"} or record["world"] != plan["world"]:
                raise ValueError
        else:
            record = records[position]
        if shared:
            _unique(record["session"], origins)
            roster = record["machines"]
        else:
            roster = {"application": record}
        members = [_member(name, item, shared, runs, records is not None) for name, item in sorted(roster.items())]
        sessions.append({"number": position + 1, "group": group + 1,
                         "session": record.get("session"), "members": members})
    return sessions


class CampaignReader:
    """Keep filesystem enrollment separate from path-free browser requests."""

    def __init__(self, root: Path | None, pin: str | None, evidence: _EvidenceRoot, *others: _EvidenceRoot | None):
        if root is None or type(pin) is not str or not _DIGEST.fullmatch(pin):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Provide a campaign directory and reviewed plan SHA-256.")
        self.output = _EvidenceRoot(root)
        self.evidence = evidence
        self.pin = pin
        output = self.output.path
        if Path(root).absolute() != output or any(
            other and (other._identity == self.output._identity or output in other.path.parents or other.path in output.parents)
            for other in (evidence, *others)
        ):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Use a separate campaign output directory.")
        try:
            self._check()
        except OSError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Campaign directories are unavailable.") from None

    def _check(self) -> None:
        for root in (self.output, self.evidence):
            root.check()
            if sys.platform == "linux":
                info = root.path.lstat()
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Campaign directories must be private.")

    def read(self, digest: str | None = None) -> dict:
        if digest is not None and (type(digest) is not str or not _DIGEST.fullmatch(digest)):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Provide the campaign SHA-256.")
        try:
            self._check()
            summary = self._progress() if digest is None else self._snapshot(digest)
            self._check()
            return summary
        except (*_ERRORS, AttributeError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Campaign records are unavailable or failed verification.") from None

    def _progress(self) -> dict:
        # Protected file reads also check the parent directory. A concurrent
        # publication can invalidate a read of an otherwise unchanged record.
        for delay in (0.01, 0.03):
            before = self.output.path.lstat()
            try:
                return self._snapshot(None)
            except _ERRORS:
                self._check()
                after = self.output.path.lstat()
                if (before.st_mtime_ns, before.st_ctime_ns) == (after.st_mtime_ns, after.st_ctime_ns):
                    raise
                sleep(delay)
        return self._snapshot(None)

    def _snapshot(self, digest: str | None) -> dict:
        output, evidence = self.output.path, self.evidence.path
        header = {"configured": True, "plan_sha256": self.pin}
        path = output / "plan.json"
        if digest is None and not _present(path):
            with os.scandir(output) as entries:
                if next(entries, None) is None:
                    return {**header, "phase": "waiting"}
        raw = _read(path, PLAN_LIMIT)
        if _digest(raw) != self.pin:
            raise ValueError
        saved = decode_json_object(raw)
        shared = saved.get("kind") == "shared"
        plan = campaign_plan(saved["groups"], saved["repeat"]) if shared else reviewed_plan(saved)
        if canonical_json(plan) != raw:
            raise ValueError
        plans, repeat = plan["groups" if shared else "guests"], plan["repeat"]
        final = output / "campaign.json"
        published = _present(final)
        index, comparisons = None, []
        if digest is not None:
            frozen = _read(final, INDEX_LIMIT)
            if _digest(frozen) != digest:
                raise ValueError
            if shared:
                index = campaign_index(output, evidence, output, evidence, plan)
            else:
                index = _index(output, evidence, output, evidence, plan, published_runs=None)
            if canonical_json(index) != frozen or _read(final, INDEX_LIMIT) != frozen:
                raise ValueError
            for item in index["comparisons"]:
                candidate = item["candidate_group"] if shared else plan["worlds"].index(item["candidate"]) + 1
                comparisons.append({"machine": item.get("machine", "application"), "baseline_group": 1,
                                    "candidate_group": candidate, "report_sha256": item["report_sha256"]})
            header["campaign_sha256"] = digest
        sessions = _sessions(output, plans, repeat, shared, index)
        if published and len(sessions) != len(plans) * repeat:
            raise ValueError
        phase = "published" if published else "partial"
        if any(m["cleanup"] != "retired" or m["outcome"] not in _OBSERVED or (shared and not m["service_complete"])
               for session in sessions for m in session["members"]):
            phase = "attention"
        if _read(path, PLAN_LIMIT) != raw:
            raise ValueError
        return {**header, "phase": "verified" if index is not None else phase,
                "kind": "shared" if shared else "standalone", "repeat": repeat,
                "layer": ("packet" if plans[0]["version"] == 2 else "response") if shared else "standalone",
                "groups": _policies(plans, shared), "sessions": sessions, "comparisons": comparisons}
