# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, path-independent projections of reviewed plans and provisional checkpoints."""

from pathlib import Path
import re
import stat

from .application_campaign import _digest, _read, reviewed_plan
from .application_services import RESPONSE_FIELDS, SHAPING_FIELDS
from .config import decode_json_object
from .evidence_manifest import canonical_json
from .shared_campaign_records import campaign_plan

_ID = re.compile("[0-9a-f]{32}")
_DIGEST = re.compile("[0-9a-f]{64}")
_OBSERVED = {"completed", "guest-nonzero", "guest-signal"}
_OUTCOMES = _OBSERVED | {
    "guest-refused", "guest-timeout", "guest-error", "invalid-console", "cancelled",
    "deadline", "provider-error", "incomplete", "unresolved", "interrupted",
}
_COMMON = {"run_id", "receipt_sha256", "run_ok", "outcome", "cleanup"}


def present(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError
    return True


def policies(plans: list[dict], shared: bool) -> list[dict]:
    result = []
    for number, plan in enumerate(plans, 1):
        machines = []
        if shared:
            for name, item in sorted(plan["machines"].items()):
                guest = item["plan"]
                allowed = SHAPING_FIELDS | RESPONSE_FIELDS | {"broken", "http_outage"}
                fields = {k: v for k, v in guest["service"].items() if k in allowed}
                machines.append({"machine": name, "world": guest["world"], **fields})
        else:
            machines.append({"machine": "application", "world": plan["world"]})
        result.append({"number": number, "machines": machines, "plan_sha256": _digest(canonical_json(plan))})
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


def read_checkpoints(output: Path, shared: bool, total: int) -> list[bytes]:
    prefix = "session" if shared else "attempt"
    checkpoints = []
    for number in range(1, total + 1):
        path = output / f"{prefix}-{number:02}.json"
        if present(path):
            if number != len(checkpoints) + 1:
                raise ValueError
            checkpoints.append(_read(path))
    return checkpoints


def sessions_for_plan(plans: list[dict], repeat: int, shared: bool, records: list[bytes] | list[dict], *,
                      verified: bool = False) -> list[dict]:
    sessions = []
    runs, origins = set(), set()
    for position, item in enumerate(records):
        group = position // repeat
        plan = plans[group]
        if not verified:
            raw = item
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
            record = item
        if shared:
            _unique(record["session"], origins)
            roster = record["machines"]
        else:
            roster = {"application": record}
        members = [_member(name, member, shared, runs, verified) for name, member in sorted(roster.items())]
        sessions.append({"number": position + 1, "group": group + 1,
                         "session": record.get("session"), "members": members})
    return sessions


def checked_plan(raw: bytes, pin: str) -> dict:
    if _digest(raw) != pin:
        raise ValueError
    saved = decode_json_object(raw)
    plan = campaign_plan(saved["groups"], saved["repeat"]) if saved.get("kind") == "shared" else reviewed_plan(saved)
    if canonical_json(plan) != raw:
        raise ValueError
    return plan


def needs_attention(session: dict, shared: bool) -> bool:
    return any(member["cleanup"] != "retired" or member["outcome"] not in _OBSERVED
               or (shared and not member["service_complete"]) for member in session["members"])
