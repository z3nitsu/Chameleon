# SPDX-License-Identifier: GPL-3.0-or-later
"""Recover independent shared sessions from one operator-pinned inventory."""

from hashlib import sha256
from pathlib import Path
import re
import sys

from .application_capacity import MAX_GUESTS
from .application_deadline import DEFAULT_TIMEOUT, Deadline, Grant, ReadTimeout, WriteTimeout
from .application_roster import recover_shared
from .config import ConfigurationError, decode_json_object
from .operator_files import read_operator_file
from .virtualization import _canonical_path

_LIMIT = 256 * 1024
_ID = re.compile("[0-9a-f]{32}")
_PIN = re.compile("[0-9a-f]{64}")


def _inventory(raw: bytes, pin: str) -> list[dict]:
    if len(raw) > _LIMIT or sha256(raw).hexdigest() != pin:
        raise ConfigurationError("Recovery inventory does not match the reviewed bytes")
    try:
        data = decode_json_object(raw)
        groups = data["groups"]
        if (data.keys() != {"version", "groups"} or type(data["version"]) is not int
                or data["version"] != 1 or type(groups) is not list or not groups):
            raise ValueError
        sessions, runs = set(), set()
        roots = []
        for group in groups:
            if (type(group) is not dict or group.keys() != {"plan", "plan_sha256", "session", "members"}
                    or not _canonical_path(group["plan"]) or not _PIN.fullmatch(group["plan_sha256"])
                    or not _ID.fullmatch(group["session"]) or group["session"] in sessions
                    or type(group["members"]) is not list or not 1 <= len(group["members"]) <= MAX_GUESTS):
                raise ValueError
            sessions.add(group["session"])
            for member in group["members"]:
                if (type(member) is not dict or member.keys() != {"root", "run_id", "enrollment_sha256"}
                        or not _canonical_path(member["root"]) or not _PIN.fullmatch(member["enrollment_sha256"])
                        or not _ID.fullmatch(member["run_id"]) or member["run_id"] in runs):
                    raise ValueError
                runs.add(member["run_id"])
                roots.append(member["root"].split("/"))
        # Sort by component so a parent immediately precedes its first descendant.
        roots.sort()
        if any(child[:len(parent)] == parent for parent, child in zip(roots, roots[1:])):
            raise ValueError
        return groups
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigurationError("Invalid recovery inventory or overlapping sessions") from exc


def _reconcile(group: dict, grant: Grant) -> dict:
    session = group["session"]
    members = [(Path(item["root"]), item["run_id"]) for item in group["members"]]
    pins = {Path(item["root"]): item["enrollment_sha256"] for item in group["members"]}
    grant()
    try:
        report = recover_shared(Path(group["plan"]), group["plan_sha256"], session, members, enrollments=pins)
    except (ConfigurationError, OSError):
        return {"session": session, "status": "blocked"}
    status = "recovered" if report["recovered"] else "verified"
    return {"session": session, "status": status, "report": report}


def _coordinate(groups: list[dict], budget: Deadline) -> dict:
    results = []
    for group in groups:
        if budget.expired:
            result = {"session": group["session"], "status": "not_attempted"}
        else:
            try:
                result = budget.run(lambda grant: _reconcile(group, grant), writable=True, limit_writes=True)
            except (ReadTimeout, WriteTimeout):
                result = {"session": group["session"], "status": "timed_out"}
        results.append(result)
    return {"ok": all(item["status"] in ("recovered", "verified") for item in results), "groups": results}


def _read_selection(path: Path, pin: str) -> dict:
    raw = read_operator_file(path, limit=_LIMIT, label="recovery inventory", private=True)
    return {"groups": _inventory(raw, pin)}


def recover_groups(path: Path, pin: str, *, timeout: int = DEFAULT_TIMEOUT, group_timeout: int = 30) -> dict:
    """Validate every selection before allowing the first independent reconciliation."""
    if sys.platform != "linux":
        raise ConfigurationError("Group recovery requires Linux")
    try:
        budget = Deadline(timeout, group_timeout)
        selection = budget.run(lambda _: _read_selection(path, pin))
        return budget.report(_coordinate(selection["groups"], budget))
    except OSError as exc:
        raise ConfigurationError("Group recovery supervision failed. Verify storage before retrying") from exc
