# SPDX-License-Identifier: GPL-3.0-or-later
"""Path-free campaign choices. Enrollment and execution approval stay with the operator."""

from pathlib import Path

from .application_campaign import _digest, _schedule
from .application_capacity import MAX_GUESTS
from .application_services import ServicePolicy
from .config import ConfigurationError, MAX_CONFIG_BYTES, decode_json_object
from .evidence_manifest import canonical_json
from .operator_files import read_operator_file
from .shared_campaign_records import check_counts

_FIELDS = {"version", "kind", "repeat"}
_MACHINE = {"id", "delay_ms", "loss_percent", "seed", "broken"}


def _shared_groups(groups: list, repeat: int) -> list[dict]:
    check_counts(groups, repeat)
    normalized = []
    roster = None
    seen = set()
    for group in groups:
        if (type(group) is not dict or group.keys() != {"machines"} or type(group["machines"]) is not list
                or not 1 <= len(group["machines"]) <= MAX_GUESTS):
            raise ConfigurationError("Expected a bounded shared machine roster")
        machines = {}
        for entry in group["machines"]:
            if type(entry) is not dict or entry.keys() != _MACHINE:
                raise ConfigurationError("Expected only a machine ID and its network policy")
            # The environment and certificate are supplied later by the private enrollment.
            policy = ServicePolicy("preview", entry["id"], "0" * 64, entry["delay_ms"], entry["loss_percent"],
                                   entry["seed"], entry["broken"])
            if policy.machine in machines:
                raise ConfigurationError("Duplicate machine ID in shared schedule")
            machines[policy.machine] = entry.copy()
        if roster is None:
            roster = set(machines)
        if machines.keys() != roster:
            raise ConfigurationError("Keep the same machines across shared groups")
        variant = {"machines": [machines[name] for name in sorted(machines)]}
        raw = canonical_json(variant)
        if raw in seen:
            raise ConfigurationError("Use repeats for identical shared groups")
        seen.add(raw)
        normalized.append(variant)
    return normalized


def validate_schedule(data: dict) -> dict:
    """Normalize machine order, preserving baseline and candidate order."""
    if (type(data) is not dict or type(data.get("version")) is not int or data["version"] != 1
            or type(data.get("kind")) is not str):
        raise ConfigurationError("Expected a version 1 campaign schedule")
    if data["kind"] == "standalone" and data.keys() == _FIELDS | {"worlds"} and type(data["worlds"]) is list:
        _schedule(tuple(data["worlds"]), data["repeat"])
        schedule = {**data, "worlds": data["worlds"].copy()}
        sessions = len(schedule["worlds"]) * schedule["repeat"]
        guests = sessions
    elif data["kind"] == "shared" and data.keys() == _FIELDS | {"groups"} and type(data["groups"]) is list:
        groups = _shared_groups(data["groups"], data["repeat"])
        schedule = {**data, "groups": groups}
        sessions = len(groups) * schedule["repeat"]
        guests = sessions * len(groups[0]["machines"])
    else:
        raise ConfigurationError("Expected standalone worlds or shared groups and a repeat count")
    return {"schedule": schedule, "schedule_sha256": _digest(canonical_json(schedule)),
            "guest_count": guests, "session_count": sessions, "execution_allowed": False}


def read_schedule(path: Path, kind: str) -> dict:
    raw = read_operator_file(path, limit=MAX_CONFIG_BYTES, label="campaign schedule", private=True)
    schedule = validate_schedule(decode_json_object(raw))["schedule"]
    if schedule["kind"] != kind:
        raise ConfigurationError("Campaign schedule does not match the requested command")
    return schedule
