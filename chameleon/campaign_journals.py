# SPDX-License-Identifier: GPL-3.0-or-later
"""Read only the installed lifecycle metadata of a campaign's active journals."""

from contextlib import ExitStack
import os
from pathlib import Path
import re
import stat
import sys

from . import boot_artifacts as boot
from .application_campaign import _digest, _distinct
from .application_integrity import JournalDamage, checked
from .application_recovery import (
    ACTIVE, CHECKPOINTS, STAGES, TLS_CHECKPOINTS, _read, _validate_prefix, journal_names, lock_root,
)
from .application_roster import _CONTEXT
from .config import ConfigurationError
from .evidence_manifest import canonical_json
from .operator_files import private_path

_ID = re.compile("[0-9a-f]{32}")


def _group(plan: dict, machine: str, manifest: bytes, start: dict) -> tuple[int, str | None]:
    if "groups" in plan:
        binding = start["service_session"]
        if (type(binding) is not dict or binding.keys() != {"version", "session", "group_sha256"}
                or type(binding["version"]) is not int or binding["version"] != 1
                or not _ID.fullmatch(binding["session"])):
            raise JournalDamage("Invalid active service session")
        # A member's policy can stay constant while a peer's changes.
        for index, group in enumerate(plan["groups"], 1):
            if (binding["group_sha256"] == _digest(canonical_json(group))
                    and manifest == canonical_json(group["machines"][machine]["plan"])):
                return index, binding["session"]
    else:
        for index, guest in enumerate(plan["guests"], 1):
            if manifest == canonical_json(guest):
                return index, None
    raise JournalDamage("Active guest differs from the reviewed campaign")


def _active(directory: int, flags: int, machine: str, plan: dict) -> tuple[dict, dict]:
    names = journal_names(directory)
    records = {name: _read(directory, flags, name) for name in ("start.json", "plan.json")}
    start = checked(records["start.json"], required=True)
    fields = {"run_id", "plan_sha256", "time_ns", "console_lease", "integrity"}
    if "groups" in plan:
        fields.add("service_session")
    if (start.keys() != fields or not _ID.fullmatch(start["run_id"])
            or type(start["time_ns"]) is not int or start["time_ns"] <= 0
            or start["plan_sha256"] != _digest(records["plan.json"])):
        raise JournalDamage("Invalid active guest identity")
    group, session = _group(plan, machine, records["plan.json"], start)

    # Check only the recorded lease. Never open, lock or sync the console.
    console = boot._entry_stat("console.raw", directory)
    lease = {"device": console.st_dev, "inode": console.st_ino}
    if (not stat.S_ISREG(console.st_mode) or stat.S_IMODE(console.st_mode) != 0o600
            or console.st_uid != os.geteuid() or console.st_nlink != 1
            or console.st_dev != os.fstat(directory).st_dev
            or canonical_json(lease) != canonical_json(start["console_lease"])):
        raise JournalDamage("Invalid active guest console identity")

    for stage in STAGES:
        name = stage + ".json"
        if name in names:
            records[name] = _read(directory, flags, name)
    stages = _validate_prefix(records.__getitem__, names, start["run_id"])
    times = [start["time_ns"], *(event["time_ns"] for event in stages.values())]
    if times != sorted(times):
        raise JournalDamage("Inconsistent active guest timestamps")
    if session and "admitted" in stages:
        facts = stages["admitted"]["facts"]
        if any(facts[key] != start["service_session"][key] for key in ("session", "group_sha256")):
            raise JournalDamage("Guest admission differs from its start record")
    for sequence in (CHECKPOINTS, TLS_CHECKPOINTS):
        saved = names.intersection(sequence)
        if saved and (not session or "admitted" not in stages or saved != set(sequence[:len(saved)])):
            raise JournalDamage("Inconsistent active guest checkpoint inventory")
    return {
        "machine": machine, "active": True, "group": group, "run_id": start["run_id"],
        "session": session, "stage": next(reversed(stages), "start"),
    }, stages


def _check_members(rows: list[dict], prefixes: list[dict]) -> None:
    active = [row for row in rows if row["active"]]
    owners = [p["owner"]["facts"] for p in prefixes if "owner" in p]
    admissions = [p["admitted"]["time_ns"] for p in prefixes if "admitted" in p]
    resumes = [p["resumed"]["time_ns"] for p in prefixes if "resumed" in p]
    if (len({(row["group"], row["session"]) for row in active}) > 1
            or len({row["run_id"] for row in active}) != len(active)
            or len({tuple(owner[k] for k in _CONTEXT) for owner in owners}) > 1
            or len({owner["pid"] for owner in owners}) != len(owners)
            or (resumes and (len(admissions) != len(active) or max(admissions) > min(resumes)))):
        raise JournalDamage("Active guests contradict the shared session")


def inspect_journals(
    stack: ExitStack, roots: dict[str, Path], plan: dict, destinations: list[list[boot._Directory]],
) -> list[dict]:
    """Hold every root lease in the caller's stack. Stages describe records only."""
    if sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Journal inspection requires an unprivileged Linux operator")
    roster = plan["groups"][0]["machines"].keys() if "groups" in plan else {"application"}
    if roots.keys() != roster:
        raise ConfigurationError("Require one journal root for every reviewed machine")
    locked = {name: lock_root(stack, private_path(roots[name], "journal")) for name in sorted(roots)}
    chains = [*destinations, *(chain for chain, _, _ in locked.values())]
    _distinct(chains)

    rows, prefixes = [], []
    for machine, (chain, dirs, flags) in locked.items():
        parent = chain[-1]
        try:
            info = boot._entry_stat(ACTIVE, parent.fd)
        except FileNotFoundError:
            rows.append({"machine": machine, "active": False})
            continue
        if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
                or info.st_uid != os.geteuid() or info.st_dev != parent.initial.st_dev):
            raise JournalDamage("Unsafe active guest directory")
        fd = os.open(ACTIVE, dirs, dir_fd=parent.fd)
        stack.callback(os.close, fd)
        active = [boot._Directory(ACTIVE, parent.fd, fd, info, True)]
        boot._check_chain(active)
        chains.append(active)
        row, stages = _active(fd, flags, machine, plan)
        rows.append(row)
        prefixes.append(stages)
    _check_members(rows, prefixes)
    for chain in chains:
        boot._check_chain(chain)
    return rows
