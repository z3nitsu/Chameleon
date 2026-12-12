# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode a portable selection of recorded world cohorts and evidence pins."""

from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path

from .config import ConfigurationError, read_json_object
from .evidence_manifest import _RUN_ID, _SHA256, canonical_json
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity, _ifindex
from .worlds import WORLD_NAMES


_MAX_RUNS_PER_WORLD = 8
_MAX_RUNS = 16


@dataclass(frozen=True, slots=True)
class RepeatabilityRun:
    experiment_id: str
    manifest_sha256: str
    dns_scope: tuple[NetworkNamespaceIdentity, int] | None


@dataclass(frozen=True, slots=True)
class RepeatabilityWorld:
    name: str
    world_sha256: str
    runs: tuple[RepeatabilityRun, ...]


@dataclass(frozen=True, slots=True)
class WorldRepeatabilityPlan:
    worlds: tuple[RepeatabilityWorld, ...]
    sha256: str

    def to_dict(self) -> dict[str, object]:
        """Return the path-independent version 1 selection document."""
        return _plan_document(self.worlds)


def _fields(value: object, label: str, keys: set[str]) -> dict[str, object]:
    if type(value) is not dict or value.keys() != keys:
        raise ConfigurationError(f"{label} must contain exactly its version 1 fields")
    return value


def _digest(value: object, label: str) -> str:
    if type(value) is not str or _SHA256.fullmatch(value) is None:
        raise ConfigurationError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _dns_scope(value: object, name: str) -> tuple[NetworkNamespaceIdentity, int] | None:
    if value is None:
        return None
    if name == "blackout":
        raise ConfigurationError("Blackout repeatability runs require a null DNS scope")
    scope = _fields(value, "DNS scope", {"boot_id", "device", "inode", "analysis_ifindex"})
    ifindex = scope["analysis_ifindex"]
    if not _ifindex(ifindex):
        raise ConfigurationError("DNS scope requires a positive Linux interface index")
    try:
        namespace = NetworkNamespaceIdentity(boot_id=scope["boot_id"], device=scope["device"], inode=scope["inode"])
    except LinkTopologyError as exc:
        raise ConfigurationError(str(exc)) from exc
    return namespace, ifindex


def _run_identifier(identifier: object) -> str:
    if type(identifier) is not str or _RUN_ID.fullmatch(identifier) is None:
        raise ConfigurationError("Repeatability run requires a canonical lowercase experiment ID")
    return identifier


def _require_cohort_size(name: str, count: int, preceding: int) -> None:
    minimum = 3 if name == "blackout" else 1
    if not minimum <= count <= _MAX_RUNS_PER_WORLD:
        raise ConfigurationError(f"{name} requires {minimum} through {_MAX_RUNS_PER_WORLD} repeatability runs")
    if preceding + count > _MAX_RUNS:
        raise ConfigurationError(f"A repeatability plan permits at most {_MAX_RUNS} total runs")


def _run(value: object, name: str) -> RepeatabilityRun:
    run = _fields(value, "Repeatability run", {"experiment_id", "manifest_sha256", "dns_scope"})
    return RepeatabilityRun(
        _run_identifier(run["experiment_id"]), _digest(run["manifest_sha256"], "Manifest digest"), _dns_scope(run["dns_scope"], name),
    )


def _run_document(run: RepeatabilityRun) -> dict[str, object]:
    scope = None
    if run.dns_scope is not None:
        namespace, ifindex = run.dns_scope
        scope = {**asdict(namespace), "analysis_ifindex": ifindex}
    return {"experiment_id": run.experiment_id, "manifest_sha256": run.manifest_sha256, "dns_scope": scope}


def _plan_document(worlds: tuple[RepeatabilityWorld, ...]) -> dict[str, object]:
    return {"version": 1, "worlds": {
        cohort.name: {"world_sha256": cohort.world_sha256, "runs": [_run_document(run) for run in cohort.runs]}
        for cohort in worlds
    }}


def decode_world_repeatability_plan(value: object) -> WorldRepeatabilityPlan:
    """Validate typed pins and hash the canonical version 1 document with LF."""
    document = _fields(value, "Repeatability plan", {"version", "worlds"})
    if type(document["version"]) is not int or document["version"] != 1:
        raise ConfigurationError("Only repeatability plan version 1 is supported")
    cohorts = _fields(document["worlds"], "Repeatability worlds", set(WORLD_NAMES))

    identifiers: set[str] = set()
    worlds = []
    for name in WORLD_NAMES:
        cohort = _fields(cohorts[name], f"{name} cohort", {"world_sha256", "runs"})
        world_digest = _digest(cohort["world_sha256"], f"{name} world digest")
        records = cohort["runs"]
        _require_cohort_size(name, len(records) if type(records) is list else 0, len(identifiers))
        runs = tuple(sorted((_run(record, name) for record in records), key=lambda run: run.experiment_id))
        for run in runs:
            if run.experiment_id in identifiers:
                raise ConfigurationError("Repeatability runs must have globally distinct experiment IDs")
            identifiers.add(run.experiment_id)
        worlds.append(RepeatabilityWorld(name, world_digest, runs))

    selected = tuple(worlds)
    digest = sha256(canonical_json(_plan_document(selected)) + b"\n").hexdigest()
    return WorldRepeatabilityPlan(selected, digest)


def load_world_repeatability_plan(path: Path, *, expected_sha256: str | None = None) -> WorldRepeatabilityPlan:
    """Read a bounded UTF-8 selection and optionally verify its canonical version 1 digest."""
    if expected_sha256 is not None:
        _digest(expected_sha256, "Repeatability plan digest")
    plan = decode_world_repeatability_plan(read_json_object(path))
    if expected_sha256 is not None and plan.sha256 != expected_sha256:
        raise ConfigurationError("Repeatability plan does not match the pinned SHA-256 digest")
    return plan
