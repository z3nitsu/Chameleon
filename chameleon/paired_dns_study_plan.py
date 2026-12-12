# SPDX-License-Identifier: GPL-3.0-or-later
"""Read a path-independent selection for a paired DNS timing study."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .config import ConfigurationError, read_json_object
from .evidence_manifest import _RUN_ID, _SHA256, canonical_json


MAX_DNS_STUDY_RUNS_PER_COHORT = 8


@dataclass(frozen=True, slots=True)
class PairedDnsStudyRun:
    experiment_id: str
    manifest_sha256: str

    def to_dict(self) -> dict[str, str]:
        return {"experiment_id": self.experiment_id, "manifest_sha256": self.manifest_sha256}


@dataclass(frozen=True, slots=True)
class PairedDnsStudyCohort:
    world_sha256: str
    runs: tuple[PairedDnsStudyRun, ...]

    def to_dict(self) -> dict[str, object]:
        return {"world_sha256": self.world_sha256, "runs": [run.to_dict() for run in self.runs]}


@dataclass(frozen=True, slots=True)
class PairedDnsStudyPlan:
    reference: PairedDnsStudyCohort
    shaped: PairedDnsStudyCohort
    sha256: str

    def to_dict(self) -> dict[str, object]:
        return _plan_document(self.reference, self.shaped)


def _plan_document(reference: PairedDnsStudyCohort, shaped: PairedDnsStudyCohort) -> dict[str, object]:
    return {"version": 1, "reference": reference.to_dict(), "shaped": shaped.to_dict()}


def _fields(value: object, fields: set[str], label: str) -> dict[str, object]:
    if type(value) is not dict or value.keys() != fields:
        raise ConfigurationError(f"{label} must contain exactly its version 1 fields")
    return value


def _digest(value: object, label: str) -> str:
    if type(value) is not str or _SHA256.fullmatch(value) is None:
        raise ConfigurationError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _run_identifier(identifier: object) -> str:
    if type(identifier) is not str or _RUN_ID.fullmatch(identifier) is None:
        raise ConfigurationError("DNS study runs require canonical lowercase experiment IDs")
    return identifier


def _require_cohort_size(label: str, count: int) -> None:
    if not 1 <= count <= MAX_DNS_STUDY_RUNS_PER_COHORT:
        raise ConfigurationError(f"{label} requires one through {MAX_DNS_STUDY_RUNS_PER_COHORT} runs")


def _require_distinct_runs(identifiers: tuple[str, ...]) -> None:
    if len(set(identifiers)) != len(identifiers):
        raise ConfigurationError("Paired DNS study runs require globally distinct experiment IDs")


def _run(value: object) -> PairedDnsStudyRun:
    fields = _fields(value, {"experiment_id", "manifest_sha256"}, "DNS study run")
    return PairedDnsStudyRun(_run_identifier(fields["experiment_id"]), _digest(fields["manifest_sha256"], "Manifest pin"))


def _cohort(value: object, label: str) -> PairedDnsStudyCohort:
    fields = _fields(value, {"world_sha256", "runs"}, label)
    records = fields["runs"]
    if type(records) is not list:
        raise ConfigurationError(f"{label} runs must be a JSON array")
    _require_cohort_size(label, len(records))
    world = _digest(fields["world_sha256"], f"{label} world pin")
    runs = tuple(sorted((_run(record) for record in records), key=lambda run: run.experiment_id))
    return PairedDnsStudyCohort(world, runs)


def decode_paired_dns_study_plan(value: object) -> PairedDnsStudyPlan:
    """Validate the closed v1 plan and hash canonical JSON including its final LF."""
    fields = _fields(value, {"version", "reference", "shaped"}, "Paired DNS study plan")
    if type(fields["version"]) is not int or fields["version"] != 1:
        raise ConfigurationError("Only paired DNS study plan version 1 is supported")
    reference = _cohort(fields["reference"], "Reference cohort")
    shaped = _cohort(fields["shaped"], "Shaped cohort")
    if reference.world_sha256 == shaped.world_sha256:
        raise ConfigurationError("Reference and shaped cohorts require distinct world digests")
    runs = (*reference.runs, *shaped.runs)
    _require_distinct_runs(tuple(run.experiment_id for run in runs))
    document = _plan_document(reference, shaped)
    return PairedDnsStudyPlan(reference, shaped, sha256(canonical_json(document) + b"\n").hexdigest())


def load_paired_dns_study_plan(path: Path) -> PairedDnsStudyPlan:
    """Read a bounded strict UTF-8 plan from its operator-selected file."""
    return decode_paired_dns_study_plan(read_json_object(path))
