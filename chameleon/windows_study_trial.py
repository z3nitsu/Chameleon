# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind preparation, rechecks and an optional paused inspection to one planned Windows copy."""

from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType

from .config import ConfigurationError
from .evidence_manifest import EvidenceError, _SHA256, canonical_json
from .windows_application import inspect_application
from .windows_deployment import require_operator
from .windows_observation_plan import read_observation_plan, trial_condition
from .windows_snapshot import _path, windows_snapshot
from .windows_study_collector import check_collector_files


def _assignment(
    study_plan: tuple[Path, str], experiment_id: str,
    application: Path, control: Path, changed: Path, collector: Path, collector_config: Path,
) -> tuple[dict, dict]:
    if type(experiment_id) is not str:
        raise EvidenceError("Invalid Windows trial ID")
    plan = read_observation_plan(*study_plan)
    return plan, _assignment_inputs(plan, study_plan[1], experiment_id, application, control,
                                    changed, collector, collector_config)


def _assignment_inputs(
    plan: dict, plan_sha256: str, experiment_id: str,
    application: Path, control: Path, changed: Path, collector: Path, collector_config: Path,
) -> dict:
    """Match the local artifacts to a reconstructed study before publishing any guest files."""
    condition = trial_condition(plan, experiment_id)
    inputs, lab = plan["inputs"], plan["lab"]
    staged = check_collector_files(
        inputs, collector, collector_config,
        (control, inputs["control_invocation_sha256"]), (changed, inputs["changed_invocation_sha256"]),
    )
    inspected = inspect_application(application, sha256_pin=inputs["application_sha256"])
    if inspected["application"]["subsystem"] != "console":
        raise EvidenceError("The Windows observation fixture requires a console application")
    return {
        "schema_version": 1, "kind": "windows-study-trial", "plan_sha256": plan_sha256,
        "experiment_id": experiment_id, "condition": condition,
        "deployment_sha256": inputs["deployment_sha256"], "snapshot_sha256": lab["baseline_sha256"],
        "application_sha256": inputs["application_sha256"],
        "invocation_sha256": inputs[condition + "_invocation_sha256"], **staged,
    }


def _trial_digest(assignment: Mapping, copy_sha256: str) -> str:
    return sha256(canonical_json({**assignment, "copy_sha256": copy_sha256})).hexdigest()


@dataclass(frozen=True, slots=True)
class TrialClaim:
    """Prepared inputs awaiting the identity of the exclusively held restore."""

    assignment: Mapping
    vm_uuid: str
    trial_sha256: str
    run_id: str

    def matches(
        self, state: str, run_id: str, vm_uuid: str, deployment_sha256: str, snapshot_sha256: str, copy_sha256: str,
    ) -> bool:
        return (
            run_id == self.run_id and vm_uuid == self.vm_uuid and _path(state).name == self.assignment["experiment_id"]
            and deployment_sha256 == self.assignment["deployment_sha256"]
            and snapshot_sha256 == self.assignment["snapshot_sha256"]
            and _trial_digest(self.assignment, copy_sha256) == self.trial_sha256
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class StudyTrialPin:
    """Independent trial pins and staged inputs for inspection or guest-side comparison."""

    study_plan: tuple[Path, str]
    experiment_id: str
    trial_sha256: str
    application: Path
    control: Path
    changed: Path
    collector: Path
    collector_config: Path

    def verify_inputs_for_copy(self, copy_sha256: str) -> tuple[dict, dict]:
        """Reconstruct a host preparation digest without claiming the guest can verify its own restore."""
        if any(type(value) is not str or not _SHA256.fullmatch(value) for value in (copy_sha256, self.trial_sha256)):
            raise EvidenceError("Invalid Windows copy or trial digest")
        plan, assignment = _assignment(
            self.study_plan, self.experiment_id, self.application, self.control, self.changed,
            self.collector, self.collector_config,
        )
        if _trial_digest(assignment, copy_sha256) != self.trial_sha256:
            raise EvidenceError("Windows study inputs differ from the prepared trial")
        return plan, assignment

    def prepare_claim(
        self, state: str, deployment_sha256: str, snapshot_sha256: str, provider_sha256: str, run_id: str,
    ) -> TrialClaim:
        try:
            plan, assignment = _assignment(
                self.study_plan, self.experiment_id, self.application, self.control, self.changed,
                self.collector, self.collector_config,
            )
        except EvidenceError:
            raise ConfigurationError("Cannot verify Windows study inputs for inspection") from None
        if (
            type(self.trial_sha256) is not str or not _SHA256.fullmatch(self.trial_sha256)
            or _path(state).name != self.experiment_id
            or run_id in plan["control_ids"] or run_id in plan["changed_ids"]
            or assignment["deployment_sha256"] != deployment_sha256
            or assignment["snapshot_sha256"] != snapshot_sha256
            or plan["inputs"]["provider_sha256"] != provider_sha256
        ):
            raise ConfigurationError("Paused inspection differs from the Windows trial assignment")
        return TrialClaim(MappingProxyType(assignment), plan["lab"]["vm_uuid"], self.trial_sha256, run_id)


def study_trial(
    trials: str, *, study_plan: tuple[Path, str], deployment: Path, experiment_id: str,
    application: Path, control: Path, changed: Path, collector: Path, collector_config: Path,
    cold: str | None = None, trial_sha256: str | None = None,
) -> dict:
    """A cold source requests a new copy. An independent receipt pin requests a read-only check."""
    require_operator()
    if (cold is None) == (trial_sha256 is None) or (
        trial_sha256 is not None and (type(trial_sha256) is not str or not _SHA256.fullmatch(trial_sha256))
    ):
        raise EvidenceError("Supply either a cold snapshot or a valid Windows trial digest")
    plan, assignment = _assignment(study_plan, experiment_id, application, control, changed, collector, collector_config)
    # Only a validated ID from the plan can select a directory under this root.
    target = str(_path(trials) / experiment_id)
    inputs, lab = plan["inputs"], plan["lab"]

    # Validate the GPT on the same held disk whose bytes supply the restore.
    state = windows_snapshot(
        "restore-snapshot" if cold is not None else "verify-snapshot", cold if cold is not None else target,
        deployment=deployment, deployment_sha256=inputs["deployment_sha256"],
        snapshot_sha256=lab["baseline_sha256"], study_vm_uuid=lab["vm_uuid"],
        destination=target if cold is not None else None, restored=cold is None,
    )
    digest = _trial_digest(assignment, state["copy_sha256"])
    if trial_sha256 is not None and trial_sha256 != digest:
        raise EvidenceError("The Windows trial or restored copy differs from the pinned preparation")
    return {
        **assignment, "copy_sha256": state["copy_sha256"],
        "ok": True, "action": "prepare-study-trial" if cold is not None else "verify-study-trial",
        "trial_sha256": digest, "live_verified": False, "guest_started": False, "execution_allowed": False,
    }
