# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare or recheck an unclaimed Windows copy for a single planned trial."""

from hashlib import sha256
from pathlib import Path

from .evidence_manifest import EvidenceError, _SHA256, canonical_json
from .windows_application import inspect_application
from .windows_deployment import require_operator
from .windows_observation_plan import read_observation_plan, trial_condition
from .windows_snapshot import _path, windows_snapshot
from .windows_study_collector import check_collector_files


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
    plan = read_observation_plan(*study_plan)
    condition = trial_condition(plan, experiment_id)
    # Only a validated ID from the plan can select a directory under this root.
    target = str(_path(trials) / experiment_id)
    inputs, lab = plan["inputs"], plan["lab"]
    staged = check_collector_files(
        inputs, collector, collector_config,
        (control, inputs["control_invocation_sha256"]), (changed, inputs["changed_invocation_sha256"]),
    )
    inspected = inspect_application(application, sha256_pin=inputs["application_sha256"])
    if inspected["application"]["subsystem"] != "console":
        raise EvidenceError("The Windows observation fixture requires a console application")

    # Validate the GPT on the same held disk whose bytes supply the restore.
    state = windows_snapshot(
        "restore-snapshot" if cold is not None else "verify-snapshot", cold if cold is not None else target,
        deployment=deployment, deployment_sha256=inputs["deployment_sha256"],
        snapshot_sha256=lab["baseline_sha256"], study_vm_uuid=lab["vm_uuid"],
        destination=target if cold is not None else None, restored=cold is None,
    )
    binding = {
        "schema_version": 1, "kind": "windows-study-trial", "plan_sha256": study_plan[1],
        "experiment_id": experiment_id, "condition": condition,
        "deployment_sha256": inputs["deployment_sha256"], "snapshot_sha256": state["snapshot_sha256"],
        "copy_sha256": state["copy_sha256"], "application_sha256": inputs["application_sha256"],
        "invocation_sha256": inputs[condition + "_invocation_sha256"], **staged,
    }
    digest = sha256(canonical_json(binding)).hexdigest()
    if trial_sha256 is not None and trial_sha256 != digest:
        raise EvidenceError("The Windows trial or restored copy differs from the pinned preparation")
    return {
        **binding, "ok": True, "action": "prepare-study-trial" if cold is not None else "verify-study-trial",
        "trial_sha256": digest, "live_verified": False, "guest_started": False, "execution_allowed": False,
    }
