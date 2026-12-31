# SPDX-License-Identifier: GPL-3.0-or-later
"""Predict a version 4 inspection claim from an unconsumed restore before starting a controller."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat

from . import boot_artifacts as boot
from . import windows_snapshot as cold
from .config import ConfigurationError
from .controller import Budget
from .evidence_manifest import canonical_json
from .windows_deployment import read_deployment, require_operator
from .windows_inspection_policy import LinuxInspectionPolicy
from .windows_installer_files import _check_budget
from .windows_restored_files import _check_layout, _check_trial_copy, _claim_record, _validate_claim
from .windows_study_trial import StudyTrialPin
from .windows_supervision import SupervisorEnrollment


@dataclass(frozen=True, slots=True)
class SupervisorPlan:
    """Expected digests only. Planning neither reserves a machine nor grants admission."""

    run_id: str
    claim_sha256: str
    claim_record_sha256: str
    inspection_policy_sha256: str
    boot_id: str

    def bind_controller(self, *, controller_pid: int, controller_start_ticks: int, boot_id: str) -> SupervisorEnrollment:
        """Combine the plan with the launcher's independent controller identity."""
        if boot_id != self.boot_id:
            raise ConfigurationError("Controller boot differs from the enrolled inspection namespace")
        return SupervisorEnrollment(
            self.run_id, self.claim_sha256, self.claim_record_sha256, self.inspection_policy_sha256,
            controller_pid, controller_start_ticks, boot_id,
        )


def plan_supervision(
    state: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, *,
    budget: Budget, expected_version: tuple[int, int, int], inspection_policy: LinuxInspectionPolicy,
    trial: StudyTrialPin | None = None,
) -> SupervisorPlan:
    """Read the cold copy under shared locks. Never learn the expected pins from a controller request."""
    require_operator()
    _check_budget(budget)
    _validate_claim(budget.run_id, snapshot_sha256)
    if (
        type(inspection_policy) is not LinuxInspectionPolicy or inspection_policy.capacity.uid != os.geteuid()
        or type(expected_version) is not tuple or len(expected_version) != 3
        or any(type(part) is not int or not 0 <= part < 2**63 for part in expected_version)
        or (trial is not None and type(trial) is not StudyTrialPin)
    ):
        raise ConfigurationError("Invalid Windows supervision inputs")
    plan = read_deployment(deployment, deployment_sha256)["deployment"]
    provider = inspection_policy.provider_sha256
    policy = inspection_policy.inspection_policy_sha256
    assignment = None if trial is None else trial.prepare_claim(
        state, deployment_sha256, snapshot_sha256, provider, budget.run_id,
    )
    budget.check()
    try:
        dirs, flags = boot._linux_flags()
        with ExitStack() as stack:
            chain = boot._directory_chain(str(cold._path(state)), os.geteuid(), dirs, stack)
            root = chain[-1]
            if stat.S_IMODE(root.initial.st_mode) != 0o700:
                raise ConfigurationError("Expected a private Windows restore")
            files = cold._open_state(stack, root.fd, flags, 0o600, capture=False)
            _, actual = cold._snapshot_manifest(files, plan, deployment_sha256, budget)
            if actual != snapshot_sha256:
                raise ConfigurationError("Windows restore differs from the enrolled snapshot")
            _check_layout(files["disk.raw"])
            if assignment is not None:
                _check_trial_copy(assignment, chain, files, state, budget.run_id, plan["vm_uuid"],
                                  deployment_sha256, snapshot_sha256)
            marker = _claim_record(root.initial, budget.run_id, plan["vm_uuid"], deployment_sha256, snapshot_sha256)
            cold._check_set(root.fd, files)
            boot._check_chain(chain)
            budget.check()
    except TimeoutError:
        raise
    except (boot.BootArtifactError, OSError, OverflowError):
        raise ConfigurationError("Cannot verify a fresh Windows restore for supervision") from None

    claim = sha256(marker).hexdigest()
    record = {
        "schema_version": 4, "kind": "windows-paused-claim", "run_id": budget.run_id,
        "vm_uuid": plan["vm_uuid"], "deployment_sha256": deployment_sha256, "snapshot_sha256": snapshot_sha256,
        "claim_sha256": claim, "qemu_version": list(expected_version), "provider_kind": "supervised",
        "provider_sha256": provider, "inspection_policy_sha256": policy,
    }
    if assignment is not None:
        record["trial_sha256"] = assignment.trial_sha256
    return SupervisorPlan(budget.run_id, claim, sha256(canonical_json(record)).hexdigest(),
                          policy, inspection_policy.namespace.boot_id)
