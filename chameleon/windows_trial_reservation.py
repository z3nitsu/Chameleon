# SPDX-License-Identifier: GPL-3.0-or-later
"""Acquire one prepared Windows export trial under its experiment identity."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import MappingProxyType

from .config import ConfigurationError
from .controller import Budget, ContainmentRejected
from .windows_deployment import require_operator
from .windows_export_frame import ExportBinding
from .windows_inspection_capacity import InspectionResources
from .windows_installer_files import _check_budget
from .windows_restored_files import RestoredFiles, claim_restored_files
from .windows_snapshot import _path
from .windows_study_trial import StudyTrialPin, TrialClaim


@contextmanager
def claim_trial_files(
    *, trials: Path, deployment: Path, registry: Path, binding: ExportBinding, provider_sha256: str,
    code_fd: int, monitor_fd: int, tpm_fd: int, budget: Budget, operator_authorized: bool,
    resources: InspectionResources | None = None,
) -> Iterator[RestoredFiles]:
    """Consume a v4 trial copy without starting a guest or releasing the durable reservation.

    Use the provider digest from the independently held executables. Keep this
    context open until both children have retired, even on an aborted trial.
    """
    if operator_authorized is not True:
        raise ContainmentRejected("A Windows trial reservation requires operator authorization")
    require_operator()
    _check_budget(budget)
    if (
        type(binding) is not ExportBinding or binding.prelaunch is not None
        or type(binding.trial) is not StudyTrialPin or type(binding.include_registry_values) is not bool
        or type(budget.run_id) is not str or budget.run_id != binding.trial.experiment_id
        or type(provider_sha256) is not str or not all(isinstance(p, Path) for p in (trials, deployment, registry))
    ):
        raise ConfigurationError("Expected an authorized initial Windows export trial")
    trial = binding.trial
    plan, assignment = trial.verify_inputs_for_copy(binding.copy_sha256)
    if plan.get("require_prelaunch") is not True or plan["inputs"]["provider_sha256"] != provider_sha256:
        raise ConfigurationError("Windows export trial requires the enrolled provider and a prelaunch archive")
    # The copy digest includes directory metadata. Recompute it under the restore
    # locks before creating either marker, since publication changes that metadata.
    claim = TrialClaim(MappingProxyType(assignment), plan["lab"]["vm_uuid"], trial.trial_sha256, budget.run_id)
    state = _path(str(trials)) / trial.experiment_id
    with claim_restored_files(
        str(state), deployment, assignment["deployment_sha256"], assignment["snapshot_sha256"],
        registry=registry, code_fd=code_fd, monitor_fd=monitor_fd, tpm_fd=tpm_fd,
        budget=budget, resources=resources, trial=claim,
    ) as held:
        if trial.verify_inputs_for_copy(binding.copy_sha256) != (plan, assignment):
            raise ConfigurationError("Windows trial inputs changed while acquiring the restore")
        held.recheck()
        yield held
