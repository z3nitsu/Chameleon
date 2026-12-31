# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce the planned process selection before comparing a post-trial channel sample."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .config import MAX_CONFIG_BYTES, decode_json_object
from .evidence_manifest import EvidenceError, canonical_json
from .local_input import read_local_input
from .windows_bundle import check_sysmon_invocation, select_saved_archive
from .windows_observation_plan import check_planned_import
from .windows_study_trial import StudyTrialPin


@dataclass(frozen=True, slots=True, kw_only=True)
class GuestCapture:
    """Private post-trial inputs and the independent digest of the original service observation."""

    prelaunch_receipt_sha256: str
    context: tuple[Path, str]
    archive: tuple[Path, str]

    def select(self, trial: StudyTrialPin, assignment: dict, before: dict, *, include_registry_values: bool) -> dict:
        # Reproduce the exact CLI bytes, including the final LF, using the *current* service instance.
        if (before["schema_version"] != 2
                or sha256(canonical_json(before) + b"\n").hexdigest() != self.prelaunch_receipt_sha256):
            raise EvidenceError("The prelaunch receipt or running Windows collector changed")
        path, pin = self.context
        context = read_local_input(path, limit=MAX_CONFIG_BYTES, label="Windows archive context")
        launch = trial.control if assignment["condition"] == "control" else trial.changed
        invocation = launch, assignment["invocation_sha256"]
        check_planned_import(
            context, pin, archive=True, study_plan=trial.study_plan,
            application=(trial.application, assignment["application_sha256"]), invocation=invocation,
        )
        # The import check validated this exact buffer. Check the independently supplied archive
        # digest and prelaunch boundary before allowing the archive reader to open the file.
        data = decode_json_object(context)
        archive, archive_pin = self.archive
        if (data["experiment_id"] != trial.experiment_id or data["trace_sha256"] != archive_pin
                or data["prelaunch"] != before["prelaunch"]
                or ("registry_value_names" in data) != include_registry_values):
            raise EvidenceError("The trial archive context differs from the prepared trial or prelaunch boundary")
        selected = select_saved_archive(context, archive, context_sha256=pin, planned_trial=trial.experiment_id)
        selection = selected.receipt(None)["selection"]
        if selection["policy"] != before["archive_policy"]:
            raise EvidenceError("The prelaunch and trial Sysmon queries differ")
        # Validate the actual start fields against the condition assigned to this trial.
        check_sysmon_invocation(
            selected.context, selected.trace, sha256(selected.context).hexdigest(), *invocation,
        )
        return selection


def capture_receipt(before: dict, assignment: dict, selection: dict, prelaunch_receipt_sha256: str) -> dict:
    """Bind a service-boundary receipt to one planned archive selection."""
    return {
        "ok": True, "schema_version": 1, "mode": "windows-guest-capture", "action": "compare-guest-capture",
        "plan_sha256": before["plan_sha256"], "experiment_id": before["experiment_id"],
        "condition": assignment["condition"], "invocation_sha256": assignment["invocation_sha256"],
        "trial_sha256": before["trial_sha256"], "copy_sha256": before["copy_sha256"],
        "prelaunch_receipt_sha256": prelaunch_receipt_sha256,
        "prelaunch_collector_errors": before["collector_errors"], "selection": selection,
        "exit_recorded": selection["collector_window"]["exit_sequence"] is not None,
        "coverage_status": "partial", "running_collector": before["running_collector"],
        "channel_enabled_at_both_checks": True, "channel_matches_archive": True,
        "live_verified": False, "guest_started": False, "execution_allowed": False,
        "limitations": [
            *before["limitations"],
            "The prelaunch digest must be retained independently before launch. It cannot prove capture time.",
            "Check the launch account and registry views separately. Process outcome and continuity remain unknown.",
        ],
    }
