# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the account intended for the fixture separately from the Sysmon reader."""

from .evidence_manifest import EvidenceError
from .windows_account_token import current_account
from .windows_guest_prelaunch import _computer
from .windows_observation import study_computer
from .windows_observation_plan import computer_digest
from .windows_study_trial import StudyTrialPin


def check_guest_account(*, trial: StudyTrialPin, copy_sha256: str, operator_authorized: bool) -> dict:
    """Sample only the caller's token. Do not query the service or open a channel."""
    if operator_authorized is not True or type(trial) is not StudyTrialPin:
        raise EvidenceError("Guest account checks require explicit authorization and a pinned trial")
    plan, assignment = trial.verify_inputs_for_copy(copy_sha256)
    if not plan.get("require_prelaunch"):
        raise EvidenceError("Use a Windows study plan with the prelaunch requirement")
    computer = _computer()
    if computer_digest(study_computer(computer)) != plan["inputs"]["computer_sha256"]:
        raise EvidenceError("The Windows study computer differs from the local guest")
    with current_account(plan["inputs"]["user_sid_sha256"]):
        if trial.verify_inputs_for_copy(copy_sha256) != (plan, assignment) or _computer() != computer:
            raise EvidenceError("The Windows guest or prepared trial changed during the account check")
    return {
        "ok": True, "schema_version": 1, "mode": "windows-guest-account", "action": "check-guest-account",
        "experiment_id": trial.experiment_id, "plan_sha256": trial.study_plan[1], "condition": assignment["condition"],
        "trial_sha256": trial.trial_sha256, "copy_sha256": copy_sha256, "account_matches": True,
        "medium_integrity": True, "guest_started": False, "live_verified": False, "execution_allowed": False,
        "limitations": [
            "These samples describe the calling process only. Verify account ownership and permissions separately.",
            "The guest cannot attest its own containment, restore or future launch identity.",
        ],
    }
