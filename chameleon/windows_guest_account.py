# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the account intended for the fixture separately from the Sysmon reader."""

from contextlib import ExitStack

from .evidence_manifest import EvidenceError
from .windows_account_token import current_account
from .windows_fixture_access import fixture_access
from .windows_guest_prelaunch import _computer
from .windows_observation import study_computer
from .windows_observation_plan import computer_digest, study_image
from .windows_study_trial import StudyTrialPin


def check_guest_account(
    *, trial: StudyTrialPin, copy_sha256: str, operator_authorized: bool, check_fixture_access: bool = False,
    check_registry_access: bool = False,
) -> dict:
    """Check the caller and selected fixture resources without service or channel access."""
    if (operator_authorized is not True or type(trial) is not StudyTrialPin
            or type(check_fixture_access) is not bool or type(check_registry_access) is not bool):
        raise EvidenceError("Guest account checks require explicit authorization and a pinned trial")
    plan, assignment = trial.verify_inputs_for_copy(copy_sha256)
    if not plan.get("require_prelaunch"):
        raise EvidenceError("Use a Windows study plan with the prelaunch requirement")
    computer = _computer()
    if computer_digest(study_computer(computer)) != plan["inputs"]["computer_sha256"]:
        raise EvidenceError("The Windows study computer differs from the local guest")
    inputs = plan["inputs"]
    with current_account(inputs["user_sid_sha256"], check_registry_access=check_registry_access), ExitStack() as stack:
        if check_fixture_access:
            image = study_image(
                inputs["application_sha256"], (trial.control, inputs["control_invocation_sha256"]),
                (trial.changed, inputs["changed_invocation_sha256"]),
            )
            stack.enter_context(fixture_access(
                trial.application, image, inputs["application_sha256"], inputs["user_sid_sha256"],
            ))
        if trial.verify_inputs_for_copy(copy_sha256) != (plan, assignment) or _computer() != computer:
            raise EvidenceError("The Windows guest or prepared trial changed during the account check")
    return account_receipt(
        trial, assignment, copy_sha256, check_fixture_access=check_fixture_access,
        check_registry_access=check_registry_access,
    )


def account_receipt(
    trial: StudyTrialPin, assignment: dict, copy_sha256: str, *, check_fixture_access: bool, check_registry_access: bool,
) -> dict:
    """Build identical bytes for guest output and independent comparison."""
    result = {
        "ok": True, "schema_version": 1, "mode": "windows-guest-account", "action": "check-guest-account",
        "experiment_id": trial.experiment_id, "plan_sha256": trial.study_plan[1], "condition": assignment["condition"],
        "trial_sha256": trial.trial_sha256, "copy_sha256": copy_sha256, "account_matches": True,
        "medium_integrity": True, "guest_started": False, "live_verified": False, "execution_allowed": False,
        "limitations": [
            "These samples describe the calling process only. Verify account ownership and permissions separately.",
            "The guest cannot attest its own containment, restore or future launch identity.",
        ],
    }
    if check_fixture_access:
        result.update(schema_version=2, fixture_access_checked=True)
        result["limitations"].append(
            "File access samples cannot establish exclusive use, temporary file creation or permission to launch."
        )
    if check_registry_access:
        result.update(schema_version=3, fixture_access_checked=check_fixture_access, registry_access_checked=True)
        result["limitations"].append(
            "Registry samples cannot establish future key creation, the launch profile or event delivery."
        )
    return result
