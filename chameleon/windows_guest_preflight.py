# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile a prepared trial, both guest samples and the original prelaunch archive offline."""

from hashlib import sha256
from pathlib import Path

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, _SHA256, canonical_json
from .local_input import read_local_input
from .windows_guest_account import account_receipt
from .windows_guest_prelaunch import prelaunch_receipt
from .windows_observation_plan import check_prelaunch_archive
from .windows_service_status import SYSMON_SERVICES
from .windows_study_trial import StudyTrialPin


def read_guest_receipt(path: Path, pin: str) -> bytes:
    """Read bounded, independently pinned bytes. Never report guest-supplied JSON keys."""
    if type(pin) is not str or not _SHA256.fullmatch(pin):
        raise EvidenceError("Invalid Windows guest receipt digest")
    try:
        raw = read_local_input(path, limit=MAX_CONFIG_BYTES, label="Windows guest receipt")
    except ConfigurationError:
        raise EvidenceError("Cannot read the Windows guest receipt") from None
    if sha256(raw).hexdigest() != pin:
        raise EvidenceError("The Windows guest receipt differs from its pinned digest")
    return raw


def collector_claim(raw: bytes, collector_sha256: str) -> dict:
    """Extract the guest's service claim for exact receipt reproduction."""
    try:
        collector = decode_json_object(raw).get("running_collector")
    except ConfigurationError:
        raise EvidenceError("Cannot decode the Windows guest receipt") from None
    if (not isinstance(collector, dict) or collector.keys() != {"service", "image_sha256", "instance_sha256"}
            or collector["service"] not in SYSMON_SERVICES or collector["image_sha256"] != collector_sha256
            or type(collector["instance_sha256"]) is not str or not _SHA256.fullmatch(collector["instance_sha256"])):
        raise EvidenceError("Unexpected Windows guest collector observation")
    return collector


def preflight_receipt(assignment: dict, before: dict, account_sha256: str, prelaunch_sha256: str) -> dict:
    """Keep the review tied to the exact inputs without repeating the service instance or account."""
    return {
        "ok": True, "schema_version": 1, "mode": "offline-windows-guest-preflight",
        "action": "verify-guest-preflight", "plan_sha256": assignment["plan_sha256"],
        "experiment_id": assignment["experiment_id"], "condition": assignment["condition"],
        "invocation_sha256": assignment["invocation_sha256"], "trial_sha256": before["trial_sha256"],
        "copy_sha256": before["copy_sha256"], "account_receipt_sha256": account_sha256,
        "prelaunch_receipt_sha256": prelaunch_sha256, "prelaunch_archive_sha256": before["source_trace_sha256"],
        "prelaunch": before["prelaunch"], "archive_policy": before["archive_policy"],
        "collector_errors": before["collector_errors"], "coverage_status": "partial",
        "guest_started": False, "live_verified": False, "execution_allowed": False,
        "limitations": [
            "Matching guest reports cannot establish account privileges, service health or capture time.",
            "Verify the restore, active collector and containment independently before any dispatch.",
        ],
    }


def reproduce_preflight(
    trial: StudyTrialPin, before: dict, prelaunch_sha256: str, preflight_sha256: str,
) -> dict[str, str]:
    """Rebuild the operator's review from the prepared files and the reproduced prelaunch sample."""
    copy_sha256 = before["copy_sha256"]
    _, assignment = trial.verify_inputs_for_copy(copy_sha256)
    account = account_receipt(trial, assignment, copy_sha256, check_fixture_access=True, check_registry_access=True)
    account_sha256 = sha256(canonical_json(account) + b"\n").hexdigest()
    review = preflight_receipt(assignment, before, account_sha256, prelaunch_sha256)
    if sha256(canonical_json(review) + b"\n").hexdigest() != preflight_sha256:
        raise EvidenceError("The Windows study cannot reproduce the preflight review")
    return {"preflight_sha256": preflight_sha256, "account_receipt_sha256": account_sha256}


def verify_guest_preflight(
    *, trial: StudyTrialPin, copy_sha256: str, account: tuple[Path, str], prelaunch: tuple[Path, str],
    archive: tuple[Path, str], computer: str, include_registry_values: bool = False,
) -> dict:
    """Compare canonical reports with the staged inputs and the actual saved EVTX on Windows."""
    if type(trial) is not StudyTrialPin or type(include_registry_values) is not bool:
        raise EvidenceError("Use a prepared Windows trial and an explicit registry query selection")
    plan, assignment = trial.verify_inputs_for_copy(copy_sha256)
    if not plan.get("require_prelaunch"):
        raise EvidenceError("Use a Windows study plan with the prelaunch requirement")
    expected = account_receipt(trial, assignment, copy_sha256, check_fixture_access=True, check_registry_access=True)
    if read_guest_receipt(*account) != canonical_json(expected) + b"\n":
        raise EvidenceError("Expected both Windows fixture access checks for the prepared trial")
    raw = read_guest_receipt(*prelaunch)
    collector = collector_claim(raw, assignment["collector_sha256"])
    saved = check_prelaunch_archive(
        *archive, computer, study_plan=trial.study_plan, experiment_id=trial.experiment_id,
        application=(trial.application, assignment["application_sha256"]),
        include_registry_values=include_registry_values,
    )
    before = prelaunch_receipt(saved, copy_sha256, trial.trial_sha256, collector)
    if raw != canonical_json(before) + b"\n":
        raise EvidenceError("Cannot reproduce the prelaunch receipt from the prepared trial and archive")
    if trial.verify_inputs_for_copy(copy_sha256) != (plan, assignment):
        raise EvidenceError("The Windows preparation changed during preflight verification")
    return preflight_receipt(assignment, before, account[1], prelaunch[1])
