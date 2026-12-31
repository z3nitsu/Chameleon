# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce both private guest receipts using independently pinned study archives."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Sequence

from .evidence_manifest import EvidenceError, _SHA256, canonical_json
from .windows_guest_capture import capture_receipt
from .windows_guest_preflight import collector_claim, read_guest_receipt, reproduce_preflight
from .windows_guest_prelaunch import prelaunch_receipt
from .windows_observation_plan import check_prelaunch_archive
from .windows_study_trial import StudyTrialPin
from .windows_trace import EVTX_VALUE_POLICY


@dataclass(frozen=True, slots=True, repr=False)
class TrialCapture:
    """Operator-held pins for one prelaunch export and the two guest observations."""

    experiment_id: str
    prelaunch_archive: Path
    prelaunch_archive_sha256: str
    prelaunch_receipt_sha256: str
    capture: Path
    capture_sha256: str
    trial_sha256: str
    copy_sha256: str

    def reproduce(
        self, *, study_plan: tuple[Path, str], application: tuple[Path, str], computer: str,
        inputs: dict, selection: dict, preflight: tuple[StudyTrialPin, str] | None = None,
    ) -> dict:
        raw = read_guest_receipt(self.capture, self.capture_sha256)
        collector = collector_claim(raw, inputs["collector_sha256"])
        saved = check_prelaunch_archive(
            self.prelaunch_archive, self.prelaunch_archive_sha256, computer, study_plan=study_plan,
            experiment_id=self.experiment_id, application=application,
            include_registry_values=selection["policy"] == EVTX_VALUE_POLICY,
        )
        if (saved["archive_policy"] != selection["policy"]
                or saved["prelaunch"] != selection["collector_window"]["prelaunch"]):
            raise EvidenceError("The Windows prelaunch archive differs from the recorded trial boundary")
        before = prelaunch_receipt(saved, self.copy_sha256, self.trial_sha256, collector)
        if sha256(canonical_json(before) + b"\n").hexdigest() != self.prelaunch_receipt_sha256:
            raise EvidenceError("The Windows study cannot reproduce the prelaunch receipt")
        condition = saved["condition"]
        assignment = {"condition": condition, "invocation_sha256": inputs[condition + "_invocation_sha256"]}
        expected = capture_receipt(before, assignment, selection, self.prelaunch_receipt_sha256)
        if raw != canonical_json(expected) + b"\n":
            raise EvidenceError("The Windows study cannot reproduce the guest capture")
        result = {
            "prelaunch_archive_sha256": self.prelaunch_archive_sha256,
            "prelaunch_receipt_sha256": self.prelaunch_receipt_sha256, "capture_sha256": self.capture_sha256,
            "trial_sha256": self.trial_sha256, "copy_sha256": self.copy_sha256,
            "exit_recorded": expected["exit_recorded"], "coverage_status": expected["coverage_status"],
        }
        if preflight is not None:
            trial, pin = preflight
            if (trial.study_plan != study_plan or trial.experiment_id != self.experiment_id
                    or trial.trial_sha256 != self.trial_sha256 or trial.application != application[0]):
                raise EvidenceError("The Windows guest capture and prepared trial differ")
            result.update(reproduce_preflight(trial, before, self.prelaunch_receipt_sha256, pin))
        return result


def index_preflights(captured: set[str], preflights: Sequence[tuple[str, str]]) -> dict[str, str]:
    """Match each complete capture to one independent review before opening any archive."""
    if not captured:
        raise EvidenceError("Windows preflight review requires every guest capture")
    indexed = {}
    for row in preflights:
        if not isinstance(row, (list, tuple)) or len(row) != 2:
            raise EvidenceError("Supply a Windows trial ID and preflight digest")
        run, pin = row
        if type(run) is not str or run not in captured or run in indexed:
            raise EvidenceError("Duplicate or unplanned Windows preflight review")
        if type(pin) is not str or not _SHA256.fullmatch(pin) or pin in indexed.values():
            raise EvidenceError("Invalid or repeated Windows preflight digest")
        indexed[run] = pin
    if indexed.keys() != captured:
        raise EvidenceError("Supply one preflight review for every planned Windows trial")
    return indexed


def index_captures(
    plan: dict | None, archived: set[str], captures: Sequence[TrialCapture],
) -> dict[str, TrialCapture]:
    """Validate all identities and pins before opening a guest-supplied input."""
    if not archived or plan is None or not plan.get("require_prelaunch"):
        raise EvidenceError("Guest capture review requires a prelaunch plan and every trial archive")
    indexed = {}
    trials = set()
    copies = set()
    for item in captures:
        if item.experiment_id not in archived or item.experiment_id in indexed:
            raise EvidenceError("Duplicate or unplanned Windows guest capture")
        if any(type(pin) is not str or not _SHA256.fullmatch(pin) for pin in (
            item.prelaunch_archive_sha256, item.prelaunch_receipt_sha256, item.capture_sha256,
            item.trial_sha256, item.copy_sha256,
        )):
            raise EvidenceError("Invalid Windows study capture digest")
        if item.trial_sha256 in trials:
            raise EvidenceError("Each Windows guest capture requires a distinct prepared trial")
        if item.copy_sha256 in copies:
            raise EvidenceError("Each Windows guest capture requires a distinct restored copy")
        trials.add(item.trial_sha256)
        copies.add(item.copy_sha256)
        indexed[item.experiment_id] = item
    if indexed.keys() != archived:
        raise EvidenceError("Supply one guest capture for every planned Windows trial")
    return indexed
