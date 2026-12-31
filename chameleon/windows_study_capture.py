# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce both private guest receipts using independently pinned study archives."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Sequence

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, _SHA256, canonical_json
from .local_input import read_local_input
from .windows_guest_capture import capture_receipt
from .windows_guest_prelaunch import prelaunch_receipt
from .windows_observation_plan import check_prelaunch_archive
from .windows_service_status import SYSMON_SERVICES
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

    def _read(self, collector_sha256: str) -> tuple[bytes, dict]:
        try:
            raw = read_local_input(self.capture, limit=MAX_CONFIG_BYTES, label="Windows guest capture")
            if sha256(raw).hexdigest() != self.capture_sha256:
                raise EvidenceError("The Windows guest capture differs from its pinned digest")
            collector = decode_json_object(raw).get("running_collector")
        except ConfigurationError:
            raise EvidenceError("Cannot read the Windows guest capture") from None
        # Only the guest can supply the service instance digest. Bind this same claim to
        # the independently retained prelaunch receipt before comparing the whole capture.
        if (not isinstance(collector, dict) or collector.keys() != {"service", "image_sha256", "instance_sha256"}
                or collector["service"] not in SYSMON_SERVICES or collector["image_sha256"] != collector_sha256
                or type(collector["instance_sha256"]) is not str or not _SHA256.fullmatch(collector["instance_sha256"])):
            raise EvidenceError("Unexpected Windows guest collector observation")
        return raw, collector

    def reproduce(
        self, *, study_plan: tuple[Path, str], application: tuple[Path, str], computer: str,
        inputs: dict, selection: dict,
    ) -> dict:
        raw, collector = self._read(inputs["collector_sha256"])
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
        return {
            "prelaunch_archive_sha256": self.prelaunch_archive_sha256,
            "prelaunch_receipt_sha256": self.prelaunch_receipt_sha256, "capture_sha256": self.capture_sha256,
            "trial_sha256": self.trial_sha256, "copy_sha256": self.copy_sha256,
            "exit_recorded": expected["exit_recorded"], "coverage_status": expected["coverage_status"],
        }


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
