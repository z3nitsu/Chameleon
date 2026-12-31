# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce the planned process selection before comparing a post-trial channel sample."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .config import MAX_CONFIG_BYTES, decode_json_object
from .evidence_manifest import EvidenceError, canonical_json
from .local_input import read_local_input
from .windows_dispatch_receipt import check_dispatch
from .windows_bundle import check_sysmon_invocation, select_saved_archive
from .windows_observation_plan import check_planned_import
from .windows_study_trial import StudyTrialPin
from .windows_sysmon import INITIAL_PAIR_POLICY, Prelaunch, check_trial_window
from .windows_trace import read_windows_invocation


def require_prelaunch_receipt(before: dict, pin: str) -> None:
    """Reproduce the exact CLI line using the currently sampled collector instance."""
    if before["schema_version"] != 2 or sha256(canonical_json(before) + b"\n").hexdigest() != pin:
        raise EvidenceError("The prelaunch receipt or running Windows collector changed")


@dataclass(frozen=True, slots=True, kw_only=True)
class TrialExport:
    """Save an archive before an operator constructs its private selection context."""

    directory: Path
    prelaunch_receipt_sha256: str
    dispatch: bytes | None = None

    def review(
        self, trial: StudyTrialPin, assignment: dict, before: dict, archive: tuple[Path, str], *,
        computer: str, include_registry_values: bool, initial: bytes,
    ) -> dict:
        from .windows_evtx import render_archive

        raw = render_archive(
            archive[0], sha256_pin=archive[1], include_registry_values=include_registry_values,
            include_collector_events=True,
        )
        if raw != initial:
            raise EvidenceError("The exported trial differs from the initial Sysmon sample")
        return self.reproduce(trial, assignment, before, archive[1], computer=computer, raw=raw)

    def reproduce(
        self, trial: StudyTrialPin, assignment: dict, before: dict, archive_sha256: str, *,
        computer: str, raw: bytes,
    ) -> dict:
        """Rebuild the export from the entire query, including starts outside the selected process."""
        launch = trial.control if assignment["condition"] == "control" else trial.changed
        invocation = read_windows_invocation(assignment["application_sha256"], launch, assignment["invocation_sha256"])
        digest = sha256(raw).hexdigest()
        generation = None
        fields = {}
        if self.dispatch is not None:
            report, created = check_dispatch(
                self.dispatch, trial=trial, before=before, prelaunch_sha256=self.prelaunch_receipt_sha256,
            )
            generation = report["pid"], created
            fields = {"dispatch": report, "dispatch_sha256": sha256(self.dispatch).hexdigest()}
        count, window = check_trial_window(
            raw, experiment_id=trial.experiment_id, computer=computer, trace_sha256=digest,
            application_sha256=assignment["application_sha256"],
            invocation=invocation, collector_config_sha256=assignment["collector_config_sha256"],
            accept_initial_pair=before["collector_window"] == INITIAL_PAIR_POLICY,
            prelaunch=Prelaunch.from_mapping(before["prelaunch"]), dispatch_generation=generation,
        )
        return {
            "ok": True, "schema_version": 2 if fields else 1, **fields,
            "mode": "windows-guest-trial-export", "action": "export-guest-trial",
            "experiment_id": trial.experiment_id, "plan_sha256": assignment["plan_sha256"],
            "condition": assignment["condition"], "invocation_sha256": assignment["invocation_sha256"],
            "trial_sha256": trial.trial_sha256, "copy_sha256": before["copy_sha256"],
            "prelaunch_receipt_sha256": self.prelaunch_receipt_sha256, "archive_policy": before["archive_policy"],
            "source_trace_sha256": archive_sha256, "rendered_xml_sha256": digest, "source_records": count,
            "collector_window": window, "exit_recorded": window["exit_sequence"] is not None,
            "coverage_status": "partial", "live_verified": False, "execution_allowed": False, "guest_started": False,
            "limitations": [
                "Verify the process identity and registry metadata independently before import.",
                "Matching records cannot prove continuous delivery, execution outcome or cleanup.",
            ],
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class GuestCapture:
    """Private post-trial inputs and the independent digest of the original service observation."""

    prelaunch_receipt_sha256: str
    context: tuple[Path, str]
    archive: tuple[Path, str]

    def select(self, trial: StudyTrialPin, assignment: dict, before: dict, *, include_registry_values: bool) -> dict:
        require_prelaunch_receipt(before, self.prelaunch_receipt_sha256)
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
