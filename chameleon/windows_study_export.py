# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile a retained export session with one independently selected Windows study trial."""

from collections.abc import Sequence
from dataclasses import dataclass, fields, replace
from hashlib import sha256
from io import BytesIO
from itertools import islice
import os
from pathlib import Path
import stat

from .boot_artifacts import _state
from .config import ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, _SHA256, canonical_json
from .local_input import local_evidence_root, read_local_input
from .windows_dispatch_approval import approval_record, consumption_record
from .windows_export_channel import MAX_FRAME_BYTES
from .windows_export_frame import ExportBinding, inspect_frame
from .windows_export_receiver import _session_receipt
from .windows_guest_capture import TrialExport
from .windows_guest_dispatch import DispatchRequest
from .windows_guest_preflight import collector_claim, read_guest_receipt, reproduce_preflight
from .windows_guest_prelaunch import prelaunch_receipt
from .windows_observation import TrialArchive
from .windows_observation_plan import check_prelaunch_archive
from .windows_study_trial import StudyTrialPin
from .windows_trace import EVTX_VALUE_POLICY


_FILES = {"session.json"} | {stem + ext for stem in ("before", "trial") for ext in (".bin", ".json", ".evtx")}
_ERROR = "The retained Windows export differs from the prepared trial or selected evidence"


def _phase(root: Path, stem: str, pin: str, binding: ExportBinding, artifacts: dict) -> bytes:
    line = read_guest_receipt(root / (stem + ".json"), pin)
    try:
        raw = read_local_input(root / (stem + ".bin"), limit=MAX_FRAME_BYTES, label="Windows export frame")
    except ConfigurationError:
        raise EvidenceError("Cannot read the retained Windows frame") from None
    with BytesIO(raw) as stream:
        size, digest, original = inspect_frame(stream, binding=binding, check=lambda: None)
    if original != line:
        raise EvidenceError(_ERROR)
    # The Windows renderer separately checks each extracted EVTX against the digest of its framed bytes.
    artifacts[stem + ".bin"] = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
    artifacts[stem + ".json"] = {"bytes": len(line), "sha256": pin}
    artifacts[stem + ".evtx"] = {"bytes": size, "sha256": digest}
    return line


def _inventory(directory: Path, names: set[str]) -> dict[str, tuple[int, ...]]:
    """Check the exact file set and record identities across every archive render."""
    with local_evidence_root(directory) as root:
        with os.scandir(root) as entries:
            if {p.name for p in islice(entries, len(names) + 1)} != names:
                raise EvidenceError("Unexpected or missing files in the retained Windows evidence directory")
        result = {".": _state(root.lstat(), exact=True)}
        for name in names:
            info = (root / name).lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise EvidenceError(_ERROR)
            result[name] = _state(info, exact=True)
        return result


@dataclass(frozen=True, slots=True, repr=False)
class StudyApproval:
    experiment_id: str
    directory: Path
    consumption_sha256: str

    def inventory(self) -> dict[str, tuple[int, ...]]:
        return _inventory(self.directory, {"approval.json", "consumed.json"})

    def read_pinned(self, approval_sha256: str) -> tuple[bytes, bytes]:
        with local_evidence_root(self.directory) as root:
            return (
                read_guest_receipt(root / "approval.json", approval_sha256),
                read_guest_receipt(root / "consumed.json", self.consumption_sha256),
            )

    def reproduce(self, dispatch: dict, handoff_sha256: str) -> dict[str, str]:
        """Rebuild both records from the already checked dispatch, never from a path inside the ledger."""
        request = DispatchRequest(**{field.name: dispatch[field.name] for field in fields(DispatchRequest)})
        if request.experiment_id != self.experiment_id:
            raise EvidenceError(_ERROR)
        approval = canonical_json(approval_record(request, handoff_sha256))
        approval_sha256 = sha256(approval).hexdigest()
        consumed = canonical_json(consumption_record(self.experiment_id, approval_sha256))
        if self.read_pinned(approval_sha256) != (approval, consumed):
            raise EvidenceError("Windows dispatch differs from the independently pinned site decision")
        return {"approval_sha256": approval_sha256, "consumption_sha256": self.consumption_sha256}


@dataclass(frozen=True, slots=True, repr=False)
class StudyExport:
    experiment_id: str
    directory: Path
    session_sha256: str
    prelaunch_receipt_sha256: str
    trial_receipt_sha256: str
    trial_sha256: str
    copy_sha256: str
    handoff_sha256: str | None

    def inventory(self) -> dict[str, tuple[int, ...]]:
        return _inventory(self.directory, _FILES)

    def reproduce(
        self, *, trial: StudyTrialPin, preflight_sha256: str, computer: str, selection: dict,
        approval: StudyApproval | None = None,
    ) -> dict:
        from .windows_evtx import render_archive

        values = selection["policy"] == EVTX_VALUE_POLICY
        first = ExportBinding(trial=trial, copy_sha256=self.copy_sha256, include_registry_values=values)
        common, plan, _ = first.expected()
        if (trial.experiment_id != self.experiment_id or trial.trial_sha256 != self.trial_sha256
                or common["archive_policy"] != selection["policy"]):
            raise EvidenceError(_ERROR)
        with local_evidence_root(self.directory) as root:
            session = read_guest_receipt(root / "session.json", self.session_sha256)
            artifacts = {}
            start = _phase(root, "before", self.prelaunch_receipt_sha256, first, artifacts)
            second = replace(first, prelaunch=(root / "before.json", self.prelaunch_receipt_sha256))
            end = _phase(root, "trial", self.trial_receipt_sha256, second, artifacts)
            archive_pin = artifacts["trial.evtx"]["sha256"]
            before_pin = artifacts["before.evtx"]["sha256"]
            if (archive_pin != selection["source_trace_sha256"]
                    or session != canonical_json(_session_receipt(common, artifacts, self.handoff_sha256))):
                raise EvidenceError(_ERROR)
            inputs = plan["inputs"]
            saved = check_prelaunch_archive(
                root / "before.evtx", before_pin, computer, study_plan=trial.study_plan,
                experiment_id=self.experiment_id, application=(trial.application, inputs["application_sha256"]),
                include_registry_values=values,
            )
            collector = collector_claim(start, inputs["collector_sha256"])
            before = prelaunch_receipt(saved, self.copy_sha256, self.trial_sha256, collector)
            if start != canonical_json(before) + b"\n":
                raise EvidenceError(_ERROR)
            review = reproduce_preflight(trial, before, self.prelaunch_receipt_sha256, preflight_sha256)
            _, assignment = trial.verify_inputs_for_copy(self.copy_sha256)
            xml = render_archive(root / "trial.evtx", sha256_pin=archive_pin, include_registry_values=values,
                                 include_collector_events=True)
            # The original frame line and preflight are independently pinned.
            # Reproduce the dispatch against the rendered start, including process generation.
            framed = decode_json_object(end)
            dispatch = None
            if framed["schema_version"] == 2:
                if framed["dispatch"]["preflight_sha256"] != preflight_sha256:
                    raise EvidenceError(_ERROR)
                dispatch = canonical_json(framed["dispatch"]) + b"\n"
                review["dispatch_sha256"] = framed["dispatch_sha256"]
            export = TrialExport(directory=root, prelaunch_receipt_sha256=self.prelaunch_receipt_sha256,
                                 dispatch=dispatch)
            receipt = export.reproduce(trial, assignment, before, archive_pin, computer=computer, raw=xml)
            if (end != canonical_json(receipt) + b"\n" or first.expected() != (common, plan, None)
                    or any(receipt[key] != selection[key] for key in (
                        "rendered_xml_sha256", "source_records", "collector_window",
                    ))):
                raise EvidenceError(_ERROR)
            if approval is not None:
                if dispatch is None or self.handoff_sha256 is None:
                    raise EvidenceError("Each site approval requires a dispatch receipt and a provider handoff")
                review.update(approval.reproduce(framed["dispatch"], self.handoff_sha256))
        return {
            **review, "session_sha256": self.session_sha256, "handoff_sha256": self.handoff_sha256,
            "prelaunch_archive_sha256": before_pin, "prelaunch_receipt_sha256": self.prelaunch_receipt_sha256,
            "trial_receipt_sha256": self.trial_receipt_sha256, "trial_sha256": self.trial_sha256,
            "copy_sha256": self.copy_sha256, "exit_recorded": receipt["exit_recorded"],
            "coverage_status": "partial", "sender_verified": False,
        }


def index_exports(
    plan: dict | None, sources: dict[str, TrialArchive], exports: Sequence[StudyExport],
) -> dict[str, StudyExport]:
    if not sources or plan is None or not plan.get("require_prelaunch"):
        raise EvidenceError("Export review requires every planned Windows archive and a prelaunch plan")
    indexed = {}
    seen = set()
    for item in exports:
        if (type(item) is not StudyExport or type(item.experiment_id) is not str
                or item.experiment_id not in sources or item.experiment_id in indexed
                or not isinstance(item.directory, Path)
                or item.directory / "trial.evtx" != sources[item.experiment_id].archive):
            raise EvidenceError("Supply one matching Windows session directory per trial archive")
        pins = [item.session_sha256, item.prelaunch_receipt_sha256, item.trial_receipt_sha256,
                item.trial_sha256, item.copy_sha256]
        if item.handoff_sha256 is not None:
            pins.append(item.handoff_sha256)
        for pin in pins:
            if type(pin) is not str or not _SHA256.fullmatch(pin) or pin in seen:
                raise EvidenceError("Invalid or repeated Windows export digest")
            seen.add(pin)
        indexed[item.experiment_id] = item
    if indexed.keys() != sources.keys() or len({item.handoff_sha256 is None for item in exports}) != 1:
        raise EvidenceError("Supply every Windows export using one handoff policy")
    return indexed


def index_approvals(exports: dict[str, StudyExport], approvals: Sequence[StudyApproval]) -> dict[str, StudyApproval]:
    indexed = {}
    seen = set()
    for item in approvals:
        if (type(item) is not StudyApproval or type(item.experiment_id) is not str
                or item.experiment_id not in exports or item.experiment_id in indexed
                or exports[item.experiment_id].handoff_sha256 is None or not isinstance(item.directory, Path)
                or type(item.consumption_sha256) is not str or not _SHA256.fullmatch(item.consumption_sha256)
                or item.consumption_sha256 in seen):
            raise EvidenceError("Supply one distinct approval per Windows export with a provider handoff")
        seen.add(item.consumption_sha256)
        indexed[item.experiment_id] = item
    if not indexed or indexed.keys() != exports.keys():
        raise EvidenceError("Supply every Windows trial approval or none")
    return indexed
