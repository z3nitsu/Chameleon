# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the bounded spool and sealed bundles of a two-run Blackout quota check."""

from dataclasses import dataclass
from hashlib import sha256
from itertools import islice
import os
from pathlib import Path

from chameleon.console_capture import CaptureEnd
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, RunRecord
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import MAX_MANIFEST_BYTES, RunMetadata, canonical_json, experiment_id
from chameleon.evidence_storage import _CLAIM_DIRECTORY
from chameleon.managed_evidence import PUBLICATION_DIRECTORY, _candidate_members, _directory, _verify_candidate
from chameleon.qemu_resource_capture import _decode_resource_records
from chameleon.smoke_control import SmokeLab
from chameleon.smoke_evidence import SmokeEvidenceStore, _assess, _bounded_file
from tools.blackout_recovery_journal import BlackoutQuotaFacts
from tools.qualify_blackout_recovery import QualificationError


@dataclass(frozen=True, slots=True)
class QuotaInputs:
    reservation_sha256: str
    staged_console_sha256: str
    console_sha256: str
    resources_sha256: str
    lifecycle_sha256: str


def _inventory(directory: Path, device: int, names: set[str]) -> None:
    _directory(directory, device=device)
    with os.scandir(directory) as entries:
        observed = {item.name for item in islice(entries, len(names) + 1)}
    if observed != names:
        raise QualificationError("The quota workspace contains unexpected or missing entries")


def verify_inventory(
    root: Path, baseline: str, *, current: str | None = None, failed_write: bool = False, recovered: bool = False,
) -> None:
    """Refuse unrelated files before pressure and unexpected retry candidates afterwards."""
    device = _directory(root).st_dev
    runs = {experiment_id(baseline)}
    if current is not None:
        runs.add(experiment_id(current))
        if len(runs) != 2:
            raise QualificationError("The quota run must differ from its baseline")
    if (failed_write and recovered) or (current is None and (failed_write or recovered)):
        raise QualificationError("Invalid quota workspace phase")
    spool = root / ".blackout-smoke"
    sealed = runs if recovered else {baseline}
    _inventory(root, device, {_CLAIM_DIRECTORY, spool.name, *sealed})
    _directory(root / _CLAIM_DIRECTORY, device=device)
    _inventory(spool, device, {PUBLICATION_DIRECTORY, *runs})
    for run in runs:
        _inventory(spool / run, device, {"reservation.json", "console.stage", "resources.stage"})
    staging = spool / PUBLICATION_DIRECTORY
    if failed_write:
        # A full data volume with free inodes allows creation but no payload.
        assert current is not None
        _inventory(staging, device, {current})
        _inventory(staging / current, device, {"run.json"})
        if _candidate_members(staging / current, device)["run.json"].st_size:
            raise QualificationError("The first publication write unexpectedly committed data")
    else:
        _inventory(staging, device, set())


def verify_inputs(
    root: Path, lab: SmokeLab, record: RunRecord, facts: BlackoutQuotaFacts, *, sealed: bool,
) -> tuple[QuotaInputs, str | None]:
    """Bind each staged input to the admitted generation and the exact terminal result."""
    if (
        record.run_id != facts.run_id or record.lab_id != lab.lab_id
        or record.lab_binding_sha256 != lab.sha256 or facts.lab_binding_sha256 != lab.sha256
        or (record.start_utc, record.end_utc) != (facts.started_utc, facts.ended_utc)
        or record.cleanup is not CleanupStatus.VERIFIED or record.outcome is not Outcome.COMPLETED
        or record.evidence is not EvidenceStatus.COMPLETE or record.exit_code != 0
        or record.pending is sealed or record.publication_pending is not record.pending
    ):
        raise QualificationError("The publication record differs from the verified Blackout run")
    store = SmokeEvidenceStore(root, lifecycle_reader=lambda _record, _check: facts.lifecycle_rows)
    directory, reservation = store._reservation(record.run_id)
    staged = store._capture(directory)
    resources = store._resources(directory, reservation)
    if (
        reservation.spec != record.spec or reservation.lab_binding_sha256 != lab.sha256
        or reservation.vm_uuid != lab.binding.domain_uuid or reservation.snapshot_name != lab.binding.snapshot_name
        or reservation.baseline_sha256 != lab.binding.snapshot_xml_sha256
        or reservation.replay_of is not None or not reservation.lifecycle_capture
        or staged is None or staged.interrupted or staged.capture.end is not CaptureEnd.EOF
        or staged.capture.identity != facts.identity.output or resources is None
    ):
        raise QualificationError("The original complete Blackout capture and enrollment are required")
    samples = _decode_resource_records(resources.capture, bytes.fromhex(record.run_id))
    process = facts.identity.process
    if process is None or any(
        (row.observation.pid, row.observation.start_ticks) != (process.pid, process.start_ticks) for row in samples
    ):
        raise QualificationError("Staged resources differ from the admitted QEMU generation")
    assessment = _assess(reservation, staged, resources, interrupted=False)
    assessment = store._with_lifecycle(assessment, record, lambda: None)
    if (
        assessment.observation.evidence_status is not EvidenceStatus.COMPLETE or assessment.observation.exit_code != 0
        or assessment.lifecycle is None or sha256(assessment.lifecycle.raw).hexdigest() != facts.lifecycle_sha256
    ):
        raise QualificationError("The staged observation differs from the recorded result")
    inputs = QuotaInputs(
        sha256(reservation.encoded()).hexdigest(), sha256(staged.encoded()).hexdigest(),
        sha256(staged.capture.data).hexdigest(), sha256(resources.capture).hexdigest(), facts.lifecycle_sha256,
    )
    if not sealed:
        return inputs, None

    metadata = RunMetadata.from_mapping({**reservation.initial(), "started_at": record.start_utc})
    path = root / record.run_id
    device = _directory(root).st_dev
    _directory(path, device=device)
    if _bounded_file(path / "run.json", MAX_MANIFEST_BYTES) != canonical_json(metadata.to_dict()) + b"\n":
        raise QualificationError("The retained run metadata differs from the original canonical bytes")
    raw = _bounded_file(path / "manifest.json", MAX_MANIFEST_BYTES)

    def verify(bundle: EvidenceBundle) -> None:
        if raw != canonical_json(bundle.manifest.to_dict()) + b"\n":
            raise QualificationError("The retained manifest differs from its original canonical bytes")
        store._verify_existing(bundle, metadata, assessment, staged, record)

    _verify_candidate(root, record.run_id, _candidate_members(path, device), verify)
    return inputs, sha256(raw).hexdigest()
