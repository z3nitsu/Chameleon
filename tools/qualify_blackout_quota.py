# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise one Blackout publication failure on an enrolled disposable tmpfs."""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
import errno
import json
from pathlib import Path
import platform
import sqlite3
from threading import Event

from chameleon.controller import Budget, EvidenceStatus, Outcome, Phase, RunRecord, RunSpec
from chameleon.controller_status import inspect_controller_status
from chameleon.direct_log_storage import DirectLogStoragePolicy
from chameleon.evidence_manifest import _SHA256, experiment_id
from chameleon.qemu_resource_capture import MAX_QEMU_RESOURCE_CAPTURE_BYTES
from chameleon.run_cancellation import cancellation_signals
from chameleon.smoke_cli import _record_result, run_blackout_command
from chameleon.smoke_control import SmokeLab, SmokeLibvirtControl
from chameleon.smoke_evidence import MAX_SMOKE_CONSOLE_BYTES, _MAX_CAPTURE_HEADER, _MAX_RESERVATION_BYTES
from chameleon.smoke_journal import SmokeJournal
from tools.blackout_quota_evidence import QuotaInputs, verify_inputs, verify_inventory
from tools.blackout_recovery_journal import BlackoutQuotaFacts, verify_quota_journals
from tools.evidence_quota_scenario import _publisher_errno
from tools.evidence_quota_volume import QuotaExhaustion, QuotaSpace, _QualificationVolume, enrolled_qualification_volume
from tools.qualify_blackout_recovery import QualificationError, _Baseline, _Job, _check_launch, _prepare_job, _verify_restored
from tools.qualify_evidence_quota import _load_mount_policy


_SCOPE = "native-blackout-evidence-quota"


@dataclass(frozen=True, slots=True)
class _Observation:
    record: RunRecord
    journals: BlackoutQuotaFacts
    inputs: QuotaInputs
    manifest_sha256: str | None


@dataclass(frozen=True, slots=True)
class _Pressure:
    allocation: QuotaExhaustion
    baseline: QuotaSpace
    staged: QuotaSpace
    full: QuotaSpace
    released: QuotaSpace

    def verify_release(self) -> None:
        # Only the filler accounts for data pages between staging and release.
        # The failed candidate directory and its empty run.json still use inodes.
        if (
            not self.baseline.block_bytes == self.staged.block_bytes == self.full.block_bytes == self.released.block_bytes
            or not self.baseline.available_bytes > self.staged.available_bytes == self.allocation.bytes_written
            or self.full.available_bytes != 0 or self.released.available_bytes != self.staged.available_bytes
            or not (
                self.baseline.available_inodes > self.staged.available_inodes
                > self.released.available_inodes > self.full.available_inodes > 0
            )
        ):
            raise QualificationError("The evidence volume did not account for the staged capture and released filler")

    def report(self, recovered: QuotaSpace, policy: DirectLogStoragePolicy) -> dict[str, object]:
        if (
            recovered.block_bytes != self.released.block_bytes
            or recovered.available_bytes >= self.released.available_bytes
            or recovered.available_inodes >= self.released.available_inodes
        ):
            raise QualificationError("The recovered evidence bundle lacks a matching storage measurement")
        return {
            "kind": "tmpfs", "inode_capacity": policy.inode_capacity, **asdict(self.allocation),
            "samples": {
                "baseline": asdict(self.baseline), "staged": asdict(self.staged), "full": asdict(self.full),
                "released": asdict(self.released), "recovered": asdict(recovered),
            },
            "retained_growth_bytes": self.baseline.available_bytes - recovered.available_bytes,
            "retained_growth_inodes": self.baseline.available_inodes - recovered.available_inodes,
        }


def _record(job: _Job, run_id: str, *, pending: bool) -> RunRecord:
    snapshot = inspect_controller_status(job.state, run_id=run_id)
    status = "publication-pending" if pending else "finished"
    record = snapshot.record
    if (
        snapshot.status != status or snapshot.lease != "not-observed" or record is None
        or record.run_id != run_id or record.spec != job.spec
        or record.storage_capacity_failure is not (Phase.PUBLISH if pending else None)
    ):
        raise QualificationError("The Blackout journal lacks the required settled publication state")
    return record


@dataclass(frozen=True, slots=True)
class _Session:
    job: _Job
    lab: SmokeLab
    volume: _QualificationVolume
    policy: DirectLogStoragePolicy
    cancellation: Event

    def observe(self, record: RunRecord, stage: str) -> _Observation:
        _check_launch(self.job, self.lab, record.spec)
        self.volume.verify()
        facts = verify_quota_journals(
            self.job.state, self.lab, record.run_id, spec=self.job.spec, host_boot_id=self.job.host_boot, stage=stage,
        )
        if facts.state_identity != self.job.state_identity:
            raise QualificationError("The controller journals changed directories")
        sources, digest = verify_inputs(
            self.volume.directory, self.lab, record, facts, sealed=stage in ("baseline", "recovered"),
        )
        self.volume.verify()
        return _Observation(record, facts, sources, digest)

    def check_baseline(self, first: _Observation) -> None:
        if self.observe(first.record, "baseline") != first:
            raise QualificationError("The previously sealed Blackout control changed during qualification")

    def run(self, first: _Observation) -> tuple[_Observation, _Pressure]:
        """Hold pressure beyond the failed write until the journal and both runs have been reread."""
        starting: _Observation | None = None
        allocation: QuotaExhaustion | None = None
        baseline: QuotaSpace | None = None
        staged: QuotaSpace | None = None
        publication_errno = None
        root = self.volume.directory

        def factory(lab: SmokeLab, journal: SmokeJournal, spec: RunSpec) -> SmokeLibvirtControl:
            nonlocal baseline
            if self.cancellation.is_set() or lab != self.lab:
                raise QualificationError("Blackout qualification was cancelled or the enrollment changed")
            _check_launch(self.job, lab, spec)
            verify_inventory(root, first.record.run_id)
            self.check_baseline(first)
            # Allow for both generations of an atomic resource update. The
            # spool takes four inodes and a complete six-artifact bundle takes sixteen.
            baseline = self.volume.require_staging_space((
                _MAX_RESERVATION_BYTES, MAX_SMOKE_CONSOLE_BYTES + _MAX_CAPTURE_HEADER,
                MAX_QEMU_RESOURCE_CAPTURE_BYTES, MAX_QEMU_RESOURCE_CAPTURE_BYTES,
            ), inodes=20)
            return SmokeLibvirtControl(lab, journal)

        @contextmanager
        def pressure(record: RunRecord, budget: Budget) -> Iterator[None]:
            nonlocal starting, allocation, publication_errno, staged
            if starting is not None or record.run_id != budget.run_id:
                raise QualificationError("The quota check requires one uninterrupted terminal publication")
            if (
                self.cancellation.is_set() or record.outcome is not Outcome.COMPLETED or record.exit_code != 0
                or record.evidence is not EvidenceStatus.COMPLETE
            ):
                # Preserve ordinary publication of an unsuccessful run. It
                # supplies no quota result and cannot authorize a retry.
                yield
                return
            # The controller owns the lease here. Verify the complete capture and
            # acknowledged reset before allocating a single block of the filler.
            verify_inventory(root, first.record.run_id, current=record.run_id)
            starting = self.observe(record, "publishing")
            self.check_baseline(first)
            staged = self.volume.space()
            budget.check()
            if self.cancellation.is_set():
                yield
                return
            allocation = held.enter_context(self.volume.exhausted())
            if (
                allocation.errno != errno.ENOSPC or allocation.capacity_bytes != self.policy.capacity_bytes
                or type(allocation.bytes_written) is not int or not 0 < allocation.bytes_written < allocation.capacity_bytes
            ):
                raise QualificationError("The enrolled volume did not supply the expected block exhaustion")
            budget.check()
            try:
                yield
            except Exception as exc:
                publication_errno = _publisher_errno(exc)
                raise

        with ExitStack() as held:
            result = run_blackout_command(
                "run", lab_path=self.job.lab_path, state_path=self.job.state, world_path=self.job.world_path,
                control_factory=factory, publication_scope=pressure, qualification_cancellation=self.cancellation,
            )
            if (
                starting is None or allocation is None or publication_errno != errno.ENOSPC
                or baseline is None or staged is None
            ):
                raise QualificationError("The original publisher did not report ENOSPC under verified pressure")
            run_id = starting.record.run_id
            record = _record(self.job, run_id, pending=True)
            if result != _record_result(record, recover=False) or record != replace(
                starting.record, storage_capacity_failure=Phase.PUBLISH,
            ):
                raise QualificationError("The failed publication did not leave the same terminal experiment pending")
            verify_inventory(root, first.record.run_id, current=run_id, failed_write=True)
            pending = self.observe(record, "pending")
            if (
                replace(pending.journals, publication_failure=None) != starting.journals
                or pending.inputs != starting.inputs
            ):
                raise QualificationError("The original observations changed while storage was exhausted")
            self.check_baseline(first)
            full = self.volume.space()
        measurement = _Pressure(allocation, baseline, staged, full, self.volume.space())
        measurement.verify_release()
        return pending, measurement

    def recover(self, first: _Observation, pending: _Observation) -> _Observation:
        # Release the unnamed file before requesting a new controller. An
        # inconsistent spool stays pending for operator inspection.
        job = self.job
        run_id = pending.record.run_id

        def verify_sources() -> None:
            verify_inventory(self.volume.directory, first.record.run_id, current=run_id, failed_write=True)
            self.check_baseline(first)
            if self.observe(pending.record, "pending") != pending:
                raise QualificationError("The pending publication inputs changed before retry")

        if _record(job, run_id, pending=True) != pending.record:
            raise QualificationError("The pending publication changed after releasing the filler")
        verify_sources()
        result = run_blackout_command(
            "recover", lab_path=job.lab_path, state_path=job.state, world_path=job.world_path,
            expected_run_id=run_id, expected_publication=pending.record, verify_publication=verify_sources,
        )
        record = _record(job, run_id, pending=False)
        if result != _record_result(record, recover=True) or record != replace(
            pending.record, pending=False, publication_pending=False, storage_capacity_failure=None,
        ):
            raise QualificationError("Publication recovery changed the original terminal result")
        verify_inventory(self.volume.directory, first.record.run_id, current=run_id, recovered=True)
        final = self.observe(record, "recovered")
        if final.journals != pending.journals or final.inputs != pending.inputs:
            raise QualificationError("The original enrollment, provider history or staged evidence changed on recovery")
        self.check_baseline(first)
        return final


def _require_volume(baseline: _Baseline, volume: _QualificationVolume) -> None:
    if (volume.directory, volume.directory_identity) != (baseline.evidence_root, baseline.evidence_identity):
        raise QualificationError("The volume differs from the registered Blackout evidence directory")


def qualify(
    lab_path: Path, state: Path, world_path: Path, *, mount_policy_path: Path, baseline_run_id: str,
    manifest_sha256: str, operator_authorized: bool,
) -> dict[str, object]:
    """Authorize one fresh smoke run and retry only its publication after a capacity failure."""
    if operator_authorized is not True or type(manifest_sha256) is not str or not _SHA256.fullmatch(manifest_sha256):
        raise QualificationError("The quota test requires explicit authorization and a pinned control bundle")
    experiment_id(baseline_run_id)
    lab, job, baseline = _prepare_job(lab_path, state, world_path, operator_authorized=operator_authorized)
    policy = _load_mount_policy(mount_policy_path)
    if lab.evidence_storage is None or policy.host_boot_id != job.host_boot:
        raise QualificationError("The quota test requires independent evidence on the enrolled host boot")
    with (
        cancellation_signals() as cancelled,
        enrolled_qualification_volume(policy, job.state, lab.evidence_storage) as volume,
    ):
        _require_volume(baseline, volume)
        session = _Session(job, lab, volume, policy, cancelled)
        verify_inventory(volume.directory, baseline_run_id)
        first = session.observe(_record(job, baseline_run_id, pending=False), "baseline")
        if first.manifest_sha256 != manifest_sha256 or cancelled.is_set():
            raise QualificationError("The control pin changed or qualification was cancelled")
        pending, pressure = session.run(first)
        final = session.recover(first, pending)
        _verify_restored(lab, job, baseline, final.record.run_id)
        filesystem = pressure.report(volume.space(), policy)
    if cancelled.is_set():
        raise QualificationError("Qualification was cancelled during the publication check")
    return {
        "ok": True, "scope": _SCOPE, "kernel_release": platform.release(), "python_version": platform.python_version(),
        "baseline_run_id": baseline_run_id, "baseline_manifest_sha256": manifest_sha256,
        "recovered_run_id": final.record.run_id, "recovered_manifest_sha256": final.manifest_sha256,
        "world_sha256": job.spec.world_sha256, "fixture_sha256": job.spec.fixture_sha256,
        "snapshot_xml_sha256": lab.binding.snapshot_xml_sha256, "inputs": asdict(final.inputs),
        "filesystem": filesystem,
        "publication_errno": errno.ENOSPC, "publication_pending": final.record.publication_pending,
        "cleanup": final.record.cleanup.value, "outcome": final.record.outcome.value,
        "provider_mutations_during_recovery": 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lab", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--world", type=Path, required=True)
    parser.add_argument("--mount-policy", type=Path, required=True, help="Existing dedicated quota tmpfs enrollment")
    parser.add_argument("--baseline", required=True, help="Successful original Blackout control run ID")
    parser.add_argument("--manifest-sha256", required=True, help="Independently recorded control manifest digest")
    parser.add_argument("--authorize-publication-quota", action="store_true", required=True,
                        help="Authorize one smoke run, bounded tmpfs exhaustion after reset and publication retry")
    args = parser.parse_args(argv)
    try:
        result = qualify(
            args.lab, args.state, args.world, mount_policy_path=args.mount_policy, baseline_run_id=args.baseline,
            manifest_sha256=args.manifest_sha256, operator_authorized=args.authorize_publication_quota,
        )
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": type(exc).__name__}
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
