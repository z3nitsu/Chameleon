# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify one collector or reset fault on an existing disposable Blackout smoke VM."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import platform
import sqlite3
from threading import Event

from chameleon.blackout_observation_evidence import verify_blackout_observation_events
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, Phase, RunSpec
from chameleon.controller_lifecycle_evidence import CONTROLLER_LIFECYCLE_COLLECTOR
from chameleon.controller_status import inspect_controller_status
from chameleon.events import Lifecycle
from chameleon.evidence_manifest import CoverageStatus
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.run_cancellation import cancellation_signals
from chameleon.smoke_cli import _record_result, run_blackout_command
from chameleon.smoke_control import SmokeLab, SmokeLibvirtControl
from chameleon.smoke_definition import recover_smoke_console
from chameleon.smoke_evidence import (
    SMOKE_REQUIRED_COVERAGE, _CAPTURE_PREFIX_LIMITATION, _CONSOLE_ID, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION,
)
from chameleon.smoke_journal import Mutation, MutationIntent, ProcessGeneration, SmokeJournal, SmokeRunIdentity
from tools.blackout_recovery_journal import (
    BlackoutFaultFacts, BlackoutJournalError, BlackoutResumeFacts, observe_acknowledged_resume, verify_fault_journals,
    verify_reset_ready,
)
from tools.qualify_blackout_recovery import (
    QualificationError, _Job, _check_launch, _prepare_job, _read_terminal, _recover, _verify_resources, _verify_restored,
)


_SCOPE = "native-blackout-fault"
_OVERFLOW = "console-overflow"
_CONTENTION = "reset-contention"


@dataclass(frozen=True, slots=True)
class _CaptureProof:
    end: CaptureEnd
    size_bytes: int
    retained_bytes: int
    sha256: str


class _FaultControl(SmokeLibvirtControl):
    """Use normal admission, shutdown, capture bracketing and provider journaling."""

    def __init__(
        self, lab: SmokeLab, journal: SmokeJournal, job: _Job, fault: str, *, cancellation: Event | None = None, **kwargs,
    ) -> None:
        super().__init__(lab, journal, **kwargs)
        self._job = job
        self._fault = fault
        self._cancellation = cancellation
        self.receipt: BlackoutResumeFacts | None = None
        self.capture_proof: _CaptureProof | None = None
        self.contended = False
        self._graceful = False

    def wait_for_shutdown(
        self, budget: Budget, *, on_running: Callable[[ProcessGeneration], None] | None = None,
    ) -> bool:
        self._require_current_boot(budget)
        job = self._job
        receipt = observe_acknowledged_resume(job.state, lab=self.lab, spec=job.spec, host_boot_id=job.host_boot)
        if (
            self.receipt is not None or receipt is None or receipt.run_id != budget.run_id
            or receipt.state_identity != job.state_identity or receipt.lab_binding_sha256 != job.deployment
            or receipt.host_boot_id != job.host_boot or receipt.identity != self._journal.identity(budget.run_id)
        ):
            raise QualificationError("The fault requires the original acknowledged Blackout execution")
        self.receipt = receipt
        self._graceful = super().wait_for_shutdown(budget, on_running=on_running)
        return self._graceful

    def _recover_console(self, budget: Budget, identity: SmokeRunIdentity) -> ConsoleCaptureResult:
        if (
            self._fault == _OVERFLOW and self._graceful and self.capture_proof is None
            and (self._cancellation is None or not self._cancellation.is_set())
        ):
            if self.receipt is None or (budget.run_id, identity) != (self.receipt.run_id, self.receipt.identity):
                raise QualificationError("The overflow probe lost the original console enrollment")
            return recover_smoke_console(
                self.lab.boot, budget.run_id, expected_identity=identity.output,
                directory_identity=identity.directory, max_bytes=1,
            )
        return super()._recover_console(budget, identity)

    def capture(self, budget: Budget, *, expected_log: object | None = None) -> ConsoleCaptureResult | None:
        result = super().capture(budget, expected_log=expected_log)
        # Finalization can attempt its own interrupted capture. Only count the original observation.
        if self._graceful and expected_log is not None and result is not None and self.capture_proof is None:
            self.capture_proof = _CaptureProof(result.end, result.size_bytes, len(result.data), sha256(result.data).hexdigest())
        return result

    def _begin_mutation(
        self, operation: Mutation, budget: Budget, *, recheck: Callable[[], None] | None = None,
    ) -> MutationIntent:
        capture = self.capture_proof
        if (
            operation is not Mutation.DEFINE_BLANK or self._fault != _CONTENTION or self.contended
            or (self._cancellation is not None and self._cancellation.is_set())
            or not self._graceful or self.receipt is None or self.receipt.run_id != budget.run_id
            or capture is None or capture.end is not CaptureEnd.EOF or not capture.size_bytes
            or capture.retained_bytes != capture.size_bytes
        ):
            return super()._begin_mutation(operation, budget, recheck=recheck)
        try:
            verify_reset_ready(self._job.state, lab=self.lab, spec=self._job.spec, resume=self.receipt)
        except BlackoutJournalError:
            # A failed qualification precondition must not obstruct ordinary cleanup.
            return super()._begin_mutation(operation, budget, recheck=recheck)
        budget.check()
        if self._cancellation is not None and self._cancellation.is_set():
            return super()._begin_mutation(operation, budget, recheck=recheck)
        # A separate writer reserves the database without writing a row. The ordinary
        # intent insert must fail before the controller can call the provider.
        with self._journal._database() as holder:
            holder.execute("BEGIN IMMEDIATE")
            try:
                return super()._begin_mutation(operation, budget, recheck=recheck)
            except sqlite3.OperationalError as exc:
                self.contended = getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_BUSY
                raise
            finally:
                holder.rollback()


def _verify_quarantine(job: _Job, resume: BlackoutResumeFacts, code: int, response: dict[str, object]) -> None:
    snapshot = inspect_controller_status(job.state, run_id=resume.run_id, include_history=True)
    record = snapshot.record
    if (
        snapshot.status != "recovery-required" or snapshot.lease != "not-observed" or record is None
        or record.run_id != resume.run_id or record.spec != job.spec or record.lab_binding_sha256 != job.deployment
        or record.start_utc != resume.started_utc or record.outcome is not Outcome.FAILED
        or record.cleanup is not CleanupStatus.FAILED or record.exit_code != 0 or not record.publication_pending
        or record.evidence is not EvidenceStatus.COMPLETE or (code, response) != _record_result(record, recover=False)
        or not snapshot.history or tuple((row.event.phase, row.event.error) for row in snapshot.history[-3:]) != (
            (Phase.RESET, None), (Phase.RESET, "OperationalError"), (Phase.FINISH, None),
        )
    ):
        raise QualificationError("The reset fault did not leave the original completed observation in quarantine")


def _run_fault(
    lab: SmokeLab, job: _Job, fault: str, *, cancellation: Event | None = None,
) -> tuple[BlackoutResumeFacts, _CaptureProof, dict[str, object]]:
    control: _FaultControl | None = None

    def factory(current: SmokeLab, journal: SmokeJournal, spec: RunSpec) -> _FaultControl:
        nonlocal control
        if (cancellation is not None and cancellation.is_set()) or control is not None or current != lab:
            raise QualificationError("The fault requires exactly one enrolled Blackout controller")
        _check_launch(job, current, spec)
        control = _FaultControl(current, journal, job, fault, cancellation=cancellation)
        return control

    try:
        code, response = run_blackout_command(
            "run", lab_path=job.lab_path, state_path=job.state, world_path=job.world_path, control_factory=factory,
            qualification_cancellation=cancellation,
        )
        if control is None or control.receipt is None or control.capture_proof is None:
            raise QualificationError("The original Blackout run did not reach the requested fault")
        if fault == _CONTENTION:
            if not control.contended:
                raise QualificationError("The reset intent did not encounter the controlled SQLite writer")
            _verify_quarantine(job, control.receipt, code, response)
        elif code != 1 or response.get("status") != "failed" or response.get("ok") is not False:
            raise QualificationError("The overflow run did not return a terminal failure")
    finally:
        # Even a failed diagnostic must release deliberate quarantine through
        # normal recovery. Never select a different pending run or launch again.
        if control is not None and control.contended and control.receipt is not None:
            response = _recover(job, control.receipt.run_id)
    return control.receipt, control.capture_proof, response


def _verify_fault_bundle(
    root: Path, lab: SmokeLab, spec: RunSpec, resume: BlackoutResumeFacts, response: dict[str, object],
    *, facts: BlackoutFaultFacts, fault: str, capture: _CaptureProof,
) -> dict[str, object]:
    overflow = fault == _OVERFLOW
    if fault not in (_OVERFLOW, _CONTENTION) or (
        (facts.run_id, facts.started_utc, facts.identity) != (resume.run_id, resume.started_utc, resume.identity)
        or facts.stop_acknowledged
    ):
        raise QualificationError("The fault lacks its same-run natural shutdown")
    status = EvidenceStatus.PARTIAL if overflow else EvidenceStatus.COMPLETE
    bundle, events = _read_terminal(
        root, lab, spec, resume, response, outcome=Outcome.FAILED, status=status, exit_code=None if overflow else 0,
    )
    manifest = bundle.manifest
    artifacts = {item.artifact_id: item for item in manifest.artifacts}
    console = artifacts.get(_CONSOLE_ID)
    lifecycle = artifacts.get(CONTROLLER_LIFECYCLE_COLLECTOR.id)
    rows = tuple(event.payload for event in events if event.collector == CONTROLLER_LIFECYCLE_COLLECTOR)
    if (
        facts.ended_utc != manifest.ended_at or lifecycle is None or lifecycle.sha256 != facts.lifecycle_sha256
        or not rows or rows != tuple(Lifecycle(row.phase.value, row.error) for row in facts.lifecycle_rows)
    ):
        raise QualificationError("The sealed fault lifecycle differs from the original controller journal")
    limitations = (_CAPTURE_PREFIX_LIMITATION, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION)
    expected = CoverageStatus.UNAVAILABLE if overflow else CoverageStatus.COMPLETE
    guest = tuple(item.status for item in manifest.coverage if (item.collector_id, item.event_type) in SMOKE_REQUIRED_COVERAGE)
    if (
        console is None or (console.sha256, console.size_bytes) != (capture.sha256, capture.retained_bytes)
        or capture.retained_bytes <= 0 or capture.end is not (CaptureEnd.OVERFLOW if overflow else CaptureEnd.EOF)
        or (overflow and not (capture.retained_bytes == 1 < capture.size_bytes))
        or (not overflow and capture.retained_bytes != capture.size_bytes)
        or any((item in manifest.limitations) != overflow for item in limitations)
        or guest != (expected,) * len(SMOKE_REQUIRED_COVERAGE)
    ):
        raise QualificationError("The sealed console or guest coverage differs from the selected fault")
    verify_blackout_observation_events(bundle, events)
    _verify_resources(bundle, resume)
    try:
        prepare_bundle_replay(bundle, manifest_sha256=manifest.sha256)
    except ReplayError:
        pass
    else:
        raise QualificationError("A failed experiment was accepted as a replay source")
    return {
        "status": status.value, "event_count": len(events), "canonical_manifest_sha256": manifest.sha256,
        "journal_export_sha256": facts.lifecycle_sha256, "guest_coverage": expected.value, "replay_refused": True,
        "console": {"end": capture.end.value, "observed_bytes": capture.size_bytes,
                    "retained_bytes": capture.retained_bytes, "sha256": capture.sha256},
    }


def qualify(lab_path: Path, state: Path, world_path: Path, *, authorized_fault: str) -> dict[str, object]:
    """Run a single named fault using an idle, previously registered Blackout deployment."""
    if type(authorized_fault) is not str or authorized_fault not in (_OVERFLOW, _CONTENTION):
        raise QualificationError("Select exactly one authorized Blackout fault")
    lab, job, baseline = _prepare_job(lab_path, state, world_path, operator_authorized=True)
    # Keep the same cancellation event through dispatch, quarantine inspection
    # and bounded recovery. Cleanup retains its independent deadlines.
    with cancellation_signals() as cancellation:
        resume, capture, response = _run_fault(lab, job, authorized_fault, cancellation=cancellation)
    if cancellation.is_set():
        raise QualificationError("The qualification was cancelled during recovery")
    facts = verify_fault_journals(job.state, lab, resume.run_id, fault=authorized_fault, spec=job.spec, resume=resume)
    _verify_restored(lab, job, baseline, resume.run_id)
    evidence = _verify_fault_bundle(
        baseline.evidence_root, lab, job.spec, resume, response, facts=facts, fault=authorized_fault, capture=capture,
    )
    return {
        "ok": True, "scope": _SCOPE, "kernel_release": platform.release(), "python_version": platform.python_version(),
        "experiment_id": resume.run_id, "world_sha256": job.spec.world_sha256, "fixture_sha256": job.spec.fixture_sha256,
        "fault": authorized_fault, "quarantine_verified": authorized_fault == _CONTENTION,
        "baseline": {"inactive_xml_sha256": lab.binding.domain_xml_sha256, "snapshot_xml_sha256": lab.binding.snapshot_xml_sha256,
                     "powered_off": True, "original_snapshot_current": True},
        "outcome": Outcome.FAILED.value, "cleanup": CleanupStatus.VERIFIED.value, "evidence": evidence,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lab", required=True, type=Path, help="Existing disposable Blackout deployment enrollment")
    parser.add_argument("--state", required=True, type=Path, help="Existing registered private controller state")
    parser.add_argument("--world", required=True, type=Path, help="Protected Blackout world configuration")
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--authorize-console-overflow", dest="fault", action="store_const", const=_OVERFLOW,
                        help="Authorize one fixture run with a one-byte console read limit")
    choice.add_argument("--authorize-reset-contention", dest="fault", action="store_const", const=_CONTENTION,
                        help="Authorize one fixture run, temporary reset journal contention and same-run recovery")
    args = parser.parse_args(argv)
    try:
        result = qualify(args.lab, args.state, args.world, authorized_fault=args.fault)
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": type(exc).__name__}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
