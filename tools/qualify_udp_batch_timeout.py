# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify ordinary native UDP batch cleanup after the execution deadline."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass, replace
import json
from pathlib import Path
from time import monotonic, sleep
from unittest.mock import patch

from chameleon.config import ConfigurationError
from chameleon.controller import Budget, RecoveryRequired
from chameleon.host_link_identity import pin_network_namespace
from chameleon.network_ethernet import EthernetPort
from chameleon.qemu_ethernet_batch import QemuBatchStartup
from chameleon.qemu_native_launcher import NativeQemuEthernetBatch
from chameleon.qemu_native_state import open_native_qemu_state
from chameleon.qemu_udp_peer_batch import run_native_udp_peer_probe_batch
from chameleon.smoke_cli import _cancellation_signals
from chameleon.udp_peer_probe_packet import _UdpProbePacketOutput, open_udp_probe_packet_output
from tools.qualify_udp_batch_recovery import (
    QualificationError, _Job, _OPERATION_ERRORS, _prepare_job, _recover_failed_cut, _require_original,
    _unpublished, _wait_for_absence,
)
from tools.udp_batch_recovery_journal import UdpBatchResumeCut, observe_resume_cut, verify_retired_resume_cut


_SCOPE = "native-udp-batch-execution-timeout"


class _ResumeDeadline(TimeoutError):
    def __init__(self, cut: UdpBatchResumeCut, *, deadline: float, observed_at: float) -> None:
        super().__init__("The native UDP execution deadline elapsed after the first receiver acknowledged resume")
        self.cut, self.deadline, self.observed_at = cut, deadline, observed_at


@dataclass(frozen=True, slots=True)
class _CleanupTiming:
    budget: Budget
    started_at: float
    finished_at: float


def _expire_after_resume(
    batch: NativeQemuEthernetBatch, port: EthernetPort, budget: Budget, *, job: _Job,
) -> None:
    if budget.run_id != job.run_id or port != job.config.pairs[0].receiver.guest.port:
        raise QualificationError("Timeout qualification requires the original first receiver and execution budget")
    budget.check()
    cut = observe_resume_cut(
        batch._journal, run_id=job.run_id, namespace=job.config.namespace,
        first_receiver=job.first_receiver, enrollment_sha256=job.enrollment_sha256, acknowledged=True,
    )
    budget.check()
    while True:
        sleep(min(0.05, max(0.0, budget.deadline - monotonic())))
        try:
            budget.check()
        except TimeoutError as exc:
            raise _ResumeDeadline(cut, deadline=budget.deadline, observed_at=monotonic()) from exc


def _require_cleanup(job: _Job, expired: _ResumeDeadline, stops: list[_CleanupTiming]) -> _CleanupTiming:
    if len(stops) != 1:
        raise QualificationError("The elapsed UDP execution requires one successful normal cleanup")
    timing, = stops
    budget = timing.budget
    if (
        expired.cut.run_id != job.run_id or expired.cut.acknowledged is not True
        or budget.run_id != job.run_id or budget.cancellation is not None
        or not expired.deadline <= expired.observed_at <= timing.started_at <= timing.finished_at <= budget.deadline
        or not expired.observed_at + job.cleanup_timeout <= budget.deadline <= timing.started_at + job.cleanup_timeout
    ):
        raise QualificationError("The UDP timeout did not retire within its fresh independent cleanup budget")
    return timing


def _run_to_timeout(job: _Job) -> tuple[_ResumeDeadline, _CleanupTiming, tuple[int, int]]:
    original_serve, original_stop = NativeQemuEthernetBatch.serve, NativeQemuEthernetBatch.stop
    controlled_batch = None
    stops: list[_CleanupTiming] = []
    first_port = job.config.pairs[0].receiver.guest.port
    packet: _UdpProbePacketOutput | None = None
    reserved: tuple[int, int] | None = None

    def serve(batch, namespace, *, startup, budget, **options):
        nonlocal controlled_batch
        if (
            controlled_batch is not None or budget is not stage or type(startup) is not QemuBatchStartup
            or startup.order[0] != first_port
        ):
            raise QualificationError("The UDP timeout requires the original receiver-first startup")
        controlled_batch = batch

        def after_resume(port: EthernetPort, resume_budget: Budget) -> None:
            if resume_budget is not stage or port != first_port:
                raise QualificationError("The UDP timeout observed a different first resume")
            startup.after_resume(port, resume_budget)
            _expire_after_resume(batch, port, resume_budget, job=job)

        return original_serve(batch, namespace, startup=replace(startup, after_resume=after_resume),
                              budget=budget, **options)

    def stop(batch, *, budget: Budget) -> None:
        started = monotonic()
        original_stop(batch, budget=budget)
        if batch is controlled_batch:
            stops.append(_CleanupTiming(budget, started, monotonic()))

    with _cancellation_signals() as cancellation, ExitStack() as reservations:
        _require_original(job)

        def reserve_output() -> None:
            nonlocal packet, reserved
            packet = reservations.enter_context(open_udp_probe_packet_output(
                job.output, owner_uid=job.config.policy.uid, run_id=job.run_id,
            ))
            reserved = _unpublished(job)
            packet._recheck()

        with (
            pin_network_namespace(expected=job.config.namespace) as namespace,
            patch.object(NativeQemuEthernetBatch, "serve", serve),
            patch.object(NativeQemuEthernetBatch, "stop", stop),
        ):
            stage = Budget(job.run_id, monotonic() + job.timeout, cancellation)
            try:
                run_native_udp_peer_probe_batch(
                    job.config.state, job.config.pairs, policy=job.config.policy, namespace=namespace,
                    budget=stage, operator_authorized=True, cleanup_seconds=job.cleanup_timeout,
                    reserve_output=reserve_output,
                )
            except _ResumeDeadline as expired:
                if packet is None or reserved is None or _unpublished(job) != reserved:
                    raise QualificationError("The original unpublished UDP packet reservation changed during timeout")
                packet._recheck()
                return expired, _require_cleanup(job, expired, stops), reserved
    raise QualificationError("The UDP runner returned before the enrolled timeout cut")


def _verify_timeout(job: _Job, cut: UdpBatchResumeCut) -> None:
    _require_original(job)
    budget = Budget(job.run_id, monotonic() + job.cleanup_timeout)
    with (
        pin_network_namespace(expected=job.config.namespace) as namespace,
        open_native_qemu_state(job.config.state, operator_authorized=True) as lease,
    ):
        verify_retired_resume_cut(
            lease.journal, cut, namespace=job.config.namespace, enrollment_sha256=job.enrollment_sha256,
        )
        _wait_for_absence(cut, budget)
        namespace.recheck()


def qualify(
    lab: Path, output: Path, *, operator_authorized: bool, timeout: int = 60, cleanup_timeout: int = 30,
) -> dict[str, object]:
    """Expire one authorized run and verify that its ordinary cleanup completed."""
    job = _prepare_job(lab, output, operator_authorized=operator_authorized, timeout=timeout,
                       cleanup_timeout=cleanup_timeout, fault="Timeout")
    try:
        expired, cleanup, reserved = _run_to_timeout(job)
        _verify_timeout(job, expired.cut)
        _require_original(job)
        if _unpublished(job) != reserved:
            raise QualificationError("The unpublished UDP packet directory changed after timeout")
    except (*_OPERATION_ERRORS, KeyboardInterrupt) as exc:
        idle = _recover_failed_cut(job)
        reason = str(exc) if isinstance(exc, (QualificationError, RecoveryRequired)) else type(exc).__name__
        return {"ok": False, "scope": _SCOPE, "run_id": job.run_id, "idle_verified": idle, "error": reason[:256]}

    cut = expired.cut
    return {
        "ok": True, "scope": _SCOPE, "run_id": job.run_id, "deployment_sha256": cut.deployment_sha256,
        "outcome": "timed-out", "resume_cut": cut.to_dict(), "resume_cut_sha256": cut.sha256,
        "resumed_receiver": cut.first_receiver.instance_id,
        "member_count": len(cut.members), "retired": True, "packet_published": False,
        "original_process_absence_verified": True,
        "execution_deadline_ns": int(expired.deadline * 1_000_000_000),
        "timeout_observed_ns": int(expired.observed_at * 1_000_000_000),
        "cleanup_started_ns": int(cleanup.started_at * 1_000_000_000),
        "cleanup_deadline_ns": int(cleanup.budget.deadline * 1_000_000_000),
        "cleanup_finished_ns": int(cleanup.finished_at * 1_000_000_000),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", type=Path, required=True, help="Existing dedicated native UDP batch enrollment")
    parser.add_argument("--output", type=Path, required=True, help="Existing private packet root")
    parser.add_argument("--authorize-timeout", action="store_true", help="Authorize this timed-out fixture run and cleanup")
    parser.add_argument("--timeout", type=int, default=60, help="Execution deadline in seconds")
    parser.add_argument("--cleanup-timeout", type=int, default=30, help="Independent retirement budget in seconds")
    args = parser.parse_args(argv)
    try:
        result = qualify(args.lab, args.output, operator_authorized=args.authorize_timeout,
                         timeout=args.timeout, cleanup_timeout=args.cleanup_timeout)
    except (ConfigurationError, QualificationError, RecoveryRequired) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": str(exc)[:256]}
    except _OPERATION_ERRORS as exc:
        result = {"ok": False, "scope": _SCOPE, "error": f"Qualification failed with {type(exc).__name__}"}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
