# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify native UDP batch recovery after the owned controller dies during resume."""

import argparse
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
import json
from multiprocessing.connection import Connection
import os
from pathlib import Path
import platform
import re
import signal
import stat
from struct import Struct
import sys
from time import monotonic, monotonic_ns, sleep
from unittest.mock import patch
from uuid import uuid4

from chameleon.config import ConfigurationError
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.host_link_identity import pin_network_namespace, read_host_boot_id
from chameleon.qemu_batch_journal import BatchIntent, BatchMember, BatchOperation
from chameleon.qemu_control_binding import QemuGuestControl
from chameleon.qemu_guard_retirement import prove_qemu_guard_absent
from chameleon.qemu_native_state import open_native_qemu_state
from chameleon.qemu_udp_peer_batch import _member, run_native_udp_peer_probe_batch, udp_paused_enrollment_sha256
from chameleon.qemu_udp_probe_batch_cli import _RECOVERY_SCOPE, recover_udp_probe_batch_command
from chameleon.qemu_udp_probe_batch_config import NativeUdpProbeBatchConfiguration, load_native_udp_probe_batch_config
from chameleon.smoke_cli import _cancellation_signals, _private_path
from chameleon.udp_peer_probe_packet import open_udp_probe_packet_output
from tools.qualify_blackout_recovery import QualificationError, _receive, _worker
from tools.udp_batch_recovery_journal import UdpBatchResumeCut, observe_resume_cut, verify_retired_resume_cut


_SCOPE = "native-udp-batch-controller-process-death"
_FAULT = "owned-controller-sigkill-after-qmp-resume-ack-before-journal-ack"
_MAX_SECONDS = 120
_CUT_SECONDS = 10
_REAP_SECONDS = 5
_CUT_MESSAGE = Struct("!32s64sQ")
_DIGEST = re.compile(rb"[0-9a-f]{64}")
_OPERATION_ERRORS = (ValueError, ContainmentRejected, RecoveryRequired, RunCancelled, OSError)


@dataclass(frozen=True, slots=True)
class _Job:
    lab: Path
    output: Path
    config: NativeUdpProbeBatchConfiguration
    run_id: str
    output_identity: tuple[int, int]
    timeout: int
    cleanup_timeout: int

    @property
    def enrollment_sha256(self) -> str:
        return udp_paused_enrollment_sha256(
            self.config.state, self.config.pairs, policy=self.config.policy, namespace=self.config.namespace,
        )

    @property
    def first_receiver(self) -> BatchMember:
        return _member(self.config.pairs[0].receiver)


def _output_identity(path: Path, uid: int) -> tuple[int, int]:
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != uid
        or path.resolve(strict=True) != path
    ):
        raise QualificationError("Qualification output requires the original private directory owned by the enrolled account")
    return info.st_dev, info.st_ino


def _require_original(job: _Job) -> None:
    if (
        read_host_boot_id() != job.config.namespace.boot_id
        or load_native_udp_probe_batch_config(job.lab) != job.config
        or _output_identity(job.output, job.config.policy.uid) != job.output_identity
    ):
        raise QualificationError("The original UDP batch host, enrollment or evidence root changed")


def _unpublished(job: _Job) -> tuple[int, int]:
    packet = job.output / job.run_id
    identity = _output_identity(packet, job.config.policy.uid)
    with os.scandir(packet) as entries:
        if next(entries, None) is not None:
            raise QualificationError("The interrupted UDP batch left artifacts in its reserved unpublished packet")
    if _output_identity(packet, job.config.policy.uid) != identity or identity[0] != job.output_identity[0]:
        raise QualificationError("The reserved UDP batch packet directory changed")
    return identity


def _resume_then_park(
    control: QemuGuestControl, intent: BatchIntent, budget: Budget, *,
    resume: Callable[[QemuGuestControl, BatchIntent, Budget], bool], job: _Job, pipe: Connection,
) -> bool:
    if (
        type(intent) is not BatchIntent or intent.operation is not BatchOperation.RESUME
        or intent.owner.run_id != job.run_id or budget.run_id != job.run_id
        or intent.owner.member != job.first_receiver
    ):
        raise QualificationError("Qualification may resume only the first enrolled receiver in its original run")
    options = {
        "run_id": job.run_id, "namespace": job.config.namespace, "first_receiver": job.first_receiver,
        "enrollment_sha256": job.enrollment_sha256,
    }
    budget.check()
    cut = observe_resume_cut(control._journal, **options)
    if resume(control, intent, budget) is not True:
        raise QualificationError("The original QMP resume did not acknowledge the command")
    if observe_resume_cut(control._journal, **options) != cut:
        raise QualificationError("The pending UDP resume changed after QMP acknowledged it")
    budget.check()
    expires_ns = min(int(budget.deadline * 1_000_000_000), monotonic_ns() + _CUT_SECONDS * 1_000_000_000)
    pipe.send_bytes(_CUT_MESSAGE.pack(job.run_id.encode("ascii"), cut.sha256.encode("ascii"), expires_ns))
    pipe.poll(max(0.0, (expires_ns - monotonic_ns()) / 1_000_000_000))
    raise RunCancelled("The controller left the pending-resume cut without the qualification interruption")


def _run_worker(pipe: Connection, job: _Job) -> None:
    original_resume = QemuGuestControl.resume

    def resume(control: QemuGuestControl, intent: BatchIntent, budget: Budget) -> bool:
        return _resume_then_park(control, intent, budget, resume=original_resume, job=job, pipe=pipe)

    try:
        with pipe, _cancellation_signals() as cancellation, ExitStack() as reservations:
            _require_original(job)

            def reserve_output() -> None:
                reservations.enter_context(open_udp_probe_packet_output(
                    job.output, owner_uid=job.config.policy.uid, run_id=job.run_id,
                ))

            # Limit the interruption to this private worker and the actual QMP reply boundary.
            with pin_network_namespace(expected=job.config.namespace) as namespace, patch.object(QemuGuestControl, "resume", resume):
                run_native_udp_peer_probe_batch(
                    job.config.state, job.config.pairs, policy=job.config.policy, namespace=namespace,
                    budget=Budget(job.run_id, monotonic() + job.timeout, cancellation), operator_authorized=True,
                    cleanup_seconds=job.cleanup_timeout, reserve_output=reserve_output,
                )
    except Exception:
        raise SystemExit(1) from None
    raise SystemExit(1)


def _interrupt(job: _Job) -> str:
    with _worker(_run_worker, job) as (pipe, child):
        raw = _receive(pipe, _CUT_MESSAGE.size, job.timeout, "The owned controller did not reach the QMP resume cut")
        if len(raw) != _CUT_MESSAGE.size:
            raise QualificationError("The owned controller returned an invalid resume-cut notification")
        run_id, digest, expires_ns = _CUT_MESSAGE.unpack(raw)
        if run_id != job.run_id.encode("ascii") or _DIGEST.fullmatch(digest) is None:
            raise QualificationError("The owned controller returned a foreign or invalid resume cut")
        if not 0 < expires_ns - monotonic_ns() <= _CUT_SECONDS * 1_000_000_000 or not child.is_alive():
            raise QualificationError("The owned controller left the pending-resume cut before interruption")
        child.kill()
        child.join(_REAP_SECONDS)
        if child.exitcode != -signal.SIGKILL:
            raise QualificationError("The owned controller did not terminate with SIGKILL at the pending-resume cut")
        return digest.decode("ascii")


def _wait_for_absence(cut: UdpBatchResumeCut, budget: Budget) -> None:
    while True:
        budget.check()
        if all(prove_qemu_guard_absent(member.guard, budget) is True for member in cut.members):
            return
        sleep(min(0.05, max(0.0, budget.deadline - monotonic())))


def _read_cut(job: _Job, digest: str) -> UdpBatchResumeCut:
    _require_original(job)
    budget = Budget(job.run_id, monotonic() + job.cleanup_timeout)
    with (
        pin_network_namespace(expected=job.config.namespace) as namespace,
        open_native_qemu_state(job.config.state, operator_authorized=True) as lease,
    ):
        cut = observe_resume_cut(lease.journal, run_id=job.run_id, namespace=job.config.namespace,
                                 first_receiver=job.first_receiver, enrollment_sha256=job.enrollment_sha256)
        if cut.sha256 != digest:
            raise QualificationError("The interrupted native journal does not match the worker's resume cut")
        _wait_for_absence(cut, budget)
        namespace.recheck()
    return cut


def _recover(job: _Job) -> None:
    _require_original(job)
    code, receipt = recover_udp_probe_batch_command(
        lab=job.lab, run_id=job.run_id, operator_authorized=True, cleanup_timeout=job.cleanup_timeout,
    )
    if (
        code != 0 or receipt.get("ok") is not True or receipt.get("scope") != _RECOVERY_SCOPE
        or receipt.get("run_id") != job.run_id or receipt.get("retired") is not True
    ):
        raise QualificationError("Native UDP recovery did not confirm retirement of the original run")


def _recover_failed_cut(job: _Job) -> bool:
    """Try normal fenced retirement after a failed attempt, never another run's recovery."""
    try:
        _require_original(job)
        with open_native_qemu_state(job.config.state, recover=True, operator_authorized=True) as lease:
            active = lease.journal.active_run_id()
        if active == job.run_id:
            _recover(job)
            with open_native_qemu_state(job.config.state, operator_authorized=True) as lease:
                return lease.journal.active_run_id() is None
        return active is None
    except _OPERATION_ERRORS:
        return False


def _prepare_job(
    lab: Path, output: Path, *, operator_authorized: bool, timeout: int, cleanup_timeout: int, fault: str,
) -> _Job:
    if operator_authorized is not True or sys.platform != "linux" or os.geteuid() == 0:
        raise QualificationError(f"{fault} qualification requires explicit authorization and the enrolled non-root Linux account")
    if any(type(seconds) is not int or not 1 <= seconds <= _MAX_SECONDS for seconds in (timeout, cleanup_timeout)):
        raise QualificationError(f"Qualification timeouts must be from 1 through {_MAX_SECONDS} seconds")
    lab = _private_path(lab, "qualification lab")
    output = _private_path(output, "qualification output")
    config = load_native_udp_probe_batch_config(lab)
    job = _Job(lab, output, config, uuid4().hex, _output_identity(output, config.policy.uid), timeout, cleanup_timeout)
    _require_original(job)
    with pin_network_namespace(expected=config.namespace), open_native_qemu_state(config.state, operator_authorized=True) as lease:
        lease.journal.require_idle_launch_storage()
    return job


def qualify(
    lab: Path, output: Path, *, operator_authorized: bool, timeout: int = 60, cleanup_timeout: int = 30,
) -> dict[str, object]:
    """Interrupt exactly one authorized native batch and verify fresh same-run recovery."""
    job = _prepare_job(lab, output, operator_authorized=operator_authorized, timeout=timeout,
                       cleanup_timeout=cleanup_timeout, fault="Process-death")
    config = job.config

    try:
        cut = _read_cut(job, _interrupt(job))
        reserved = _unpublished(job)
        for _ in range(2):
            _recover(job)
            with open_native_qemu_state(config.state, operator_authorized=True) as lease:
                verify_retired_resume_cut(
                    lease.journal, cut, namespace=config.namespace, enrollment_sha256=job.enrollment_sha256,
                )
        _require_original(job)
        if _unpublished(job) != reserved:
            raise QualificationError("The unpublished UDP packet directory changed during recovery")
    except (*_OPERATION_ERRORS, KeyboardInterrupt) as exc:
        idle = _recover_failed_cut(job)
        reason = str(exc) if isinstance(exc, (QualificationError, RecoveryRequired)) else type(exc).__name__
        return {
            "ok": False, "scope": _SCOPE, "run_id": job.run_id, "idle_verified": idle, "error": reason[:256],
        }

    return {
        "ok": True, "scope": _SCOPE, "run_id": job.run_id, "deployment_sha256": cut.deployment_sha256,
        "fault": _FAULT,
        "resume_cut": cut.to_dict(), "resume_cut_sha256": cut.sha256, "resumed_receiver": cut.first_receiver.instance_id,
        "member_count": len(cut.members), "retired": True, "idempotent_recovery": True, "packet_published": False,
        "original_process_absence_verified": True,
        "kernel_release": platform.release(), "python_version": platform.python_version(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", type=Path, required=True, help="Existing dedicated native UDP batch enrollment")
    parser.add_argument("--output", type=Path, required=True, help="Existing private packet root")
    parser.add_argument("--authorize-process-death", action="store_true", help="Authorize this controller interruption and recovery")
    parser.add_argument("--timeout", type=int, default=60, help="Time to reach the resume cut in seconds")
    parser.add_argument("--cleanup-timeout", type=int, default=30, help="Independent retirement budget in seconds")
    args = parser.parse_args(argv)
    try:
        result = qualify(args.lab, args.output, operator_authorized=args.authorize_process_death,
                         timeout=args.timeout, cleanup_timeout=args.cleanup_timeout)
    except (ConfigurationError, QualificationError, RecoveryRequired) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": str(exc)[:256]}
    except _OPERATION_ERRORS as exc:
        result = {"ok": False, "scope": _SCOPE, "error": f"Qualification failed with {type(exc).__name__}"}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
