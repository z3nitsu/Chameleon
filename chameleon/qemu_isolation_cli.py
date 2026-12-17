# SPDX-License-Identifier: GPL-3.0-or-later
"""Operator entry points for the fixed native isolation study."""

from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from time import monotonic
from uuid import uuid4

from .config import ConfigurationError
from .controller import Budget, RecoveryRequired
from .evidence_manifest import experiment_id
from .host_link_identity import pin_network_namespace
from .isolation_study_packet import (
    open_isolation_study_output, publish_isolation_study_packet, resume_isolation_study_packet,
)
from .native_paused_enrollment import require_native_enrollment_sha256, verify_native_paused_enrollment
from .qemu_isolation_config import NativeIsolationConfiguration, load_native_isolation_config
from .qemu_isolation_study import (
    NativeIsolationActiveRun, NativeIsolationStudyResult, check_native_isolation_study, isolation_paused_enrollment_sha256,
    qualify_native_isolation_study_paused, recover_native_isolation_study, run_native_isolation_study,
)
from .qemu_native_state import open_native_qemu_state
from .qemu_udp_probe_cli import _OPERATION_ERRORS, _qualification_failure, _require_workload_options
from .smoke_cli import _cancellation_signals
from .worlds import MAX_TIMEOUT_SECONDS


_CHECK_SCOPE = "managed-isolation-study-readiness"
_STUDY_SCOPE = "managed-isolation-study"
_PAUSED_SCOPE = "managed-isolation-study-paused"
_RECOVERY_SCOPE = "managed-isolation-study-recovery"
_PUBLICATION_SCOPE = "managed-isolation-study-publication"


def _require_operation(operator_authorized: bool, *durations: int) -> None:
    if operator_authorized is not True:
        raise ConfigurationError("The native isolation study requires explicit operator authorization")
    if any(type(duration) is not int or not 1 <= duration <= MAX_TIMEOUT_SECONDS for duration in durations):
        raise ConfigurationError(f"Isolation study timeouts must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")


def _enrollment_sha256(config: NativeIsolationConfiguration) -> str:
    return isolation_paused_enrollment_sha256(config.state, config.groups, config.policy, config.namespace)


def check_isolation_study_command(*, lab: Path, operator_authorized: bool, timeout: int) -> tuple[int, dict[str, object]]:
    """Check the original native inputs without reserving or starting a run."""
    _require_operation(operator_authorized, timeout)
    config = load_native_isolation_config(lab)
    summary = {
        "scope": _CHECK_SCOPE, "live_containment_verified": False,
        "environments": [{"instance_id": group.environment.instance_id, "environment_sha256": group.environment.plan.sha256}
                         for group in config.groups],
    }
    try:
        with _cancellation_signals() as cancellation, pin_network_namespace(expected=config.namespace) as namespace:
            check_native_isolation_study(
                config.state, config.groups, policy=config.policy, namespace=namespace,
                budget=Budget(uuid4().hex, monotonic() + timeout, cancellation), operator_authorized=True,
            )
        enrollment_sha256 = _enrollment_sha256(config)
    except NativeIsolationActiveRun as exc:
        return 1, {**summary, "ok": False, "run_id": exc.run_id, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {**summary, "ok": False, **_qualification_failure(exc)}
    return 0, {**summary, "ok": True, "enrollment_sha256": enrollment_sha256}


def qualify_isolation_study_command(
    *, lab: Path, output: Path, operator_authorized: bool, timeout: int, cleanup_timeout: int,
    measure_workload_cgroup: bool = False, expected_enrollment_sha256: str | None = None,
    required_leaf_memory_bytes: int | None = None,
) -> tuple[int, dict[str, object]]:
    """Run the fixed enrolled study and publish its original packet after retirement."""
    _require_operation(operator_authorized, timeout, cleanup_timeout)
    _require_workload_options(measure_workload_cgroup, required_leaf_memory_bytes)
    config = load_native_isolation_config(lab)
    if expected_enrollment_sha256 is not None:
        require_native_enrollment_sha256(expected_enrollment_sha256, _enrollment_sha256(config))
    run_id = uuid4().hex
    publication_bound = False
    try:
        with _cancellation_signals() as cancellation, ExitStack() as evidence:
            packet = None
            report = None

            def reserve_output() -> None:
                nonlocal packet
                packet = evidence.enter_context(open_isolation_study_output(
                    output.absolute(), owner_uid=config.policy.uid, run_id=run_id,
                ))

            def publish_retired(
                result: NativeIsolationStudyResult, bind_publication: Callable[[str, int, int], None],
            ) -> None:
                nonlocal report
                if packet is None:
                    raise RecoveryRequired("The native isolation result lacks its reserved output packet")

                def record_receipt(manifest_sha256: str, device: int, inode: int) -> None:
                    nonlocal publication_bound
                    bind_publication(manifest_sha256, device, inode)
                    publication_bound = True

                publication_budget = Budget(run_id, monotonic() + timeout, cancellation)
                publication_budget.check()
                report = publish_isolation_study_packet(
                    packet, config.groups, result, bind_publication=record_receipt,
                    budget=publication_budget,
                )

            with pin_network_namespace(expected=config.namespace) as namespace:
                run_native_isolation_study(
                    config.state, config.groups, policy=config.policy, namespace=namespace,
                    budget=Budget(run_id, monotonic() + timeout, cancellation), cleanup_seconds=cleanup_timeout,
                    operator_authorized=True, reserve_output=reserve_output, measure_workload_cgroup=measure_workload_cgroup,
                    required_leaf_memory_bytes=required_leaf_memory_bytes,
                    publish_retired=publish_retired,
                )
            if report is None:
                raise RecoveryRequired("The retired isolation study did not publish a report")
    except NativeIsolationActiveRun as exc:
        return 1, {"scope": _STUDY_SCOPE, "ok": False, "run_id": exc.run_id, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        failure = {"scope": _STUDY_SCOPE, "ok": False, "attempt_id": run_id, **_qualification_failure(exc)}
        if publication_bound:
            failure["publication_receipt_recorded"] = True
        return 1, failure
    return 0, {"ok": True, **report}


def resume_isolation_study_publication_command(
    *, lab: Path, output: Path, run_id: str, operator_authorized: bool, timeout: int,
) -> tuple[int, dict[str, object]]:
    """Complete a fully staged packet under the original state lease."""
    _require_operation(operator_authorized, timeout)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_isolation_config(lab)
    try:
        with _cancellation_signals() as cancellation:
            budget = Budget(run_id, monotonic() + timeout, cancellation)
            budget.check()
            enrollment_sha256 = _enrollment_sha256(config)
            with open_native_qemu_state(config.state, operator_authorized=True) as lease:
                receipt = lease.journal.isolation_packet_publication(
                    run_id, enrollment_sha256=enrollment_sha256, native_namespace=config.namespace,
                )
                if receipt is None:
                    raise RecoveryRequired("The original isolation study has no durable publication receipt")
                manifest_sha256, device, inode = receipt
                lease.recheck()
                report = resume_isolation_study_packet(
                    output.absolute(), owner_uid=config.policy.uid, run_id=run_id, manifest_sha256=manifest_sha256,
                    directory_device=device, directory_inode=inode, budget=budget,
                )
    except _OPERATION_ERRORS as exc:
        return 1, {"scope": _PUBLICATION_SCOPE, "ok": False, "run_id": run_id, "error": str(exc)}
    return 0, {"ok": True, **report}


def qualify_isolation_study_paused_command(
    *, lab: Path, operator_authorized: bool, timeout: int, cleanup_timeout: int, expected_enrollment_sha256: str | None = None,
) -> tuple[int, dict[str, object]]:
    """Observe all six enrolled guests while paused and verify their retirement."""
    _require_operation(operator_authorized, timeout, cleanup_timeout)
    config = load_native_isolation_config(lab)
    if expected_enrollment_sha256 is not None:
        require_native_enrollment_sha256(expected_enrollment_sha256, _enrollment_sha256(config))
    run_id = uuid4().hex
    try:
        with _cancellation_signals() as cancellation, pin_network_namespace(expected=config.namespace) as namespace:
            observation, digest = qualify_native_isolation_study_paused(
                config.state, config.groups, policy=config.policy, namespace=namespace,
                budget=Budget(run_id, monotonic() + timeout, cancellation), cleanup_seconds=cleanup_timeout,
                operator_authorized=True,
            )
    except NativeIsolationActiveRun as exc:
        return 1, {"scope": _PAUSED_SCOPE, "ok": False, "run_id": exc.run_id, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {"scope": _PAUSED_SCOPE, "ok": False, "attempt_id": run_id, **_qualification_failure(exc)}
    return 0, {"scope": _PAUSED_SCOPE, "ok": True, "run_id": run_id, "enrollment_verification": "exact-enrollment",
               "paused_observation": observation, "paused_report_sha256": digest}


def show_isolation_study_paused_command(*, lab: Path, run_id: str, operator_authorized: bool) -> tuple[int, dict[str, object]]:
    """Read a retired paused observation from the original journal and verify its enrollment."""
    _require_operation(operator_authorized)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_isolation_config(lab)
    summary = {"scope": _PAUSED_SCOPE, "run_id": run_id}
    try:
        with open_native_qemu_state(config.state, operator_authorized=True) as lease:
            retained = lease.journal.paused_report(run_id, native_namespace=config.namespace)
        if retained is None:
            return 1, {**summary, "ok": False, "status": "no-paused-report"}
        observation, digest = retained
        environments = sorted((group.environment for group in config.groups), key=lambda environment: environment.instance_id)
        expected_instances = [{"instance_id": environment.instance_id, "environment_sha256": environment.plan.sha256,
                               "machine_ids": sorted(attachment.machine_id for attachment in environment.attachments)}
                              for environment in environments]
        if observation.get("version") != 2 or observation.get("instances") != expected_instances:
            raise RecoveryRequired("The paused report must identify the exact isolation study enrollment and plans")
        expected = _enrollment_sha256(config)
        verification = verify_native_paused_enrollment(observation, expected)
    except _OPERATION_ERRORS as exc:
        return 1, {**summary, "ok": False, "error": str(exc)}
    return 0, {**summary, "ok": True, "enrollment_verification": verification,
               "paused_observation": observation, "paused_report_sha256": digest}


def recover_isolation_study_command(
    *, lab: Path, run_id: str, operator_authorized: bool, cleanup_timeout: int,
) -> tuple[int, dict[str, object]]:
    """Retire the original enrolled run within its independent recovery budget."""
    _require_operation(operator_authorized, cleanup_timeout)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_isolation_config(lab)
    summary = {"scope": _RECOVERY_SCOPE, "run_id": run_id}
    try:
        with _cancellation_signals(), pin_network_namespace(expected=config.namespace) as namespace:
            recover_native_isolation_study(
                config.state, config.groups, policy=config.policy, namespace=namespace,
                budget=Budget(run_id, monotonic() + cleanup_timeout), operator_authorized=True,
            )
    except _OPERATION_ERRORS as exc:
        return 1, {**summary, "ok": False, "error": str(exc)}
    return 0, {**summary, "ok": True, "retired": True}
