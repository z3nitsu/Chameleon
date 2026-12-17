# SPDX-License-Identifier: GPL-3.0-or-later
"""Operator entry points for the managed shared DNS frontend study."""

from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from time import monotonic
from uuid import uuid4

from .config import ConfigurationError
from .console_capture import ConsoleCaptureError
from .controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from .dns_frontend_study_packet import (
    open_dns_frontend_study_output, publish_dns_frontend_study_packet, resume_dns_frontend_study_packet,
)
from .evidence_manifest import _SHA256, experiment_id
from .host_link_identity import pin_network_namespace
from .native_paused_enrollment import require_native_enrollment_sha256, verify_native_paused_enrollment
from .qemu_dns_frontend_config import NativeDnsFrontendConfiguration, load_native_dns_frontend_config
from .qemu_dns_frontend_study import (
    NativeDnsFrontendActiveRun, NativeDnsFrontendStudyResult, check_native_dns_frontend_study, dns_paused_enrollment_sha256,
    qualify_native_dns_frontend_study_paused, recover_native_dns_frontend_study, run_native_dns_frontend_study,
)
from .qemu_native_state import open_native_qemu_state
from .qemu_udp_probe_cli import _qualification_failure
from .smoke_cli import _cancellation_signals
from .worlds import MAX_TIMEOUT_SECONDS


_CHECK_SCOPE = "managed-dns-frontend-study-readiness"
_STUDY_SCOPE = "managed-dns-frontend-study"
_PAUSED_SCOPE = "managed-dns-frontend-study-paused"
_RECOVERY_SCOPE = "managed-dns-frontend-study-recovery"
_PUBLICATION_SCOPE = "managed-dns-frontend-study-publication"
_OPERATION_ERRORS = (ContainmentRejected, RecoveryRequired, RunCancelled, ConsoleCaptureError, OSError, ValueError)


def _require_operation(operator_authorized: bool, *durations: int) -> None:
    if operator_authorized is not True:
        raise ConfigurationError("The native DNS study requires explicit operator authorization")
    if any(type(duration) is not int or not 1 <= duration <= MAX_TIMEOUT_SECONDS for duration in durations):
        raise ConfigurationError(f"DNS study timeouts must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")


def _enrollment_sha256(config: NativeDnsFrontendConfiguration) -> str:
    return dns_paused_enrollment_sha256(config.state, config.groups, policy=config.policy, namespace=config.namespace)


def check_dns_frontend_study_command(*, lab: Path, operator_authorized: bool, timeout: int) -> tuple[int, dict[str, object]]:
    """Check protected input identity and launch prerequisites without reserving a run."""
    _require_operation(operator_authorized, timeout)
    config = load_native_dns_frontend_config(lab)
    summary: dict[str, object] = {
        "scope": _CHECK_SCOPE, "live_containment_verified": False,
        "environments": [{"instance_id": group.environment.instance_id, "environment_sha256": group.environment.plan.sha256}
                         for group in config.groups],
    }
    try:
        with _cancellation_signals() as cancellation, pin_network_namespace(expected=config.namespace) as namespace:
            check_native_dns_frontend_study(
                config.state, config.groups, policy=config.policy, namespace=namespace,
                budget=Budget(uuid4().hex, monotonic() + timeout, cancellation), operator_authorized=True,
            )
        enrollment_sha256 = _enrollment_sha256(config)
    except NativeDnsFrontendActiveRun as exc:
        return 1, {**summary, "ok": False, "run_id": exc.run_id, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {**summary, "ok": False, **_qualification_failure(exc)}
    return 0, {**summary, "ok": True, "enrollment_sha256": enrollment_sha256}


def qualify_dns_frontend_study_command(
    *, lab: Path, output: Path, operator_authorized: bool, timeout: int, cleanup_timeout: int,
    expected_enrollment_sha256: str | None = None,
) -> tuple[int, dict[str, object]]:
    """Run the enrolled study and commit the original evidence after verified retirement."""
    _require_operation(operator_authorized, timeout, cleanup_timeout)
    config = load_native_dns_frontend_config(lab)
    if expected_enrollment_sha256 is not None:
        require_native_enrollment_sha256(expected_enrollment_sha256, _enrollment_sha256(config))
    run_id = uuid4().hex
    try:
        with _cancellation_signals() as cancellation, ExitStack() as evidence:
            packet = None
            report = None

            def reserve_output() -> None:
                nonlocal packet
                packet = evidence.enter_context(open_dns_frontend_study_output(
                    output.absolute(), owner_uid=config.policy.uid, run_id=run_id,
                ))

            def publish_retired(
                result: NativeDnsFrontendStudyResult, bind_publication: Callable[[str, int, int], None],
            ) -> None:
                nonlocal report
                if packet is None:
                    raise RecoveryRequired("The DNS study result lacks its reserved output packet")
                report = publish_dns_frontend_study_packet(
                    packet, config.groups, result, bind_publication=bind_publication,
                    budget=Budget(run_id, monotonic() + timeout, cancellation),
                )

            with pin_network_namespace(expected=config.namespace) as namespace:
                run_native_dns_frontend_study(
                    config.state, config.groups, policy=config.policy, namespace=namespace,
                    budget=Budget(run_id, monotonic() + timeout, cancellation), operator_authorized=True,
                    cleanup_seconds=cleanup_timeout, reserve_output=reserve_output,
                    publish_retired=publish_retired,
                )
            if report is None:
                raise RecoveryRequired("The retired DNS study did not publish a report")
    except NativeDnsFrontendActiveRun as exc:
        return 1, {"scope": _STUDY_SCOPE, "ok": False, "run_id": exc.run_id, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {"scope": _STUDY_SCOPE, "ok": False, "attempt_id": run_id, **_qualification_failure(exc)}
    return 0, {"ok": True, **report}


def resume_dns_frontend_study_publication_command(
    *, lab: Path, output: Path, run_id: str, operator_authorized: bool, timeout: int,
    legacy_manifest_sha256: str | None = None,
) -> tuple[int, dict[str, object]]:
    """Complete an interrupted evidence publication using its durable original pin."""
    _require_operation(operator_authorized, timeout)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    if legacy_manifest_sha256 is not None and (
        type(legacy_manifest_sha256) is not str or _SHA256.fullmatch(legacy_manifest_sha256) is None
    ):
        raise ConfigurationError("The legacy DNS publication pin must be a lowercase manifest SHA-256 digest")
    config = load_native_dns_frontend_config(lab)
    try:
        with _cancellation_signals() as cancellation:
            budget = Budget(run_id, monotonic() + timeout, cancellation)
            budget.check()
            enrollment_sha256 = _enrollment_sha256(config)
            with open_native_qemu_state(config.state, operator_authorized=True) as lease:
                receipt = lease.journal.dns_packet_publication(
                    run_id, enrollment_sha256=enrollment_sha256, legacy_manifest_sha256=legacy_manifest_sha256,
                    native_namespace=config.namespace,
                )
                if receipt is None:
                    raise RecoveryRequired("The original DNS study has no durable publication receipt")
                lease.recheck()
                report = resume_dns_frontend_study_packet(
                    output.absolute(), owner_uid=config.policy.uid, run_id=run_id, manifest_sha256=receipt.manifest_sha256,
                    directory_device=receipt.directory_device, directory_inode=receipt.directory_inode, budget=budget,
                )
    except _OPERATION_ERRORS as exc:
        return 1, {"scope": _PUBLICATION_SCOPE, "ok": False, "run_id": run_id, "error": str(exc)}
    return 0, {"ok": True, **report, "enrollment_verification": receipt.enrollment_verification}


def qualify_dns_frontend_study_paused_command(
    *, lab: Path, operator_authorized: bool, timeout: int, cleanup_timeout: int,
    expected_enrollment_sha256: str | None = None,
) -> tuple[int, dict[str, object]]:
    """Check and retire the enrolled DNS roster while all guests remain paused."""
    _require_operation(operator_authorized, timeout, cleanup_timeout)
    config = load_native_dns_frontend_config(lab)
    if expected_enrollment_sha256 is not None:
        require_native_enrollment_sha256(expected_enrollment_sha256, _enrollment_sha256(config))
    run_id = uuid4().hex
    try:
        with _cancellation_signals() as cancellation, pin_network_namespace(expected=config.namespace) as namespace:
            report, digest = qualify_native_dns_frontend_study_paused(
                config.state, config.groups, policy=config.policy, namespace=namespace,
                budget=Budget(run_id, monotonic() + timeout, cancellation), cleanup_seconds=cleanup_timeout,
                operator_authorized=True,
            )
    except NativeDnsFrontendActiveRun as exc:
        return 1, {"scope": _PAUSED_SCOPE, "ok": False, "run_id": exc.run_id, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {"scope": _PAUSED_SCOPE, "ok": False, "attempt_id": run_id, **_qualification_failure(exc)}
    return 0, {
        "scope": _PAUSED_SCOPE, "ok": True, "run_id": run_id,
        "enrollment_verification": "exact-enrollment", "paused_observation": report, "paused_report_sha256": digest,
    }


def show_dns_frontend_study_paused_command(
    *, lab: Path, run_id: str, operator_authorized: bool,
) -> tuple[int, dict[str, object]]:
    """Read an original finished DNS admission report from its protected state."""
    _require_operation(operator_authorized)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_dns_frontend_config(lab)
    summary = {"scope": _PAUSED_SCOPE, "run_id": run_id}
    try:
        with open_native_qemu_state(config.state, operator_authorized=True) as lease:
            retained = lease.journal.paused_report(run_id, native_namespace=config.namespace)
        if retained is None:
            return 1, {**summary, "ok": False, "status": "no-paused-report"}
        report, digest = retained
        environments = sorted((group.environment for group in config.groups), key=lambda environment: environment.instance_id)
        expected = [{
            "instance_id": environment.instance_id, "environment_sha256": environment.plan.sha256,
            "machine_ids": sorted(attachment.machine_id for attachment in environment.attachments),
        } for environment in environments]
        if report["instances"] != expected:
            raise RecoveryRequired("The paused report differs from the enrolled DNS environment plans")
        expected_sha256 = None if report["version"] == 1 else _enrollment_sha256(config)
        verification = verify_native_paused_enrollment(report, expected_sha256)
    except _OPERATION_ERRORS as exc:
        return 1, {**summary, "ok": False, "error": str(exc)}
    return 0, {
        **summary, "ok": True, "enrollment_verification": verification,
        "paused_observation": report, "paused_report_sha256": digest,
    }


def recover_dns_frontend_study_command(
    *, lab: Path, run_id: str, operator_authorized: bool, cleanup_timeout: int,
) -> tuple[int, dict[str, object]]:
    """Retire the original enrolled run within its independent recovery budget."""
    _require_operation(operator_authorized, cleanup_timeout)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_dns_frontend_config(lab)
    try:
        with _cancellation_signals(), pin_network_namespace(expected=config.namespace) as namespace:
            recover_native_dns_frontend_study(
                config.state, config.groups, policy=config.policy, namespace=namespace,
                budget=Budget(run_id, monotonic() + cleanup_timeout), operator_authorized=True,
            )
    except _OPERATION_ERRORS as exc:
        return 1, {"scope": _RECOVERY_SCOPE, "ok": False, "run_id": run_id, "error": str(exc)}
    return 0, {"scope": _RECOVERY_SCOPE, "ok": True, "run_id": run_id, "retired": True}
