# SPDX-License-Identifier: GPL-3.0-or-later
"""Check, qualify and recover one protected concurrent UDP deployment."""

from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from time import monotonic
from uuid import uuid4

from .config import ConfigurationError
from .controller import Budget, RecoveryRequired
from .evidence_manifest import experiment_id
from .host_link_identity import pin_network_namespace
from .native_paused_enrollment import require_native_enrollment_sha256, verify_native_paused_enrollment
from .qemu_native_launcher import open_native_qemu_ethernet_batch
from .qemu_native_state import open_native_qemu_state
from .qemu_udp_peer_batch import (
    NativeUdpProbeBatchResult, check_native_udp_peer_probe_batch, qualify_native_udp_peer_probe_batch_paused,
    run_native_udp_peer_probe_batch, udp_paused_enrollment_sha256,
)
from .qemu_udp_peer_qualification import NativeUdpProbeActiveRun
from .qemu_udp_probe_batch_config import NativeUdpProbeBatchConfiguration, load_native_udp_probe_batch_config
from .qemu_udp_probe_cli import (
    _OPERATION_ERRORS, _qualification_failure, _refuse_recovery_console, _require_operation, _require_workload_options,
)
from .smoke_cli import _cancellation_signals
from .udp_peer_probe_batch_packet import publish_udp_probe_batch_packet, resume_udp_probe_batch_packet
from .udp_peer_probe_packet import open_udp_probe_packet_output


_PROBE_SCOPE = "managed-udp-peer-probe-batch"
_CHECK_SCOPE = "managed-udp-peer-probe-batch-readiness"
_PAUSED_SCOPE = "managed-udp-peer-probe-batch-paused-qualification"
_RECOVERY_SCOPE = "managed-udp-peer-probe-batch-recovery"
_PUBLICATION_SCOPE = "managed-udp-peer-probe-batch-publication"


def _enrollment_sha256(config: NativeUdpProbeBatchConfiguration) -> str:
    return udp_paused_enrollment_sha256(config.state, config.pairs, policy=config.policy, namespace=config.namespace)


def check_udp_probe_batch_command(
    *, lab: Path, operator_authorized: bool, timeout: int,
) -> tuple[int, dict[str, object]]:
    """Check the original native inputs without reserving another run."""
    _require_operation(operator_authorized, timeout)
    config = load_native_udp_probe_batch_config(lab)
    observation: dict[str, object] = {
        "scope": _CHECK_SCOPE, "live_containment_verified": False,
        "instances": [
            {"instance_id": pair.environment.instance_id, "environment_sha256": pair.environment.plan.sha256}
            for pair in config.pairs
        ],
    }
    try:
        with _cancellation_signals() as cancellation, pin_network_namespace(expected=config.namespace) as namespace:
            check_native_udp_peer_probe_batch(
                config.state, config.pairs, policy=config.policy, namespace=namespace,
                budget=Budget(uuid4().hex, monotonic() + timeout, cancellation), operator_authorized=True,
            )
        enrollment_sha256 = _enrollment_sha256(config)
    except NativeUdpProbeActiveRun as exc:
        return 1, {**observation, "ok": False, "run_id": exc.run_id, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {**observation, "ok": False, **_qualification_failure(exc)}
    return 0, {**observation, "ok": True, "enrollment_sha256": enrollment_sha256}


def qualify_udp_probe_batch_command(
    *, lab: Path, output: Path, operator_authorized: bool, timeout: int, cleanup_timeout: int,
    measure_workload_cgroup: bool = False, expected_enrollment_sha256: str | None = None,
    required_leaf_memory_bytes: int | None = None,
) -> tuple[int, dict[str, object]]:
    """Run the complete enrolled batch and publish a single packet after retirement."""
    _require_operation(operator_authorized, timeout, cleanup_timeout)
    _require_workload_options(measure_workload_cgroup, required_leaf_memory_bytes)
    config = load_native_udp_probe_batch_config(lab)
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
                packet = evidence.enter_context(open_udp_probe_packet_output(
                    output.absolute(), owner_uid=config.policy.uid, run_id=run_id,
                ))

            def publish_retired(
                result: NativeUdpProbeBatchResult, bind_publication: Callable[[str, int, int], None],
            ) -> None:
                nonlocal report
                if packet is None:
                    raise RecoveryRequired("The native UDP batch result lacks its reserved output packet")

                def record_receipt(manifest_sha256: str, device: int, inode: int) -> None:
                    nonlocal publication_bound
                    bind_publication(manifest_sha256, device, inode)
                    publication_bound = True

                budget = Budget(run_id, monotonic() + timeout, cancellation)
                budget.check()
                report = publish_udp_probe_batch_packet(
                    packet, config.pairs, result, bind_publication=record_receipt, budget=budget,
                )

            with pin_network_namespace(expected=config.namespace) as namespace:
                run_native_udp_peer_probe_batch(
                    config.state, config.pairs, policy=config.policy, namespace=namespace,
                    budget=Budget(run_id, monotonic() + timeout, cancellation), cleanup_seconds=cleanup_timeout,
                    operator_authorized=True, reserve_output=reserve_output, measure_workload_cgroup=measure_workload_cgroup,
                    required_leaf_memory_bytes=required_leaf_memory_bytes,
                    publish_retired=publish_retired,
                )
            if report is None:
                raise RecoveryRequired("The retired UDP batch did not publish a report")
    except NativeUdpProbeActiveRun as exc:
        return 1, {"ok": False, "run_id": exc.run_id, "scope": _PROBE_SCOPE, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        failure = {"ok": False, "run_id": run_id, "scope": _PROBE_SCOPE, **_qualification_failure(exc)}
        if publication_bound:
            failure["publication_receipt_recorded"] = True
        return 1, failure
    return 0, {"ok": True, **report}


def resume_udp_probe_batch_publication_command(
    *, lab: Path, output: Path, run_id: str, operator_authorized: bool, timeout: int,
) -> tuple[int, dict[str, object]]:
    """Complete the original fully staged batch packet under its state lease."""
    _require_operation(operator_authorized, timeout)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_udp_probe_batch_config(lab)
    try:
        with _cancellation_signals() as cancellation:
            budget = Budget(run_id, monotonic() + timeout, cancellation)
            budget.check()
            enrollment_sha256 = _enrollment_sha256(config)
            with open_native_qemu_state(config.state, operator_authorized=True) as lease:
                receipt = lease.journal.udp_batch_packet_publication(
                    run_id, enrollment_sha256=enrollment_sha256, native_namespace=config.namespace,
                )
                if receipt is None:
                    raise RecoveryRequired("The original UDP batch has no durable publication receipt")
                manifest_sha256, device, inode = receipt
                lease.recheck()
                report = resume_udp_probe_batch_packet(
                    output.absolute(), owner_uid=config.policy.uid, run_id=run_id, manifest_sha256=manifest_sha256,
                    directory_device=device, directory_inode=inode, budget=budget,
                )
    except _OPERATION_ERRORS as exc:
        return 1, {"ok": False, "run_id": run_id, "scope": _PUBLICATION_SCOPE, "error": str(exc)}
    return 0, {"ok": True, **report}


def qualify_udp_probe_batch_paused_command(
    *, lab: Path, operator_authorized: bool, timeout: int, cleanup_timeout: int,
    expected_enrollment_sha256: str | None = None,
) -> tuple[int, dict[str, object]]:
    """Check and retire the complete batch with its guests still paused."""
    _require_operation(operator_authorized, timeout, cleanup_timeout)
    config = load_native_udp_probe_batch_config(lab)
    if expected_enrollment_sha256 is not None:
        require_native_enrollment_sha256(expected_enrollment_sha256, _enrollment_sha256(config))
    run_id = uuid4().hex
    try:
        with _cancellation_signals() as cancellation, pin_network_namespace(expected=config.namespace) as namespace:
            report, digest = qualify_native_udp_peer_probe_batch_paused(
                config.state, config.pairs, policy=config.policy, namespace=namespace,
                budget=Budget(run_id, monotonic() + timeout, cancellation), cleanup_seconds=cleanup_timeout,
                operator_authorized=True,
            )
    except NativeUdpProbeActiveRun as exc:
        return 1, {"ok": False, "run_id": exc.run_id, "scope": _PAUSED_SCOPE, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {"ok": False, "run_id": run_id, "scope": _PAUSED_SCOPE, **_qualification_failure(exc)}
    return 0, {
        "ok": True, "scope": _PAUSED_SCOPE, "run_id": run_id,
        "paused_observation": report, "paused_report_sha256": digest, "enrollment_verification": "exact-enrollment",
    }


def show_udp_probe_batch_paused_command(
    *, lab: Path, run_id: str, operator_authorized: bool,
) -> tuple[int, dict[str, object]]:
    """Read an original finished UDP admission report under its protected state lease."""
    _require_operation(operator_authorized)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_udp_probe_batch_config(lab)
    summary = {"scope": _PAUSED_SCOPE, "run_id": run_id}
    try:
        with open_native_qemu_state(config.state, operator_authorized=True) as lease:
            retained = lease.journal.paused_report(run_id, native_namespace=config.namespace)
            if retained is None:
                return 1, {**summary, "ok": False, "status": "no-paused-report"}
            report, digest = retained
            environments = sorted((pair.environment for pair in config.pairs), key=lambda environment: environment.instance_id)
            expected = [{
                "instance_id": environment.instance_id, "environment_sha256": environment.plan.sha256,
                "machine_ids": sorted(attachment.machine_id for attachment in environment.attachments),
            } for environment in environments]
            if report["instances"] != expected:
                raise RecoveryRequired("The paused report differs from the enrolled UDP environment plans")
            enrollment = _enrollment_sha256(config) if report["version"] == 2 else None
            verification = verify_native_paused_enrollment(report, enrollment)
    except _OPERATION_ERRORS as exc:
        return 1, {**summary, "ok": False, "error": str(exc)}
    return 0, {
        **summary, "ok": True, "paused_observation": report, "paused_report_sha256": digest,
        "enrollment_verification": verification,
    }


def recover_udp_probe_batch_command(
    *, lab: Path, run_id: str, operator_authorized: bool, cleanup_timeout: int,
) -> tuple[int, dict[str, object]]:
    """Retire the requested original run through the existing recovery lease."""
    _require_operation(operator_authorized, cleanup_timeout)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_udp_probe_batch_config(lab)
    environments = tuple(pair.environment for pair in config.pairs)
    guests = tuple(role.guest for pair in config.pairs for role in (pair.sender, pair.receiver))
    try:
        with _cancellation_signals(), pin_network_namespace(expected=config.namespace) as namespace:
            with open_native_qemu_ethernet_batch(
                config.state, environments, guests=guests, policy=config.policy, namespace=namespace,
                open_console=_refuse_recovery_console, operator_authorized=True, recover=True,
            ) as batch:
                active = batch.active_run_id()
                if active is not None and active != run_id:
                    raise RecoveryRequired("Native UDP batch recovery requires the original active run ID")
                batch.stop(budget=Budget(run_id, monotonic() + cleanup_timeout))
    except _OPERATION_ERRORS as exc:
        return 1, {"ok": False, "run_id": run_id, "scope": _RECOVERY_SCOPE, "error": str(exc)}
    return 0, {"ok": True, "run_id": run_id, "scope": _RECOVERY_SCOPE, "retired": True}
