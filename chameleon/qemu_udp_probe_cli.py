# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the fixed native UDP peer probe from operator enrollment."""

from collections.abc import Callable
from contextlib import AbstractContextManager, ExitStack
from pathlib import Path
from time import monotonic
from uuid import uuid4

from .cgroup_resources import require_workload_options
from .config import ConfigurationError
from .console_capture import ConsoleCaptureError
from .controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from .evidence_manifest import experiment_id
from .host_link_identity import pin_network_namespace
from .native_paused_enrollment import require_native_enrollment_sha256
from .qemu_batch_journal import BatchOwner
from .qemu_managed_batch import QemuPausedStartFailure, QemuPausedStartStage
from .qemu_native_launcher import open_native_qemu_ethernet_batch
from .qemu_native_state import open_native_qemu_state
from .qemu_transport_preflight import NativeTransportReadinessError
from .qemu_udp_peer_qualification import (
    NativeUdpProbeActiveRun, NativeUdpProbeResult, check_native_udp_peer_probe, run_native_udp_peer_probe,
    udp_probe_publication_enrollment_sha256,
)
from .qemu_udp_probe_config import NativeUdpProbeConfiguration, load_native_udp_probe_config
from .smoke_cli import _cancellation_signals
from .udp_peer_probe_packet import open_udp_probe_packet_output, resume_udp_probe_packet
from .worlds import MAX_TIMEOUT_SECONDS


_PROBE_SCOPE = "managed-udp-peer-probe"
_CHECK_SCOPE = "managed-udp-peer-probe-readiness"
_RECOVERY_SCOPE = "managed-udp-peer-probe-recovery"
_PUBLICATION_SCOPE = "managed-udp-peer-probe-publication"
_OPERATION_ERRORS = (ContainmentRejected, RecoveryRequired, RunCancelled, ConsoleCaptureError, OSError, ValueError)


def _qualification_failure(error: Exception) -> dict[str, object]:
    """Report the transport or paused startup stage, including after cleanup."""
    report: dict[str, object] = {"error": str(error)}
    pending: list[BaseException] = [error]
    seen: set[int] = set()
    for _ in range(16):
        if not pending:
            break
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if type(current) is QemuPausedStartFailure and type(current.stage) is QemuPausedStartStage:
            report["failed_stage"] = current.stage.value
            break
        if type(current) is NativeTransportReadinessError:
            report["failed_stage"] = current.stage
            break
        # A failure in a cleanup finally block can carry the startup error as
        # context even when an explicit cause records the cleanup problem.
        if current.__context__ is not None:
            pending.append(current.__context__)
        if current.__cause__ is not None and current.__cause__ is not current.__context__:
            pending.append(current.__cause__)
    return report


def _require_workload_options(measure: bool, required_leaf_memory_bytes: int | None) -> None:
    try:
        require_workload_options(measure, required_leaf_memory_bytes)
    except ContainmentRejected as exc:
        raise ConfigurationError(str(exc)) from exc


def _require_operation(operator_authorized: bool, *durations: int) -> None:
    if operator_authorized is not True:
        raise ConfigurationError("The native UDP operation requires explicit operator authorization")
    if any(type(value) is not int or not 1 <= value <= MAX_TIMEOUT_SECONDS for value in durations):
        raise ConfigurationError(f"Native UDP timeouts must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")


def _enrollment_sha256(config: NativeUdpProbeConfiguration) -> str:
    return udp_probe_publication_enrollment_sha256(
        config.state, config.environment, sender=config.sender, receiver=config.receiver,
        policy=config.policy, namespace=config.namespace,
    )


def check_udp_probe_command(
    topology: Path, *, lab: Path, operator_authorized: bool, timeout: int,
) -> tuple[int, dict[str, object]]:
    """Check the enrolled native inputs from the intended launch context."""
    _require_operation(operator_authorized, timeout)
    config = load_native_udp_probe_config(topology, lab)
    observation: dict[str, object] = {
        "scope": _CHECK_SCOPE, "environment_sha256": config.environment.plan.sha256, "live_containment_verified": False,
    }
    try:
        with _cancellation_signals() as cancellation, pin_network_namespace(expected=config.namespace) as namespace:
            check_native_udp_peer_probe(
                config.state, config.environment, sender=config.sender, receiver=config.receiver, policy=config.policy,
                namespace=namespace, budget=Budget(uuid4().hex, monotonic() + timeout, cancellation), operator_authorized=True,
            )
        enrollment_sha256 = _enrollment_sha256(config)
    except NativeUdpProbeActiveRun as exc:
        return 1, {**observation, "ok": False, "run_id": exc.run_id, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {**observation, "ok": False, **_qualification_failure(exc)}
    return 0, {**observation, "ok": True, "enrollment_sha256": enrollment_sha256}


def qualify_udp_probe_command(
    topology: Path, *, lab: Path, output: Path, operator_authorized: bool, timeout: int, cleanup_timeout: int,
    expected_enrollment_sha256: str | None = None,
) -> tuple[int, dict[str, object]]:
    """Run one native probe and publish its evidence after verified retirement."""
    _require_operation(operator_authorized, timeout, cleanup_timeout)
    config = load_native_udp_probe_config(topology, lab)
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
                result: NativeUdpProbeResult, bind_publication: Callable[[str, int, int], None],
            ) -> None:
                nonlocal report
                if packet is None:
                    raise RecoveryRequired("The native UDP result lacks its reserved output packet")

                def record_receipt(manifest_sha256: str, device: int, inode: int) -> None:
                    nonlocal publication_bound
                    bind_publication(manifest_sha256, device, inode)
                    publication_bound = True

                budget = Budget(run_id, monotonic() + timeout, cancellation)
                budget.check()
                report = packet.publish(
                    config.environment, sender=config.sender.guest.port, receiver=config.receiver.guest.port, result=result,
                    bind_publication=record_receipt, budget=budget,
                )

            with pin_network_namespace(expected=config.namespace) as namespace:
                run_native_udp_peer_probe(
                    config.state, config.environment, sender=config.sender, receiver=config.receiver,
                    policy=config.policy, namespace=namespace, budget=Budget(run_id, monotonic() + timeout, cancellation),
                    cleanup_seconds=cleanup_timeout, operator_authorized=True, reserve_output=reserve_output,
                    publish_retired=publish_retired,
                )
            if report is None:
                raise RecoveryRequired("The retired UDP probe did not publish a report")
    except NativeUdpProbeActiveRun as exc:
        return 1, {"ok": False, "run_id": exc.run_id, "scope": _PROBE_SCOPE, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        failure = {"ok": False, "run_id": run_id, "scope": _PROBE_SCOPE, **_qualification_failure(exc)}
        if publication_bound:
            failure["publication_receipt_recorded"] = True
        return 1, failure
    return 0, {"ok": True, **report}


def resume_udp_probe_publication_command(
    topology: Path, *, lab: Path, output: Path, run_id: str, operator_authorized: bool, timeout: int,
) -> tuple[int, dict[str, object]]:
    """Complete the fully staged probe packet under the original state lease."""
    _require_operation(operator_authorized, timeout)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_udp_probe_config(topology, lab)
    try:
        with _cancellation_signals() as cancellation:
            budget = Budget(run_id, monotonic() + timeout, cancellation)
            budget.check()
            enrollment_sha256 = _enrollment_sha256(config)
            with open_native_qemu_state(config.state, operator_authorized=True) as lease:
                receipt = lease.journal.udp_probe_packet_publication(
                    run_id, enrollment_sha256=enrollment_sha256, native_namespace=config.namespace,
                )
                if receipt is None:
                    raise RecoveryRequired("The original UDP probe has no durable publication receipt")
                manifest_sha256, device, inode = receipt
                lease.recheck()
                report = resume_udp_probe_packet(
                    output.absolute(), owner_uid=config.policy.uid, run_id=run_id, manifest_sha256=manifest_sha256,
                    directory_device=device, directory_inode=inode, budget=budget,
                )
    except _OPERATION_ERRORS as exc:
        return 1, {"ok": False, "run_id": run_id, "scope": _PUBLICATION_SCOPE, "error": str(exc)}
    return 0, {"ok": True, **report}


def _refuse_recovery_console(owner: BatchOwner, budget: Budget) -> AbstractContextManager[int]:
    raise RecoveryRequired("The native UDP recovery scope cannot launch guests")


def recover_udp_probe_command(
    topology: Path, *, lab: Path, run_id: str, operator_authorized: bool, cleanup_timeout: int,
) -> tuple[int, dict[str, object]]:
    """Retire the original run under its existing native deployment lease."""
    _require_operation(operator_authorized, cleanup_timeout)
    try:
        run_id = experiment_id(run_id)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    config = load_native_udp_probe_config(topology, lab)
    try:
        # Catch termination cooperatively while preserving the cleanup budget.
        with _cancellation_signals(), pin_network_namespace(expected=config.namespace) as namespace:
            with open_native_qemu_ethernet_batch(
                config.state, (config.environment,), guests=(config.sender.guest, config.receiver.guest),
                policy=config.policy, namespace=namespace, open_console=_refuse_recovery_console,
                operator_authorized=True, recover=True,
            ) as batch:
                active = batch.active_run_id()
                if active is not None and active != run_id:
                    raise RecoveryRequired("Native UDP recovery requires the original active run ID")
                batch.stop(budget=Budget(run_id, monotonic() + cleanup_timeout))
    except _OPERATION_ERRORS as exc:
        return 1, {"ok": False, "run_id": run_id, "scope": _RECOVERY_SCOPE, "error": str(exc)}
    return 0, {"ok": True, "run_id": run_id, "scope": _RECOVERY_SCOPE, "retired": True}
