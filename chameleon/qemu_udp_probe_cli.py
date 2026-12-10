# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the fixed native UDP peer probe from operator enrollment."""

from contextlib import AbstractContextManager, ExitStack
from pathlib import Path
from time import monotonic
from uuid import uuid4

from .config import ConfigurationError
from .console_capture import ConsoleCaptureError
from .controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from .evidence_manifest import experiment_id
from .host_link_identity import pin_network_namespace
from .qemu_batch_journal import BatchOwner
from .qemu_native_launcher import open_native_qemu_ethernet_batch
from .qemu_udp_peer_qualification import NativeUdpProbeActiveRun, check_native_udp_peer_probe, run_native_udp_peer_probe
from .qemu_udp_probe_config import load_native_udp_probe_config
from .smoke_cli import _cancellation_signals
from .udp_peer_probe_packet import open_udp_probe_packet_output
from .worlds import MAX_TIMEOUT_SECONDS


_PROBE_SCOPE = "managed-udp-peer-probe"
_CHECK_SCOPE = "managed-udp-peer-probe-readiness"
_RECOVERY_SCOPE = "managed-udp-peer-probe-recovery"
_OPERATION_ERRORS = (ContainmentRejected, RecoveryRequired, RunCancelled, ConsoleCaptureError, OSError, ValueError)


def _require_operation(operator_authorized: bool, *durations: int) -> None:
    if operator_authorized is not True:
        raise ConfigurationError("The native UDP operation requires explicit operator authorization")
    if any(type(value) is not int or not 1 <= value <= MAX_TIMEOUT_SECONDS for value in durations):
        raise ConfigurationError(f"Native UDP timeouts must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")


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
    except NativeUdpProbeActiveRun as exc:
        return 1, {**observation, "ok": False, "run_id": exc.run_id, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {**observation, "ok": False, "error": str(exc)}
    return 0, {**observation, "ok": True}


def qualify_udp_probe_command(
    topology: Path, *, lab: Path, output: Path, operator_authorized: bool, timeout: int, cleanup_timeout: int,
) -> tuple[int, dict[str, object]]:
    """Run one native probe and publish its evidence after verified retirement."""
    _require_operation(operator_authorized, timeout, cleanup_timeout)
    config = load_native_udp_probe_config(topology, lab)
    run_id = uuid4().hex
    try:
        with _cancellation_signals() as cancellation, ExitStack() as evidence:
            packet = None

            def reserve_output() -> None:
                nonlocal packet
                packet = evidence.enter_context(open_udp_probe_packet_output(
                    output.absolute(), owner_uid=config.policy.uid, run_id=run_id,
                ))

            with pin_network_namespace(expected=config.namespace) as namespace:
                result = run_native_udp_peer_probe(
                    config.state, config.environment, sender=config.sender, receiver=config.receiver,
                    policy=config.policy, namespace=namespace, budget=Budget(run_id, monotonic() + timeout, cancellation),
                    cleanup_seconds=cleanup_timeout, operator_authorized=True, reserve_output=reserve_output,
                )
            if packet is None:
                raise RecoveryRequired("The native UDP result lacks its reserved output packet")
            report = packet.publish(
                config.environment, sender=config.sender.guest.port, receiver=config.receiver.guest.port, result=result,
            )
    except NativeUdpProbeActiveRun as exc:
        return 1, {"ok": False, "run_id": exc.run_id, "scope": _PROBE_SCOPE, "error": str(exc)}
    except _OPERATION_ERRORS as exc:
        return 1, {"ok": False, "run_id": run_id, "scope": _PROBE_SCOPE, "error": str(exc)}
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
