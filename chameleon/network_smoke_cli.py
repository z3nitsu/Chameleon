# SPDX-License-Identifier: GPL-3.0-or-later
"""Operator commands for the reviewed zero-NIC network fixture."""

from pathlib import Path
import sqlite3
from time import monotonic
from uuid import uuid4

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .controller import Budget, CleanupStatus, ContainmentRejected, EvidenceStatus, LabBusy, Outcome, RecoveryRequired
from .evidence_manifest import experiment_id, validate_replay_source_manifest
from .network_smoke_idle_preflight import inspect_idle_network_smoke_lab
from .network_smoke_lab_config import load_network_smoke_lab
from .network_smoke_session import NetworkSmokeSession
from .smoke_cli import _MAX_ERROR_CHARS, _cancellation_signals, _managed_record_result, _read_operator_file, _storage_capacity_result
from .storage_capacity import is_storage_capacity_error
from .virtualization import PreflightError
from .worlds import validate_world


def _run_idle_preflight(lab_path: Path, *, include_storage: bool) -> tuple[int, dict[str, object]]:
    lab = load_network_smoke_lab(lab_path)
    budget = Budget(uuid4().hex, monotonic() + 60)
    try:
        observed = inspect_idle_network_smoke_lab(lab, budget, operator_authorized=True, include_storage=include_storage)
    except PreflightError as exc:
        raise ConfigurationError(str(exc)[:_MAX_ERROR_CHARS]) from exc
    except TimeoutError as exc:
        raise ConfigurationError("The idle network smoke preflight deadline elapsed") from exc
    except OSError as exc:
        raise ConfigurationError("Could not complete the idle network smoke preflight") from exc
    result = {
        "ok": True,
        "scope": "idle-zero-nic-network-smoke-preflight",
        "deployment_sha256": observed.deployment_sha256,
        "fixture_sha256": observed.fixture_sha256,
        "initrd_sha256": observed.boot.initrd.sha256,
        "live_containment_verified": False,
    }
    if include_storage:
        if observed.allocation is None:
            raise ConfigurationError("The zero-NIC storage observation is missing")
        result["storage"] = observed.allocation.to_dict()
    return 0, result


def run_network_smoke_command(
    action: str, *, lab_path: Path, state_path: Path | None = None, operator_authorized: bool,
    world_path: Path | None = None, source_experiment_id: str | None = None, source_manifest_sha256: str | None = None,
    capture_resources: bool = False, include_storage: bool = False,
) -> tuple[int, dict[str, object]]:
    """Inspect the idle deployment or use its controller for a fixed fixture."""
    if operator_authorized is not True:
        raise ConfigurationError("Zero-NIC network smoke requires explicit operator authorization")
    if type(capture_resources) is not bool or (capture_resources and action != "run"):
        raise ConfigurationError("Only a new network smoke run may select QEMU resource capture")
    if type(include_storage) is not bool or (include_storage and action != "preflight"):
        raise ConfigurationError("Only idle preflight can measure enrolled guest storage")
    if action == "preflight":
        if any(value is not None for value in (state_path, world_path, source_experiment_id, source_manifest_sha256)):
            raise ConfigurationError("Idle network smoke preflight accepts only the authorized lab enrollment")
        return _run_idle_preflight(lab_path, include_storage=include_storage)
    if action not in ("run", "recover", "replay"):
        raise ConfigurationError("Unsupported zero-NIC network smoke action")
    if state_path is None:
        raise ConfigurationError("Managed network smoke requires its private state directory")
    replaying = action == "replay"
    if replaying != (source_experiment_id is not None) or replaying != (world_path is None):
        raise ConfigurationError("Supply a Blackout world for run or recovery, or a sealed source for replay")

    try:
        if source_experiment_id is not None:
            source_experiment_id = experiment_id(source_experiment_id)
        validate_replay_source_manifest(source_experiment_id, source_manifest_sha256)
        world = None
        if world_path is not None:
            world = validate_world(decode_json_object(_read_operator_file(
                world_path, limit=MAX_CONFIG_BYTES, label="zero-NIC network smoke world",
            )))
            if world.settings()["name"] != "blackout":
                raise ConfigurationError("Zero-NIC network smoke requires a Blackout world")
        session = NetworkSmokeSession(load_network_smoke_lab(lab_path), state_path, operator_authorized=True)
        if action == "recover":
            assert world is not None
            record = session.recover(world)
            if record is None:
                return 0, {"ok": True, "status": "no-pending-run", "record": None}
        else:
            with _cancellation_signals() as cancellation:
                if source_experiment_id is None:
                    assert world is not None
                    record = session.run(world, cancellation=cancellation, capture_resources=capture_resources)
                else:
                    record = session.replay(
                        source_experiment_id, cancellation=cancellation, manifest_sha256=source_manifest_sha256,
                    )
    except (LabBusy, RecoveryRequired) as exc:
        status = "busy" if isinstance(exc, LabBusy) else "recovery-required"
        return 1, {"ok": False, "status": status, "error": str(exc)[:_MAX_ERROR_CHARS]}
    except (OSError, sqlite3.Error, ContainmentRejected, ValueError) as exc:
        if is_storage_capacity_error(exc):
            return _storage_capacity_result()
        if isinstance(exc, (ContainmentRejected, ValueError)):
            raise ConfigurationError(str(exc)[:_MAX_ERROR_CHARS]) from exc
        raise ConfigurationError("The enrolled zero-NIC network smoke state could not be read or updated") from exc

    if record.pending:
        ok, status = False, "pending"
    elif action == "recover":
        ok, status = True, "recovered"
    else:
        ok = (
            record.outcome is Outcome.COMPLETED and record.exit_code == 1 and record.evidence is EvidenceStatus.COMPLETE
            and record.cleanup is CleanupStatus.VERIFIED
        )
        status = "completed" if ok else "failed"
    code, output = _managed_record_result(record, ok=ok, status=status)
    if source_experiment_id is not None:
        output["replay_of"] = source_experiment_id
    return code, output
