# SPDX-License-Identifier: GPL-3.0-or-later
"""Local operator commands for an enrolled connected lab."""

import sqlite3
from pathlib import Path
from time import monotonic
from uuid import uuid4

from .config import ConfigurationError
from .controller import Budget, CleanupStatus, EvidenceStatus, LabBusy, Outcome, RecoveryRequired
from .evidence_manifest import experiment_id
from .paired_idle_preflight import inspect_idle_paired_lab
from .paired_lab_config import load_paired_lab
from .paired_network_smoke_session import PairedNetworkSmokeSession
from .smoke_cli import _MAX_ERROR_CHARS, _cancellation_signals, _managed_record_result, _storage_capacity_result
from .storage_capacity import is_storage_capacity_error
from .virtualization import PreflightError


def run_paired_preflight(lab_path: Path) -> dict[str, object]:
    """Verify the idle deployment and report only its scope and digests."""
    lab = load_paired_lab(lab_path)
    budget = Budget(uuid4().hex, monotonic() + 60)
    try:
        observed = inspect_idle_paired_lab(lab, budget, operator_authorized=True)
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc
    except TimeoutError as exc:
        raise ConfigurationError("The paired idle preflight deadline elapsed") from exc
    except OSError as exc:
        raise ConfigurationError("Could not complete the paired idle preflight") from exc
    return {
        "ok": True,
        "scope": "idle-paired-preflight",
        "deployment_sha256": observed.deployment_sha256,
        "world_sha256": lab.world.sha256,
        "live_containment_verified": False,
    }


def run_paired_command(
    action: str, *, lab_path: Path, state_path: Path, source_experiment_id: str | None = None,
    capture_dns: bool = False, capture_tcp: bool = False, capture_http: bool = False, capture_resources: bool = False,
    operator_authorized: bool = False,
) -> tuple[int, dict[str, object]]:
    """Dispatch a managed operation through the enrolled pair's controller."""
    paused_only = action == "qualify-paused"
    if action not in ("run", "recover", "replay", "qualify-paused"):
        raise ConfigurationError("Unsupported paired controller action")
    if paused_only and operator_authorized is not True:
        raise ConfigurationError("Paired paused qualification requires explicit operator authorization")
    if (action == "replay") != (source_experiment_id is not None):
        raise ConfigurationError("Supply the sealed source experiment for paired replay")
    selections = capture_dns, capture_tcp, capture_http, capture_resources
    if any(type(selected) is not bool for selected in selections):
        raise ConfigurationError("Paired capture selections must be explicit booleans")
    if action == "recover" and any(selections):
        raise ConfigurationError("Paired recovery uses the original staged collector profile")
    if paused_only and any(selections):
        raise ConfigurationError("Paused qualification does not enroll fixture collectors")
    if capture_tcp and not capture_dns:
        raise ConfigurationError("Paired TCP capture requires DNS capture")

    paused_observation = None
    try:
        if source_experiment_id is not None:
            source_experiment_id = experiment_id(source_experiment_id)
        lab = load_paired_lab(lab_path)
        session = PairedNetworkSmokeSession(
            lab, state_path, operator_authorized=True, capture_dns=capture_dns, capture_tcp=capture_tcp,
            capture_http=capture_http, capture_resources=capture_resources,
        )
        if action == "recover":
            record = session.recover()
            if record is None:
                return 0, {"ok": True, "status": "no-pending-run", "record": None}
        else:
            with _cancellation_signals() as cancellation:
                if paused_only:
                    record, paused_observation = session.qualify_paused(cancellation=cancellation)
                elif source_experiment_id is None:
                    record = session.run(cancellation=cancellation)
                else:
                    record = session.replay(source_experiment_id, cancellation=cancellation)
    except (LabBusy, RecoveryRequired) as exc:
        status = "busy" if isinstance(exc, LabBusy) else "recovery-required"
        return 1, {"ok": False, "status": status, "error": str(exc)[:_MAX_ERROR_CHARS]}
    except (OSError, sqlite3.Error, ValueError) as exc:
        if is_storage_capacity_error(exc):
            return _storage_capacity_result()
        if isinstance(exc, ValueError):
            raise ConfigurationError(str(exc)[:_MAX_ERROR_CHARS]) from exc
        raise ConfigurationError("The enrolled paired state could not be read or updated") from exc

    if record.pending:
        ok, status = False, "pending"
    elif action == "recover":
        ok, status = True, "recovered"
    elif paused_only:
        ok = (
            record.outcome is Outcome.COMPLETED and record.cleanup is CleanupStatus.VERIFIED
            and record.exit_code is None and record.evidence is EvidenceStatus.UNAVAILABLE
            and type(paused_observation) is dict
            and paused_observation.get("scope") == "paired-paused-qualification"
            and paused_observation.get("run_id") == record.run_id
            and paused_observation.get("deployment_sha256") == record.lab_binding_sha256
            and paused_observation.get("world_sha256") == record.spec.world_sha256
        )
        status = "paused-verified" if ok else "failed"
    else:
        ok = (
            record.outcome is Outcome.COMPLETED and record.evidence is EvidenceStatus.COMPLETE
            and record.cleanup is CleanupStatus.VERIFIED
        )
        status = "completed" if ok else "failed"
    code, result = _managed_record_result(record, ok=ok, status=status)
    if paused_only and ok:
        result["paused_observation"] = paused_observation
    if source_experiment_id is not None:
        result["replay_of"] = source_experiment_id
    return code, result
