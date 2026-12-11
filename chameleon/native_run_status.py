# SPDX-License-Identifier: GPL-3.0-or-later
"""Read a managed native reservation using only its enrolled journal lease."""

from pathlib import Path

from .config import ConfigurationError
from .controller import RecoveryRequired
from .evidence_manifest import EvidenceError, experiment_id
from .qemu_dns_frontend_config import load_native_dns_frontend_config
from .qemu_isolation_config import load_native_isolation_config
from .qemu_native_state import open_native_qemu_state
from .qemu_udp_probe_batch_config import load_native_udp_probe_batch_config
from .qemu_udp_probe_config import load_native_udp_probe_config


NATIVE_RUN_PROFILES = ("udp-probe", "udp-probe-batch", "dns-frontend-study", "isolation-study")


def native_run_status_command(
    *, lab: Path, profile: str, topology: Path | None = None, run_id: str | None = None,
    rollback_interrupted_write: bool = False, operator_authorized: bool,
) -> tuple[int, dict[str, object]]:
    """Report recorded state. Optional SQLite rollback does not start or retire guests."""
    if operator_authorized is not True or type(rollback_interrupted_write) is not bool:
        raise ConfigurationError("Native run status requires explicit authority and an explicit rollback selection")
    if type(profile) is not str or profile not in NATIVE_RUN_PROFILES:
        raise ConfigurationError("Unknown native run status profile")
    if profile == "udp-probe" and not isinstance(topology, Path):
        raise ConfigurationError("Native UDP probe status requires its reviewed topology path")
    if profile != "udp-probe" and topology is not None:
        raise ConfigurationError("Only native UDP probe status takes a separate topology path")
    if run_id is not None:
        try:
            run_id = experiment_id(run_id)
        except EvidenceError as exc:
            raise ConfigurationError(str(exc)) from exc

    if topology is not None:
        state = load_native_udp_probe_config(topology, lab).state
    else:
        load_config = {
            "udp-probe-batch": load_native_udp_probe_batch_config,
            "dns-frontend-study": load_native_dns_frontend_config,
            "isolation-study": load_native_isolation_config,
        }[profile]
        state = load_config(lab).state

    summary = {
        "schema_version": 1, "scope": "native-run-journal-status", "profile": profile,
        "rollback_enabled": rollback_interrupted_write,
    }
    try:
        with open_native_qemu_state(state, recover=rollback_interrupted_write, operator_authorized=True) as lease:
            snapshot = lease.journal.run_snapshot(run_id)
    except RecoveryRequired as exc:
        return 1, {**summary, "ok": False, "error": str(exc)}

    status = "idle" if snapshot.run_id is None else "retired" if snapshot.finished else "pending"
    return 0, {
        **summary, "ok": True, "status": status, "deployment_sha256": state.deployment_sha256,
        "run_id": snapshot.run_id, "active_run_id": snapshot.active_run_id,
        "boot_id": snapshot.members[0].owner.boot_id if snapshot.members else None,
        "paused_only": snapshot.paused_only,
        "members": [
            {
                "instance_id": member.owner.member.instance_id, "machine_id": member.owner.member.machine_id,
                "phase": member.phase.value, "pending_operation": None if member.pending is None else member.pending.operation.value,
            }
            for member in snapshot.members
        ],
    }
