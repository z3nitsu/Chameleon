# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile a confirmed paused inspection with separately retained supervisor evidence."""

from hashlib import sha256
from pathlib import Path

from .boot_artifacts import BootArtifactError
from .config import ConfigurationError, decode_json_object
from .controller import ContainmentRejected
from .evidence_manifest import canonical_json
from .windows_inspection_review import _Guard, _digest, _guard, _locked_records, _require, _review
from .windows_supervision import SupervisorEnrollment
from .windows_supervisor_evidence import LinuxObservations
from .windows_supervisor_pipe import _decision


_STAGES = ("preflight", "before", "after", "retired")
_NAMES = tuple(stage + ".json" for stage in _STAGES)


def _pins(values: dict[str, str]) -> dict[str, str]:
    _require(type(values) is dict and len(values) == len(_STAGES))
    pins = values.copy()
    _require(pins.keys() == set(_STAGES))
    for value in pins.values():
        _digest(value)
    return pins


def _check_decisions(
    records: dict[str, bytes], controller: dict[str, bytes], enrollment: SupervisorEnrollment,
    decisions: dict[str, str], observations: dict[str, str],
) -> tuple[_Guard, _Guard]:
    _require(sha256(controller["claim.json"]).hexdigest() == enrollment.claim_record_sha256)
    qemu = _guard(controller["qemu.json"], "qemu", enrollment.run_id, enrollment.claim_sha256)
    tpm = _guard(controller["swtpm.json"], "swtpm", enrollment.run_id, enrollment.claim_sha256)
    _require(enrollment.boot_id == tpm.boot_id == qemu.boot_id)
    _require(enrollment.controller_start_ticks <= tpm.ticks <= qemu.ticks)
    seen: set[str] = set()
    previous = None
    for stage in _STAGES:
        raw = records[stage + ".json"]
        request = canonical_json(decode_json_object(raw)["request"])
        data = enrollment.request(request, stage, seen)
        # The live protocol also accepts early retirement after a refused or failed check.
        _require(data["stage"] == stage)
        live = stage in ("before", "after")
        if live:
            _require((data["qemu_pid"], data["swtpm_pid"]) == (qemu.pid, tpm.pid))
        _require(raw == canonical_json({
            "kind": "windows-supervisor-evidence", "schema_version": 1, "request": data,
            "controller_start_ticks": enrollment.controller_start_ticks, "boot_id": enrollment.boot_id,
            "qemu_start_ticks": qemu.ticks if live else None, "swtpm_start_ticks": tpm.ticks if live else None,
            "approved": True, "observation_sha256": observations[stage], "previous_decision_sha256": previous,
        }))
        reply = _decision(sha256(request).hexdigest(), True, sha256(raw).hexdigest())
        previous = sha256(reply).hexdigest()
        _require(previous == decisions[stage])
    return qemu, tpm


def verify_supervised_inspection(
    *, journal: str, supervisor_journal: str, deployment: Path, deployment_sha256: str,
    snapshot_sha256: str, provider_sha256: str, result_sha256: str, enrollment: SupervisorEnrollment,
    sent: dict[str, str], received: dict[str, str], observations: dict[str, str], trial_sha256: str | None = None,
    linux: LinuxObservations | None = None,
) -> dict[str, object]:
    """Verify historical agreement only. Supply independent pins from each role and the original observations."""
    try:
        _require(type(enrollment) is SupervisorEnrollment)
        _digest(provider_sha256)
        _digest(result_sha256)
        decisions = _pins(sent)
        _require(decisions == _pins(received))
        evidence = _pins(observations)
        with (
            _locked_records(supervisor_journal, _NAMES) as records,
            _review(
                journal, deployment, deployment_sha256, snapshot_sha256, enrollment.run_id,
                claim_sha256=enrollment.claim_sha256, provider_sha256=provider_sha256, result_sha256=result_sha256,
                trial_sha256=trial_sha256, inspection_policy_sha256=enrollment.inspection_policy_sha256,
            ) as (binding, controller),
        ):
            qemu, tpm = _check_decisions(records, controller, enrollment, decisions, evidence)
            if linux is not None:
                _require(type(linux) is LinuxObservations)
                linux.verify(enrollment, qemu, tpm, evidence, provider_sha256)
    except (BootArtifactError, ContainmentRejected, OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise ConfigurationError("Windows inspection and supervisor records could not be reconciled") from None
    return {
        **binding, "action": "verify-supervised-inspection", "result_sha256": result_sha256,
        **({"linux_observations_verified": True} if linux is not None else {}),
        "terminal_decision_sha256": decisions["retired"], "ok": True, "records_verified": True,
        "decisions_verified": True, "retirement_verified": False, "containment_verified": False,
        "reusable": False, "execution_allowed": False, "guest_started": False,
    }
