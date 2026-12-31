# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile a paused trial handoff with the controller's independent launch pins."""

from dataclasses import dataclass
from hashlib import sha256

from .boot_artifacts import _SHA256
from .config import decode_json_object
from .controller import ContainmentRejected
from .evidence_manifest import canonical_json
from .windows_boot_assignment import AssignmentSource
from .windows_export_frame import ExportBinding
from .windows_export_observer import _claim
from .windows_export_writer import ExportWriter
from .windows_inspection_policy import LinuxInspectionPolicy
from .windows_inspection_threads import ThreadGenerations
from .windows_supervision import SupervisorEnrollment, _Process
from .windows_supervisor_evidence import verify_process_samples


_ERROR = "Independent Windows trial evidence does not match the controller's launch"
# Three bounded samples plus the enrollment, binding and handoff fields.
_LIMIT = 3 * 65536 + 4096


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected(_ERROR)


@dataclass(frozen=True, slots=True, repr=False)
class TrialReceipt:
    """Expected values for the next live checks. No execution or retirement decision."""

    handoff_sha256: str
    resources_sha256: str
    threads: tuple[ThreadGenerations, ThreadGenerations]


def verify_trial_handoff(
    raw: bytes, *, observed_sha256: str, enrollment: SupervisorEnrollment, policy: LinuxInspectionPolicy,
    binding: ExportBinding, qemu: _Process, swtpm: _Process, handoff: ExportWriter,
    qemu_arguments_sha256: str, swtpm_arguments_sha256: str,
    assignment: AssignmentSource | None = None,
) -> TrialReceipt:
    """Use the site's retained digest and guard intents, never pins read from the record."""
    _require(type(raw) is bytes and 0 < len(raw) <= _LIMIT)
    _require(type(observed_sha256) is str and sha256(raw).hexdigest() == observed_sha256)
    _require(type(enrollment) is SupervisorEnrollment and type(handoff) is ExportWriter)
    _require(type(binding) is ExportBinding and binding.prelaunch is None)
    _require(type(policy) is LinuxInspectionPolicy and policy.controller_image is not None)
    _require(policy.inspection_policy_sha256 == enrollment.inspection_policy_sha256)
    _require(policy.namespace.boot_id == enrollment.boot_id == handoff.boot_id)
    _require((enrollment.controller_pid, enrollment.controller_start_ticks)
             == (handoff.controller_pid, handoff.controller_start_ticks))
    for process in (qemu, swtpm):
        _require(type(process) is _Process and type(process.pid) is int and type(process.ticks) is int)
        _require(1 < process.pid < 2**31 and 0 < process.ticks < 2**64)
    _require((qemu.pid, qemu.ticks) == (handoff.provider_pid, handoff.provider_start_ticks))
    _require(len({qemu.pid, swtpm.pid, enrollment.controller_pid}) == 3)
    try:
        record = decode_json_object(raw)
        resources = record["resources_sha256"]
        for digest in (qemu_arguments_sha256, swtpm_arguments_sha256, resources):
            _require(type(digest) is str and _SHA256.fullmatch(digest) is not None)
        _require(qemu_arguments_sha256 != swtpm_arguments_sha256)
        common, plan, _ = binding.expected()
        _require(enrollment.run_id == common["experiment_id"] == handoff.run_id)
        _require(policy.provider_sha256 == plan["inputs"]["provider_sha256"])
        if assignment is not None:
            _require(type(assignment) is AssignmentSource and assignment.fd != handoff.reader
                     and assignment.fd not in handoff.writer_slots)
            assignment.require_binding(binding)
        claim = _claim(common, plan, enrollment.claim_sha256, enrollment.inspection_policy_sha256, assignment)
        _require(sha256(claim).hexdigest() == enrollment.claim_record_sha256)
        samples = {stage: record[stage] for stage in ("preflight", "before", "after")}
        expected = {
            "kind": "windows-supervised-trial-handoff", "schema_version": 2, **common,
            "run_id": enrollment.run_id, "claim_sha256": enrollment.claim_sha256,
            "claim_record_sha256": enrollment.claim_record_sha256,
            "arguments_sha256": {"qemu": qemu_arguments_sha256, "swtpm": swtpm_arguments_sha256},
            "handoff_sha256": handoff.handoff_sha256, "resources_sha256": resources, **samples,
            "sender_verified": False, "execution_allowed": False, "live_verified": False,
        }
        if assignment is not None:
            expected.update(schema_version=3, assignment=assignment.as_record())
        _require(raw == canonical_json(expected))
        threads = verify_process_samples(samples, enrollment, policy, qemu, swtpm, retired=False)
        return TrialReceipt(handoff.handoff_sha256, resources, threads)
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError, OSError) as exc:
        raise ContainmentRejected(_ERROR) from exc
