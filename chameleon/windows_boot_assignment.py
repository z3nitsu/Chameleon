# SPDX-License-Identifier: GPL-3.0-or-later
"""Carry a prepared Windows study into a cold restore without changing its disk or export port."""

import base64
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import sys

from .config import decode_json_object
from .controller import ContainmentRejected
from .evidence_manifest import EvidenceError, _SHA256, canonical_json, experiment_id
from .windows_export_frame import ExportBinding
from .windows_guest_export import _output_access, _private_directory
from .windows_guest_machine import _ASSIGNMENT, read_guest_assignment
from .windows_observation_plan import parse_observation_plan
from .windows_study_collector import _publish_input
from .windows_study_trial import StudyTrialPin, _assignment_inputs, _trial_digest


_PREFIX = b"Chameleon-v1:"
_ERROR = "Cannot verify the Windows boot assignment"


def _require(ok: bool) -> None:
    if not ok:
        raise EvidenceError(_ERROR)


def _encode(document: dict) -> bytes:
    body = canonical_json(document)
    wire = _PREFIX + base64.urlsafe_b64encode(sha256(body).digest() + body).rstrip(b"=")
    _require(_ASSIGNMENT.fullmatch(wire) is not None)
    return wire


def encode_assignment(binding: ExportBinding) -> bytes:
    """Encode only the verified v4 plan, assignment pins and query choice. No local paths."""
    _require(type(binding) is ExportBinding and binding.prelaunch is None)
    common, plan, _ = binding.expected()
    return _wire(common, plan, binding.include_registry_values)


def _wire(common: dict, plan: dict, include_registry_values: bool) -> bytes:
    _require(plan["schema_version"] == 4)
    return _encode({
        "schema_version": 1, "kind": "windows-boot-assignment", "plan": plan,
        "experiment_id": common["experiment_id"], "plan_sha256": common["plan_sha256"],
        "copy_sha256": common["copy_sha256"], "trial_sha256": common["trial_sha256"],
        "include_registry_values": include_registry_values,
    })


def require_trial_assignment(common: dict, plan: dict, *, include_registry_values: bool) -> None:
    """Match the current firmware to the host assignment reconstructed from the pinned inputs."""
    expected = _wire(common, plan, include_registry_values)
    _require(read_guest_assignment(plan["lab"]["vm_uuid"]) == expected)


@dataclass(frozen=True, slots=True, repr=False)
class AssignmentSource:
    """Borrowed by the controller until the separately confined provider has retired."""

    fd: int
    sha256: str
    identity: tuple[int, int, int, int, int]

    def __post_init__(self) -> None:
        _require(type(self.fd) is int and 3 <= self.fd < 2**31)
        _require(type(self.sha256) is str and _SHA256.fullmatch(self.sha256) is not None)
        _require(type(self.identity) is tuple and len(self.identity) == 5
                 and all(type(number) is int and 0 < number < 2**64 for number in self.identity)
                 and self.identity[2] <= len(_PREFIX) + 8192)

    def matches(self, info: os.stat_result) -> bool:
        return self.identity == _identity(info)

    def as_record(self) -> dict:
        return {"fd": self.fd, "sha256": self.sha256, "identity": [str(n) for n in self.identity]}

    def require_binding(self, binding: ExportBinding) -> None:
        """The outside observer checks the enrolled digest without opening any workload descriptor."""
        expected = encode_assignment(binding)
        if self.identity[2] != len(expected) or self.sha256 != sha256(expected).hexdigest():
            raise ContainmentRejected(_ERROR)

    def recheck(self, binding: ExportBinding | None = None) -> None:
        """Controller only. Verify the actual sealed bytes and the original descriptor metadata."""
        from .windows_assignment_file import verify_assignment

        if binding is not None:
            self.require_binding(binding)
        verify_assignment(self.fd, self.identity, self.sha256)

    def qemu_arguments(self) -> tuple[str, str]:
        return "-smbios", f"type=11,path=/proc/self/fd/{self.fd}"


def _identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns


@contextmanager
def hold_boot_assignment(binding: ExportBinding) -> Iterator[AssignmentSource]:
    """Prepare one sealed source. Caller must bind the descriptor and digest to the provider."""
    from .windows_assignment_file import hold_assignment

    wire = encode_assignment(binding)
    with hold_assignment(wire) as fd:
        source = AssignmentSource(fd, sha256(wire).hexdigest(), _identity(os.fstat(fd)))
        source.recheck()
        yield source
        _require(encode_assignment(binding) == wire)


def _decode(wire: bytes) -> tuple[dict, bytes]:
    _require(type(wire) is bytes and _ASSIGNMENT.fullmatch(wire) is not None)
    payload = wire[len(_PREFIX):]
    raw = base64.b64decode(payload + b"=" * (-len(payload) % 4), altchars=b"-_", validate=True)
    _require(len(raw) > 32 and sha256(raw[32:]).digest() == raw[:32])
    doc = decode_json_object(raw[32:])
    _require(doc.keys() == {
        "schema_version", "kind", "plan", "experiment_id", "plan_sha256",
        "copy_sha256", "trial_sha256", "include_registry_values",
    })
    _require(type(doc["schema_version"]) is int and doc["schema_version"] == 1
             and doc["kind"] == "windows-boot-assignment" and _encode(doc) == wire)
    for key in ("plan_sha256", "copy_sha256", "trial_sha256"):
        _require(type(doc[key]) is str and _SHA256.fullmatch(doc[key]) is not None)
    experiment_id(doc["experiment_id"])
    # Rebuild the ordinary reviewable receipt, never a runnable instruction.
    receipt = canonical_json({
        "ok": True, "action": "plan-observation-study", "plan": doc["plan"],
        "plan_sha256": doc["plan_sha256"], "guest_started": False,
        "live_verified": False, "execution_allowed": False,
    }) + b"\n"
    return doc, receipt


def receive_guest_assignment(
    *, destination: Path, vm_uuid: str, binding_sha256: str, include_registry_values: bool,
    application: Path, control: Path, changed: Path, collector: Path, collector_config: Path,
    operator_authorized: bool,
) -> ExportBinding:
    """Check the provisioned settings and staged inputs before creating the local plan.

    The caller provisions the UUID, shared settings digest, query choice and
    input locations before snapshotting. The site must verify the exact restore
    and assignment outside Windows before authorizing any execution.
    """
    _require(sys.platform == "win32" and operator_authorized is True and type(include_registry_values) is bool)
    _require(type(binding_sha256) is str and _SHA256.fullmatch(binding_sha256) is not None)
    try:
        wire = read_guest_assignment(vm_uuid)
        doc, receipt = _decode(wire)
        plan = parse_observation_plan(receipt, doc["plan_sha256"])
        _require(plan["schema_version"] == 4 and plan["lab"]["vm_uuid"] == vm_uuid
                 and plan["lab"]["binding_sha256"] == binding_sha256
                 and doc["include_registry_values"] is include_registry_values)
        assignment = _assignment_inputs(
            plan, doc["plan_sha256"], doc["experiment_id"], application, control, changed, collector, collector_config,
        )
        _require(_trial_digest(assignment, doc["copy_sha256"]) == doc["trial_sha256"])
        sid = plan["inputs"]["user_sid_sha256"]
        with _private_directory(destination, "study.json", assignment_sid=sid) as path:
            _require(read_guest_assignment(vm_uuid) == wire)
            _publish_input(path, receipt, path.parent.lstat())
            trial = StudyTrialPin(
                study_plan=(path, doc["plan_sha256"]), trial_sha256=doc["trial_sha256"],
                experiment_id=doc["experiment_id"], application=application, control=control, changed=changed,
                collector=collector, collector_config=collector_config,
            )
            result = ExportBinding(trial=trial, copy_sha256=doc["copy_sha256"],
                                   include_registry_values=include_registry_values)
            with _output_access(path, assignment_sid=sid):
                _require(encode_assignment(result) == wire)
                _require(read_guest_assignment(vm_uuid) == wire)
        return result
    except (ValueError, OSError, KeyError, TypeError, RecursionError, OverflowError):
        raise EvidenceError(_ERROR) from None
