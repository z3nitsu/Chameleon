# SPDX-License-Identifier: GPL-3.0-or-later
"""Private, path-independent inputs for reviewing three closed Windows inspection journals."""

from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

from .config import ConfigurationError, decode_json_object
from .controller import ContainmentRejected
from .evidence_manifest import canonical_json
from .link_topology import NetworkNamespaceIdentity
from .operator_files import read_operator_file
from .windows_deployment import require_operator
from .windows_inspection_capacity import InspectionCapacity
from .windows_inspection_policy import ControllerImage, LinuxInspectionPolicy
from .windows_inspection_review import _digest, _require
from .windows_supervision import SupervisorEnrollment
from .windows_supervisor_evidence import LinuxObservations
from .windows_supervisor_review import _pins, verify_supervised_inspection


_LIMIT = 16 * 1024


def supervised_inputs(
    *, enrollment: SupervisorEnrollment, policy: LinuxInspectionPolicy, deployment_sha256: str,
    snapshot_sha256: str, result_sha256: str, sent: dict[str, str], received: dict[str, str],
    observations: dict[str, str], site: dict[str, str], trial_sha256: str | None = None,
) -> bytes:
    """Encode independently retained pins. Never infer them by scanning a journal under review."""
    _require(type(enrollment) is SupervisorEnrollment and type(policy) is LinuxInspectionPolicy)
    _require(enrollment.inspection_policy_sha256 == policy.inspection_policy_sha256)
    _require(enrollment.boot_id == policy.namespace.boot_id)
    for value in (deployment_sha256, snapshot_sha256, result_sha256):
        _digest(value)
    if trial_sha256 is not None:
        _digest(trial_sha256)
    outgoing, incoming = _pins(sent), _pins(received)
    _require(outgoing == incoming)
    raw = canonical_json({
        "kind": "windows-supervised-inspection-inputs", "schema_version": 1,
        "enrollment": asdict(enrollment), "policy": policy.to_dict(),
        "deployment_sha256": deployment_sha256, "snapshot_sha256": snapshot_sha256,
        "result_sha256": result_sha256, "trial_sha256": trial_sha256,
        "sent": outgoing, "received": incoming, "observations": _pins(observations), "site": _pins(site),
    })
    _require(len(raw) <= _LIMIT)
    return raw


def _decode(raw: bytes) -> dict:
    data = decode_json_object(raw)
    _require(type(data["policy"]) is dict)
    policy = data["policy"].copy()
    policy["capacity"] = InspectionCapacity(**policy["capacity"])
    policy["namespace"] = NetworkNamespaceIdentity(**policy["namespace"])
    if "controller_image" in policy:
        policy["controller_image"] = ControllerImage(**policy["controller_image"])
    inputs = {
        "enrollment": SupervisorEnrollment(**data["enrollment"]), "policy": LinuxInspectionPolicy(**policy),
        "deployment_sha256": data["deployment_sha256"], "snapshot_sha256": data["snapshot_sha256"],
        "result_sha256": data["result_sha256"], "trial_sha256": data["trial_sha256"],
        "sent": data["sent"], "received": data["received"], "observations": data["observations"], "site": data["site"],
    }
    _require(supervised_inputs(**inputs) == raw)
    return inputs


def review_supervised_inputs(
    *, journal: str, supervisor_journal: str, observation_journal: str, deployment: Path,
    pins: tuple[Path, str],
) -> dict[str, object]:
    """Require the operator's private file and its trusted digest before opening any inspection record."""
    require_operator()
    source, digest = pins
    _digest(digest)
    raw = read_operator_file(source, limit=_LIMIT, label="Windows supervision inputs", private=True)
    if sha256(raw).hexdigest() != digest:
        raise ConfigurationError("The Windows supervision inputs differ from the supplied digest")
    try:
        inputs = _decode(raw)
    except (ContainmentRejected, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        raise ConfigurationError("Invalid Windows supervision inputs") from None
    policy = inputs.pop("policy")
    linux = LinuxObservations(observation_journal, policy, inputs.pop("site"))
    result = verify_supervised_inspection(
        journal=journal, supervisor_journal=supervisor_journal, deployment=deployment,
        provider_sha256=policy.provider_sha256, linux=linux, **inputs,
    )
    return {**result, "inputs_sha256": digest}
