# SPDX-License-Identifier: GPL-3.0-or-later
"""Run one approved observation fixture inside a separately contained Windows guest."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
import sys
from time import monotonic

from .evidence_manifest import EvidenceError, _SHA256
from .windows_account_token import current_account
from .windows_boot_assignment import require_trial_assignment
from .windows_export_frame import ExportBinding
from .windows_fixture_access import fixture_access
from .windows_guest_preflight import reproduce_preflight
from .windows_guest_prelaunch import _computer
from .windows_guest_process import _suspended_fixture
from .windows_observation import launch_setting, study_computer
from .windows_observation_plan import computer_digest
from .windows_trace import read_windows_invocation


@dataclass(frozen=True, slots=True, repr=False)
class DispatchRequest:
    """Values the deployment must match before consuming its independent, single-use approval."""

    experiment_id: str
    condition: str
    plan_sha256: str
    trial_sha256: str
    copy_sha256: str
    application_sha256: str
    invocation_sha256: str
    prelaunch_receipt_sha256: str
    preflight_sha256: str


def _require(valid: bool) -> None:
    if not valid:
        raise EvidenceError("Cannot dispatch the approved Windows observation fixture")


def prepare_dispatch_request(
    binding: ExportBinding, preflight_sha256: str, reviewed_application_sha256: str,
) -> tuple[DispatchRequest, tuple[dict, dict, dict]]:
    """Derive the request from local inputs on each side of the approval boundary."""
    _require(type(binding) is ExportBinding and binding.prelaunch is not None)
    for pin in (preflight_sha256, reviewed_application_sha256):
        _require(type(pin) is str and _SHA256.fullmatch(pin) is not None)
    common, plan, before = binding.expected()
    _require(plan["schema_version"] == 4 and before is not None)
    inputs = plan["inputs"]
    _require(reviewed_application_sha256 == inputs["application_sha256"])
    trial = binding.trial
    condition = common["condition"]
    _require(condition in ("control", "changed"))
    invocation = inputs[condition + "_invocation_sha256"]
    prelaunch_pin = binding.prelaunch[1]
    reproduce_preflight(trial, before, prelaunch_pin, preflight_sha256)
    request = DispatchRequest(
        experiment_id=trial.experiment_id, condition=condition, plan_sha256=common["plan_sha256"],
        trial_sha256=trial.trial_sha256, copy_sha256=binding.copy_sha256,
        application_sha256=reviewed_application_sha256, invocation_sha256=invocation,
        prelaunch_receipt_sha256=prelaunch_pin, preflight_sha256=preflight_sha256,
    )
    return request, (common, plan, before)


def dispatch_observation(
    *, binding: ExportBinding, preflight_sha256: str, reviewed_application_sha256: str,
    claim: Callable[[DispatchRequest], bool], operator_authorized: bool,
) -> dict:
    """Run under the guest's standard user, separately from the collector.

    The site must enforce containment and the outer deadline, verify the original
    preflight, and consume the matching approval before returning True. Never
    retry a claimed assignment, even if the guest reports a startup error.
    """
    _require(operator_authorized is True and sys.platform == "win32" and callable(claim))
    limit = monotonic() + 60
    request, (common, plan, before) = prepare_dispatch_request(
        binding, preflight_sha256, reviewed_application_sha256,
    )
    trial, inputs = binding.trial, plan["inputs"]
    condition, invocation = request.condition, request.invocation_sha256
    prelaunch_pin = request.prelaunch_receipt_sha256
    launch = read_windows_invocation(
        reviewed_application_sha256, trial.control if condition == "control" else trial.changed, invocation,
    )
    directory, _ = launch_setting(launch, condition)
    sid = inputs["user_sid_sha256"]

    def recheck() -> None:
        require_trial_assignment(common, plan, include_registry_values=binding.include_registry_values)
        _require(computer_digest(study_computer(_computer())) == inputs["computer_sha256"])
        _require(binding.expected() == (common, plan, before) and monotonic() < limit)

    with current_account(sid, check_registry_access=False), ExitStack() as children:
        with current_account(sid, check_registry_access=True), fixture_access(
            trial.application, launch["Image"], reviewed_application_sha256, sid,
        ):
            recheck()
            try:
                accepted = claim(request)
            except Exception:
                # A failed handoff may already have consumed the reservation.
                raise EvidenceError("Cannot confirm the Windows trial reservation") from None
            _require(accepted is True)
            recheck()
            child = children.enter_context(_suspended_fixture(trial.application, launch["CommandLine"], directory, sid))
            recheck()
        # Both freshness checks must finish before the fixture is allowed to
        # create its temporary files and the volatile registry key.
        _require(monotonic() < limit)
        code = child.run(deadline=limit)
        _require(type(code) is int and code == 0)
    return {
        "ok": True, "schema_version": 1, "action": "dispatch-windows-observation",
        "experiment_id": request.experiment_id, "condition": condition, "pid": child.pid, "exit_code": code,
        "created_filetime": str(child.created_filetime),
        "plan_sha256": request.plan_sha256, "trial_sha256": request.trial_sha256,
        "copy_sha256": request.copy_sha256, "preflight_sha256": preflight_sha256,
        "prelaunch_receipt_sha256": prelaunch_pin,
        "invocation_sha256": invocation, "application_sha256": reviewed_application_sha256,
        "live_verified": False, "execution_allowed": False,
    }
