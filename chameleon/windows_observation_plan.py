# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind planned Sysmon trials to a verified, disconnected Windows cold snapshot."""

from hashlib import sha256
from pathlib import Path
from uuid import UUID

from .comparison import MAX_RUNS_PER_COHORT
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, _SHA256, _SNAPSHOT, canonical_json, experiment_id
from .local_input import read_local_input
from .windows_observation import launch_setting, study_computer
from .windows_sysmon import INITIAL_PAIR_POLICY, PROFILE_POLICY, Prelaunch, validate_computer
from .worlds import validate_world


_PINS = {
    "deployment_sha256", "provider_sha256", "collector_sha256", "collector_config_sha256",
    "application_sha256", "control_invocation_sha256", "changed_invocation_sha256",
    "computer_sha256", "user_sid_sha256",
}


def _digest(data: object) -> str:
    return sha256(canonical_json(data)).hexdigest()


def computer_digest(normalized: str) -> str:
    """Digest the same machine name used to compare observation settings."""
    try:
        return sha256(normalized.encode("utf-8")).hexdigest()
    except UnicodeError:
        raise EvidenceError("Invalid Windows study computer name") from None


def _cohort(ids: list[str], minimum: int) -> list[str]:
    if type(ids) is not list or not minimum <= len(ids) <= MAX_RUNS_PER_COHORT:
        raise EvidenceError("Plan two to eight Windows controls and one to eight changed trials")
    return sorted(experiment_id(value) for value in ids)


def _check_inputs(inputs: dict) -> None:
    if (type(inputs) is not dict or inputs.keys() != _PINS
            or any(type(pin) is not str or not _SHA256.fullmatch(pin) for pin in inputs.values())
            or inputs["control_invocation_sha256"] == inputs["changed_invocation_sha256"]):
        raise EvidenceError("Invalid Windows study inputs or repeated invocation pin")


def _v4_settings(inputs: dict, initial: bool) -> dict:
    return {
        "schema_version": 4, "require_prelaunch": True, "inputs": inputs,
        "collector_window": INITIAL_PAIR_POLICY if initial else PROFILE_POLICY,
    }


def guest_binding_sha256(inputs: dict, *, accept_initial_pair: bool) -> str:
    """Compute the v4 settings pin before the guest's cold snapshot exists."""
    _check_inputs(inputs)
    if type(accept_initial_pair) is not bool:
        raise EvidenceError("Invalid Windows guest settings")
    return _digest({"kind": "windows-observation-binding", **_v4_settings(inputs, accept_initial_pair)})


def _receipt(
    *, vm_uuid: str, snapshot_name: str, snapshot_sha256: str, world: dict, inputs: dict,
    control_ids: list[str], changed_ids: list[str], require_collector_profile: bool = False,
    accept_initial_pair: bool = False, require_prelaunch: bool = False,
) -> dict:
    if type(require_collector_profile) is not bool:
        raise EvidenceError("Invalid Windows study collector requirement")
    if type(accept_initial_pair) is not bool or (accept_initial_pair and not require_collector_profile):
        raise EvidenceError("An initial Sysmon pair requires a collector profile study")
    if type(require_prelaunch) is not bool or (require_prelaunch and not require_collector_profile):
        raise EvidenceError("A prelaunch archive check requires a collector profile study")
    _check_inputs(inputs)
    if type(snapshot_sha256) is not str or not _SHA256.fullmatch(snapshot_sha256):
        raise EvidenceError("Invalid Windows study snapshot digest")
    if type(snapshot_name) is not str or not _SNAPSHOT.fullmatch(snapshot_name):
        raise EvidenceError("Invalid Windows study snapshot name")
    try:
        if type(vm_uuid) is not str or len(vm_uuid) != 36:
            raise ValueError
        identifier = UUID(vm_uuid)
        if str(identifier) != vm_uuid or not identifier.int:
            raise ValueError
    except ValueError:
        raise EvidenceError("Invalid Windows study machine identity") from None
    controls = _cohort(control_ids, 2)
    changed = _cohort(changed_ids, 1)
    if len(set(controls + changed)) != len(controls) + len(changed):
        raise EvidenceError("Use distinct experiment IDs across all planned Windows trials")
    try:
        effective = validate_world(world)
    except ConfigurationError:
        raise EvidenceError("Invalid Windows study world") from None
    if effective.settings()["name"] != "blackout":
        raise EvidenceError("A zero-interface Windows study requires Blackout")

    # The binding describes the shared deployment. Trial assignments belong to the plan.
    shared = {"schema_version": 1, "inputs": inputs}
    if require_prelaunch:
        shared = _v4_settings(inputs, accept_initial_pair)
    elif accept_initial_pair:
        shared.update(schema_version=3, collector_window=INITIAL_PAIR_POLICY)
    elif require_collector_profile:
        shared.update(schema_version=2, collector_window=PROFILE_POLICY)
    binding = {"kind": "windows-observation-binding", **shared}
    plan = {
        "kind": "windows-observation-study", **shared,
        "lab": {"binding_sha256": _digest(binding), "vm_uuid": vm_uuid,
                "snapshot_name": snapshot_name, "baseline_sha256": snapshot_sha256},
        "world": effective.settings(), "world_sha256": effective.sha256,
        "control_ids": controls, "changed_ids": changed,
    }
    return {
        "ok": True, "action": "plan-observation-study", "plan": plan, "plan_sha256": _digest(plan),
        "live_verified": False, "guest_started": False, "execution_allowed": False,
    }


def study_image(application_sha256: str, control: tuple[Path, str], changed: tuple[Path, str]) -> str:
    """Require a single fixture image and launch convention across both pinned records."""
    from .windows_trace import read_windows_invocation

    baseline = read_windows_invocation(application_sha256, *control)
    candidate = read_windows_invocation(application_sha256, *changed)
    if launch_setting(baseline, "control") != launch_setting(candidate, "changed"):
        raise EvidenceError("Use the same Windows directory and command quoting in both conditions")
    return baseline["Image"]


def plan_observation_study(
    cold: str, *, deployment: Path, deployment_sha256: str, snapshot_name: str, snapshot_sha256: str,
    provider_sha256: str, collector_sha256: str, collector_config_sha256: str, computer: str,
    user_sid_sha256: str, world: Path, application: tuple[Path, str], control: tuple[Path, str],
    changed: tuple[Path, str], control_ids: list[str], changed_ids: list[str],
    require_collector_profile: bool = False,
    accept_initial_pair: bool = False, require_prelaunch: bool = False,
) -> dict:
    """Check local files as data. Provider, collector and account pins come from the operator."""
    from .windows_application import inspect_application
    from .windows_deployment import read_deployment
    from .windows_gpt import has_windows_partitions
    from .windows_snapshot import windows_snapshot

    machine = read_deployment(deployment, deployment_sha256)["deployment"]
    validate_computer(computer)
    study_image(application[1], control, changed)
    raw = read_local_input(world, limit=MAX_CONFIG_BYTES, label="Windows study world")
    try:
        settings = decode_json_object(raw)
    except ConfigurationError:
        raise EvidenceError("Invalid Windows study world") from None
    receipt = _receipt(
        vm_uuid=machine["vm_uuid"], snapshot_name=snapshot_name, snapshot_sha256=snapshot_sha256,
        world=settings, control_ids=control_ids, changed_ids=changed_ids,
        require_collector_profile=require_collector_profile,
        accept_initial_pair=accept_initial_pair, require_prelaunch=require_prelaunch,
        inputs={
            "deployment_sha256": deployment_sha256, "provider_sha256": provider_sha256,
            "collector_sha256": collector_sha256, "collector_config_sha256": collector_config_sha256,
            "application_sha256": application[1], "control_invocation_sha256": control[1],
            "changed_invocation_sha256": changed[1], "user_sid_sha256": user_sid_sha256,
            "computer_sha256": computer_digest(study_computer(computer)),
        },
    )
    # Check small inputs before hashing a potentially large disk.
    executable = inspect_application(application[0], sha256_pin=application[1])
    if executable["application"]["subsystem"] != "console":
        raise EvidenceError("The Windows observation fixture requires a console application")
    snapshot = windows_snapshot(
        "verify-snapshot", cold, deployment=deployment, deployment_sha256=deployment_sha256,
        snapshot_sha256=snapshot_sha256, inspect_gpt=True,
    )
    if not has_windows_partitions(snapshot["gpt"]["partitions"]):
        raise EvidenceError("The Windows study disk requires EFI and Microsoft Basic Data partitions")
    return receipt


def read_observation_plan(path: Path, expected_sha256: str) -> dict:
    """Rebuild a portable plan from its inputs. Never reopen guest files during review."""
    if type(expected_sha256) is not str or not _SHA256.fullmatch(expected_sha256):
        raise EvidenceError("Invalid Windows observation plan digest")
    raw = read_local_input(path, limit=MAX_CONFIG_BYTES, label="Windows observation plan")
    return parse_observation_plan(raw, expected_sha256)


def parse_observation_plan(raw: bytes, expected_sha256: str) -> dict:
    """Apply the same strict study reconstruction to bounded files and firmware data."""
    if (type(raw) is not bytes or not 0 < len(raw) <= MAX_CONFIG_BYTES
            or type(expected_sha256) is not str or not _SHA256.fullmatch(expected_sha256)):
        raise EvidenceError("Invalid Windows observation plan input")
    try:
        saved = decode_json_object(raw)
        plan = saved["plan"]
        lab = plan["lab"]
        rebuilt = _receipt(
            vm_uuid=lab["vm_uuid"], snapshot_name=lab["snapshot_name"], snapshot_sha256=lab["baseline_sha256"],
            world=plan["world"], inputs=plan["inputs"], control_ids=plan["control_ids"], changed_ids=plan["changed_ids"],
            require_collector_profile=plan["schema_version"] in (2, 3, 4),
            accept_initial_pair=plan.get("collector_window") == INITIAL_PAIR_POLICY,
            require_prelaunch=plan["schema_version"] == 4,
        )
        if rebuilt["plan_sha256"] != expected_sha256 or canonical_json(rebuilt) != canonical_json(saved):
            raise ValueError
    except (KeyError, TypeError, ValueError, RecursionError):
        raise EvidenceError("Invalid Windows observation plan or independent digest mismatch") from None
    return rebuilt["plan"]


def trial_condition(plan: dict, trial_id: str) -> str:
    """Resolve assignments exclusively from the verified plan."""
    if trial_id in plan["control_ids"]:
        return "control"
    if trial_id in plan["changed_ids"]:
        return "changed"
    raise EvidenceError("Trial is outside the Windows study plan")


def check_prelaunch_archive(
    archive: Path, sha256_pin: str, computer: str, *, study_plan: tuple[Path, str], experiment_id: str,
    application: tuple[Path, str], include_registry_values: bool = False,
) -> dict:
    """Reproduce the prelaunch context fields without opening a live log or allocating a run."""
    from .windows_trace import find_windows_processes

    plan = read_observation_plan(*study_plan)
    condition = trial_condition(plan, experiment_id)
    inputs = plan["inputs"]
    validate_computer(computer)
    if not plan.get("require_prelaunch"):
        raise EvidenceError("Use a Windows study plan with the prelaunch requirement")
    if (application[1] != inputs["application_sha256"]
            or computer_digest(study_computer(computer)) != inputs["computer_sha256"]):
        raise EvidenceError("Prelaunch computer or application differs from the Windows study plan")
    lookup = find_windows_processes(
        archive, sha256_pin, computer, *application, archive=True, include_registry_values=include_registry_values,
        check_collector_window=True, collector_config_sha256=inputs["collector_config_sha256"],
        accept_initial_pair=plan["collector_window"] == INITIAL_PAIR_POLICY,
        report_final_profile=True, report_collector_errors=True,
    )
    if lookup["application_check"]["application"]["subsystem"] != "console":
        raise EvidenceError("The Windows observation fixture requires a console application")
    if lookup["profile_at_end"]["status"] != "matching":
        raise EvidenceError("The saved prelaunch query does not end with a matching Sysmon profile")
    if lookup["candidates"] or lookup["starts_without_sha256"]:
        raise EvidenceError("The prelaunch query already contains a matching or unidentified process start")
    prefix = {key: lookup[key] for key in ("source_records", "rendered_xml_sha256")}
    Prelaunch.from_mapping(prefix)
    return {
        "ok": True, "schema_version": 1, "mode": "offline-windows-prelaunch",
        "plan_sha256": study_plan[1], "experiment_id": experiment_id, "condition": condition,
        "source_trace_sha256": sha256_pin, "archive_policy": lookup["archive_policy"],
        "collector_window": plan["collector_window"], "profile_at_end": lookup["profile_at_end"],
        "collector_errors": lookup["collector_errors"], "prelaunch": prefix,
        "live_verified": False, "guest_started": False, "execution_allowed": False,
        "limitations": [
            "The saved query cannot establish when it was taken, active policy or uninterrupted delivery.",
            "A missing start cannot establish that the application never ran.",
        ],
    }


def check_collector_policy(
    plan: dict, policy: str | None, config_sha256: str | None, *, has_prelaunch: bool,
) -> None:
    """Apply the same plan requirement at original import and archive reproduction."""
    if "collector_window" in plan and policy != plan["collector_window"]:
        raise EvidenceError("This Windows study requires a saved archive with the recorded Sysmon profile")
    if policy == INITIAL_PAIR_POLICY and plan.get("collector_window") != INITIAL_PAIR_POLICY:
        raise EvidenceError("The Windows study plan does not accept an initial Sysmon pair")
    if policy in (PROFILE_POLICY, INITIAL_PAIR_POLICY) and config_sha256 != plan["inputs"]["collector_config_sha256"]:
        raise EvidenceError("Sysmon configuration differs from the Windows study plan")
    if plan.get("require_prelaunch") and not has_prelaunch:
        raise EvidenceError("This Windows study requires a Sysmon prelaunch check for every trial")


def check_planned_import(
    context: bytes, context_sha256: str, *, archive: bool, study_plan: tuple[Path, str],
    application: tuple[Path, str], invocation: tuple[Path, str],
) -> dict[str, object]:
    """Check the original context before opening a trace, rendering an archive or sealing a run."""
    from .windows_bundle import _context, check_sysmon_application
    from .windows_sysmon import validate_selection_context
    from .windows_trace import read_windows_invocation

    plan = read_observation_plan(*study_plan)
    data, run, _ = _context(context, context_sha256, archive=archive)
    if data["schema_version"] != 2:
        raise EvidenceError("A planned Windows study requires Sysmon observations")
    if archive and "collector_window" not in data:
        raise EvidenceError("A planned Windows archive import requires the Sysmon collector window")
    condition = trial_condition(plan, run.experiment_id)
    inputs = plan["inputs"]
    check_collector_policy(plan, data.get("collector_window"), data.get("collector_config_sha256"),
                           has_prelaunch="prelaunch" in data)
    if (
        data["lab"] != plan["lab"] or run.to_dict()["world_sha256"] != plan["world_sha256"]
        or application[1] != inputs["application_sha256"] or invocation[1] != inputs[condition + "_invocation_sha256"]
    ):
        raise EvidenceError("Windows trial environment or launch differs from the study plan")
    computer, _ = validate_selection_context(data)
    launch = read_windows_invocation(application[1], *invocation)
    launch_setting(launch, condition)
    if computer_digest(study_computer(computer)) != inputs["computer_sha256"]:
        raise EvidenceError("Recorded computer differs from the Windows study plan")
    check = check_sysmon_application(run, *application)
    if check["application"]["subsystem"] != "console":
        raise EvidenceError("The Windows observation fixture requires a console application")
    return {"application_check": check, "study_check": {"plan_sha256": study_plan[1], "condition": condition}}
