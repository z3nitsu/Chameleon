# SPDX-License-Identifier: GPL-3.0-or-later
"""Local operator commands for an enrolled connected lab."""

import re
import sqlite3
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from time import monotonic
from typing import cast
from uuid import UUID, uuid4

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .connected_link_observation import inspect_connected_link_before_capture
from .controller import Budget, CleanupStatus, EvidenceStatus, LabBusy, Outcome, RecoveryRequired, RunRecord
from .controller_status import ControllerStatusError, RetainedPausedReport, inspect_paused_report
from .evidence_manifest import experiment_id, validate_replay_source_manifest
from .link_firewall import (
    MAX_FIREWALL_JSON_BYTES, LinkFirewallError, LinkFirewallFacts, inspect_link_firewall, render_link_firewall,
)
from .link_hook_inventory import LinkHookInventoryError
from .link_qdisc_inventory import LinkQdiscInventoryError
from .link_qdisc_reader import LinkQdiscReaderError
from .paired_admission import _require_host_scope
from .paired_baseline_capture import bind_paired_baseline
from .paired_baseline_template import render_paired_baseline
from .paired_idle_preflight import inspect_idle_paired_lab
from .paired_lab_config import (
    _require_linux, load_paired_lab, load_paired_link, load_paired_link_recipe, load_refusal_endpoint, parse_paired_link_enrollment,
)
from .paired_link_controls import MAX_CONTROL_REPORT_BYTES, verify_link_controls
from .paired_link_enrollment import observe_paired_link
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .paired_network_smoke_session import PairedNetworkSmokeSession
from .paired_paused_journals import corroborate_paused_journals
from .paired_paused_links import (
    LINK_REPORT_VERSIONS, PAIRED_PAUSED_REPORT_VERSION, PINNED_ROLE_VERSIONS,
    link_enrollment_record, link_record, verify_paused_links,
)
from .paired_provider_enrollment import observe_paired_provider
from .paired_provider_recipe import parse_paired_provider_recipe
from .paired_run_journal import PairedBeforeStart, _facts_sha256
from .paused_report import encode_paused_report
from .simulator_link import LinkEndpoint, LinkRole
from .smoke_cli import _MAX_ERROR_CHARS, _cancellation_signals, _managed_record_result, _read_operator_file, _storage_capacity_result
from .storage import observe_storage_policy
from .storage_capacity import is_storage_capacity_error
from .virtualization import PreflightError, _MAX_XML_BYTES


_PAUSED_DIGEST_FIELDS = {
    "deployment_sha256", "world_sha256", "before_start_sha256", "provider_sha256", "link_sha256", "paused_link_sha256",
}
_PAUSED_ROLE_CHECKS = {"tap_verified", "serial_writer_verified", "diagnostic_writer_verified"}
_DIGEST = re.compile(r"[0-9a-f]{64}")
_LINK_REJECTIONS = (PreflightError, LinkFirewallError, LinkHookInventoryError, LinkQdiscInventoryError, LinkQdiscReaderError)


def _paired_paused_report(record: RunRecord, observation: object) -> bool:
    if type(observation) is not dict:
        return False
    version = observation.get("schema_version")
    pinned_roles = type(version) is int and version in PINNED_ROLE_VERSIONS
    report_fields = _PAUSED_DIGEST_FIELDS | {"scope", "run_id", "roles"}
    role_fields = _PAUSED_ROLE_CHECKS | {"domain_uuid", "state"}
    if pinned_roles:
        report_fields.add("schema_version")
        role_fields.add("identity_sha256")
    if pinned_roles and version == PAIRED_PAUSED_REPORT_VERSION:
        report_fields.add("clock_before")
    if pinned_roles and version in LINK_REPORT_VERSIONS:
        report_fields.update(("link_enrollment", "before_start_link", "paused_link", "cleanup"))
    if (
        observation.keys() != report_fields
        or observation["scope"] != "paired-paused-qualification"
        or observation["run_id"] != record.run_id
        or observation["deployment_sha256"] != record.lab_binding_sha256
        or observation["world_sha256"] != record.spec.world_sha256
    ):
        return False
    if any(type(observation[key]) is not str or not _DIGEST.fullmatch(observation[key]) for key in _PAUSED_DIGEST_FIELDS):
        return False
    roles = observation["roles"]
    if type(roles) is not dict or roles.keys() != {"analysis", "simulator"}:
        return False
    domains = set()
    for role in roles.values():
        if (
            type(role) is not dict or role.keys() != role_fields
            or role["state"] != "paused" or any(role[check] is not True for check in _PAUSED_ROLE_CHECKS)
            or type(role["domain_uuid"]) is not str
        ):
            return False
        if pinned_roles and (type(role["identity_sha256"]) is not str or not _DIGEST.fullmatch(role["identity_sha256"])):
            return False
        try:
            domain = UUID(role["domain_uuid"])
        except ValueError:
            return False
        if domain.int == 0 or str(domain) != role["domain_uuid"]:
            return False
        domains.add(domain)
    if len(domains) != 2:
        return False
    if pinned_roles and roles["analysis"]["identity_sha256"] == roles["simulator"]["identity_sha256"]:
        return False
    if version in LINK_REPORT_VERSIONS:
        try:
            policy, view = parse_paired_link_enrollment(observation["link_enrollment"])
            verify_paused_links(observation, policy, view)
        except ConfigurationError:
            return False
        if (roles["analysis"]["domain_uuid"], roles["simulator"]["domain_uuid"]) != (
            policy.link.analysis.domain_uuid, policy.link.simulator.domain_uuid,
        ):
            return False
    return True


def _retained_paired_pause(state: Path, run_id: str | None) -> RetainedPausedReport | None:
    try:
        retained = inspect_paused_report(state, run_id=run_id)
    except ControllerStatusError as exc:
        raise ConfigurationError(str(exc)) from exc
    if retained is not None and not _paired_paused_report(retained.record, retained.observation):
        raise ConfigurationError("The retained observation is not a valid paired paused qualification")
    return retained


def _paired_pause_result(retained: RetainedPausedReport) -> tuple[int, dict[str, object]]:
    code, result = _managed_record_result(retained.record, ok=True, status="paused-verified")
    result.update(paused_observation=retained.observation, paused_report_sha256=retained.sha256)
    return code, result


def show_paired_paused_report(state: Path, *, run_id: str | None = None) -> tuple[int, dict[str, object]]:
    """Read a completed qualification from the existing private state."""
    retained = _retained_paired_pause(state, run_id)
    if retained is None:
        return 1, {"ok": False, "status": "no-paused-report", "record": None}
    return _paired_pause_result(retained)


def _verify_paused_link_controls(
    controls: tuple[Path, str, Path, str], *, lab: PairedNetworkSmokeLab, observation: dict,
    firewall: LinkFirewallFacts, host_policy_sha256: str, require_quiet_link: bool, require_transfer_clock: bool,
    require_stable_framing: bool,
) -> dict[str, object]:
    """Bind two complete host transfer series to the same paused policy and clock."""
    if type(controls) is not tuple or len(controls) != 4:
        raise ConfigurationError("Expected a report and SHA-256 for each side of paused qualification")
    first_path, first_pin, last_path, last_pin = controls
    if (
        not isinstance(first_path, Path) or not isinstance(last_path, Path) or first_path == last_path
        or any(type(pin) is not str or not _DIGEST.fullmatch(pin) for pin in (first_pin, last_pin))
    ):
        raise ConfigurationError("Expected distinct paired control reports with lowercase SHA-256 digests")

    def verify(path: Path, pin: str) -> tuple[dict[str, object], dict]:
        raw = _read_operator_file(path, limit=MAX_CONTROL_REPORT_BYTES, label="paired control report")
        if sha256(raw).hexdigest() != pin:
            raise ConfigurationError("The paired control report differs from its retained SHA-256")
        report = decode_json_object(raw)
        summary = verify_link_controls(report, lab.analysis.topology, lab.view, firewall=firewall)
        if summary.get("idle_counters_verified") is not True:
            raise ConfigurationError("Paused qualification requires verified idle counters in both control reports")
        if summary["host_policy_sha256"] != host_policy_sha256:
            raise ConfigurationError("The transfer controls differ from the paused host policy")
        return {**summary, "report_sha256": pin}, cast(dict, report["idle_counters"])

    first, earlier = verify(first_path, first_pin)
    last, later = verify(last_path, last_pin)
    if len({first["run_id"], observation["run_id"], last["run_id"]}) != 3:
        raise ConfigurationError("The transfer controls and paused qualification require three distinct run IDs")
    if first["host_macs"] != last["host_macs"]:
        raise ConfigurationError("Host Ethernet addresses changed between the transfer controls")
    same_headers = first["vnet_header_bytes"] == last["vnet_header_bytes"]
    if require_stable_framing and not same_headers:
        raise ConfigurationError("The TAP virtio header size changed between the transfer controls")
    # The retained observations and both transfer summaries have already
    # passed their own boot, endpoint and interval checks.
    if observation["schema_version"] == PAIRED_PAUSED_REPORT_VERSION:
        clock = observation["clock_before"]["clock"]
        start = observation["clock_before"]["observed_at_ns"]
        finish = observation["cleanup"]["clock_after"]["observed_at_ns"]
    else:
        clock = None
        start = observation["before_start_link"]["tap_channels"]["before"]["analysis"]["observed_at_ns"]
        finish = observation["cleanup"]["link"]["topology"]["after_ns"]
    if (require_transfer_clock or require_quiet_link) and clock is None:
        raise ConfigurationError("The three paired reports must include host clock readings")
    if first.get("clock") != clock or last.get("clock") != clock:
        raise ConfigurationError("The three paired observations require matching host clock evidence")
    if cast(int, first["finished_ns"]) >= start or cast(int, last["started_ns"]) <= finish:
        raise ConfigurationError("The transfer controls must precede startup and follow cleanup without overlap")
    deltas = {
        device: {key: later["before"][device][key] - value for key, value in counters.items()}
        for device, counters in earlier["after"].items()
    }
    if any(value < 0 for counters in deltas.values() for value in counters.values()):
        raise ConfigurationError("A bridge or TAP counter decreased between the paired transfer controls")
    unchanged = not any(any(counters.values()) for counters in deltas.values())
    if require_quiet_link and not unchanged:
        raise ConfigurationError("A bridge or TAP counter increased between the paired transfer controls")
    return {
        "scope": "paired-paused-link-controls", "live_containment_verified": False,
        "before": first, "after": last,
        "vnet_headers_unchanged": same_headers, "stable_framing_required": require_stable_framing,
        "counter_deltas": deltas, "counters_unchanged": unchanged, "quiet_required": require_quiet_link,
        **({"clock": clock} if clock is not None else {}),
    }


def verify_paired_paused_report(
    lab_path: Path, state: Path, *, run_id: str, report_sha256: str, corroborate_journals: bool = False,
    ruleset: Path | None = None, link_controls: tuple[Path, str, Path, str] | None = None,
    require_quiet_link: bool = False, require_transfer_clock: bool = False, require_stable_framing: bool = False,
) -> dict[str, object]:
    """Match a historical paused qualification to the selected lab and independent observation pin."""
    if type(run_id) is not str:
        raise ConfigurationError("Paired paused verification requires an explicit run ID")
    if type(corroborate_journals) is not bool:
        raise ConfigurationError("Paired journal corroboration requires an explicit boolean selection")
    if type(require_quiet_link) is not bool:
        raise ConfigurationError("Quiet link verification requires an explicit boolean selection")
    if type(require_transfer_clock) is not bool:
        raise ConfigurationError("The transfer clock requirement must be a boolean")
    if type(require_stable_framing) is not bool:
        raise ConfigurationError("The stable framing requirement must be a boolean")
    if (require_transfer_clock or require_quiet_link or require_stable_framing) and (
        link_controls is None or not corroborate_journals or ruleset is None
    ):
        raise ConfigurationError("Transfer verification requires --link-controls, --ruleset and --corroborate-journals")
    if type(report_sha256) is not str or not _DIGEST.fullmatch(report_sha256):
        raise ConfigurationError("Paired paused verification requires a lowercase report SHA-256 digest")
    retained = _retained_paired_pause(state, run_id)
    if retained is None:
        raise ConfigurationError("No successful paired paused qualification was retained for the selected run")
    if retained.sha256 != report_sha256:
        raise ConfigurationError("The retained paused qualification report SHA-256 differs from the expected digest")

    lab = load_paired_lab(lab_path)
    record = retained.record
    if (lab.lab_id, lab.sha256, lab.run_spec) != (record.lab_id, record.lab_binding_sha256, record.spec):
        raise ConfigurationError("The retained paused qualification differs from the selected paired lab enrollment")
    roles = cast(dict[str, dict[str, object]], retained.observation["roles"])
    if (roles["analysis"]["domain_uuid"], roles["simulator"]["domain_uuid"]) != (
        lab.analysis.binding.domain_uuid, lab.simulator.binding.domain_uuid,
    ):
        raise ConfigurationError("The retained paused qualification role UUIDs differ from the selected paired lab enrollment")

    observation = retained.observation
    firewall = None
    before = None
    if observation.get("schema_version") in LINK_REPORT_VERSIONS:
        policy = lab.analysis.topology
        if parse_paired_link_enrollment(observation["link_enrollment"]) != (policy, lab.view):
            raise ConfigurationError("The retained link differs from the selected paired lab enrollment")
        if ruleset is not None:
            if not isinstance(ruleset, Path):
                raise ConfigurationError("Expected a path to the original nftables listing")
            raw = _read_operator_file(ruleset, limit=MAX_FIREWALL_JSON_BYTES, label="paused nftables listing")
            try:
                firewall = inspect_link_firewall(policy.link, ruleset_json=raw, exclusive=True)
            except LinkFirewallError:
                raise ConfigurationError("The supplied listing differs from the dedicated nftables policy") from None
        before = PairedBeforeStart(
            run_id=run_id, deployment_sha256=lab.sha256, host_boot_id=policy.namespace.boot_id,
            world_sha256=record.spec.world_sha256, provider_sha256=cast(str, observation["provider_sha256"]),
            link_sha256=cast(str, observation["link_sha256"]),
            host_policy_sha256=verify_paused_links(observation, policy, lab.view, firewall=firewall),
            link_policy_sha256=policy.link.sha256, simulator_boot_sha256=lab.simulator.simulator_boot.sha256,
            simulator_peer_sha256=lab.simulator.peer_enrollment.sha256,
        )
        if before.sha256 != observation["before_start_sha256"]:
            raise ConfigurationError("The retained link differs from the pinned before-start observation")
    elif ruleset is not None:
        raise ConfigurationError("Ruleset verification requires a version 3 or 4 paired paused observation")

    _, result = _paired_pause_result(retained)
    if link_controls is not None:
        if not corroborate_journals or firewall is None or before is None:
            raise ConfigurationError("Paired link controls require journal corroboration and the original nftables listing")
        result["link_controls"] = _verify_paused_link_controls(
            link_controls, lab=lab, observation=observation, firewall=firewall, host_policy_sha256=before.host_policy_sha256,
            require_quiet_link=require_quiet_link, require_transfer_clock=require_transfer_clock,
            require_stable_framing=require_stable_framing,
        )
    result["enrollment_verified"] = True
    if firewall is not None:
        result["ruleset_verification"] = {
            "scope": "paired-paused-ruleset", "ruleset_sha256": firewall.ruleset_sha256,
            "rendered_policy_sha256": firewall.rendered_policy_sha256, "nftables_version": firewall.nftables_version,
            "ruleset_generation": observation["before_start_link"]["ruleset_generation"],
            "exclusive": True, "live_containment_verified": False,
        }
    if corroborate_journals:
        result["journal_corroboration"] = corroborate_paused_journals(state, lab, retained)
    if (corroborate_journals or firewall is not None) and _retained_paired_pause(state, run_id) != retained:
        raise ConfigurationError("The retained controller record changed across paired corroboration")
    return result


def run_paired_preflight(lab_path: Path, *, include_storage: bool = False) -> dict[str, object]:
    """Verify the idle deployment and optionally measure its enrolled guest files."""
    if type(include_storage) is not bool:
        raise ConfigurationError("Idle storage selection requires an explicit boolean")
    lab = load_paired_lab(lab_path)
    budget = Budget(uuid4().hex, monotonic() + 60)
    try:
        observed = inspect_idle_paired_lab(lab, budget, operator_authorized=True, include_storage=include_storage)
    except _LINK_REJECTIONS as exc:
        raise ConfigurationError(str(exc)) from exc
    except TimeoutError as exc:
        raise ConfigurationError("The paired idle preflight deadline elapsed") from exc
    except OSError as exc:
        raise ConfigurationError("Could not complete the paired idle preflight") from exc
    result = {
        "ok": True,
        "scope": "idle-paired-preflight",
        "deployment_sha256": observed.deployment_sha256,
        "world_sha256": lab.world.sha256,
        "live_containment_verified": False,
    }
    if include_storage:
        if observed.allocation is None:
            raise ConfigurationError("The paired storage observation is missing")
        result["storage"] = observed.allocation.to_dict()
    return result


def prepare_paired_link(recipe_path: Path, *, operator_authorized: bool = False) -> dict[str, object]:
    """Emit only the enrollment fields consumed by check-link and the full lab."""
    if operator_authorized is not True:
        raise ConfigurationError("Paired link preparation requires explicit operator authorization")
    bridge_name, analysis, simulator = load_paired_link_recipe(recipe_path)
    budget = Budget(uuid4().hex, monotonic() + 60)
    try:
        topology, view = observe_paired_link(bridge_name, analysis, simulator, budget)
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc
    except TimeoutError as exc:
        raise ConfigurationError("The paired link preparation deadline elapsed") from exc
    except OSError as exc:
        raise ConfigurationError("Could not sample the paired link enrollment identities") from exc
    return link_enrollment_record(topology, view)


def prepare_paired_provider(recipe_path: Path, *, operator_authorized: bool = False) -> dict[str, object]:
    """Produce the private paired logging object from reviewed provider inputs."""
    if operator_authorized is not True:
        raise ConfigurationError("Paired provider preparation requires explicit operator authorization")
    _require_linux()
    raw = _read_operator_file(recipe_path, limit=MAX_CONFIG_BYTES, label="paired provider recipe")
    recipe = parse_paired_provider_recipe(decode_json_object(raw))
    budget = Budget(uuid4().hex, monotonic() + 60)
    try:
        logging = observe_paired_provider(recipe, budget, operator_authorized=True)
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc
    except TimeoutError as exc:
        raise ConfigurationError("The paired provider preparation deadline elapsed") from exc
    except OSError as exc:
        raise ConfigurationError("Could not complete the paired provider observation") from exc
    return asdict(logging)


def render_paired_link(enrollment_path: Path, output_format: str) -> dict[str, object]:
    """Render the existing firewall or image input from a saved enrollment."""
    topology, _ = load_paired_link(enrollment_path)
    if output_format == "nftables":
        return decode_json_object(render_link_firewall(topology.link))
    if output_format == "image-policy":
        return asdict(topology.link)
    raise ConfigurationError("Unsupported paired link output format")


def _baseline_endpoint(enrollment_path: Path | None, role: str | None, refusal_endpoint: Path | None) -> LinkEndpoint:
    if refusal_endpoint is not None:
        if enrollment_path is not None or role is not None:
            raise ConfigurationError("A device refusal endpoint cannot be combined with a paired enrollment or role")
        return load_refusal_endpoint(refusal_endpoint)
    if enrollment_path is None:
        raise ConfigurationError("A baseline requires a paired enrollment and role or a device refusal endpoint")
    try:
        selected = LinkRole(role)
    except ValueError as exc:
        raise ConfigurationError("A paired baseline requires the analysis or simulator role") from exc
    topology, _ = load_paired_link(enrollment_path)
    return topology.link.analysis if selected is LinkRole.ANALYSIS else topology.link.simulator


def render_paired_role_baseline(
    enrollment_path: Path | None = None, role: str | None = None, *, refusal_endpoint: Path | None = None,
    name: str, disk_path: str, machine: str, memory_mib: int, vcpus: int,
) -> bytes:
    """Render an inactive template for a paired role or a single device refusal test."""
    endpoint = _baseline_endpoint(enrollment_path, role, refusal_endpoint)
    try:
        return render_paired_baseline(
            endpoint, name=name, disk_path=disk_path, machine=machine, memory_mib=memory_mib, vcpus=vcpus,
        )
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc


def prepare_paired_role_baseline(
    enrollment_path: Path | None = None, role: str | None = None, *, refusal_endpoint: Path | None = None,
    baseline_path: Path, snapshot_path: Path, disk_path: str, snapshot_name: str,
    owner_uid: int, max_file_bytes: int, max_virtual_bytes: int,
) -> dict[str, object]:
    """Derive exact role pins from protected saved XML and an offline QCOW2."""
    endpoint = _baseline_endpoint(enrollment_path, role, refusal_endpoint)
    baseline_xml = _read_operator_file(baseline_path, limit=_MAX_XML_BYTES, label="paired inactive baseline XML")
    snapshot_xml = _read_operator_file(snapshot_path, limit=_MAX_XML_BYTES, label="paired snapshot XML")
    try:
        binding = bind_paired_baseline(
            endpoint, disk_path=disk_path, snapshot_name=snapshot_name, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml,
        )
        storage = observe_storage_policy(
            binding, owner_uid=owner_uid, max_file_bytes=max_file_bytes, max_virtual_bytes=max_virtual_bytes,
        )
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc
    return {"baseline_xml": str(baseline_path.absolute()), "binding": asdict(binding), "storage": asdict(storage)}


def run_paired_link_check(
    enrollment_path: Path, *, operator_authorized: bool = False, include_channels: bool = False,
    include_observation: bool = False,
) -> dict[str, object]:
    """Observe the dedicated host link before enrolling a provider or domains."""
    if operator_authorized is not True:
        raise ConfigurationError("Paired link inspection requires explicit operator authorization")
    if type(include_channels) is not bool or type(include_observation) is not bool:
        raise ConfigurationError("Link reporting requires explicit boolean selections")
    if include_channels and include_observation:
        raise ConfigurationError("The complete link observation already includes the TAP channel readings")
    topology, view = load_paired_link(enrollment_path)
    budget = Budget(uuid4().hex, monotonic() + 60)
    try:
        observed = inspect_connected_link_before_capture(
            topology, view, budget, taps_attached=False, operator_authorized=True,
        )
        _require_host_scope(observed, topology, view, budget, taps_attached=False)
    except _LINK_REJECTIONS as exc:
        raise ConfigurationError(str(exc)) from exc
    except TimeoutError as exc:
        raise ConfigurationError("The paired link inspection deadline elapsed") from exc
    except OSError as exc:
        raise ConfigurationError("Could not complete the paired link inspection") from exc
    details = {}
    if include_observation:
        details["link_observation"] = link_record(observed, topology, view, budget.run_id, attached=False)
    elif include_channels:
        details["tap_channels"] = asdict(observed.tap_channels)
    return {
        "ok": True,
        "scope": "paired-host-link",
        "link_policy_sha256": topology.link.sha256,
        "link_observation_sha256": _facts_sha256(observed),
        **details,
        "live_containment_verified": False,
    }


def run_paired_command(
    action: str, *, lab_path: Path, state_path: Path, source_experiment_id: str | None = None,
    capture_dns: bool = False, capture_tcp: bool = False, capture_http: bool = False, capture_resources: bool = False,
    operator_authorized: bool = False, source_manifest_sha256: str | None = None,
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
        validate_replay_source_manifest(source_experiment_id, source_manifest_sha256)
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
                    record = session.replay(
                        source_experiment_id, cancellation=cancellation, manifest_sha256=source_manifest_sha256,
                    )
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
            and type(paused_observation) is dict and paused_observation.get("schema_version") == PAIRED_PAUSED_REPORT_VERSION
            and _paired_paused_report(record, paused_observation)
        )
        status = "paused-verified" if ok else "failed"
    else:
        ok = (
            record.outcome is Outcome.COMPLETED and record.evidence is EvidenceStatus.COMPLETE
            and record.cleanup is CleanupStatus.VERIFIED
        )
        status = "completed" if ok else "failed"
    code, result = _managed_record_result(record, ok=ok, status=status)
    if paused_only and ok and paused_observation is not None:
        _, digest = encode_paused_report(paused_observation)
        result.update(paused_observation=paused_observation, paused_report_sha256=digest)
    if source_experiment_id is not None:
        result["replay_of"] = source_experiment_id
    return code, result
