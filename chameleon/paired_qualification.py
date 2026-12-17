# SPDX-License-Identifier: GPL-3.0-or-later
"""Corroborate paused and host control evidence without opening a provider."""

import re
from hashlib import sha256
from pathlib import Path
from typing import cast
from uuid import UUID

from .config import ConfigurationError, decode_json_object
from .controller import RunRecord
from .controller_status import ControllerStatusError, RetainedPausedReport, inspect_paused_report
from .host_clock import HostClock, HostClockSample
from .link_firewall import MAX_FIREWALL_JSON_BYTES, LinkFirewallError, LinkFirewallFacts, inspect_link_firewall
from .paired_lab_config import load_paired_lab, parse_paired_link_enrollment
from .paired_launch import PairedQualification, VerifiedPairedQualification
from .paired_link_controls import MAX_CONTROL_REPORT_BYTES, verify_link_controls
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .paired_paused_journals import corroborate_paused_journals
from .paired_paused_links import LINK_REPORT_VERSIONS, PAIRED_PAUSED_REPORT_VERSION, PINNED_ROLE_VERSIONS, verify_paused_links
from .paired_run_journal import PairedBeforeStart
from .paired_state import paired_journal_revisions
from .smoke_cli import _managed_record_result, _read_operator_file


_PAUSED_DIGEST_FIELDS = {
    "deployment_sha256", "world_sha256", "before_start_sha256", "provider_sha256", "link_sha256", "paused_link_sha256",
}
_PAUSED_ROLE_CHECKS = {"tap_verified", "serial_writer_verified", "diagnostic_writer_verified"}
_DIGEST = re.compile(r"[0-9a-f]{64}")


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
    result, _ = _verify_qualification(
        lab_path, state, run_id=run_id, report_sha256=report_sha256, corroborate_journals=corroborate_journals,
        ruleset=ruleset, link_controls=link_controls, require_quiet_link=require_quiet_link,
        require_transfer_clock=require_transfer_clock, require_stable_framing=require_stable_framing,
    )
    return result


def verify_launch_qualification(
    lab: PairedNetworkSmokeLab, state: Path, qualification: PairedQualification | None,
) -> VerifiedPairedQualification:
    """Corroborate the complete history against the in-memory launch enrollment."""
    if type(qualification) is not PairedQualification:
        raise ConfigurationError("Paired execution requires the paused qualification and both host controls")
    result, before = _verify_qualification(
        lab, state, run_id=qualification.run_id, report_sha256=qualification.report_sha256, corroborate_journals=True,
        ruleset=qualification.ruleset, link_controls=qualification.link_controls, require_transfer_clock=True,
        require_quiet_link=qualification.require_quiet_link, require_stable_framing=qualification.require_stable_framing,
    )
    controls = cast(dict, result["link_controls"])
    if before is None or "clock" not in controls:
        raise ConfigurationError("Paired execution requires clock-bound host controls")
    return VerifiedPairedQualification(
        before, HostClockSample(HostClock.decode(controls["clock"]), controls["after"]["finished_ns"]),
        (controls["before"]["run_id"], before.run_id, controls["after"]["run_id"]),
        before_report_sha256=controls["before"]["report_sha256"],
        paused_report_sha256=qualification.report_sha256,
        after_report_sha256=controls["after"]["report_sha256"],
        ruleset_sha256=cast(dict, result["ruleset_verification"])["ruleset_sha256"],
    )


def _verify_qualification(
    lab_path: Path | PairedNetworkSmokeLab, state: Path, *, run_id: str, report_sha256: str, corroborate_journals: bool = False,
    ruleset: Path | None = None, link_controls: tuple[Path, str, Path, str] | None = None,
    require_quiet_link: bool = False, require_transfer_clock: bool = False, require_stable_framing: bool = False,
) -> tuple[dict[str, object], PairedBeforeStart | None]:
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
    revisions = paired_journal_revisions(state) if corroborate_journals else None
    retained = _retained_paired_pause(state, run_id)
    if retained is None:
        raise ConfigurationError("No successful paired paused qualification was retained for the selected run")
    if retained.sha256 != report_sha256:
        raise ConfigurationError("The retained paused qualification report SHA-256 differs from the expected digest")

    lab = lab_path if isinstance(lab_path, PairedNetworkSmokeLab) else load_paired_lab(lab_path)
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
    if revisions is not None and paired_journal_revisions(state) != revisions:
        raise ConfigurationError("The paired journals changed during paused qualification verification")
    return result, before
