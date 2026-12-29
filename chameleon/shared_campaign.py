# SPDX-License-Identifier: GPL-3.0-or-later
"""Run reviewed groups sequentially, with a fresh private HTTPS origin per session."""

from contextlib import ExitStack
from dataclasses import replace
import os
from pathlib import Path
import sys
from threading import Event

from .application_campaign import (
    _ERRORS, _check_roots, _destinations, _digest, _distinct, _prepare_receipt, _read as read_record,
    _seal_exports, _write,
)
from .application_group import _check_capacity, _check_storage, _dispatch, _prepare, _read
from .application_guest import GuestImage, scheduler_from_plan, with_world
from .application_leases import GuestReservations
from .application_recovery import lock_root
from .application_run import read_verified_run
from .application_roster import validate_group_plan
from .application_services import ServicePolicy, SharedInternet
from .application_trace import _export_locked
from .campaign_schedule import validate_schedule
from .config import ConfigurationError, decode_json_object
from .controller import RunCancelled
from .evidence_manifest import canonical_json
from .operator_files import private_path
from .run_cancellation import cancellation_signals
from .shared_campaign_records import (
    INDEX_LIMIT, PLAN_LIMIT, campaign_index, campaign_plan, check_counts, checkpoint, group_preview, roster,
)


def _variant(base: dict, group: dict) -> dict:
    """Bind each policy to the original enrollment and immutable guest inputs."""
    if base["version"] == 3:
        raise ConfigurationError("Provide explicit group enrollments for HTTP outages")
    if {entry["id"] for entry in group["machines"]} != base["machines"].keys():
        raise ConfigurationError("Scheduled machines must match the shared enrollment")
    machines = {}
    for entry in group["machines"]:
        name = entry["id"]
        template = base["machines"][name]["plan"]
        policy = ServicePolicy.from_machine(base["environment"], template["service"]["certificate_sha256"],
                                            entry, base["version"])
        plan = with_world(template, None, policy, scheduler_from_plan(template))
        machines[name] = {"plan": plan, "plan_sha256": _digest(canonical_json(plan))}
    return {**base, "machines": machines}


def _inputs(groups: tuple[Path, ...], store: Path, repeat: int,
            schedule: dict | None, reservations: GuestReservations,
            owner: ExitStack | None = None) -> tuple[dict, dict[str, GuestImage], bytes]:
    if type(groups) is not tuple:
        raise ConfigurationError("Expected ordered shared group enrollments")
    if schedule is None:
        check_counts(groups, repeat)
    else:
        schedule = validate_schedule(schedule)["schedule"]
        if (schedule["kind"] != "shared" or len(groups) != 1 or type(repeat) is not int
                or repeat != schedule["repeat"]):
            raise ConfigurationError("Provide one shared enrollment and the scheduled repeat count")
    try:
        first, images, certificate = _prepare(groups[0], store, reservations, owner)
        if schedule is not None:
            validate_group_plan(first)
            if (first["version"] == 4) != (schedule["version"] == 2):
                raise ConfigurationError("Version two schedules require a version four shared enrollment and vice versa")
            plans = [_variant(first, group) for group in schedule["groups"]]
            return campaign_plan(plans, repeat), images, certificate
        # Retain only one roster of images. campaign_plan verifies that all
        # variants use the same templates, including profile and initramfs.
        plans = [first]
        count = len(images)
        for group in groups[1:]:
            del images
            variant, images, certificate = _prepare(group, store, reservations, None, expected_count=count)
            plans.append(variant)
        return campaign_plan(plans, repeat), images, certificate
    except ConfigurationError:
        raise
    except _ERRORS as exc:
        raise ConfigurationError("Invalid shared campaign enrollment or unavailable host capacity") from exc


def plan_shared_campaign(groups: tuple[Path, ...], store: Path, *, repeat: int, schedule: dict | None = None) -> dict:
    plan, _, _ = _inputs(groups, store, repeat, schedule, GuestReservations())
    return {"ok": True, "execution_allowed": False, "plan": plan, "plan_sha256": _digest(canonical_json(plan))}


def _guests(images: dict[str, GuestImage], group: dict) -> dict[str, GuestImage]:
    guests = {}
    for name, member in group["machines"].items():
        plan = member["plan"]
        guests[name] = replace(images[name], manifest=canonical_json(plan), service=ServicePolicy(**plan["service"]))
    return guests


def _export_session(group: dict, guests: dict[str, GuestImage], attempt: dict, evidence: Path,
                    chain: list, cancel: Event) -> dict:
    records = []
    for name, image in guests.items():
        member = attempt["machines"][name]
        pin = member["receipt_sha256"]
        receipt, files = read_verified_run(image.runs / member["run_id"], pin)
        records.append((receipt, files["plan.json"], pin))
    # Refuse stale and cross-wired receipts before exporting even the first trace.
    report = roster(group, attempt, records)
    for name, member in report["machines"].items():
        if cancel.is_set():
            break
        exported = _export_locked(guests[name].runs / member["run_id"], evidence, member["receipt_sha256"], chain)
        member["manifest_sha256"] = exported["manifest_sha256"]
        attempt["machines"][name]["manifest_sha256"] = exported["manifest_sha256"]
    return report


def _execute(plan: dict, images: dict[str, GuestImage], certificate: bytes, key: Path, store: Path,
             output: Path, evidence: Path, stopped: dict, cancel: Event, records_receipt: Path | None,
             reservations: GuestReservations) -> dict:
    sessions = stopped["sessions"]
    seen, runs = set(), set()
    with ExitStack() as stack:
        roots = [image.runs for image in images.values()]
        chains = _destinations(stack, output, evidence, store, *roots)
        publish = _prepare_receipt(stack, chains, records_receipt)
        secret = _read(key, 16384, "private simulator key")
        for group in plan["groups"]:
            guests = _guests(images, group)
            pin = _digest(canonical_json(group))
            for _ in range(plan["repeat"]):
                if cancel.is_set():
                    return {**stopped, "reason": "cancelled"}
                stopped["reason"] = "admission-failed"
                stopped["admission_check"] = "storage-roots"
                _check_roots(chains)
                stopped["admission_check"] = "guest-capacity"
                reserved = reservations.other_guests()
                _check_capacity(len(images) + reserved)
                stopped["admission_check"] = "journal-capacity"
                _check_storage(guests, reserved)
                del stopped["admission_check"]
                service = SharedInternet(tuple(image.port for image in guests.values()), certificate, secret)
                if not sessions:
                    _write(output / "plan.json", canonical_json(plan))
                    for number, variant in enumerate(plan["groups"], 1):
                        _write(output / f"group-{number:02}.json", group_preview(variant))
                if cancel.is_set():
                    return {**stopped, "reason": "cancelled"}
                stopped["reason"] = "dispatch-failed"
                result = _dispatch(guests, service, pin, group["environment"], store, cancel=cancel)
                attempt = checkpoint(result)
                sessions.append(attempt)
                for name, member in result["machines"].items():
                    if "provider_hint" in member:
                        stopped.setdefault("provider_hints", {})[name] = member["provider_hint"]
                    if member.get("recovered"):
                        stopped["recovered"].append({"machine": name, **member["recovered"]})
                stopped["reason"] = "checkpoint-failed"
                _check_roots(chains)
                _write(output / f"session-{len(sessions):02}.json", canonical_json(attempt))
                if cancel.is_set():
                    return {**stopped, "reason": "cancelled"}
                stopped["reason"] = "incomplete-session"
                members = attempt["machines"]
                ids = {member["run_id"] for member in members.values()}
                if (members.keys() != guests.keys() or attempt["session"] in seen
                        or None in ids or len(ids) != len(guests) or runs.intersection(ids)
                        or any(m["cleanup"] != "retired" or not m["service_complete"] for m in members.values())):
                    return stopped
                seen.add(attempt["session"])
                runs.update(ids)
                stopped["reason"] = "roster-or-export-failed"
                sessions[-1] = _export_session(group, guests, attempt, evidence, chains[1], cancel)
                if cancel.is_set():
                    return {**stopped, "reason": "cancelled"}

        stopped["reason"] = "publication-failed"
        _check_roots(chains)
        _seal_exports(stopped, publish)
        index = campaign_index(output, evidence, chains[0][-1].fd, chains[1][-1].fd, plan,
                               published=sessions, cancel=cancel)
        raw = canonical_json(index)
        if len(raw) > INDEX_LIMIT:
            raise ConfigurationError("Shared campaign index exceeds its size limit")
        _check_roots(chains)
        if cancel.is_set():
            return {**stopped, "reason": "cancelled"}
        _write(output / "campaign.json", raw)
        _check_roots(chains)
        return {"ok": True, **index, "campaign_sha256": _digest(raw), "records_sha256": stopped["records_sha256"],
                "recovered": stopped["recovered"]}


def _operator() -> None:
    if sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Shared campaigns require an unprivileged Linux operator")


def run_shared_campaign(groups: tuple[Path, ...], store: Path, *, repeat: int, key: Path, output: Path,
                        evidence: Path, plan_sha256: str, authorized: bool, schedule: dict | None = None,
                        records_receipt: Path | None = None) -> dict:
    _operator()
    if authorized is not True or not isinstance(key, Path):
        raise ConfigurationError("Explicit shared campaign authorization and a private simulator key are required")
    stopped = {"ok": False, "sessions": [], "recovered": [], "comparisons": [], "plan_sha256": plan_sha256}
    try:
        with ExitStack() as owner:
            reservations = GuestReservations()
            plan, images, certificate = _inputs(groups, store, repeat, schedule, reservations, owner)
            if _digest(canonical_json(plan)) != plan_sha256:
                raise ConfigurationError("The reviewed shared campaign plan does not match")
            with cancellation_signals() as cancel:
                return _execute(plan, images, certificate, key, private_path(store, "store"),
                                private_path(output, "reports"), private_path(evidence, "evidence"),
                                stopped, cancel, records_receipt, reservations)
    except RunCancelled:
        return {**stopped, "reason": "cancelled"}
    except _ERRORS as exc:
        if stopped["sessions"]:
            return stopped
        if isinstance(exc, ConfigurationError):
            raise
        raise ConfigurationError("Shared campaign stopped. Check private storage, capacity and TLS material") from exc


def verify_shared_campaign(output: Path, evidence: Path, campaign_sha256: str) -> dict:
    """Verify offline without opening the application store, TLS key or journals."""
    return _verify_shared(output, evidence, campaign_sha256, summarize=False)


def summarize_shared_campaign(output: Path, evidence: Path, campaign_sha256: str) -> dict:
    """Review every machine only after the entire pinned campaign verifies."""
    return _verify_shared(output, evidence, campaign_sha256, summarize=True)


def _verify_shared(output: Path, evidence: Path, campaign_sha256: str, *, summarize: bool) -> dict:
    from .shared_campaign_summary import SharedSummary

    _operator()
    output, evidence = private_path(output, "reports"), private_path(evidence, "evidence")
    try:
        with ExitStack() as stack:
            reports, _, _ = lock_root(stack, output)
            bundles, _, _ = lock_root(stack, evidence)
            _distinct([reports, bundles])
            raw = read_record(output / "campaign.json", INDEX_LIMIT)
            if _digest(raw) != campaign_sha256:
                raise ConfigurationError("Shared campaign digest mismatch")
            saved = decode_json_object(read_record(output / "plan.json", PLAN_LIMIT))
            plan = campaign_plan(saved["groups"], saved["repeat"])
            summary = SharedSummary() if summarize else None
            index = campaign_index(output, evidence, reports[-1].fd, bundles[-1].fd, plan,
                                   inspect_json=summary.collect if summary else None)
            _check_roots([reports, bundles])
            if canonical_json(index) != raw:
                raise ConfigurationError("Shared campaign index differs from verified sessions")
            if summary is not None:
                return summary.finish(plan, index, campaign_sha256)
            return {"ok": True, **index, "campaign_sha256": campaign_sha256}
    except _ERRORS as exc:
        raise ConfigurationError("Shared campaign verification failed. Check the digest, records and evidence") from exc
