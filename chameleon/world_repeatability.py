# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a manifest-pinned network smoke study across the reviewed worlds."""

from collections.abc import Iterable, Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Any, cast

from .comparison import MAX_COMPARISON_EVENTS, MAX_COMPARISON_LOG_BYTES, MAX_COMPARISON_RAW_BYTES, MAX_REPORT_BYTES
from .controller import CleanupStatus, Outcome
from .controller_usage import ControllerReportPin, admitted_host_boot, read_controller_usage, verify_controller_boot
from .evidence import EvidenceBundle, EvidenceError
from .evidence_allocation import EvidenceAllocationError, _AllocationTarget, _hold_evidence_allocation
from .evidence_manifest import canonical_json
from .fixture_profile_report import _cohort_identity
from .host_clock import HostClock, PidNamespace
from .idle_storage_comparison import _PAIRED, _ZERO_NIC, compare_idle_storage
from .journal_storage_comparison import append_run_id, compare_journal_storage
from .network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from .paired_network_smoke_evidence import read_paired_network_smoke_provenance
from .qemu_resource_capture import QEMU_RESOURCE_COLLECTOR
from .resource_qualification import GuestGenerations
from .study_timing import RunWindow, paired_sample_overlap_ns, summarize_controller_windows, summarize_windows
from .world_repeatability_observations import assess_world_repeatability_run
from .world_repeatability_plan import (
    RepeatabilityRun, RepeatabilityWorld, WorldRepeatabilityPlan, _require_cohort_size, _run_identifier,
    decode_world_repeatability_plan,
)
from .worlds import WORLD_NAMES, WorldPlan, validate_world


_LIMITATIONS = (
    "This review covers the selected sealed runs and their recorded protocol observations.",
    "The worlds can use different enrolled deployments. Code agreement describes the retained observations.",
    "Verify external isolation, capture completeness, wire delay and loss, and recovery independently on the intended lab.",
)
_RESOURCE_LIMITATIONS = (
    "Resource summaries include every selected run, including runs with unmet outcomes. Check per-run generation binding.",
    "CPU deltas span each role's sample window. Sampled RSS can include shared pages and can miss a higher peak.",
    "Retained bytes cover raw artifacts and normalized events. They exclude metadata and filesystem allocation.",
)
_TIMING_LIMITATIONS = (
    "Controller UTC intervals cover only the selected manifests. They include preparation and can exclude publication "
    "or later recovery. They do not measure fixture runtime or QEMU sample coverage.",
    "Ordering depends on clock accuracy across deployments. Recorded gaps do not establish idle time or exclusion.",
)
_STORAGE_LIMITATIONS = (
    "Storage covers the selected sealed bundles and their directories, including runs with unmet outcomes.",
    "Filesystem allocation is sampled per bundle. Shared extents can count more than once. "
    "These values exclude spools, journals, VM disks and provider logs and do not measure peak usage.",
)
_SPOOL_LIMITATIONS = (
    "Storage includes every selected bundle and its retained recovery inputs, including runs with unmet outcomes.",
    "The two run directories are counted once each. Shared parents, journals, VM disks and provider logs are excluded.",
    "Allocation is sampled per run. Shared extents can count more than once. These values do not measure peak usage.",
)
_IDLE_LIMITATIONS = (
    "Idle disk checks bracket each world's selected runs using recorded UTC times. They rely on trustworthy clocks "
    "and independently saved report digests. Other activity may contribute to the changes.",
    "Guest allocation changes cannot establish peak usage. Blackout runs identify the deployment and fixture. "
    "They provide no separate disk binding or boot image length. No live provider was queried.",
)


class WorldRepeatabilityError(ValueError):
    """The study inputs could not be opened, pinned, or compared."""


@dataclass(frozen=True, slots=True, kw_only=True)
class StorageReportPair:
    """Two independently pinned observations bracketing a deployment's selected runs."""

    before: Path
    before_sha256: str
    after: Path
    after_sha256: str


# Preserve the original Python interface for idle preflight comparisons.
IdleStoragePair = StorageReportPair


@dataclass(frozen=True, slots=True)
class _WorldEvidence:
    selection: RepeatabilityWorld
    world: WorldPlan
    identity: dict[str, object]
    runs: tuple[tuple[RepeatabilityRun, EvidenceBundle], ...]


def _open_run(root: Path, world: str, experiment_id: str) -> EvidenceBundle:
    try:
        return EvidenceBundle.open(root, experiment_id)
    except EvidenceError as exc:
        raise WorldRepeatabilityError(f"{world} run {experiment_id} could not be opened: {exc}") from exc


def _world_evidence(selection: RepeatabilityWorld, bundles: Iterable[EvidenceBundle]) -> _WorldEvidence:
    runs = []
    for pin, bundle in zip(selection.runs, bundles, strict=True):
        manifest = bundle.manifest
        if manifest.sha256 != pin.manifest_sha256:
            raise WorldRepeatabilityError(f"{selection.name} run {pin.experiment_id} differs from its pinned manifest")
        metadata = manifest.run.to_dict()
        world = cast(dict[str, object], metadata["world"])
        if world["name"] != selection.name or metadata["world_sha256"] != selection.world_sha256:
            raise WorldRepeatabilityError(f"{selection.name} run {pin.experiment_id} differs from its pinned world")
        if metadata["fixture"] != {"id": "network-smoke", "sha256": NETWORK_SMOKE_FILES_FIXTURE_SHA256}:
            raise WorldRepeatabilityError(f"{selection.name} run {pin.experiment_id} requires the reviewed network-smoke v2 fixture")
        runs.append((pin, bundle))
    try:
        identity = _cohort_identity(tuple(bundle for _, bundle in runs))
    except ValueError as exc:
        raise WorldRepeatabilityError(f"{selection.name} runs are incompatible: {exc}") from exc
    return _WorldEvidence(selection, validate_world(identity["world"]), identity, tuple(runs))


def _require_study_budget(worlds: tuple[_WorldEvidence, ...]) -> None:
    manifests = tuple(bundle.manifest for cohort in worlds for _, bundle in cohort.runs)
    if (
        sum(manifest.event_count for manifest in manifests) > MAX_COMPARISON_EVENTS
        or sum(manifest.events.size_bytes for manifest in manifests) > MAX_COMPARISON_LOG_BYTES
        or sum(item.size_bytes for manifest in manifests for item in manifest.artifacts) > MAX_COMPARISON_RAW_BYTES
    ):
        raise WorldRepeatabilityError("The repeatability study exceeds the combined evidence verification budget")


def _require_study_roots(roots: Mapping[str, Path]) -> None:
    if roots.keys() != set(WORLD_NAMES) or any(not isinstance(root, Path) for root in roots.values()):
        raise WorldRepeatabilityError("Supply one local evidence root for each reviewed world")


def _study_timeout(cohorts: tuple[_WorldEvidence, ...]) -> int:
    _require_study_budget(cohorts)
    timeout = cohorts[0].world.timeout_seconds
    if any(cohort.world.timeout_seconds != timeout for cohort in cohorts):
        raise WorldRepeatabilityError("All worlds in a repeatability study require the same configured execution timeout")
    return timeout


def prepare_world_repeatability(
    roots: Mapping[str, Path], run_ids: Mapping[str, Sequence[str]], *, dns_scopes: Mapping[str, object] | None = None,
) -> WorldRepeatabilityPlan:
    """Pin the opened manifests and check compatibility of the explicit cohorts."""
    _require_study_roots(roots)
    if run_ids.keys() != set(WORLD_NAMES):
        raise WorldRepeatabilityError("Select experiment IDs for each reviewed world")
    selected: set[str] = set()
    for name in WORLD_NAMES:
        identifiers = run_ids[name]
        _require_cohort_size(name, len(identifiers), len(selected))
        for value in identifiers:
            identifier = _run_identifier(value)
            if identifier in selected:
                raise WorldRepeatabilityError("Repeatability runs must have globally distinct experiment IDs")
            selected.add(identifier)

    scopes = {} if dns_scopes is None else dns_scopes
    if not scopes.keys() <= selected:
        raise WorldRepeatabilityError("DNS scopes must name selected repeatability runs")
    bundles = {
        name: {identifier: _open_run(roots[name], name, identifier) for identifier in run_ids[name]}
        for name in WORLD_NAMES
    }
    document = {
        name: {"world_sha256": next(iter(roster.values())).manifest.run.to_dict()["world_sha256"], "runs": [
            {"experiment_id": identifier, "manifest_sha256": bundle.manifest.sha256, "dns_scope": scopes.get(identifier)}
            for identifier, bundle in roster.items()
        ]}
        for name, roster in bundles.items()
    }
    plan = decode_world_repeatability_plan({"version": 1, "worlds": document})
    cohorts = tuple(
        _world_evidence(cohort, (bundles[cohort.name][pin.experiment_id] for pin in cohort.runs))
        for cohort in plan.worlds
    )
    _study_timeout(cohorts)
    return plan


def _dns_tap_summary(reports: list[dict[str, object]]) -> dict[str, object]:
    deltas: list[int] = []
    fixture_runs = timeouts = retained_queries = retained_replies = 0
    for report in reports:
        receipts = cast(dict[str, object], report["fixture_receipts"])
        terminal = cast(dict[str, object] | None, receipts["terminal"])
        expected_exit = report["expected_exit_code"]
        if (
            report["outcome"] != Outcome.COMPLETED or report["cleanup"] != CleanupStatus.VERIFIED
            or expected_exit is None or terminal is None or terminal["event"] != "fixture_completed"
            or terminal["exit_code"] != expected_exit or report["recorded_exit_code"] != expected_exit
            or report["supervisor_wait"] is None or report["trace_exit"] is None
        ):
            continue
        fixture_runs += 1

        dns = cast(dict[str, object], report["dns"])
        tap = cast(dict[str, object] | None, dns.get("tap_observation"))
        if tap is not None and dns["status"] == "corroborated" and tap["status"] == "paired-timestamps":
            delta = tap["timestamp_delta_ns"]
            if type(delta) is int and delta > 0:
                deltas.append(delta)
        receipt = cast(dict[str, object] | None, dns["fixture_receipt"])
        if receipt is not None and receipt.get("outcome") == "unavailable" and receipt.get("error") == "timeout":
            timeouts += 1
            if tap is not None:
                retained_queries += tap["request"] is not None
                retained_replies += tap["response"] is not None

    return {
        "timestamp_pairs": len(deltas), "minimum_timestamp_delta_ns": min(deltas, default=None),
        "maximum_timestamp_delta_ns": max(deltas, default=None), "completed_fixture_runs": fixture_runs,
        "fixture_timeouts": timeouts, "timeouts_with_retained_query": retained_queries,
        "timeouts_with_retained_reply": retained_replies,
    }


def _resource_limitations(cohorts: Iterable[_WorldEvidence]) -> tuple[str, ...]:
    # Studies can compare two Blackout cohorts with different collector selections.
    if any(
        QEMU_RESOURCE_COLLECTOR.id in dict(bundle.manifest.run.collectors)
        for cohort in cohorts if cohort.selection.name == "blackout"
        for _, bundle in cohort.runs
    ):
        return _RESOURCE_LIMITATIONS + (
            "Blackout samples cover only the admitted analysis QEMU process. An empty set of roles supplies no measurement.",
        )
    return _RESOURCE_LIMITATIONS + (
        "The unpaired network fixture has no QEMU resource collector. An empty set of roles supplies no measurement.",
    )


def _resource_summary(reports: list[dict[str, object]]) -> dict[str, object]:
    """Summarize the selected samples without combining different QEMU roles or CPU windows."""
    runs = [cast(dict[str, Any], report["qemu_resources"]) for report in reports]
    roles = {}
    for role in runs[0]["resources"]:
        samples = [run["resources"][role] for run in runs]
        peaks = [sample["peak_sampled_rss_bytes"] for sample in samples]
        peak = max((value for value in peaks if value is not None), default=None)
        roles[role] = {
            "status_counts": {
                status: sum(sample["status"] == status for sample in samples)
                for status in ("sampled", "unavailable", "not-selected")
            },
            "sample_count": sum(sample["sample_count"] for sample in samples),
            "interval_runs": sum(sample["cpu_counter_delta_ns"] is not None for sample in samples),
            "peak_sampled_rss_bytes": peak,
            "peak_rss_runs": [
                run["experiment_id"] for run, value in zip(runs, peaks, strict=True) if value is not None and value == peak
            ],
        }
    return {
        "roles": roles,
        "generation_verification_counts": {
            status: sum(
                run.get("paired_generation_verification", run.get("zero_nic_generation_verification")) == status
                for run in runs
            )
            for status in ("admission-bound", "legacy-unbound")
        },
        "retained_bytes": {
            name: sum(run["retained_bytes"][name] for run in runs) for name in ("raw_artifacts", "normalized_events")
        },
    }


def _resource_interval_issues(worlds: Sequence[dict[str, object]]) -> list[dict[str, str]]:
    """Check each expected role in the reconstructed runs, including roles with no collector."""
    issues = []
    for world in worlds:
        single = world["name"] == "blackout"
        roles = ("analysis",) if single else ("analysis", "simulator")
        binding = "zero_nic_generation_verification" if single else "paired_generation_verification"
        for run in cast(list[dict[str, Any]], world["runs"]):
            report = run["qemu_resources"]
            for role in roles:
                sample = report["resources"].get(role)
                if sample is None:
                    reason = "missing-role"
                elif sample["status"] != "sampled":
                    reason = sample["status"]
                elif report.get(binding) != "admission-bound":
                    reason = "unbound-generation"
                elif (
                    sample["sample_count"] < 2 or sample["sample_interval_ns"] is None
                    or sample["sample_interval_ns"] <= 0 or sample["cpu_counter_delta_ns"] is None
                ):
                    reason = "missing-interval"
                else:
                    continue
                issues.append({"experiment_id": report["experiment_id"], "role": role, "reason": reason})
    return issues


def _guest_generation_summary(
    worlds: Sequence[dict[str, object]], generations: GuestGenerations, windows: dict[str, Any] | None,
) -> dict[str, object]:
    """Compare only admission-bound samples in the same Linux process and clock view."""
    scopes: dict[tuple[HostClock, PidNamespace], list[str]] = {}
    members: dict[tuple[HostClock, PidNamespace, int, int], list[dict[str, str]]] = {}
    starts: dict[str, list[tuple[int, dict[str, str]]]] = {}
    missing_scope = []
    missing_roles = []
    for world in worlds:
        roles = ("analysis",) if world["name"] == "blackout" else ("analysis", "simulator")
        for run in cast(list[dict[str, Any]], world["runs"]):
            usage = run["controller_usage"]
            run_id = usage["experiment_id"]
            scope = None
            if usage["schema_version"] == 3:
                start = usage["start"]
                scope = HostClock.decode(start["clock"]), PidNamespace.decode(start["pid_namespace"])
                scopes.setdefault(scope, []).append(run_id)
            else:
                missing_scope.append(run_id)
            for role in roles:
                member = {"experiment_id": run_id, "role": role}
                generation = generations.get((run_id, role))
                if generation is None:
                    missing_roles.append(member)
                elif scope is not None:
                    members.setdefault((*scope, *generation), []).append(member)
                    starts.setdefault(run_id, []).append((generation[1], member))

    # Only a positive outer gap establishes an order. Equal ticks are possible.
    reversed_starts = []
    if windows is not None:
        for pair in windows["separated_pairs"]:
            earlier, later = pair["experiment_ids"]
            if not any(earlier in group and later in group for group in scopes.values()):
                continue
            for first_tick, first in starts.get(earlier, []):
                for last_tick, last in starts.get(later, []):
                    if first_tick > last_tick:
                        reversed_starts.append([first, last])

    reused = [group for group in members.values() if len(group) > 1]
    complete = len(scopes) == 1 and not missing_scope and not missing_roles
    return {
        "guest_generations_required": True,
        "guest_generations_met": False if reused or reversed_starts else True if complete else None,
        "guest_generation_summary": {
            "scope_groups": list(scopes.values()), "missing_scope_ids": missing_scope,
            "unverified_roles": missing_roles, "reused_generations": reused, "reversed_starts": reversed_starts,
        },
    }


def _review_world(
    cohort: _WorldEvidence, *, include_resources: bool, controller_reports: Mapping[str, ControllerReportPin] | None = None,
    generations: GuestGenerations | None = None,
) -> dict[str, object]:
    name = cohort.selection.name
    reports = []
    for pin, bundle in cohort.runs:
        try:
            report = assess_world_repeatability_run(
                bundle, world=cohort.world, manifest_sha256=pin.manifest_sha256, dns_scope=pin.dns_scope,
                include_resources=include_resources, generations=generations,
            )
        except ValueError as exc:
            raise WorldRepeatabilityError(f"{name} run {pin.experiment_id} could not be verified: {exc}") from exc
        if controller_reports is not None:
            saved = controller_reports[pin.experiment_id]
            try:
                usage = read_controller_usage(bundle.manifest, saved)
                verify_controller_boot(bundle, usage, dns_scope=pin.dns_scope)
            except ValueError as exc:
                raise WorldRepeatabilityError(f"Invalid controller report for {pin.experiment_id}: {exc}") from exc
            report["controller_usage"] = {**usage, "report_sha256": saved.sha256}
        reports.append(report)

    paired_enrollments = {row["paired_enrollment_artifact_sha256"] for row in reports
                          if row["paired_enrollment_artifact_sha256"] is not None}
    if len(paired_enrollments) > 1:
        raise WorldRepeatabilityError(f"{name} runs require matching sealed paired enrollment")

    protocols = {}
    issues = []
    for protocol in ("dns", "http"):
        observations = [cast(dict[str, object], report[protocol]) for report in reports]
        expected = observations[0]["expected_code"]
        counts = {
            status: sum(observation["status"] == status for observation in observations)
            for status in ("corroborated", "expected-unavailable", "recorded-timeout", "not-met")
        }
        protocols[protocol] = {"expected_code": expected, "counts": counts}
        if expected is not None and counts["corroborated"] == 0:
            issues.append(f"{protocol.upper()} needs at least one corroborated reply in this world")

    return {
        "name": name,
        "world_sha256": cohort.selection.world_sha256,
        "world": cohort.world.settings(),
        "lab": cohort.identity["lab"],
        "collectors": cohort.identity["collectors"],
        "required_coverage": cohort.identity["required_coverage"],
        "recorded_outcomes_met": not issues and all(report["matches"] is True for report in reports),
        "issues": issues,
        "protocols": protocols,
        "dns_tap": _dns_tap_summary(reports),
        **({"resource_summary": _resource_summary(reports)} if include_resources else {}),
        "runs": reports,
    }


def _controller_summary(measurements: list[dict[str, Any]]) -> dict[str, object]:
    peak = max(row["lifetime_peak_rss_bytes"] for row in measurements)
    return {
        "run_count": len(measurements),
        "sum_cpu_delta_ns": sum(row["cpu_delta_ns"] for row in measurements),
        "sum_elapsed_ns": sum(row["elapsed_ns"] for row in measurements),
        "max_lifetime_peak_rss_bytes": peak,
        "peak_rss_runs": sorted(
            row["experiment_id"] for row in measurements if row["lifetime_peak_rss_bytes"] == peak
        ),
    }


def _add_timing(cohort: _WorldEvidence, result: dict[str, object]) -> list[RunWindow]:
    lab = cast(dict[str, str], cohort.identity["lab"])
    runs = cast(list[dict[str, object]], result["runs"])
    windows = []
    for (_, bundle), row in zip(cohort.runs, runs, strict=True):
        manifest = bundle.manifest
        window = RunWindow.from_manifest(manifest, lab["binding_sha256"])
        row["timing"] = {
            "started_at": manifest.run.started_at,
            "ended_at": manifest.ended_at,
            "recorded_wall_duration_us": window.duration_us,
        }
        if "qemu_resources" in row:
            resources = cast(dict[str, Any], row["qemu_resources"])
            row["paired_sample_overlap_ns"] = paired_sample_overlap_ns(
                manifest, generation_verification=resources.get("paired_generation_verification"),
            )
        windows.append(window)
    result["timing_summary"] = summarize_windows(windows)
    return windows


def _storage_summary(measurements: list[dict[str, Any]]) -> dict[str, object]:
    components = {
        name: {
            field: sum(row["components"][name][field] for row in measurements)
            for field in ("files", "logical_bytes", "allocated_bytes")
        }
        for name in measurements[0]["components"]
    }
    return {
        "bundles": len(measurements),
        "files": sum(item["files"] for item in components.values()),
        "logical_bytes": sum(item["logical_bytes"] for item in components.values()),
        "directory_allocated_bytes": sum(row["directory_allocated_bytes"] for row in measurements),
        "allocated_bytes": sum(row["total_allocated_bytes"] for row in measurements),
        "components": components,
    }


def _review_storage(
    cohorts: tuple[_WorldEvidence, ...], targets: Mapping[str, _AllocationTarget],
    controller_reports: Mapping[str, ControllerReportPin] | None, generations: GuestGenerations | None,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    # Keep each selected bundle and optional spool open until every protocol
    # and resource observation has been checked against the combined budget.
    try:
        with ExitStack() as stack:
            measured: dict[str, dict[str, Any]] = {
                pin.experiment_id: _hold_evidence_allocation(
                    stack, targets[pin.experiment_id], manifest_sha256=pin.manifest_sha256,
                )
                for cohort in cohorts for pin in cohort.selection.runs
            }
            results = [
                _review_world(cohort, include_resources=True, controller_reports=controller_reports, generations=generations)
                for cohort in cohorts
            ]
            for result in results:
                runs = cast(list[dict[str, Any]], result["runs"])
                for run in runs:
                    allocation = measured[run["experiment_id"]]
                    resources = run["qemu_resources"]
                    if (
                        allocation["manifest_sha256"] != resources["manifest_sha256"]
                        or allocation["experiment_id"] != resources["experiment_id"]
                        or any(
                            allocation["components"][name]["logical_bytes"] != resources["retained_bytes"][name]
                            for name in ("raw_artifacts", "normalized_events")
                        )
                    ):
                        raise WorldRepeatabilityError("Storage differs from the verified run and retained byte counts")
                    run["storage"] = allocation
                result["storage_summary"] = _storage_summary([run["storage"] for run in runs])
            return results, _storage_summary(list(measured.values()))
    except EvidenceAllocationError as exc:
        raise WorldRepeatabilityError(str(exc)) from exc
    except OSError as exc:
        raise WorldRepeatabilityError("Could not safely finish the study storage measurement") from exc


def _run_window(cohort: _WorldEvidence) -> tuple[datetime, datetime]:
    return (
        min(datetime.fromisoformat(bundle.manifest.run.started_at) for _, bundle in cohort.runs),
        max(datetime.fromisoformat(bundle.manifest.ended_at) for _, bundle in cohort.runs),
    )


def _review_idle_storage(cohort: _WorldEvidence, pair: StorageReportPair) -> dict[str, object]:
    name = cohort.selection.name
    try:
        comparison = compare_idle_storage(
            pair.before, pair.after, before_sha256=pair.before_sha256, after_sha256=pair.after_sha256,
        )
        roles = cast(dict[str, Any], comparison["roles"])
        lab = cast(dict[str, str], cohort.identity["lab"])
        if comparison["deployment_sha256"] != lab["binding_sha256"]:
            raise EvidenceError("The measured deployment differs from the selected runs")
        if name == "blackout":
            if comparison["source_scope"] != _ZERO_NIC or comparison["fixture_sha256"] != NETWORK_SMOKE_FILES_FIXTURE_SHA256:
                raise EvidenceError("Blackout requires the zero-NIC network-smoke v2 preflight")
        else:
            if comparison["source_scope"] != _PAIRED or comparison["world_sha256"] != cohort.world.sha256:
                raise EvidenceError("The paired preflight differs from the selected world")
            for _, bundle in cohort.runs:
                sealed = read_paired_network_smoke_provenance(bundle)
                for role, binding, image in (
                    ("analysis", sealed.analysis, sealed.analysis_image),
                    ("simulator", sealed.simulator, sealed.simulator_image),
                ):
                    # The comparison already requires identical bindings and boot lengths on both sides.
                    if (
                        roles[role]["lab_binding_sha256"] != binding.binding_sha256
                        or roles[role]["initrd"]["logical_bytes"]["before"] != image.archive_bytes
                    ):
                        raise EvidenceError(f"The {role} binding or boot image length differs from sealed enrollment")
        start, end = _run_window(cohort)
        for role in roles.values():
            times = role["disk_checked_at_utc"]
            if not datetime.fromisoformat(times["before"]) < start <= end < datetime.fromisoformat(times["after"]):
                raise EvidenceError("The idle disk checks must strictly bracket every selected run")
    except EvidenceError as exc:
        raise WorldRepeatabilityError(f"{name} idle storage could not be verified: {exc}") from exc
    return comparison


def _review_journal_storage(cohort: _WorldEvidence, pair: StorageReportPair) -> dict[str, Any]:
    name = cohort.selection.name
    try:
        comparison: dict[str, Any] = compare_journal_storage(
            pair.before, pair.after, before_sha256=pair.before_sha256, after_sha256=pair.after_sha256,
        )
        if comparison["schema_version"] != 2:
            raise EvidenceError("Study journals require version 2 reports with a host boot digest")
        lab = cast(dict[str, str], cohort.identity["lab"])
        profile = "single" if name == "blackout" else "paired"
        if comparison["profile"] != profile or comparison["deployment_sha256"] != lab["binding_sha256"]:
            raise EvidenceError("Journal profile or deployment differs from the selected runs")
        start, end = _run_window(cohort)
        before = datetime.fromisoformat(comparison["checked_until_utc"]["before"])
        after = datetime.fromisoformat(comparison["checked_from_utc"]["after"])
        if not before < start <= end < after:
            raise EvidenceError("Journal measurements must strictly bracket every selected run")

        # The portable plan can be reordered. The journal fingerprint follows
        # reservation order, which must agree with the recorded start times.
        ordered = sorted((datetime.fromisoformat(bundle.manifest.run.started_at), pin.experiment_id)
                         for pin, bundle in cohort.runs)
        if len({stamp for stamp, _ in ordered}) != len(ordered):
            raise EvidenceError("Tied run starts cannot establish journal order")
        digest = comparison["run_ids_sha256"]["before"]
        for _, run_id in ordered:
            digest = append_run_id(digest, run_id)
        if comparison["run_count"]["delta"] != len(ordered) or comparison["run_ids_sha256"]["after"] != digest:
            raise EvidenceError("Journal reservations differ from the selected experiments or their order")
        for pin, bundle in cohort.runs:
            admitted = admitted_host_boot(bundle)
            scope = pin.dns_scope[0].boot_id if pin.dns_scope else None
            for boot in (admitted, scope):
                if boot is not None and sha256(boot.encode("ascii")).hexdigest() != comparison["host_boot_sha256"]:
                    raise EvidenceError("Journal host boot differs from the paired admission or DNS scope")
    except ValueError as exc:
        raise WorldRepeatabilityError(f"{name} journal storage could not be verified: {exc}") from exc
    return comparison


def _check_journal_command_order(cohorts: tuple[_WorldEvidence, ...], windows: dict[str, Any]) -> None:
    # A definite gap on one monotonic clock gives an independent ordering.
    # Overlapping brackets and different clocks cannot establish a reversal.
    starts = {
        pin.experiment_id: (cohort.selection.name, datetime.fromisoformat(bundle.manifest.run.started_at))
        for cohort in cohorts for pin, bundle in cohort.runs
    }
    for pair in windows["separated_pairs"]:
        (name, first), (other, last) = (starts[run_id] for run_id in pair["experiment_ids"])
        if name == other and first >= last:
            raise WorldRepeatabilityError(f"{name} journal order differs from the measured controller commands")


def _journal_summary(
    journals: Mapping[str, dict[str, Any]], results: list[dict[str, object]],
) -> dict[str, object]:
    deployments: set[str] = set()
    identities: set[tuple[str, str]] = set()
    for result in results:
        name = cast(str, result["name"])
        journal = journals[name]
        boot = journal["host_boot_sha256"]
        deployment = journal["deployment_sha256"]
        members = {(boot, journal["state_identity_sha256"])}
        members.update((boot, item["identity_sha256"]) for item in journal["files"].values() if item is not None)
        if deployment in deployments or identities.intersection(members):
            raise WorldRepeatabilityError("Each world requires its own deployment, state directory and journal files")
        deployments.add(deployment)
        identities.update(members)
        for run in cast(list[dict[str, Any]], result["runs"]):
            usage = run.get("controller_usage")
            if usage is not None and usage["schema_version"] in (2, 3):
                controller_boot = usage["start"]["clock"]["boot_id"]
                if sha256(controller_boot.encode("ascii")).hexdigest() != boot:
                    raise WorldRepeatabilityError(f"{name} journals and controller measurements require the same boot")
        result["journal_storage"] = journal
    return {
        "deployment_count": len(deployments),
        **{
            key: {side: sum(row[key][side] for row in journals.values()) for side in ("before", "after", "delta")}
            for key in ("run_count", "event_count", "total_logical_bytes", "total_allocated_bytes")
        },
    }


def _require_canonical_plan(plan: WorldRepeatabilityPlan) -> None:
    if type(plan) is not WorldRepeatabilityPlan:
        raise WorldRepeatabilityError("Supply a validated version 1 repeatability plan")
    try:
        checked = decode_world_repeatability_plan(plan.to_dict())
    except (AttributeError, TypeError, ValueError) as exc:
        raise WorldRepeatabilityError("The repeatability plan has an invalid selection") from exc
    if checked != plan:
        raise WorldRepeatabilityError("The repeatability plan selection or digest differs from its canonical form")


def study_requirements_met(
    report: Mapping[str, object], *, require_resource_intervals: bool, require_separated_commands: bool,
) -> bool:
    """Apply the requested checks to a freshly verified study, including unknown verdicts."""
    return (
        report["recorded_outcomes_met"] is True
        and (not require_resource_intervals or report.get("resource_intervals_met") is True)
        and (not require_separated_commands or report.get("command_separation_met") is True)
        and (not (require_resource_intervals and require_separated_commands) or report.get("guest_generations_met") is True)
    )


def verify_world_repeatability(
    plan: WorldRepeatabilityPlan, roots: Mapping[str, Path], *, include_resources: bool = False, include_storage: bool = False,
    include_spool: bool = False, idle_storage: Mapping[str, StorageReportPair] | None = None,
    journal_storage: Mapping[str, StorageReportPair] | None = None,
    include_timing: bool = False, controller_reports: Mapping[str, ControllerReportPin] | None = None,
    require_separated_commands: bool = False, require_resource_intervals: bool = False,
) -> dict[str, object]:
    """Open each selected run, check cohort compatibility, and review recorded outcomes."""
    _require_study_roots(roots)
    if any(type(flag) is not bool for flag in (include_resources, include_storage, include_spool)):
        raise WorldRepeatabilityError("Resource, storage and spool selection require boolean flags")
    if type(include_timing) is not bool:
        raise WorldRepeatabilityError("Timing selection requires a boolean flag")
    if type(require_separated_commands) is not bool:
        raise WorldRepeatabilityError("Command separation requires a boolean flag")
    if require_separated_commands and controller_reports is None:
        raise WorldRepeatabilityError("Command separation requires a pinned controller report for every selected experiment")
    if type(require_resource_intervals) is not bool:
        raise WorldRepeatabilityError("Resource interval selection requires a boolean flag")
    include_resources = include_resources or require_resource_intervals
    include_storage = include_storage or include_spool
    _require_canonical_plan(plan)
    if controller_reports is not None:
        selected = {run.experiment_id for world in plan.worlds for run in world.runs}
        if (
            not isinstance(controller_reports, Mapping) or controller_reports.keys() != selected
            or any(type(pin) is not ControllerReportPin for pin in controller_reports.values())
        ):
            raise WorldRepeatabilityError("Supply exactly one pinned controller report for every selected experiment")
        controller_reports = dict(controller_reports)
    for label, pairs in (("idle", idle_storage), ("journal", journal_storage)):
        if pairs is not None and (
            not isinstance(pairs, Mapping) or pairs.keys() != set(WORLD_NAMES)
            or any(type(row) is not StorageReportPair or not isinstance(row.before, Path) or not isinstance(row.after, Path)
                   for row in pairs.values())
        ):
            raise WorldRepeatabilityError(f"Supply one pinned {label} storage pair for each reviewed world")
    targets: dict[str, _AllocationTarget] = {}

    def open_selected(name: str, pin: RepeatabilityRun) -> EvidenceBundle:
        run_id = pin.experiment_id
        root = roots[name]
        if include_storage:
            try:
                targets[run_id] = _AllocationTarget.select(
                    root, run_id, spool_manifest_sha256=pin.manifest_sha256 if include_spool else None,
                )
            except EvidenceAllocationError as exc:
                raise WorldRepeatabilityError(str(exc)) from exc
            root = targets[run_id].root
        return _open_run(root, name, run_id)

    cohorts = tuple(_world_evidence(
        selection, (open_selected(selection.name, pin) for pin in selection.runs),
    ) for selection in plan.worlds)
    timeout = _study_timeout(cohorts)
    idle = {} if idle_storage is None else {
        cohort.selection.name: _review_idle_storage(cohort, idle_storage[cohort.selection.name]) for cohort in cohorts
    }
    journals = {} if journal_storage is None else {
        cohort.selection.name: _review_journal_storage(cohort, journal_storage[cohort.selection.name]) for cohort in cohorts
    }
    storage = None
    generations: GuestGenerations | None = {} if require_resource_intervals and require_separated_commands else None
    if include_storage:
        results, storage = _review_storage(cohorts, targets, controller_reports, generations)
        limits = _SPOOL_LIMITATIONS if include_spool else _STORAGE_LIMITATIONS
        limitations = _LIMITATIONS + _resource_limitations(cohorts) + limits
    else:
        results = [
            _review_world(
                cohort, include_resources=include_resources, controller_reports=controller_reports, generations=generations,
            )
            for cohort in cohorts
        ]
        limitations = _LIMITATIONS + (_resource_limitations(cohorts) if include_resources else ())
    version = 3 if include_storage else 2 if include_resources else 1
    if idle or journals:
        for cohort, result in zip(cohorts, results, strict=True):
            start, end = _run_window(cohort)
            result["run_window_utc"] = {"earliest_start": start.isoformat(), "latest_end": end.isoformat()}
            if idle:
                result["idle_storage"] = idle[cohort.selection.name]
    if idle:
        limitations += _IDLE_LIMITATIONS
        version = 4
    if include_spool:
        version = 5
    timing = None
    if include_timing:
        windows = []
        for cohort, result in zip(cohorts, results, strict=True):
            windows.extend(_add_timing(cohort, result))
        timing = summarize_windows(windows)
        limitations += _TIMING_LIMITATIONS
        if include_resources or include_storage:
            limitations += (
                "Paired sample overlap uses host monotonic first-to-last intervals for admitted roles. "
                "Reads are discrete and asynchronous. No deployment peak or common CPU delta is measured.",
            )
        version = 6
    controller_summary = None
    windows_summary = None
    separation_met = None
    if controller_reports is not None:
        measurements = []
        for result in results:
            world = [run["controller_usage"] for run in cast(list[dict[str, Any]], result["runs"])]
            result["controller_usage_summary"] = _controller_summary(world)
            measurements.extend(world)
        controller_summary = _controller_summary(measurements)
        limitations += (
            "Controller CPU and elapsed sums cover individual commands through publication. "
            "Elapsed sums can include overlapping operations. Lifetime RSS peaks can predate dispatch. "
            "Controller readings exclude children, providers and guests.",
        )
        version = 7
        if any(usage["schema_version"] in (2, 3) for usage in measurements):
            windows_summary = summarize_controller_windows(measurements)
            if journals:
                _check_journal_command_order(cohorts, windows_summary)
            controller_summary["command_windows"] = windows_summary
            separation_met = windows_summary["strictly_separated"]
            limitations += (
                "Command separation concerns only the selected reports. Different boots, time namespaces and "
                "legacy reports cannot establish a common monotonic timeline.",
            )
            version = 8
    journal_summary = None
    if journals:
        journal_summary = _journal_summary(journals, results)
        limitations += (
            "Journal reservation IDs match the selected run starts in UTC order. Checks rely on accurate clocks, "
            "independently retained pins and quiescent local storage at each observation.",
            "Journal totals count each deployment once, independently of bundles and spools. Shared extents can "
            "count more than once. Changes cannot establish peak use or exclude other writes.",
        )
        version = 9
    if generations is not None:
        version = 10
        limitations += (
            "Guest identity compares admitted PID and start ticks within one recorded boot, PID and time namespace. "
            "Namespace reuse, restored clones and multiple starts within one tick can confound this check.",
        )
    report = {
        "schema_version": version,
        "scope": "recorded-world-repeatability",
        "plan_sha256": plan.sha256,
        "fixture": {"id": "network-smoke", "sha256": NETWORK_SMOKE_FILES_FIXTURE_SHA256},
        "timeout_seconds": timeout,
        "recorded_outcomes_met": all(result["recorded_outcomes_met"] is True for result in results),
        "worlds": results,
        **({"timing_summary": timing} if timing is not None else {}),
        **({"controller_usage_summary": controller_summary} if controller_summary is not None else {}),
        **({"storage_summary": storage} if storage is not None else {}),
        **({"journal_storage_summary": journal_summary} if journal_summary is not None else {}),
        "limitations": list(limitations),
    }
    if require_resource_intervals:
        issues = _resource_interval_issues(results)
        report["resource_intervals_required"] = True
        report["resource_intervals_met"] = not issues
        report["resource_interval_issues"] = issues
    if require_separated_commands:
        # Missing clock evidence leaves the decision unknown, including all-legacy selections.
        report["command_separation_required"] = True
        report["command_separation_met"] = separation_met
    if generations is not None:
        report.update(_guest_generation_summary(results, generations, windows_summary))
    if len(canonical_json(report)) > MAX_REPORT_BYTES:
        raise WorldRepeatabilityError("The repeatability review exceeds the report budget")
    return report
