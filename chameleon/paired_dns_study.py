# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare sealed guest DNS measurement cohorts under recorded shaping policies."""

from dataclasses import dataclass
from pathlib import Path
from typing import cast

from .comparison import MAX_COMPARISON_EVENTS, MAX_COMPARISON_LOG_BYTES, MAX_COMPARISON_RAW_BYTES, MAX_REPORT_BYTES
from .evidence import EvidenceBundle
from .evidence_manifest import EvidenceError, canonical_json
from .network_smoke_enrollment import PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS
from .paired_dns_measurement_evidence import _match_measurement_bundle, _measurement_report
from .paired_dns_study_plan import (
    PairedDnsStudyCohort, PairedDnsStudyPlan, _require_cohort_size, _require_distinct_runs, _run_identifier,
    decode_paired_dns_study_plan,
)
from .paired_dns_study_summary import compare_paired_dns_summaries, summarize_paired_dns_attempts
from .paired_network_smoke_evidence import PairedNetworkSmokeProvenance


_SHAPING_FIELDS = frozenset({"latency_ms", "packet_loss_percent", "loss_seed"})


class PairedDnsStudyError(ValueError):
    """The selected runs cannot support a verified paired DNS study."""


@dataclass(frozen=True, slots=True)
class _VerifiedCohort:
    provenance: PairedNetworkSmokeProvenance
    collectors: tuple[tuple[str, str], ...]
    runs: tuple[dict[str, object], ...]
    summary: dict[str, object]

    def report(self) -> dict[str, object]:
        world = self.provenance.simulator_boot.world
        return {
            "world_sha256": world.sha256, "world": world.settings(),
            "deployment_sha256": self.provenance.deployment_sha256,
            "paired_enrollment_sha256": self.provenance.pair_enrollment_sha256,
            "analysis_archive_sha256": self.provenance.analysis_image.archive_sha256,
            "simulator_archive_sha256": self.provenance.simulator_image.archive_sha256,
            "runs": list(self.runs), "summary": self.summary,
        }


def _open_run(name: str, root: Path, identifier: str) -> EvidenceBundle:
    try:
        return EvidenceBundle.open(root, identifier)
    except EvidenceError as exc:
        raise PairedDnsStudyError(f"{name} run {identifier} could not be opened: {exc}") from exc


def _open_cohort(name: str, selection: PairedDnsStudyCohort, root: Path) -> tuple[EvidenceBundle, ...]:
    bundles = []
    for pin in selection.runs:
        bundle = _open_run(name, root, pin.experiment_id)
        if bundle.manifest.sha256 != pin.manifest_sha256:
            raise PairedDnsStudyError(f"{name} run {pin.experiment_id} differs from its pinned manifest")
        metadata = bundle.manifest.run.to_dict()
        if metadata["world_sha256"] != selection.world_sha256:
            raise PairedDnsStudyError(f"{name} run {pin.experiment_id} differs from its pinned world")
        fixture = metadata["fixture"]
        if fixture["id"] != "network-smoke" or fixture["sha256"] not in PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS:
            raise PairedDnsStudyError(f"{name} run {pin.experiment_id} requires the reviewed DNS measurement fixture")
        bundles.append(bundle)
    return tuple(bundles)


def _require_budget(bundles: tuple[EvidenceBundle, ...]) -> None:
    manifests = tuple(bundle.manifest for bundle in bundles)
    if (
        sum(manifest.event_count for manifest in manifests) > MAX_COMPARISON_EVENTS
        or sum(manifest.events.size_bytes for manifest in manifests) > MAX_COMPARISON_LOG_BYTES
        or sum(item.size_bytes for manifest in manifests for item in manifest.artifacts) > MAX_COMPARISON_RAW_BYTES
    ):
        raise PairedDnsStudyError("The paired DNS study exceeds its combined evidence verification budget")


def _non_shaping_world(world: dict[str, object]) -> dict[str, object]:
    network = cast(dict[str, object], world["network"])
    return {
        "version": world["version"], "experiment": world["experiment"],
        "network": {key: value for key, value in network.items() if key not in _SHAPING_FIELDS},
    }


def _require_shaping_pair(reference: dict[str, object], shaped: dict[str, object]) -> None:
    reference_network = cast(dict[str, object], reference["network"])
    shaped_network = cast(dict[str, object], shaped["network"])
    if reference_network.get("latency_ms") or reference_network.get("packet_loss_percent"):
        raise PairedDnsStudyError("The reference world requires zero configured delay and loss")
    if not (shaped_network.get("latency_ms") or shaped_network.get("packet_loss_percent")):
        raise PairedDnsStudyError("The shaped world requires configured delay or loss")
    if _non_shaping_world(reference) != _non_shaping_world(shaped):
        raise PairedDnsStudyError("The reference and shaped runs require the same non-shaping world settings")


def _verify_cohort(name: str, selection: PairedDnsStudyCohort, bundles: tuple[EvidenceBundle, ...]) -> _VerifiedCohort:
    collectors = bundles[0].manifest.run.collectors
    measurements = []
    for pin, bundle in zip(selection.runs, bundles, strict=True):
        if bundle.manifest.run.collectors != collectors:
            raise PairedDnsStudyError(f"{name} runs require the same enrolled collector versions")
        try:
            measured, matched = _match_measurement_bundle(bundle, manifest_sha256=pin.manifest_sha256)
        except EvidenceError as exc:
            raise PairedDnsStudyError(f"{name} run {pin.experiment_id} lacks verified measurements: {exc}") from exc
        measurements.append((measured, matched))
    provenance = measurements[0][0].provenance
    if any(measured.provenance != provenance for measured, _ in measurements):
        raise PairedDnsStudyError(f"{name} runs require the same exact paired enrollment")
    reports = tuple(
        {
            **_measurement_report(bundle, measured, matched),
            "host_boot_id": measured.capture.before.namespace.boot_id,
            "simulator_kernel_release": measured.readiness.link.kernel_release,
            "simulator_tc_version": measured.readiness.link.tc_version,
        } for bundle, (measured, matched) in zip(bundles, measurements, strict=True)
    )
    attempts = tuple(match for _, matched in measurements for match in matched)
    return _VerifiedCohort(provenance, collectors, reports, summarize_paired_dns_attempts(attempts))


def _recorded_inputs(cohort: _VerifiedCohort) -> dict[str, object]:
    provenance = cohort.provenance
    analysis, simulator = provenance.analysis_image, provenance.simulator_image
    providers = provenance.simulator_boot.pins
    return {
        "analysis_kernel_sha256": provenance.analysis.kernel_sha256,
        "analysis_busybox_sha256": analysis.busybox_sha256,
        "analysis_runtime_manifest_sha256": analysis.runtime_manifest_sha256,
        "analysis_init_sha256": analysis.init_sha256,
        "analysis_supervisor_sha256": analysis.supervisor_sha256,
        "simulator_kernel_sha256": provenance.simulator.kernel_sha256,
        "simulator_busybox_sha256": simulator.busybox_sha256,
        "simulator_runtime_manifest_sha256": simulator.runtime_manifest_sha256,
        "simulator_init_sha256": simulator.init_sha256,
        "simulator_common_archive_members_v1_sha256": simulator.common_archive_members_v1_sha256,
        "dns_provider_sha256": providers.dns_sha256,
        "http_provider_sha256": providers.http_sha256,
        "collectors": dict(cohort.collectors),
    }


def _compare_input_pins(reference: _VerifiedCohort, shaped: _VerifiedCohort) -> dict[str, object]:
    before, after = _recorded_inputs(reference), _recorded_inputs(shaped)
    return {
        name: {"reference": value, "shaped": after[name], "status": (
            "unavailable" if value is None or after[name] is None else "matched" if value == after[name] else "different"
        )} for name, value in before.items()
    }


def _pin_cohort(name: str, root: Path, identifiers: tuple[str, ...]) -> dict[str, object]:
    manifests = tuple(_open_run(name, root, identifier).manifest for identifier in identifiers)
    return {
        "world_sha256": manifests[0].run.to_dict()["world_sha256"],
        "runs": [{"experiment_id": item.run.experiment_id, "manifest_sha256": item.sha256} for item in manifests],
    }


def prepare_paired_dns_study(
    *, reference_root: Path, shaped_root: Path, reference_runs: list[str] | tuple[str, ...],
    shaped_runs: list[str] | tuple[str, ...],
) -> PairedDnsStudyPlan:
    """Pin explicit runs and verify the complete study before returning its portable plan."""
    if not isinstance(reference_root, Path) or not isinstance(shaped_root, Path):
        raise PairedDnsStudyError("Supply private evidence roots for the reference and shaped cohorts")
    for label, runs in (("Reference cohort", reference_runs), ("Shaped cohort", shaped_runs)):
        _require_cohort_size(label, len(runs) if type(runs) in (list, tuple) else 0)
    reference = tuple(_run_identifier(value) for value in reference_runs)
    shaped = tuple(_run_identifier(value) for value in shaped_runs)
    _require_distinct_runs(reference + shaped)
    plan = decode_paired_dns_study_plan({
        "version": 1,
        "reference": _pin_cohort("reference", reference_root, reference),
        "shaped": _pin_cohort("shaped", shaped_root, shaped),
    })
    # Reopen against the selected pins so replacements during preparation fail the same checks as later readback.
    compare_paired_dns_study(plan, reference_root=reference_root, shaped_root=shaped_root)
    return plan


def compare_paired_dns_study(plan: PairedDnsStudyPlan, *, reference_root: Path, shaped_root: Path) -> dict[str, object]:
    """Verify pinned cohorts and compare their finite guest receive observations."""
    if type(plan) is not PairedDnsStudyPlan or not isinstance(reference_root, Path) or not isinstance(shaped_root, Path):
        raise PairedDnsStudyError("Supply a validated paired DNS study plan and two private evidence roots")
    try:
        checked = decode_paired_dns_study_plan(plan.to_dict())
    except (AttributeError, TypeError, ValueError) as exc:
        raise PairedDnsStudyError("The paired DNS study plan has an invalid selection") from exc
    if checked != plan:
        raise PairedDnsStudyError("The paired DNS study selection or digest differs from its canonical form")

    before = _open_cohort("reference", checked.reference, reference_root)
    after = _open_cohort("shaped", checked.shaped, shaped_root)
    if len({bundle.manifest.run.to_dict()["fixture"]["sha256"] for bundle in before + after}) != 1:
        raise PairedDnsStudyError("The reference and shaped runs require the same reviewed DNS fixture")
    _require_budget(before + after)
    reference_world = cast(dict[str, object], before[0].manifest.run.to_dict()["world"])
    shaped_world = cast(dict[str, object], after[0].manifest.run.to_dict()["world"])
    _require_shaping_pair(reference_world, shaped_world)
    reference = _verify_cohort("reference", checked.reference, before)
    shaped = _verify_cohort("shaped", checked.shaped, after)
    reference_neighbors = reference.provenance.simulator_image.dns_qdisc_permanent_neighbors
    shaped_neighbors = shaped.provenance.simulator_image.dns_qdisc_permanent_neighbors
    if reference_neighbors != shaped_neighbors:
        raise PairedDnsStudyError("The reference and shaped cohorts require the same DNS neighbor mode")
    report = {
        "schema_version": 1, "scope": "retained-paired-dns-measurement-study",
        "plan_sha256": checked.sha256, "plan": checked.to_dict(),
        "reference": reference.report(), "shaped": shaped.report(),
        "inputs": _compare_input_pins(reference, shaped),
        "comparison": compare_paired_dns_summaries(reference.summary, shaped.summary),
        "limitations": [
            "Elapsed bounds describe guest userspace observations. Timing summaries include only datagrams observed before the cutoff.",
            "Cutoff counts describe these finite receive windows. They do not identify a packet drop or its location.",
            "The groups can use different enrolled deployments and host conditions. Matching recorded pins establishes only the listed inputs.",
            "These differences describe the selected runs. A causal shaping effect requires independently controlled trials.",
        ],
    }
    if len(canonical_json(report)) > MAX_REPORT_BYTES:
        raise PairedDnsStudyError("The paired DNS study exceeds its report budget")
    return report
