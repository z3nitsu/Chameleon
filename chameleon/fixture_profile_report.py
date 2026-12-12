# SPDX-License-Identifier: GPL-3.0-or-later
"""Describe the reviewed network fixture across separately enrolled profiles."""

from collections.abc import Sequence
from typing import cast

from .collection import FIXTURE_STDOUT_COLLECTOR
from .comparison import MAX_REPORT_BYTES, ComparisonError, ComparisonLimitError, _check_cohort_limits, _timeout
from .evidence import EvidenceBundle
from .evidence_manifest import EvidenceError, canonical_json
from .events import Event, EventType, FixtureExit, RawReference
from .fixture_receipts import (
    MAX_FIXTURE_STDOUT_BYTES, FixtureId, FixtureReceipt, FixtureReceiptReport, ReceiptEvent, decode_fixture_receipts,
)
from .network_smoke_analysis_evidence import verify_ordinary_network_smoke_analysis
from .network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_DIGESTS
from .network_smoke_evidence import NetworkSmokeTraceLimitError, network_smoke_collection_profile, verify_network_smoke_trace


_STDOUT_ARTIFACT = "fixture-stdout"
_PROBES = ("dns", "http")
_RECEIPT_EVENTS = {
    "dns": (ReceiptEvent.DNS_REPLY,),
    "http": (ReceiptEvent.HTTP_REPLY,),
    "terminal": (ReceiptEvent.FIXTURE_COMPLETED, ReceiptEvent.INVALID_ARGUMENTS),
}
FIXTURE_RECEIPT_KINDS = tuple(_RECEIPT_EVENTS)
_LIMITATIONS = (
    "Differences describe the supplied profiles. Changes in world, deployment, or collection can have joint effects.",
    "DNS and HTTP values are statements in retained fixture stdout. Missing receipts leave the probe result unknown.",
    "Process references match the retained trace on the guest strace clock. Fixture exit fields come from sealed records.",
    "Peer delivery, packet coverage, network absence, and causal effects require independent evidence.",
)


def _identity(bundle: EvidenceBundle) -> dict[str, object]:
    metadata = bundle.manifest.run.to_dict()
    fixture = cast(dict[str, str], metadata["fixture"])
    if fixture["id"] != FixtureId.NETWORK.value or fixture["sha256"] not in NETWORK_SMOKE_FIXTURE_DIGESTS:
        raise ComparisonError("Fixture profile reports require the exact reviewed network-smoke fixture")
    identity = {key: metadata[key] for key in ("fixture", "world", "world_sha256", "lab", "collectors", "required_coverage")}
    identity["timeout_seconds"] = _timeout(metadata)
    return identity


def _cohort_identity(bundles: Sequence[EvidenceBundle]) -> dict[str, object]:
    reference = _identity(bundles[0])
    for bundle in bundles[1:]:
        current = _identity(bundle)
        for key, value in reference.items():
            if current[key] != value:
                raise ComparisonError(f"Each fixture profile cohort requires matching {key.replace('_', ' ')}")
    return reference


def _differences(baseline: dict[str, object], candidate: dict[str, object]) -> list[dict[str, object]]:
    a_lab, b_lab = cast(dict[str, object], baseline["lab"]), cast(dict[str, object], candidate["lab"])
    a_world, b_world = cast(dict[str, object], baseline["world"]), cast(dict[str, object], candidate["world"])
    fields = [
        (f"lab.{key}", a_lab[key], b_lab[key]) for key in ("binding_sha256", "vm_uuid", "snapshot_name", "baseline_sha256")
    ]
    fields.extend((key, baseline[key], candidate[key]) for key in ("collectors", "required_coverage", "world_sha256", "timeout_seconds"))
    fields.extend((f"world.{key}", a_world[key], b_world[key]) for key in ("name", "network"))
    return [{"field": field, "baseline": before, "candidate": after} for field, before, after in fields if before != after]


def _read_fixture_receipts(bundle: EvidenceBundle) -> FixtureReceiptReport | None:
    source = FIXTURE_STDOUT_COLLECTOR
    artifact = next((item for item in bundle.manifest.artifacts if item.artifact_id == _STDOUT_ARTIFACT), None)
    if artifact is None:
        return None
    if artifact.collector_id != source.id or dict(bundle.manifest.run.collectors).get(source.id) != source.version:
        raise EvidenceError("The retained fixture stdout has an unrecognized collector identity")
    if artifact.size_bytes > MAX_FIXTURE_STDOUT_BYTES:
        raise ComparisonLimitError("Retained fixture stdout exceeds the reviewed receipt bound")
    raw = bundle.inspect(RawReference(artifact.artifact_id, 0, artifact.size_bytes)) if artifact.size_bytes else b""
    return decode_fixture_receipts(raw, fixture_id=FixtureId.NETWORK, artifact_id=artifact.artifact_id)


def _select_receipt(report: FixtureReceiptReport, kind: str) -> FixtureReceipt | None:
    return next((item for item in report.receipts if item.event in _RECEIPT_EVENTS[kind]), None)


def _fixture_profile_receipt(bundle: EvidenceBundle, kind: str) -> FixtureReceipt | None:
    """Find a receipt in the reviewed fixture stdout of a verified bundle."""
    _identity(bundle)
    report = _read_fixture_receipts(bundle)
    return None if report is None else _select_receipt(report, kind)


def _fixture_receipts(bundle: EvidenceBundle) -> dict[str, object]:
    report = _read_fixture_receipts(bundle)
    if report is None:
        return {"artifact_id": None, "status": "missing-artifact", "dns": None, "http": None, "terminal": None, "issues": []}
    receipts = {kind: _select_receipt(report, kind) for kind in FIXTURE_RECEIPT_KINDS}
    return {
        "artifact_id": report.artifact_id,
        "status": report.status.value,
        **{kind: None if receipt is None else receipt.to_dict() for kind, receipt in receipts.items()},
        "issues": [issue.to_dict() for issue in report.issues],
    }


def _trace_references(bundle: EvidenceBundle, events: tuple[Event, ...]) -> dict[str, object]:
    fixture = cast(dict[str, str], bundle.manifest.run.to_dict()["fixture"])
    profile = network_smoke_collection_profile(fixture["sha256"])
    recorded = [event for event in events if event.collector == profile.trace]
    observations = [event for event in recorded if event.event_type in profile.kinds]
    exits = [event for event in recorded if event.event_type is EventType.FIXTURE_EXIT]
    if not observations and not exits:
        return {"references": [], "recorded_exit_reference": None}
    try:
        parsed = verify_network_smoke_trace(bundle, observations, profile=profile)
    except NetworkSmokeTraceLimitError as exc:
        raise ComparisonLimitError(str(exc)) from exc
    recorded_exit = None
    if exits:
        terminal = parsed.events[-1] if parsed.events else None
        first = exits[0]
        if (
            len(exits) != 1 or terminal is None or terminal.event_type is not EventType.PROCESS_EXIT
            or not isinstance(first.payload, FixtureExit) or first.payload.fixture_id != FixtureId.NETWORK
            or first.payload.exit_code not in (0, 1) or first.payload.exit_code != parsed.root_exit_code
            or first.raw_ref != terminal.raw_ref or first.observed_at != terminal.observed_at
        ):
            raise EvidenceError("The recorded fixture exit reference differs from its original terminal trace record")
        controller_exit = bundle.manifest.exit_code
        if controller_exit is not None and controller_exit != first.payload.exit_code:
            raise EvidenceError("The recorded controller exit contradicts its retained fixture exit reference")
        recorded_exit = first.to_dict()
    return {"references": [event.to_dict() for event in observations], "recorded_exit_reference": recorded_exit}


def _cohort_report(bundles: Sequence[EvidenceBundle], identity: dict[str, object]) -> dict[str, object]:
    runs = []
    counts = {probe: dict.fromkeys(("observed", "unavailable", "missing_artifact", "missing_receipt"), 0) for probe in _PROBES}
    for bundle in sorted(bundles, key=lambda item: item.manifest.run.experiment_id):
        manifest = bundle.manifest
        events = bundle.verify()
        verify_ordinary_network_smoke_analysis(bundle, events)
        receipts = _fixture_receipts(bundle)
        for probe, categories in counts.items():
            receipt = cast(dict[str, object] | None, receipts[probe])
            if receipts["artifact_id"] is None:
                category = "missing_artifact"
            elif receipt is None:
                category = "missing_receipt"
            else:
                category = cast(str, receipt["outcome"])
            categories[category] += 1
        runs.append({
            "experiment_id": manifest.run.experiment_id,
            "manifest_sha256": manifest.sha256,
            "outcome": manifest.outcome.value,
            "cleanup": manifest.cleanup.value,
            "evidence_status": manifest.evidence_status.value,
            "recorded_exit_code": manifest.exit_code,
            "fixture_receipts": receipts,
            "trace": _trace_references(bundle, events),
        })
    return {"identity": identity, "runs": runs, "probe_receipt_counts": counts}


def report_fixture_profiles(baseline: Sequence[EvidenceBundle], candidate: Sequence[EvidenceBundle]) -> dict[str, object]:
    """Report recorded fixture observations from two internally uniform cohorts.

    Verify every bundle before describing its recorded observations. This is
    a descriptive report across profiles. The strict comparison contract and
    its matching, coverage and clock rules are separate.
    """
    _check_cohort_limits(baseline, candidate)
    before, after = _cohort_identity(baseline), _cohort_identity(candidate)
    if before["fixture"] != after["fixture"]:
        raise ComparisonError("Fixture profile cohorts require the same reviewed fixture digest")
    fixture = cast(dict[str, str], before["fixture"])
    limitations = list(_LIMITATIONS)
    if network_smoke_collection_profile(fixture["sha256"]).filesystem:
        limitations.append("Filesystem references match the reviewed scratch-file operations in the retained guest trace.")
    report = {
        "schema_version": 1,
        "scope": "descriptive-fixture-profiles",
        "fixture": fixture,
        "baseline": _cohort_report(baseline, before),
        "candidate": _cohort_report(candidate, after),
        "differences": _differences(before, after),
        "limitations": limitations,
    }
    if len(canonical_json(report)) > MAX_REPORT_BYTES:
        raise ComparisonLimitError("Fixture profile report exceeds the report budget")
    return report
