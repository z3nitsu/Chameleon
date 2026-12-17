# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify managed QEMU resource observations against their original sample records."""

import re
from typing import NamedTuple, cast

from .blackout_profile import BLACKOUT_FIXTURE_DIGESTS
from .blackout_resource_evidence import BlackoutResourceEvidenceError, read_blackout_resource_events
from .evidence import EvidenceBundle
from .evidence_manifest import CoverageStatus, EvidenceError, EvidenceManifest
from .events import ClockBasis, Collector, Event, EventType, ResourceSample
from .fixture_receipts import FixtureId
from .network_smoke_resources import read_zero_nic_resources
from .network_smoke_store import PAIRED_RESOURCE_ARTIFACTS, _read_verified_paired_resources, claims_zero_nic_resource_evidence
from .paired_network_smoke_evidence import read_paired_network_smoke_provenance
from .paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS
from .qemu_resource_capture import (
    MAX_QEMU_RESOURCE_CAPTURE_BYTES, QEMU_RESOURCE_CLOCK_DOMAIN, QEMU_RESOURCE_COLLECTOR,
    QemuResourceCaptureError, normalize_qemu_resource_capture,
)


_SHA256 = re.compile(r"[0-9a-f]{64}")
_SINGLE_ROLES = (("analysis", QEMU_RESOURCE_COLLECTOR),)
_PAIRED_ROLES = tuple(zip(("analysis", "simulator"), PAIRED_RESOURCE_COLLECTORS, strict=True))
_PAIRED_COLLECTOR_IDS = frozenset(collector.id for _, collector in _PAIRED_ROLES)


class ResourceQualificationError(ValueError):
    """The manifest pin or selected resource evidence failed verification."""


def qemu_sample_windows(manifest: EvidenceManifest) -> dict[str, tuple[int, int]]:
    """Return inclusive host sample endpoints from managed coverage verified against the raw capture."""
    windows = {}
    collectors = dict(manifest.run.collectors)
    expected = (QEMU_RESOURCE_COLLECTOR,) + PAIRED_RESOURCE_COLLECTORS
    for scope in manifest.coverage:
        if scope.event_type is not EventType.RESOURCE_SAMPLE:
            continue
        if not any(c.id == scope.collector_id and c.version == collectors.get(c.id) for c in expected):
            raise ResourceQualificationError("Unexpected resource collector in a managed run")
        if scope.status is CoverageStatus.UNAVAILABLE:
            continue
        first, end = scope.window_start, scope.window_end
        if (
            scope.status is not CoverageStatus.PARTIAL or first is None or end is None
            or first.basis is not ClockBasis.MONOTONIC or end.basis is not ClockBasis.MONOTONIC
            or first.clock_domain != QEMU_RESOURCE_CLOCK_DOMAIN or end.clock_domain != QEMU_RESOURCE_CLOCK_DOMAIN
        ):
            raise ResourceQualificationError("Managed QEMU samples require the host monotonic clock")
        # The exclusive coverage endpoint is one nanosecond after the final read.
        windows[scope.collector_id] = (int(first.timestamp), int(end.timestamp) - 1)
    return windows


# Keep host process identifiers private to the verification pass.
GuestGenerations = dict[tuple[str, str], tuple[int, int]]


class _VerifiedSamples(NamedTuple):
    roles: tuple[tuple[str, Collector], ...]
    samples: tuple[Event, ...] | None
    verification: str | None = None
    generations: tuple[tuple[int, int], ...] = ()


def _paired_samples(bundle: EvidenceBundle, events: tuple[Event, ...]) -> _VerifiedSamples:
    manifest = bundle.manifest
    collectors = dict(manifest.run.collectors)
    if (
        QEMU_RESOURCE_COLLECTOR.id in collectors
        or any(artifact.artifact_id == QEMU_RESOURCE_COLLECTOR.id for artifact in manifest.artifacts)
        or any(scope.event_type is EventType.RESOURCE_SAMPLE and scope.collector_id not in _PAIRED_COLLECTOR_IDS
               for scope in manifest.coverage)
        or any(event.event_type is EventType.RESOURCE_SAMPLE and event.collector.id not in _PAIRED_COLLECTOR_IDS
               for event in events)
    ):
        raise ResourceQualificationError("The paired bundle has a foreign QEMU resource scope")
    if _PAIRED_COLLECTOR_IDS.intersection(collectors):
        capture, samples, admission_bound = _read_verified_paired_resources(bundle, verified_events=events)
        if capture is None:
            return _VerifiedSamples(_PAIRED_ROLES, samples)
        if not admission_bound:
            return _VerifiedSamples(_PAIRED_ROLES, samples, "legacy-unbound")
        return _VerifiedSamples(
            _PAIRED_ROLES, samples, "admission-bound", (capture.analysis_generation, capture.simulator_generation),
        )
    read_paired_network_smoke_provenance(bundle)
    if any(artifact.artifact_id in PAIRED_RESOURCE_ARTIFACTS for artifact in manifest.artifacts):
        raise ResourceQualificationError("The paired bundle retains unselected QEMU resource artifacts")
    return _VerifiedSamples(_PAIRED_ROLES, None)


def _read_samples(bundle: EvidenceBundle, events: tuple[Event, ...]) -> _VerifiedSamples:
    try:
        run = bundle.manifest.run
        if run.fixture_id in BLACKOUT_FIXTURE_DIGESTS:
            return _VerifiedSamples(_SINGLE_ROLES, read_blackout_resource_events(bundle, verified_events=events))
        if run.fixture_id == FixtureId.NETWORK:
            if cast(dict[str, object], run.to_dict()["world"])["name"] == "blackout":
                samples, process = read_zero_nic_resources(bundle, verified_events=events)
                if samples is None:
                    raise ResourceQualificationError("The zero-NIC network fixture did not enroll QEMU resource collection")
                if samples and process is not None:
                    return _VerifiedSamples(_SINGLE_ROLES, samples, "admission-bound", ((process.pid, process.start_ticks),))
                return _VerifiedSamples(_SINGLE_ROLES, samples)
            return _paired_samples(bundle, events)
    except (BlackoutResourceEvidenceError, EvidenceError) as exc:
        raise ResourceQualificationError(str(exc)) from exc
    raise ResourceQualificationError("The bundle does not use a reviewed managed QEMU resource profile")


def _verify_standalone_samples(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    source = QEMU_RESOURCE_COLLECTOR
    observed: dict[str, list[Event]] = {}
    for event in events:
        if event.collector.id == source.id:
            observed.setdefault(event.raw_ref.artifact_id, []).append(event)
    try:
        for artifact in bundle.manifest.artifacts:
            samples = observed.get(artifact.artifact_id)
            if not samples:
                if artifact.collector_id == source.id:
                    raise ResourceQualificationError("A retained standalone QEMU capture has no normalized samples")
                continue
            if any(event.collector != source for event in samples) or not 0 < artifact.size_bytes <= MAX_QEMU_RESOURCE_CAPTURE_BYTES:
                raise ResourceQualificationError("A standalone QEMU resource source or raw artifact is outside its format bound")
            with bundle.open_artifact(artifact.artifact_id) as stream:
                original = stream.read(MAX_QEMU_RESOURCE_CAPTURE_BYTES + 1)
            expected = normalize_qemu_resource_capture(
                original, experiment_id=bundle.manifest.run.experiment_id, artifact_id=artifact.artifact_id,
                source_sequence_start=samples[0].source_sequence,
            )
            if expected != tuple(samples):
                raise ResourceQualificationError("Standalone QEMU resource events differ from the retained samples")
    except (EvidenceError, QemuResourceCaptureError) as exc:
        raise ResourceQualificationError(str(exc)) from exc


def verify_qemu_resource_events(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Reverify supported QEMU sources in a bundle whose files and events were already checked."""
    run = bundle.manifest.run
    collectors = dict(run.collectors)
    if _PAIRED_COLLECTOR_IDS.intersection(collectors):
        _read_samples(bundle, events)
    elif QEMU_RESOURCE_COLLECTOR.id in collectors:
        digest = BLACKOUT_FIXTURE_DIGESTS.get(run.fixture_id)
        managed_network = run.fixture_id == FixtureId.NETWORK and claims_zero_nic_resource_evidence(bundle)
        if managed_network or (digest is not None and run.to_dict()["fixture"] == {"id": run.fixture_id, "sha256": digest}):
            _read_samples(bundle, events)
        else:
            _verify_standalone_samples(bundle, events)


def _reference(event: Event) -> dict[str, object]:
    return {"event_id": event.event_id, "raw_ref": event.raw_ref.to_dict()}


def _sample_values(event: Event) -> tuple[int, int]:
    payload = event.payload
    if not isinstance(payload, ResourceSample) or payload.cpu_time_ns is None or payload.memory_bytes is None:
        raise ResourceQualificationError("The reconstructed sample lacks its QEMU CPU or RSS measurement")
    return payload.cpu_time_ns, payload.memory_bytes


def _summarize(collector_id: str, samples: tuple[Event, ...] | None) -> dict[str, object]:
    summary: dict[str, object] = {
        "collector_id": collector_id, "status": "not-selected" if samples is None else "unavailable",
        "sample_count": 0, "sample_interval_ns": None, "cpu_counter_delta_ns": None,
        "peak_sampled_rss_bytes": None, "first_sample": None, "last_sample": None, "peak_rss_sample": None,
    }
    if not samples:
        return summary
    values = tuple(_sample_values(event) for event in samples)
    first, last = samples[0], samples[-1]
    peak_index = max(range(len(values)), key=lambda index: values[index][1])
    summary.update(
        status="sampled", sample_count=len(samples), peak_sampled_rss_bytes=values[peak_index][1],
        first_sample=_reference(first), last_sample=_reference(last), peak_rss_sample=_reference(samples[peak_index]),
    )
    if len(samples) > 1:
        summary.update(
            sample_interval_ns=int(last.observed_at.timestamp) - int(first.observed_at.timestamp),
            cpu_counter_delta_ns=values[-1][0] - values[0][0],
        )
    return summary


def verify_qemu_resources(bundle: EvidenceBundle, *, manifest_sha256: str) -> dict[str, object]:
    """Report the verified sample window and retained byte counts of one pinned run."""
    if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
        raise ResourceQualificationError("Supply a lowercase SHA-256 pin for the sealed manifest")
    manifest = bundle.manifest
    if manifest.sha256 != manifest_sha256:
        raise ResourceQualificationError("The sealed manifest does not match its recorded digest")

    try:
        events = bundle.verify()
    except EvidenceError as exc:
        raise ResourceQualificationError(str(exc)) from exc
    return _resource_report(bundle, events)


def _retained_bytes(bundle: EvidenceBundle) -> dict[str, int]:
    manifest = bundle.manifest
    return {
        "raw_artifacts": sum(artifact.size_bytes for artifact in manifest.artifacts),
        "normalized_events": manifest.events.size_bytes,
    }


def _resource_report(
    bundle: EvidenceBundle, events: tuple[Event, ...], *, generations: GuestGenerations | None = None,
) -> dict[str, object]:
    """Reconstruct the role samples from a previously verified bundle and its events."""
    manifest = bundle.manifest
    roles, samples, generation_verification, admitted = _read_samples(bundle, events)

    resources = {
        role: _summarize(collector.id, None if samples is None else tuple(
            sample for sample in samples if sample.collector == collector
        ))
        for role, collector in roles
    }
    report = {
        "schema_version": 1, "scope": "retained-qemu-resource-samples",
        "experiment_id": manifest.run.experiment_id, "manifest_sha256": manifest.sha256,
        "resources": resources,
        "retained_bytes": _retained_bytes(bundle),
    }
    if generations is not None and admitted:
        for (role, _), generation in zip(roles, admitted, strict=True):
            if resources[role]["status"] == "sampled":
                generations[manifest.run.experiment_id, role] = generation
    if generation_verification is not None:
        field = "zero_nic_generation_verification" if roles == _SINGLE_ROLES else "paired_generation_verification"
        report[field] = generation_verification
    return report
