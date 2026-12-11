# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify retained replay lineage against two sealed local evidence bundles."""

from .evidence import EvidenceBundle, EvidenceError
from .evidence_manifest import _SHA256, experiment_id, validate_replay_source_manifest
from .paired_network_smoke_evidence import (
    PAIRED_ENROLLMENT_ARTIFACT,
    PAIRED_ENROLLMENT_COLLECTOR,
    PAIRED_STARTUP_ARTIFACT,
    PAIRED_STARTUP_COLLECTOR,
    PAIRED_STARTUP_INDEX,
    read_paired_network_smoke_provenance,
    verify_paired_network_smoke_readiness,
)
from .replay import ReplayError, prepare_bundle_replay


def replay_source_pin(replay: EvidenceBundle, *, manifest_sha256: str | None = None) -> tuple[str, str]:
    """Return the successor's recorded source ID and digest without reading artifacts."""
    manifest = replay.manifest
    if manifest_sha256 is not None:
        if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
            raise ReplayError("Replay verification requires a lowercase successor manifest SHA-256")
        if manifest_sha256 != manifest.sha256:
            raise ReplayError("The replay successor manifest does not match the selected SHA-256")

    run = manifest.run
    source_id = run.to_dict().get("replay_of")
    source_digest = run.replay_source_manifest_sha256
    if source_id is None:
        raise ReplayError("The replay successor lacks a recorded source experiment ID")
    if source_digest is None:
        raise ReplayError("The replay successor lacks a recorded source manifest SHA-256")
    try:
        source_id = experiment_id(source_id)
        replay_id = experiment_id(run.experiment_id)
        validate_replay_source_manifest(source_id, source_digest)
    except EvidenceError as exc:
        raise ReplayError("The replay successor has an invalid source reference") from exc
    if source_id == replay_id:
        raise ReplayError("Replay lineage requires two distinct experiment IDs")
    return source_id, source_digest


def _claims_paired_evidence(bundle: EvidenceBundle) -> bool:
    collectors = {PAIRED_ENROLLMENT_COLLECTOR.id, PAIRED_STARTUP_COLLECTOR.id}
    artifacts = {PAIRED_ENROLLMENT_ARTIFACT, PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX}
    manifest = bundle.manifest
    return any(identifier in collectors for identifier, _ in manifest.run.collectors) or any(
        record.artifact_id in artifacts or record.collector_id in collectors for record in manifest.artifacts
    )


def verify_replay_bundles(source: EvidenceBundle, replay: EvidenceBundle) -> dict[str, object]:
    """Verify that the successor references the exact source and kept its replay inputs."""
    source_id, source_digest = replay_source_pin(replay)
    if source.manifest.run.experiment_id != source_id:
        raise ReplayError("The retained source experiment ID differs from the replay successor's source reference")

    # The source pin is checked before either bundle's evidence is read.
    original = prepare_bundle_replay(source, manifest_sha256=source_digest)
    successor = prepare_bundle_replay(replay)
    if (original.fixture_id, original.fixture_sha256) != (successor.fixture_id, successor.fixture_sha256):
        raise ReplayError("The replay successor differs from the source fixture")
    if original.world.canonical_json != successor.world.canonical_json:
        raise ReplayError("The replay successor differs from the source world or timeout")
    if original.lab != successor.lab:
        raise ReplayError("The replay successor differs from the source lab binding")
    if original.collectors != successor.collectors:
        raise ReplayError("The replay successor differs from the source collector versions")
    if original.required_coverage != successor.required_coverage:
        raise ReplayError("The replay successor differs from the source required coverage")
    if original.network_environments != successor.network_environments:
        raise ReplayError("The replay successor differs from the source broker network environments or plans")

    paired_enrollment_sha256 = None
    if _claims_paired_evidence(source) or _claims_paired_evidence(replay):
        original_pair = read_paired_network_smoke_provenance(source)
        successor_pair = read_paired_network_smoke_provenance(replay)
        if original_pair != successor_pair:
            raise ReplayError("The replay successor differs from the source paired enrollment")
        verify_paired_network_smoke_readiness(source, original_pair)
        verify_paired_network_smoke_readiness(replay, successor_pair)
        paired_enrollment_sha256 = original_pair.pair_enrollment_sha256

    inputs = original.to_dict()
    report: dict[str, object] = {
        "schema_version": 2 if original.network_environments else 1,
        "scope": "verified-replay-lineage",
        "source": {
            "experiment_id": original.source_experiment_id,
            "manifest_sha256": original.source_manifest_sha256,
            "exit_code": source.manifest.exit_code,
        },
        "replay": {
            "experiment_id": successor.source_experiment_id,
            "manifest_sha256": successor.source_manifest_sha256,
            "exit_code": replay.manifest.exit_code,
        },
        "fixture": inputs["fixture"],
        "world_sha256": original.world.sha256,
        "lab_binding_sha256": original.lab.binding_sha256,
        "collectors": inputs["collectors"],
        "required_coverage": inputs["required_coverage"],
        "paired_enrollment_sha256": paired_enrollment_sha256,
    }
    if original.network_environments:
        report["network_environments"] = original.network_environment_references()
    return report
