# SPDX-License-Identifier: GPL-3.0-or-later
"""Assess one sealed network-smoke run against its recorded world policy."""

import re
from typing import cast

from .collection import FIXTURE_STDOUT_COLLECTOR
from .config import MAX_CONFIG_BYTES, decode_json_object
from .controller import CleanupStatus, EvidenceStatus, Outcome
from .evidence import EvidenceBundle
from .events import Event, EventType, RawReference
from .fixture_receipts import MAX_FIXTURE_STDOUT_BYTES
from .fixture_network_corroboration import _corroborate_with_events
from .host_link_identity import NetworkNamespaceIdentity
from .network_smoke_analysis_evidence import verify_ordinary_network_smoke_analysis
from .network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from .network_smoke_evidence import (
    NETWORK_SMOKE_CONSOLE_COLLECTOR, NETWORK_SMOKE_WAIT_COLLECTOR, _CONSOLE_ID, _STDOUT_ID, _TRACE_ID, _WAIT_ID,
    _trace_coverage, network_smoke_collection_profile, verify_network_smoke_trace,
)
from .paired_network_smoke_evidence import (
    PAIRED_ENROLLMENT_ARTIFACT, PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX,
    read_paired_network_smoke_provenance, verify_paired_network_smoke_readiness,
)
from .resource_qualification import _resource_report, _retained_bytes
from .simulation import SIMULATOR_ADDRESS
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES, MAX_TRACE_BYTES, MAX_WAIT_BYTES, Stream, decode_network_smoke_capture
from .smoke_trace import TraceStatus
from .smoke_wait import WaitOutcome, decode_smoke_wait
from .worlds import WorldPlan, validate_world


_SHA256 = re.compile(r"[0-9a-f]{64}")
_STARTUP_ARTIFACTS = {PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX}
_PAIRED_ARTIFACTS = _STARTUP_ARTIFACTS | {PAIRED_ENROLLMENT_ARTIFACT}


class WorldRepeatabilityObservationError(ValueError):
    """The supplied identity or retained evidence could not be verified."""


def _protocol(
    observation: dict[str, object], *, expected_code: int | None, code_field: str, shaped: bool, fixture_complete: bool,
    expected_dns_address: str | None = None,
) -> dict[str, object]:
    receipt = cast(dict[str, object] | None, observation["fixture_receipt"])
    independent = cast(dict[str, object], observation["independent"])
    source_status = independent["status"]
    pairs = cast(list[dict[str, object]], independent["pairs"])
    reply_matches = (
        source_status == "matched" and len(pairs) == 1 and pairs[0]["code"] == expected_code
        and (expected_dns_address is None or pairs[0].get("answers") == [expected_dns_address])
    )
    status = "not-met"
    if fixture_complete and receipt is not None:
        if receipt["outcome"] == "observed":
            if observation["status"] == "corroborated" and receipt[code_field] == expected_code and reply_matches:
                status = "corroborated"
        elif expected_code is None:
            if receipt.get("error") in ("socket-error", "timeout") and source_status in ("not-selected", "no-linked-exchange"):
                status = "expected-unavailable"
        elif shaped and receipt.get("error") == "timeout":
            if source_status == "no-linked-exchange" or reply_matches:
                status = "recorded-timeout"
    return {**observation, "expected_code": expected_code, "corroboration_status": observation["status"], "status": status}


def _capture_bytes(bundle: EvidenceBundle, artifact_id: str, collector_id: str, maximum: int) -> bytes:
    record = next((item for item in bundle.manifest.artifacts if item.artifact_id == artifact_id), None)
    if record is None or record.collector_id != collector_id or not 0 < record.size_bytes <= maximum:
        raise WorldRepeatabilityObservationError("Complete fixture evidence requires bounded original supervisor artifacts")
    with bundle.open_artifact(artifact_id) as artifact:
        payload = artifact.read(maximum + 1)
    if len(payload) != record.size_bytes:
        raise WorldRepeatabilityObservationError("The retained supervisor artifact differs from its declared extent")
    return payload


def _complete_trace(bundle: EvidenceBundle, events: tuple[Event, ...]) -> dict[str, object] | None:
    profile = network_smoke_collection_profile(NETWORK_SMOKE_FILES_FIXTURE_SHA256)
    manifest = bundle.manifest
    if (
        manifest.evidence_status is not EvidenceStatus.COMPLETE
        or manifest.run.required_coverage != profile.required_coverage
        or any(dict(manifest.run.collectors).get(source.id) != source.version for source in profile.collectors)
    ):
        return None
    recorded = [event for event in events if event.collector == profile.trace and event.event_type in profile.kinds]
    parsed = verify_network_smoke_trace(bundle, recorded, profile=profile)
    coverage, complete = _trace_coverage(parsed, parsed.status is TraceStatus.OBSERVED, [], profile)
    required = {scope for scope in manifest.coverage if (scope.collector_id, scope.event_type) in profile.required_coverage}
    if complete and (tuple(recorded) != parsed.events or required != set(coverage)):
        raise WorldRepeatabilityObservationError("Sealed required trace coverage differs from its retained reviewed observations")
    if not complete:
        return None

    console = _capture_bytes(bundle, _CONSOLE_ID, NETWORK_SMOKE_CONSOLE_COLLECTOR.id, MAX_SMOKE_CONSOLE_BYTES)
    framed = decode_network_smoke_capture(console, artifact_id=_CONSOLE_ID)
    frames = {frame.stream: frame for frame in framed.frames}
    if framed.problem is not None or frames.keys() != {Stream.STDOUT, Stream.TRACE, Stream.WAIT}:
        raise WorldRepeatabilityObservationError("Retained analysis console failed supervisor frame verification")
    for stream, artifact_id, collector_id, maximum in (
        (Stream.STDOUT, _STDOUT_ID, FIXTURE_STDOUT_COLLECTOR.id, MAX_FIXTURE_STDOUT_BYTES),
        (Stream.TRACE, _TRACE_ID, profile.trace.id, MAX_TRACE_BYTES),
        (Stream.WAIT, _WAIT_ID, NETWORK_SMOKE_WAIT_COLLECTOR.id, MAX_WAIT_BYTES),
    ):
        if frames[stream].data != _capture_bytes(bundle, artifact_id, collector_id, maximum):
            raise WorldRepeatabilityObservationError("A retained supervisor artifact differs from its original analysis console frame")
    wait_frame = frames[Stream.WAIT]
    wait_data = cast(bytes, wait_frame.data)
    wait = decode_smoke_wait(wait_data)
    if (
        wait.outcome is not WaitOutcome.EXITED or wait.failure is not None or wait.stderr != b""
        or wait.stderr_omission is not None or wait.returncode != parsed.root_exit_code or wait.returncode != manifest.exit_code
    ):
        raise WorldRepeatabilityObservationError("The original supervisor wait does not agree with the reviewed trace and run exit")
    return {
        "exit_code": wait.returncode, "raw_ref": RawReference(_WAIT_ID, 0, len(wait_data)).to_dict(),
        "console_frame": wait_frame.raw_ref.to_dict(),
    }


def _paired_observations(bundle: EvidenceBundle) -> tuple[str | None, dict[str, object] | None]:
    artifacts = {item.artifact_id: item for item in bundle.manifest.artifacts}
    enrollment = artifacts.get(PAIRED_ENROLLMENT_ARTIFACT)
    has_startup = not _STARTUP_ARTIFACTS.isdisjoint(artifacts)
    if enrollment is None:
        if has_startup:
            raise WorldRepeatabilityObservationError("Retained paired simulator startup is missing its sealed enrollment")
        return None, None
    provenance = read_paired_network_smoke_provenance(bundle)
    if not has_startup:
        return enrollment.sha256, None
    readiness = verify_paired_network_smoke_readiness(bundle, provenance)
    return enrollment.sha256, {
        "enrolled_neighbor_mode": "permanent" if provenance.analysis_image.simulator_neighbor_sha256 else "dynamic",
        "link": RawReference(PAIRED_STARTUP_ARTIFACT, readiness.link.offset, readiness.link.length).to_dict(),
        "service": RawReference(PAIRED_STARTUP_ARTIFACT, readiness.service.offset, readiness.service.length).to_dict(),
    }


def _unpaired_resources(bundle: EvidenceBundle, events: tuple[Event, ...]) -> dict[str, object]:
    """No resource collector exists for the single-guest network fixture."""
    manifest = bundle.manifest
    profile = network_smoke_collection_profile(NETWORK_SMOKE_FILES_FIXTURE_SHA256)
    artifacts = {
        _TRACE_ID: profile.trace.id, _CONSOLE_ID: NETWORK_SMOKE_CONSOLE_COLLECTOR.id,
        _STDOUT_ID: FIXTURE_STDOUT_COLLECTOR.id, _WAIT_ID: NETWORK_SMOKE_WAIT_COLLECTOR.id,
    }
    if (
        dict(manifest.run.collectors) != {source.id: source.version for source in profile.collectors}
        or manifest.run.required_coverage != profile.required_coverage
        or any(artifacts.get(item.artifact_id) != item.collector_id for item in manifest.artifacts)
        or any(scope.event_type is EventType.RESOURCE_SAMPLE for scope in manifest.coverage)
        or any(event.event_type is EventType.RESOURCE_SAMPLE for event in events)
    ):
        raise WorldRepeatabilityObservationError("Unexpected resource or collector profile in unpaired network smoke")
    return {
        "schema_version": 1, "scope": "unpaired-network-smoke",
        "experiment_id": manifest.run.experiment_id, "manifest_sha256": manifest.sha256,
        "resources": {}, "retained_bytes": _retained_bytes(bundle),
    }


def assess_world_repeatability_run(
    bundle: EvidenceBundle, *, world: WorldPlan, manifest_sha256: str,
    dns_scope: tuple[NetworkNamespaceIdentity, int] | None, include_resources: bool = False,
) -> dict[str, object]:
    """Check retained run observations without inferring delivery or measured shaping."""
    if (
        type(bundle) is not EvidenceBundle or type(manifest_sha256) is not str
        or _SHA256.fullmatch(manifest_sha256) is None or bundle.manifest.sha256 != manifest_sha256
    ):
        raise WorldRepeatabilityObservationError("The sealed bundle differs from the selected manifest SHA-256")
    if type(include_resources) is not bool:
        raise WorldRepeatabilityObservationError("Resource selection requires a boolean")
    if (
        type(world) is not WorldPlan or type(world.canonical_json) is not bytes
        or len(world.canonical_json) > MAX_CONFIG_BYTES or type(world.timeout_seconds) is not int
    ):
        raise WorldRepeatabilityObservationError("Repeatability requires a canonical enrolled world")
    try:
        settings = decode_json_object(world.canonical_json)
        if validate_world(settings) != world:
            raise ValueError
    except ValueError as exc:
        raise WorldRepeatabilityObservationError("Repeatability requires a canonical enrolled world") from exc
    manifest = bundle.manifest
    metadata = manifest.run.to_dict()
    if metadata["world_sha256"] != world.sha256:
        raise WorldRepeatabilityObservationError("The sealed world differs from the selected world policy")
    if metadata["fixture"] != {"id": "network-smoke", "sha256": NETWORK_SMOKE_FILES_FIXTURE_SHA256}:
        raise WorldRepeatabilityObservationError("Repeatability requires the reviewed network-smoke filesystem fixture")
    connected = settings["name"] != "blackout"
    if not connected and any(artifact.artifact_id in _PAIRED_ARTIFACTS for artifact in manifest.artifacts):
        raise WorldRepeatabilityObservationError("Recorded Blackout evidence includes artifacts from a paired deployment")
    try:
        retained, events = _corroborate_with_events(bundle, manifest_sha256=manifest_sha256, expected_dns_scope=dns_scope)
        wait = _complete_trace(bundle, events)
        enrollment_sha256, readiness = _paired_observations(bundle) if connected else (None, None)
        if include_resources:
            retained["qemu_resources"] = _resource_report(bundle, events) if connected else _unpaired_resources(bundle, events)
        verify_ordinary_network_smoke_analysis(bundle, events)
    except WorldRepeatabilityObservationError:
        raise
    except ValueError as exc:
        raise WorldRepeatabilityObservationError(str(exc)) from exc

    receipts = cast(dict[str, object], retained["fixture_receipts"])
    if receipts["status"] == "invalid":
        raise WorldRepeatabilityObservationError("Retained fixture stdout failed receipt verification")
    fixture_complete = receipts["status"] == "complete"
    network = cast(dict[str, object], settings["network"])
    dns_policy, http_policy = (cast(dict[str, object], network[kind]) for kind in ("dns", "http"))
    dns_code = {"address": 0, "nxdomain": 3}.get(cast(str, dns_policy.get("response")))
    dns_address = SIMULATOR_ADDRESS if dns_policy.get("response") == "address" else None
    http_code = cast(int | None, http_policy.get("status_code"))
    shaped = bool(network.get("latency_ms") or network.get("packet_loss_percent"))
    protocols = {}
    for kind, code, code_field in (("dns", dns_code, "rcode"), ("http", http_code, "status_code")):
        observation = cast(dict[str, object], retained[kind])
        independent = cast(dict[str, object], observation["independent"])
        if independent["status"] == "invalid":
            raise WorldRepeatabilityObservationError(f"Retained {kind.upper()} evidence failed verification or scope binding")
        if kind == "dns" and dns_scope is not None and independent["status"] == "not-selected":
            raise WorldRepeatabilityObservationError("The supplied DNS scope does not match a selected DNS collector")
        protocols[kind] = _protocol(
            observation, expected_code=code, code_field=code_field, shaped=shaped, fixture_complete=fixture_complete,
            expected_dns_address=dns_address if kind == "dns" else None,
        )

    issues = []
    if manifest.outcome is not Outcome.COMPLETED:
        issues.append("outcome-not-completed")
    if manifest.cleanup is not CleanupStatus.VERIFIED:
        issues.append("cleanup-not-verified")
    if wait is None:
        issues.append("required-coverage-incomplete")
    if not fixture_complete:
        issues.append("fixture-stdout-incomplete")
    if connected and readiness is None:
        issues.append("paired-readiness-missing")

    expected_exit = None
    if fixture_complete and all(receipts[kind] is not None for kind in protocols):
        expected_exit = int(any(cast(dict[str, object], receipts[kind])["outcome"] == "unavailable" for kind in protocols))
    terminal = cast(dict[str, object] | None, receipts["terminal"])
    trace_exit = cast(dict[str, object] | None, retained["trace_exit"])
    if (
        expected_exit is None or terminal is None or trace_exit is None or terminal["event"] != "fixture_completed"
        or terminal["exit_code"] != expected_exit or manifest.exit_code != expected_exit
    ):
        issues.append("fixture-terminal-exit-not-verified")
    issues.extend(f"{kind}-observation-not-met" for kind, observation in protocols.items() if observation["status"] == "not-met")
    return {
        **retained, **protocols, "scope": "recorded-world-repeatability-run", "matches": not issues, "issues": issues,
        "expected_exit_code": expected_exit, "supervisor_wait": wait, "paired_readiness": readiness,
        "paired_enrollment_artifact_sha256": enrollment_sha256,
    }
