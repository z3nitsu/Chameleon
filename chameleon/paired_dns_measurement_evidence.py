# SPDX-License-Identifier: GPL-3.0-or-later
"""Read and corroborate one sealed, managed paired DNS measurement run."""

from collections import Counter
from dataclasses import dataclass
from typing import Literal, cast

from .controller import CleanupStatus, EvidenceStatus, Outcome
from .evidence import EvidenceBundle
from .evidence_manifest import EvidenceError, RunMetadata, _SHA256
from .events import Event, RawReference
from .fixture_receipts import FixtureId
from .network_smoke_enrollment import NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
from .network_smoke_evidence import (
    _CAPTURE_INCOMPLETE_LIMITATION, _CONSOLE_ID, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION, _STDOUT_ID,
    _assess_network_smoke_console, network_smoke_collection_profile,
)
from .network_smoke_store import DNS_PCAP_ARTIFACT, _read_verified_paired_packets, _retained_bytes
from .network_smoke_trace import COLLECTOR_ID, MEASUREMENT_COLLECTOR_VERSION
from .paired_dns_capture_evidence import PairedDnsCaptureEvidence
from .paired_dns_measurement import PairedDnsMeasurementError, PairedDnsMeasurementMatch, match_paired_dns_measurement
from .paired_network_smoke_evidence import (
    PAIRED_STARTUP_ARTIFACT, PairedNetworkSmokeProvenance, read_paired_network_smoke_provenance,
    verify_paired_network_smoke_readiness,
)
from .simulator_paired_console import PairedSimulatorConsoleReadiness
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES


class PairedDnsMeasurementEvidenceError(EvidenceError):
    """The sealed experiment cannot support the requested measurement readback."""


@dataclass(frozen=True, slots=True)
class _MeasuredRun:
    stdout: bytes
    provenance: PairedNetworkSmokeProvenance
    readiness: PairedSimulatorConsoleReadiness
    capture: PairedDnsCaptureEvidence
    expected_response: Literal["address", "nxdomain"]


def claims_paired_dns_measurement(run: RunMetadata) -> bool:
    """Reserve both the reviewed fixture digest and trace version for verification."""
    return (
        run.to_dict()["fixture"]["sha256"] == NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
        or dict(run.collectors).get(COLLECTOR_ID) == MEASUREMENT_COLLECTOR_VERSION
    )


def _verify_analysis(bundle: EvidenceBundle, events: tuple[Event, ...]) -> bytes:
    manifest = bundle.manifest
    run = manifest.run
    digest = NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
    profile = network_smoke_collection_profile(digest)
    expected_collectors = {(source.id, source.version) for source in profile.collectors}
    if (
        run.to_dict()["fixture"] != {"id": FixtureId.NETWORK, "sha256": digest}
        or run.required_coverage != profile.required_coverage
        or not expected_collectors.issubset(run.collectors)
    ):
        raise PairedDnsMeasurementEvidenceError("The retained bundle lacks the reviewed DNS measurement analysis profile")
    if (
        manifest.outcome is not Outcome.COMPLETED or manifest.cleanup is not CleanupStatus.VERIFIED
        or manifest.evidence_status is not EvidenceStatus.COMPLETE or manifest.exit_code not in (0, 1)
        or {_CAPTURE_INCOMPLETE_LIMITATION, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION}.intersection(manifest.limitations)
    ):
        raise PairedDnsMeasurementEvidenceError("DNS measurement readback requires completed analysis and verified cleanup")

    console = _retained_bytes(bundle, _CONSOLE_ID, MAX_SMOKE_CONSOLE_BYTES)
    # The sealed run must declare a complete extent. Framing and every derived
    # result still have to agree with the original bytes below.
    observed = _assess_network_smoke_console(
        run.experiment_id, console, console_eof=True, interrupted=False, fixture_sha256=digest,
    )
    if (
        observed.observation.evidence is not EvidenceStatus.COMPLETE or observed.observation.measurement is None
        or observed.observation.exit_code != manifest.exit_code
        or not set(observed.observation.limitations).issubset(manifest.limitations)
    ):
        raise PairedDnsMeasurementEvidenceError("The original DNS measurement console disagrees with the recorded exit or coverage")

    sources = {source.id for source in profile.collectors}
    expected = {artifact: (collector, raw) for artifact, collector, raw in observed.artifacts}
    retained = {record.artifact_id: record for record in manifest.artifacts
                if record.collector_id in sources or record.artifact_id in expected}
    if retained.keys() != expected.keys() or any(
        retained[name].collector_id != collector or retained[name].size_bytes != len(raw)
        or (name != _CONSOLE_ID and _retained_bytes(bundle, name, len(raw)) != raw)
        for name, (collector, raw) in expected.items()
    ):
        raise PairedDnsMeasurementEvidenceError("The sealed DNS measurement streams differ from their original console frames")
    if tuple(event for event in events if event.collector.id in sources) != observed.events or (
        set(item for item in manifest.coverage if item.collector_id in sources) != set(observed.observation.coverage)
    ):
        raise PairedDnsMeasurementEvidenceError("The sealed DNS measurement events or coverage differ from their original observations")
    return expected[_STDOUT_ID][1]


def verify_paired_dns_measurement_evidence(bundle: EvidenceBundle, events: tuple[Event, ...]) -> _MeasuredRun:
    """Recheck original sources after the caller verifies the bundle and event log."""
    stdout = _verify_analysis(bundle, events)
    provenance = read_paired_network_smoke_provenance(bundle)
    dns = provenance.simulator_boot.world.settings()["network"]["dns"]
    response = dns.get("response")
    if dns["mode"] != "simulated" or response not in ("address", "nxdomain"):
        raise PairedDnsMeasurementEvidenceError("The sealed paired world has no reviewed DNS measurement response")
    readiness = verify_paired_network_smoke_readiness(bundle, provenance)
    capture = _read_verified_paired_packets(bundle, expected_scope=None, include_tcp=False, verified_events=events)
    return _MeasuredRun(stdout, provenance, readiness, capture, cast(Literal["address", "nxdomain"], response))


def _match_measurement_bundle(
    bundle: EvidenceBundle, *, manifest_sha256: str,
) -> tuple[_MeasuredRun, tuple[PairedDnsMeasurementMatch, ...]]:
    if type(bundle) is not EvidenceBundle or type(manifest_sha256) is not str or not _SHA256.fullmatch(manifest_sha256):
        raise PairedDnsMeasurementEvidenceError("Supply a sealed bundle and a lowercase SHA-256 pin for its manifest")
    manifest = bundle.manifest
    if manifest.sha256 != manifest_sha256:
        raise PairedDnsMeasurementEvidenceError("The sealed DNS measurement manifest differs from its selected digest")
    measured = verify_paired_dns_measurement_evidence(bundle, bundle.verify())
    try:
        matches = match_paired_dns_measurement(
            measured.stdout, measured.capture, analysis=measured.provenance.analysis_peer,
            simulator=measured.provenance.simulator_peer, expected_response=measured.expected_response,
            capture_artifact_id=DNS_PCAP_ARTIFACT, stdout_artifact_id=_STDOUT_ID,
        )
    except PairedDnsMeasurementError as exc:
        raise PairedDnsMeasurementEvidenceError(str(exc)) from exc
    return measured, matches


def _measurement_report(
    bundle: EvidenceBundle, measured: _MeasuredRun, matches: tuple[PairedDnsMeasurementMatch, ...],
) -> dict[str, object]:
    outcomes = Counter(match.receipt.outcome for match in matches)
    link = measured.readiness.link
    manifest = bundle.manifest
    return {
        "schema_version": 1, "scope": "retained-paired-dns-measurement",
        "experiment_id": manifest.run.experiment_id, "manifest_sha256": manifest.sha256,
        "world_sha256": measured.provenance.simulator_boot.world.sha256,
        "expected_dns_response": measured.expected_response,
        "simulator_link": RawReference(PAIRED_STARTUP_ARTIFACT, link.offset, link.length).to_dict(),
        "simulator_qdisc_sha256": link.qdisc_sha256,
        "capture_completeness": "unknown", "attempt_count": len(matches),
        "observed_before_cutoff": outcomes["datagram"], "elapsed_receive_cutoffs": outcomes["deadline"],
        "late_datagrams": outcomes["late"],
        "attempts": [{
            "index": match.receipt.index, "client_port": match.receipt.client_port,
            "transaction_id": match.receipt.transaction_id, "guest_outcome": match.receipt.outcome,
            "guest_elapsed_bounds_ns": match.send_to_observation_bounds_ns,
            "guest_receipt": match.receipt.raw_ref.to_dict(), "tap_query": match.query.to_dict(),
            "tap_response": None if match.response is None else match.response.to_dict(),
        } for match in matches],
        "limitations": [
            "Elapsed bounds describe guest userspace observations and include guest scheduling and endpoint processing.",
            "A receive cutoff describes this guest observation window. A retained TAP reply can coexist with a guest cutoff.",
            "The packet counts describe the bound capture socket. Device-specific loss and a causal shaping effect require separate controls.",
        ],
    }


def verify_paired_dns_measurement(bundle: EvidenceBundle, *, manifest_sha256: str) -> dict[str, object]:
    """Report guest cutoff outcomes and original peer records from one pinned run."""
    measured, matches = _match_measurement_bundle(bundle, manifest_sha256=manifest_sha256)
    return _measurement_report(bundle, measured, matches)
