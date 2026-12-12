# SPDX-License-Identifier: GPL-3.0-or-later
"""Read and corroborate one sealed, managed paired DNS measurement run."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from hashlib import sha256
from typing import Literal, cast

from .evidence import EvidenceBundle
from .evidence_manifest import EvidenceError, RunMetadata, _SHA256
from .events import Event, RawReference
from .fixture_receipts import FixtureId
from .http_log import HTTP_LOG_COLLECTOR
from .network_frames import UdpFrame
from .network_smoke_analysis_evidence import (
    NetworkSmokeAnalysisEvidenceError, verify_completed_network_smoke_analysis, verify_retained_network_smoke_analysis,
)
from .network_smoke_enrollment import NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS
from .network_smoke_evidence import _STDOUT_ID, network_smoke_collection_profile
from .network_smoke_store import (
    DNS_PCAP_ARTIFACT, _read_verified_paired_packets, read_paired_qdisc_evidence, read_paired_resource_events,
    verify_paired_http_events, verify_paired_raw_collectors,
)
from .network_smoke_trace import COLLECTOR_ID, DNS_QDISC_COLLECTOR_VERSION, MEASUREMENT_COLLECTOR_VERSION
from .packet_capture_pcap import iter_managed_pcap
from .paired_dns_capture_evidence import PairedDnsCaptureEvidence, paired_udp_checksum_form
from .paired_dns_measurement import (
    PairedDnsMeasurementError, PairedDnsMeasurementMatch, PairedDnsMeasurementWindow,
    match_paired_dns_measurement, match_paired_dns_measurement_window,
)
from .paired_network_smoke_evidence import (
    PAIRED_ENROLLMENT_ARTIFACT, PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_COLLECTOR,
    PairedNetworkSmokeProvenance, read_paired_network_smoke_provenance,
    verify_paired_network_smoke_readiness,
)
from .paired_qdisc_console import PairedQdiscObservation
from .paired_qdisc_evidence import PAIRED_QDISC_COLLECTOR
from .paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS
from .pcap import PCAP_COLLECTOR
from .simulator_dns_terminal import (
    SimulatorDnsTerminalError, _expected_attempt, _expected_terminal, _query_wire_form,
    scheduled_dns_frame_identity, terminal_dns_frame_identity,
)
from .simulator_paired_console import PairedSimulatorConsoleReadiness


class PairedDnsMeasurementEvidenceError(EvidenceError):
    """The sealed experiment cannot support the requested measurement readback."""


@dataclass(frozen=True, slots=True)
class _MeasuredRun:
    stdout: bytes
    provenance: PairedNetworkSmokeProvenance
    readiness: PairedSimulatorConsoleReadiness
    capture: PairedDnsCaptureEvidence
    expected_response: Literal["address", "nxdomain"]
    window: _MeasuredQueueWindow | None = None


@dataclass(frozen=True, slots=True)
class _MeasuredQueueWindow:
    packets: PairedDnsMeasurementWindow
    counters: PairedQdiscObservation
    ingress_frame_identity: str


def claims_paired_dns_measurement(run: RunMetadata) -> bool:
    """Reserve both the reviewed fixture digest and trace version for verification."""
    return (
        run.to_dict()["fixture"]["sha256"] in PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS
        or dict(run.collectors).get(COLLECTOR_ID) in (MEASUREMENT_COLLECTOR_VERSION, DNS_QDISC_COLLECTOR_VERSION)
    )


def _measurement_digest(run: RunMetadata) -> str:
    fixture = run.to_dict()["fixture"]
    digest = fixture["sha256"]
    if fixture["id"] != FixtureId.NETWORK or digest not in PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS:
        raise PairedDnsMeasurementEvidenceError("The retained bundle lacks the reviewed DNS measurement fixture")
    return digest


def verify_dns_measurement_timeline(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Check the guest frames independently of packet availability and queue corroboration."""
    _verify_measurement_roster(bundle.manifest.run, allow_analysis_only=True)
    verify_retained_network_smoke_analysis(bundle, events)


def _verify_analysis(bundle: EvidenceBundle, events: tuple[Event, ...]) -> bytes:
    _measurement_digest(bundle.manifest.run)
    try:
        return verify_completed_network_smoke_analysis(bundle, events)
    except NetworkSmokeAnalysisEvidenceError as exc:
        raise PairedDnsMeasurementEvidenceError(str(exc)) from exc


def _verify_measurement_roster(run: RunMetadata, *, allow_analysis_only: bool) -> str:
    digest = _measurement_digest(run)
    profile = network_smoke_collection_profile(digest)
    enrolled = set(run.collectors)
    analysis = {(source.id, source.version) for source in profile.collectors}
    if allow_analysis_only and enrolled == analysis:
        return digest
    required = analysis | {
        (source.id, source.version)
        for source in (PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR, PCAP_COLLECTOR)
    }
    resources = {(source.id, source.version) for source in PAIRED_RESOURCE_COLLECTORS}
    qdisc = (PAIRED_QDISC_COLLECTOR.id, PAIRED_QDISC_COLLECTOR.version)
    http = (HTTP_LOG_COLLECTOR.id, HTTP_LOG_COLLECTOR.version)
    optional = resources | {qdisc, http}
    if not required <= enrolled <= (required | optional) or (enrolled & resources) not in (set(), resources):
        raise PairedDnsMeasurementEvidenceError("The bundle requires the reviewed DNS measurement collector roster")
    return digest


def _verify_auxiliary_collectors(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    manifest = bundle.manifest
    run = manifest.run
    digest = _verify_measurement_roster(run, allow_analysis_only=False)
    enrolled = dict(run.collectors)
    try:
        verify_paired_raw_collectors(bundle, events)
    except EvidenceError as exc:
        raise PairedDnsMeasurementEvidenceError(str(exc)) from exc
    enrollment = {item.artifact_id for item in manifest.artifacts if item.collector_id == PAIRED_ENROLLMENT_COLLECTOR.id}
    if enrollment != {PAIRED_ENROLLMENT_ARTIFACT}:
        raise PairedDnsMeasurementEvidenceError("Unexpected paired enrollment artifacts")
    if HTTP_LOG_COLLECTOR.id in enrolled:
        verify_paired_http_events(bundle, verified_events=events)
    if all(source.id in enrolled for source in PAIRED_RESOURCE_COLLECTORS):
        read_paired_resource_events(bundle, verified_events=events)
    if PAIRED_QDISC_COLLECTOR.id in enrolled and digest != NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256:
        read_paired_qdisc_evidence(bundle)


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
    _verify_auxiliary_collectors(bundle, events)
    expected = cast(Literal["address", "nxdomain"], response)
    window = None
    if provenance.analysis_image.fixture_sha256 == NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256:
        window = _verify_queue_window(bundle, stdout, capture, provenance, expected)
    return _MeasuredRun(stdout, provenance, readiness, capture, expected, window)


def _verify_queue_window(
    bundle: EvidenceBundle, stdout: bytes, capture: PairedDnsCaptureEvidence,
    provenance: PairedNetworkSmokeProvenance, expected: Literal["address", "nxdomain"],
) -> _MeasuredQueueWindow:
    analysis, peer = provenance.analysis_peer, provenance.simulator_peer
    try:
        packets = match_paired_dns_measurement_window(
            stdout, capture, analysis=analysis, simulator=peer, expected_response=expected,
            capture_artifact_id=DNS_PCAP_ARTIFACT, stdout_artifact_id=_STDOUT_ID,
        )
        retained = read_paired_qdisc_evidence(bundle)
        if retained is None or retained.observation.after.terminal is None:
            raise PairedDnsMeasurementEvidenceError("The simulator lacks its complete original DNS queue observation")
        counters = retained.observation
        ingress = terminal_dns_frame_identity(counters.after.terminal.frame, analysis=analysis, peer=peer)
        tap = terminal_dns_frame_identity(packets.terminal_frame, analysis=analysis, peer=peer)
        for observed in counters.after.ingress or ():
            index = observed.index
            simulator_query = scheduled_dns_frame_identity(observed.frame, index=index, analysis=analysis, peer=peer)
            tap_query = scheduled_dns_frame_identity(packets.attempt_query_frames[index], index=index, analysis=analysis, peer=peer)
            if simulator_query != tap_query:
                raise PairedDnsMeasurementEvidenceError(
                    f"DNS attempt {index} differs between the analysis TAP and simulator ingress"
                )
    except PairedDnsMeasurementEvidenceError:
        raise
    except (EvidenceError, PairedDnsMeasurementError, SimulatorDnsTerminalError) as exc:
        raise PairedDnsMeasurementEvidenceError(str(exc)) from exc
    if ingress != tap:
        raise PairedDnsMeasurementEvidenceError("The terminal DNS query differs between the analysis TAP and simulator console")
    return _MeasuredQueueWindow(packets, counters, ingress)


def _match_measurement_bundle(
    bundle: EvidenceBundle, *, manifest_sha256: str,
) -> tuple[_MeasuredRun, tuple[PairedDnsMeasurementMatch, ...]]:
    if type(bundle) is not EvidenceBundle or type(manifest_sha256) is not str or not _SHA256.fullmatch(manifest_sha256):
        raise PairedDnsMeasurementEvidenceError("Supply a sealed bundle and a lowercase SHA-256 pin for its manifest")
    manifest = bundle.manifest
    if manifest.sha256 != manifest_sha256:
        raise PairedDnsMeasurementEvidenceError("The sealed DNS measurement manifest differs from its selected digest")
    measured = verify_paired_dns_measurement_evidence(bundle, bundle.verify())
    if measured.window is not None:
        return measured, measured.window.packets.attempts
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
    report = {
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
    if measured.window is not None:
        permanent = measured.provenance.simulator_image.dns_qdisc_permanent_neighbors is True
        queue = _queue_report(measured.window)
        queue["neighbor_mode"] = "permanent" if permanent else "dynamic"
        report.update(schema_version=2, scope="retained-paired-dns-qdisc-measurement", queue_window=queue)
        if measured.provenance.simulator_boot.world.settings()["network"].get("packet_loss_percent") == 100:
            report["full_loss_control"] = _full_loss_control(measured.window, permanent=permanent)
    return report


def _full_loss_control(window: _MeasuredQueueWindow, *, permanent: bool) -> dict[str, object]:
    attempts = window.packets.attempts
    cutoffs = sum(attempt.receipt.outcome == "deadline" for attempt in attempts)
    replies = sum(attempt.response is not None for attempt in attempts)
    terminal_reply = window.packets.terminal_response is not None
    drops = window.counters.delta.drops
    ingress = window.counters.after.ingress
    delivered = None if ingress is None else len(ingress)
    status = "expected-observations"
    if not permanent:
        status = "requires-permanent-neighbors"
    elif cutoffs != len(attempts) or replies or terminal_reply or drops == 0:
        status = "unexpected-observations"
    elif delivered is None:
        status = "requires-simulator-ingress"
    elif delivered != len(attempts):
        status = "simulator-ingress-incomplete"
    return {
        "status": status, "guest_cutoffs": cutoffs, "tap_attempt_replies": replies,
        "tap_terminal_reply": terminal_reply, "aggregate_queue_drops": drops, "simulator_queries_observed": delivered,
    }


def _queue_report(window: _MeasuredQueueWindow) -> dict[str, object]:
    before, after = window.counters.before, window.counters.after
    terminal = after.terminal
    assert terminal is not None
    report = {
        "scope": "simulator-egress-qdisc-aggregate",
        "before": {
            "guest_bracket_ns": [before.before_ns, before.after_ns], "record": before.raw_ref.to_dict(),
            "counters": asdict(before.counters),
        },
        "after": {
            "guest_bracket_ns": [after.before_ns, after.after_ns], "record": after.raw_ref.to_dict(),
            "counters": asdict(after.counters),
        },
        "delta": asdict(window.counters.delta),
        "terminal_query": {
            "tap_record": window.packets.terminal_query.to_dict(),
            "tap_frame_sha256": window.packets.terminal_query_frame_sha256,
            "simulator_frame_sha256": sha256(terminal.frame).hexdigest(),
            "simulator_observed_ns": terminal.observed_ns,
            "ingress_identity_sha256": window.ingress_frame_identity,
        },
        "limitations": [
            "The simulator clock supplies both queue brackets and the terminal ingress time.",
            "The total includes other frames that used the same queue during the interval.",
        ],
    }
    if after.ingress is not None:
        report["attempt_ingress"] = {
            "scheduled_count": len(window.packets.attempts), "observed_count": len(after.ingress),
            "simulator_record": after.raw_ref.to_dict(),
            "observations": [{
                "index": observation.index,
                "simulator_observed_ns": observation.observed_ns,
                "simulator_frame_sha256": sha256(observation.frame).hexdigest(),
                "tap_query": window.packets.attempts[observation.index].query.to_dict(),
            } for observation in after.ingress],
        }
    return report


def _checksum_point(frame: bytes, expected: UdpFrame, reference: RawReference) -> dict[str, object]:
    form = _query_wire_form(frame, expected)
    if form is None:
        raise PairedDnsMeasurementEvidenceError("The enrolled DNS query has an invalid frame or UDP checksum")
    return {"form": form, "frame_sha256": sha256(frame).hexdigest(), "record": reference.to_dict()}


def _query_checksum_points(measured: _MeasuredRun) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Classify the original query bytes at each available observation point."""
    window = measured.window
    if window is None:
        raise PairedDnsMeasurementEvidenceError("Query checksum verification requires a paired DNS queue measurement")
    after = window.counters.after
    assert after.terminal is not None
    packets = window.packets
    expected = _expected_terminal(measured.provenance.analysis_peer, measured.provenance.simulator_peer)
    observations = {item.index: item.frame for item in after.ingress or ()}
    attempts: list[dict[str, object]] = []
    for match, tap in zip(packets.attempts, packets.attempt_query_frames, strict=True):
        index = match.receipt.index
        query = _expected_attempt(expected, index)
        simulator = observations.get(index)
        attempts.append({
            "index": index, "tap": _checksum_point(tap, query, match.query),
            "simulator": None if simulator is None else _checksum_point(simulator, query, after.raw_ref),
        })
    return attempts, {
        "tap": _checksum_point(packets.terminal_frame, expected, packets.terminal_query),
        "simulator": _checksum_point(after.terminal.frame, expected, after.raw_ref),
    }


def _query_checksum_report(measured: _MeasuredRun) -> dict[str, object]:
    attempts, terminal = _query_checksum_points(measured)
    return {
        "attempts": attempts, "terminal": terminal,
        "limitations": [
            "Partial denotes the exact folded UDP pseudo-header sum in the original query bytes.",
            "The checksum field alone cannot identify an offload setting, subsequent completion or delivery.",
            "A missing simulator record leaves the checksum at ingress unknown. Replies are outside this check.",
        ],
    }


def _checksum_report(
    measured: _MeasuredRun, matches: tuple[PairedDnsMeasurementMatch, ...],
) -> dict[str, object]:
    """Resolve the matched requests and replies in the already authenticated PCAP."""
    frames = {
        RawReference(DNS_PCAP_ARTIFACT, record.offset, record.length): record.frame
        for record in iter_managed_pcap(measured.capture.pcap)
    }

    def tap(ref: RawReference | None) -> dict[str, object] | None:
        if ref is None:
            return None
        frame = frames.get(ref)
        if frame is None or (form := paired_udp_checksum_form(frame)) is None:
            raise PairedDnsMeasurementEvidenceError("A DNS checksum reference lacks a valid TAP record")
        return {"form": form, "frame_sha256": sha256(frame).hexdigest(), "record": ref.to_dict()}

    window = measured.window
    terminal = None
    if window is not None:
        # Preserve the stronger enrolled-query check even for TAP-only attempts.
        points, last = _query_checksum_points(measured)
        terminal = {
            "tap_query": last["tap"], "tap_response": tap(window.packets.terminal_response),
            "simulator_ingress": last["simulator"],
        }
    else:
        points = [{"tap": tap(match.query), "simulator": None} for match in matches]
    return {
        "attempts": [{
            "index": match.receipt.index, "tap_query": point["tap"], "tap_response": tap(match.response),
            "simulator_ingress": point["simulator"],
        } for match, point in zip(matches, points, strict=True)],
        "terminal": terminal,
        "limitations": [
            "Full covers the original UDP bytes. Partial matches the pseudo-header sum. Omitted denotes a zero UDP field.",
            "Partial and omitted forms do not check the payload. The checksum alone cannot establish delivery or offload settings.",
            "Null marks an observation without a retained record or an inapplicable terminal query.",
        ],
    }


def verify_paired_dns_measurement(
    bundle: EvidenceBundle, *, manifest_sha256: str, include_query_checksums: bool = False, include_checksums: bool = False,
) -> dict[str, object]:
    """Report guest cutoff outcomes and original peer records from one pinned run."""
    if type(include_query_checksums) is not bool or type(include_checksums) is not bool:
        raise PairedDnsMeasurementEvidenceError("Checksum selection requires a boolean")
    if include_checksums and include_query_checksums:
        raise PairedDnsMeasurementEvidenceError("Select only one DNS checksum report format")
    measured, matches = _match_measurement_bundle(bundle, manifest_sha256=manifest_sha256)
    report = _measurement_report(bundle, measured, matches)
    if include_query_checksums:
        report.update(schema_version=3, query_checksums=_query_checksum_report(measured))
    elif include_checksums:
        report.update(schema_version=4, checksums=_checksum_report(measured, matches))
    return report
