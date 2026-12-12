# SPDX-License-Identifier: GPL-3.0-or-later
"""Corroborate reviewed fixture receipts against independently retained sources."""

import re
from dataclasses import dataclass
from typing import cast

from .comparison import ComparisonError
from .dns_tap_observation import DnsTapPacket, describe_dns_tap
from .evidence import EvidenceBundle, EvidenceError
from .events import DnsQuery, DnsResponse, Event, HttpRequest, HttpResponse
from .fixture_profile_report import _fixture_receipts, _identity, _trace_references
from .http_log import HTTP_LOG_COLLECTOR, HttpLogIssue
from .link_topology import NetworkNamespaceIdentity
from .network_smoke_analysis_evidence import verify_ordinary_network_smoke_analysis
from .network_smoke_store import (
    DNS_METADATA_ARTIFACT, DNS_PCAP_ARTIFACT, PAIRED_HTTP_CONSOLE_ARTIFACT, PAIRED_HTTP_INDEX,
    PAIRED_HTTP_LOG_ARTIFACT, TRANSPORT_METADATA_ARTIFACT, TRANSPORT_PCAP_ARTIFACT,
    PACKET_PREFIX_METADATA_ARTIFACT, PACKET_PREFIX_PCAP_ARTIFACT, PairedDnsScopeRequired, read_paired_dns_capture_evidence,
    read_paired_http_evidence, read_paired_packet_prefix,
)
from .packet_capture_pcap import iter_managed_pcap
from .paired_dns_capture_evidence import PAIRED_TRANSPORT_PCAP_COLLECTOR, paired_udp_checksum_form
from .pcap import PCAP_COLLECTOR, PcapIssue, _udp
from .simulation import FIXTURE_ZONE, HTTP_TARGET
from .simulator_dns import build_dns_readiness_query
from .tcp_control_observation import describe_tcp_tap


_SHA256 = re.compile(r"[0-9a-f]{64}")
_DNS_ARTIFACTS = frozenset({DNS_PCAP_ARTIFACT, DNS_METADATA_ARTIFACT})
_TRANSPORT_ARTIFACTS = frozenset({TRANSPORT_PCAP_ARTIFACT, TRANSPORT_METADATA_ARTIFACT})
_HTTP_ARTIFACTS = frozenset({PAIRED_HTTP_CONSOLE_ARTIFACT, PAIRED_HTTP_INDEX, PAIRED_HTTP_LOG_ARTIFACT})
_MAX_PAIR_REFERENCES = 4
_DNS_HEADER_BYTES = 12
_FIXTURE_QUESTION = build_dns_readiness_query(0)[_DNS_HEADER_BYTES:]
_LIMITATIONS = (
    "The fixture receipts report what the reviewed workload observed. The independent sources observe the enrolled TAP or the simulator access log.",
    "Code agreement describes one linked exchange among the retained observations. It establishes no guest delivery, capture completeness, or network absence.",
    "The original source clocks are shown for inspection. The observations do not establish a causal effect or measure network impairment.",
)


class FixtureNetworkCorroborationError(ValueError):
    """The bundle or the independent comparison input failed verification."""


def _reference(event: Event) -> dict[str, object]:
    return {"event_id": event.event_id, "collector": event.collector.to_dict(),
            "observed_at": event.observed_at.to_dict(), "raw_ref": event.raw_ref.to_dict()}


@dataclass(frozen=True, slots=True)
class _Pair:
    code: int
    request: Event
    response: Event

    def to_dict(self) -> dict[str, object]:
        report: dict[str, object] = {
            "code": self.code, "request": _reference(self.request), "response": _reference(self.response),
        }
        payload = self.response.payload
        if isinstance(payload, DnsResponse):
            report["answers"] = None if payload.answers is None else list(payload.answers)
        return report


@dataclass(frozen=True, slots=True)
class _Independent:
    status: str
    pairs: tuple[_Pair, ...] = ()
    issues: tuple[tuple[str, int], ...] = ()
    health: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status, "matching_pairs": len(self.pairs),
            "pairs": [pair.to_dict() for pair in self.pairs[:_MAX_PAIR_REFERENCES]],
            "issues": [{"code": code, "count": count} for code, count in self.issues],
            "health": self.health,
        }


def _artifact_status(
    bundle: EvidenceBundle, *, collector_id: str, version: str,
    expected: frozenset[str], reserved: frozenset[str],
) -> str | None:
    selected = dict(bundle.manifest.run.collectors).get(collector_id)
    present = {item.artifact_id for item in bundle.manifest.artifacts if item.collector_id == collector_id or item.artifact_id in reserved}
    if selected is None:
        return "invalid" if present else "not-selected"
    if selected != version:
        return "invalid"
    if not present:
        return "missing-artifacts"
    return None if present == expected else "invalid"


def _matched_transport(
    bundle: EvidenceBundle, events: tuple[Event, ...], expected_scope: tuple[NetworkNamespaceIdentity, int] | None,
) -> tuple[_Independent, dict[str, object], dict[str, object] | None]:
    unavailable = describe_dns_tap(None, None, match_status="unavailable")
    if any(item.artifact_id in (PACKET_PREFIX_PCAP_ARTIFACT, PACKET_PREFIX_METADATA_ARTIFACT)
           for item in bundle.manifest.artifacts):
        try:
            read_paired_packet_prefix(bundle, expected_scope=expected_scope)
        except EvidenceError:
            return _Independent("invalid"), unavailable, None
        return _Independent("interrupted"), unavailable, None

    combined = dict(bundle.manifest.run.collectors).get(PCAP_COLLECTOR.id) == PAIRED_TRANSPORT_PCAP_COLLECTOR.version
    collector = PAIRED_TRANSPORT_PCAP_COLLECTOR if combined else PCAP_COLLECTOR
    capture_id, expected = (TRANSPORT_PCAP_ARTIFACT, _TRANSPORT_ARTIFACTS) if combined else (DNS_PCAP_ARTIFACT, _DNS_ARTIFACTS)
    artifact_status = _artifact_status(bundle, collector_id=collector.id, version=collector.version,
                                       expected=expected, reserved=_DNS_ARTIFACTS | _TRANSPORT_ARTIFACTS)
    if artifact_status is not None:
        return _Independent(artifact_status), unavailable, None
    try:
        evidence = read_paired_dns_capture_evidence(bundle, expected_scope=expected_scope, include_tcp=combined)
        result = evidence.normalize(artifact_id=capture_id)
    except PairedDnsScopeRequired:
        return _Independent("scope-required"), unavailable, None
    except ValueError:
        return _Independent("invalid"), unavailable, None

    stored = {event.event_id: event for event in events if event.collector == collector}
    candidates = {event.raw_ref.offset: event for event in result.events}
    exact_queries: dict[str, DnsTapPacket] = {}
    exact_responses: dict[str, DnsTapPacket] = {}
    for record in iter_managed_pcap(evidence.pcap):
        event = candidates.get(record.offset)
        if event is None:
            continue
        retained = stored.get(event.event_id)
        if (
            retained is None or retained.raw_ref != event.raw_ref or record.length != event.raw_ref.length
            or paired_udp_checksum_form(record.frame) is None
        ):
            return _Independent("invalid"), unavailable, None
        payload = _udp(memoryview(record.frame)).data
        timestamp_ns = record.seconds * 1_000_000_000 + record.nanoseconds
        if isinstance(event.payload, DnsQuery):
            if payload == build_dns_readiness_query(int.from_bytes(payload[:2], "big")):
                exact_queries[event.event_id] = DnsTapPacket(retained, timestamp_ns)
        elif payload[_DNS_HEADER_BYTES:_DNS_HEADER_BYTES + len(_FIXTURE_QUESTION)] == _FIXTURE_QUESTION:
            exact_responses[event.event_id] = DnsTapPacket(retained, timestamp_ns)

    pairs = []
    for match in result.matches:
        if match.query_event_id not in exact_queries or match.response_event_id not in exact_responses:
            continue
        request = exact_queries[match.query_event_id].event
        response = exact_responses[match.response_event_id].event
        payload = response.payload
        if isinstance(payload, DnsResponse):
            pairs.append(_Pair(payload.response_code, request, response))
    counts = dict(result.health.issues)
    issues = tuple((issue.value, count) for issue, count in result.health.issues)
    if len(exact_queries) > 1 or PcapIssue.AMBIGUOUS_RESPONSE in counts or (pairs and PcapIssue.UNMATCHED_RESPONSE in counts):
        state = "ambiguous"
    elif counts.keys() - {PcapIssue.OUTSIDE_SCOPE, PcapIssue.UNMATCHED_RESPONSE}:
        state = "invalid"
    else:
        state = "matched" if pairs else "no-linked-exchange"
    query_packet = next(iter(exact_queries.values())) if len(exact_queries) == 1 else None
    response_packet = exact_responses[pairs[0].response.event_id] if state == "matched" else None
    capture_gaps = evidence.kernel_drops > 0 or evidence.limit is not None or evidence.kernel_packets != evidence.packet_records
    tap_observation = describe_dns_tap(
        query_packet, response_packet, match_status=state, capture_gaps=capture_gaps,
    )
    health = {
        "status": result.health.status.value, "packet_records": evidence.packet_records,
        "kernel_packets": evidence.kernel_packets, "kernel_drops": evidence.kernel_drops,
        "capture_limit": None if evidence.limit is None else evidence.limit.value,
        "timestamp_resolution": result.health.timestamp_resolution,
        "capture_completeness": result.health.capture_completeness,
    }
    tcp_tap = describe_tcp_tap(evidence.pcap, artifact_id=capture_id, capture_gaps=capture_gaps) if combined else None
    return _Independent(state, tuple(pairs), issues, health), tap_observation, tcp_tap


def _matched_http(bundle: EvidenceBundle) -> _Independent:
    artifact_status = _artifact_status(bundle, collector_id=HTTP_LOG_COLLECTOR.id, version=HTTP_LOG_COLLECTOR.version,
                                       expected=_HTTP_ARTIFACTS, reserved=_HTTP_ARTIFACTS)
    if artifact_status is not None:
        return _Independent(artifact_status)
    try:
        evidence = read_paired_http_evidence(bundle)
        result = evidence.normalize()
    except ValueError:
        return _Independent("invalid")

    requests = {
        event.event_id: event for event in result.events if isinstance(event.payload, HttpRequest)
        and (event.payload.method, event.payload.target, event.payload.host) == ("GET", HTTP_TARGET, FIXTURE_ZONE)
    }
    pairs = []
    for response in result.events:
        payload = response.payload
        if isinstance(payload, HttpResponse) and payload.request_event_id in requests:
            pairs.append(_Pair(payload.status_code, requests[payload.request_event_id], response))
    issues = tuple((issue.value, count) for issue, count in result.health.issues)
    if len(pairs) > 1:
        state = "ambiguous"
    elif any(issue is not HttpLogIssue.OUTSIDE_SCOPE for issue, _ in result.health.issues):
        state = "invalid"
    else:
        state = "matched" if pairs else "no-linked-exchange"
    health = {
        "status": result.health.status.value, "line_records": result.health.line_records,
        "skipped_records": result.health.skipped_records, "limit_reasons": list(evidence.limit_reasons),
        "capture_completeness": result.health.capture_completeness,
    }
    return _Independent(state, tuple(pairs), issues, health)


def _probe_status(receipt: dict[str, object] | None, *, receipt_kind: str, fixture_status: object, source: _Independent) -> str:
    if fixture_status == "invalid" or source.status == "invalid":
        return "invalid"
    if receipt is None:
        return "missing-fixture"
    if receipt["outcome"] == "unavailable":
        return "unavailable"
    if source.status in ("ambiguous", "scope-required"):
        return source.status
    if source.status != "matched":
        return "missing-independent"
    pair, = source.pairs
    return "corroborated" if receipt[receipt_kind] == pair.code else "mismatch"


def corroborate_fixture_network(
    bundle: EvidenceBundle, *, manifest_sha256: str, expected_dns_scope: tuple[NetworkNamespaceIdentity, int] | None = None,
) -> dict[str, object]:
    """Compare named protocol observations within one manifest-pinned local run."""
    report, events = _corroborate_with_events(
        bundle, manifest_sha256=manifest_sha256, expected_dns_scope=expected_dns_scope,
    )
    try:
        verify_ordinary_network_smoke_analysis(bundle, events)
    except EvidenceError as exc:
        raise FixtureNetworkCorroborationError(str(exc)) from exc
    return report


def _corroborate_with_events(
    bundle: EvidenceBundle, *, manifest_sha256: str, expected_dns_scope: tuple[NetworkNamespaceIdentity, int] | None,
) -> tuple[dict[str, object], tuple[Event, ...]]:
    """Keep the verified event stream for additional checks under the same pin."""
    if type(bundle) is not EvidenceBundle or type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
        raise FixtureNetworkCorroborationError("Corroboration requires a sealed bundle and an exact manifest SHA-256")
    manifest = bundle.manifest
    if manifest.sha256 != manifest_sha256:
        raise FixtureNetworkCorroborationError("The sealed bundle differs from the selected manifest")
    if expected_dns_scope is not None and (
        type(expected_dns_scope) is not tuple or len(expected_dns_scope) != 2
        or type(expected_dns_scope[0]) is not NetworkNamespaceIdentity
        or type(expected_dns_scope[1]) is not int or not 0 < expected_dns_scope[1] < 2**31
    ):
        raise FixtureNetworkCorroborationError("Corroboration requires an independently enrolled DNS capture namespace and interface index")
    try:
        identity = _identity(bundle)
        events = bundle.verify()
        receipts = _fixture_receipts(bundle)
        trace_exit = _trace_references(bundle, events)["recorded_exit_reference"]
    except (EvidenceError, ComparisonError) as exc:
        raise FixtureNetworkCorroborationError(str(exc)) from exc

    terminal = cast(dict[str, object] | None, receipts["terminal"])
    exit_observation = cast(dict[str, object] | None, trace_exit)
    exits = {value for value in (
        manifest.exit_code, None if terminal is None else terminal["exit_code"],
        None if exit_observation is None else cast(dict[str, object], exit_observation["payload"])["exit_code"],
    ) if value is not None}
    if len(exits) > 1:
        raise FixtureNetworkCorroborationError("The fixture terminal receipt contradicts the trace or recorded run exit")

    dns, tap_observation, tcp_tap = _matched_transport(bundle, events, expected_dns_scope)
    protocols = {}
    for kind, field, source in (
        ("dns", "rcode", dns), ("http", "status_code", _matched_http(bundle)),
    ):
        receipt = cast(dict[str, object] | None, receipts[kind])
        protocols[kind] = {
            "status": _probe_status(receipt, receipt_kind=field, fixture_status=receipts["status"], source=source),
            "fixture_receipt": receipt, "independent": source.to_dict(),
        }
    protocols["dns"]["tap_observation"] = tap_observation
    limitations = list(_LIMITATIONS)
    if tcp_tap is not None:
        limitations.append(
            "The TCP interval spans the retained SYN and SYN-ACK at the analysis TAP. "
            "It does not measure guest round-trip time or identify a specific HTTP request."
        )
    return {
        "schema_version": 1, "scope": "fixture-network-corroboration", "experiment_id": manifest.run.experiment_id,
        "manifest_sha256": manifest_sha256, "fixture": identity["fixture"], "world_sha256": identity["world_sha256"],
        "outcome": manifest.outcome.value, "cleanup": manifest.cleanup.value, "evidence_status": manifest.evidence_status.value,
        "recorded_exit_code": manifest.exit_code,
        "fixture_receipts": receipts, "trace_exit": trace_exit, **protocols, "tcp_tap": tcp_tap, "limitations": limitations,
    }, events
