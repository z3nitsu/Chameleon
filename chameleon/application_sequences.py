# SPDX-License-Identifier: GPL-3.0-or-later
"""Ordered service observations for semantically verified application traces."""

from dataclasses import asdict

from .config import ConfigurationError, decode_json_object
from .events import DnsQuery, DnsResponse, Event, HttpRequest, HttpResponse
from .evidence import EvidenceBundle, EvidenceError
from .evidence_manifest import canonical_json
from .worlds import MAX_SERVICE_EXCHANGES


def _reference(event: Event) -> dict:
    return {
        "event_id": event.event_id,
        "source_sequence": event.source_sequence,
        "observed_at": event.observed_at.to_dict(),
        "raw_ref": event.raw_ref.to_dict(),
    }


def _exchange(bundle: EvidenceBundle, ordinal: int, request: Event, response: Event | None) -> dict:
    payload = request.payload
    if not isinstance(payload, (DnsQuery, HttpRequest)):
        raise EvidenceError("Expected an application service request")
    protocol = "dns" if isinstance(payload, DnsQuery) else "http"
    outcome = "written"
    code = None
    if response is not None:
        reply = response.payload
        if isinstance(payload, DnsQuery) and isinstance(reply, DnsResponse):
            code = reply.response_code
        elif (isinstance(payload, HttpRequest) and isinstance(reply, HttpResponse)
              and reply.request_event_id == request.event_id):
            code = reply.status_code
        else:
            raise EvidenceError("Application service request and reply disagree")

    if request.raw_ref.artifact_id == "application-retired":
        # Only the original simulator attempt can establish an intentional drop.
        # A missing response or a queue counter alone is insufficient.
        try:
            attempt = decode_json_object(bundle.inspect(request.raw_ref))
        except ConfigurationError as exc:
            raise EvidenceError("Invalid application service attempt") from exc
        protocol = attempt.get("protocol")
        outcome = attempt.get("outcome")
        if (attempt.get("attempt") != ordinal or attempt.get("code") != code
                or outcome != ("written" if response else "dropped")
                or protocol not in (("dns",) if isinstance(payload, DnsQuery) else ("http", "https"))):
            raise EvidenceError("Application service sequence disagrees with the recorded attempt")
    elif request.raw_ref.artifact_id != "application-console" or response is None:
        raise EvidenceError("Standalone application exchange lacks a recorded reply")

    return {
        "ordinal": ordinal, "protocol": protocol, "request": asdict(payload),
        "outcome": outcome, "code": code,
        "request_ref": _reference(request),
        "response_ref": _reference(response) if response is not None else None,
    }


def _run(bundle: EvidenceBundle) -> dict:
    manifest = bundle.manifest
    coverage = {
        entry.event_type.value: entry.status.value for entry in manifest.coverage
        if entry.event_type.value in ("dns-query", "dns-response", "http-request", "http-response")
    }
    # The strict comparison has already rederived this pinned event stream.
    # A request and its reply refer to the same single journal record, even
    # when several distinct records share one monotonic timestamp.
    events = iter(event for event in bundle.events()
                  if isinstance(event.payload, (DnsQuery, DnsResponse, HttpRequest, HttpResponse)))
    exchanges = []
    request = next(events, None)
    while request is not None:
        if len(exchanges) >= MAX_SERVICE_EXCHANGES:
            raise EvidenceError("Too many service observations for an application run")
        following = next(events, None)
        response = None
        if following is not None and following.raw_ref == request.raw_ref:
            response = following
            following = next(events, None)
        exchange = _exchange(bundle, len(exchanges) + 1, request, response)
        if isinstance(request.payload, HttpRequest):
            host = request.payload.host
            if not host:
                raise EvidenceError("Missing application service host")
            name = (host.removesuffix(":443") if exchange["protocol"] == "https" else host).lower()
            # Keep every earlier query, including failures. The trace cannot
            # identify which answer, if any, the application used.
            exchange["earlier_dns_ordinals"] = [
                item["ordinal"] for item in exchanges
                if item["protocol"] == "dns" and item["request"]["name"].lower() == name
            ]
        exchanges.append(exchange)
        request = following
    return {
        "experiment_id": manifest.run.experiment_id, "manifest_sha256": manifest.sha256,
        "coverage": coverage, "exchanges": exchanges,
    }


def _cohort(bundles: tuple[EvidenceBundle, ...]) -> dict:
    runs = [_run(bundle) for bundle in bundles]
    patterns: dict[bytes, dict] = {}
    missing = []
    for index, run in enumerate(runs):
        sequence = [{k: item[k] for k in ("protocol", "request", "outcome", "code")} for item in run["exchanges"]]
        if not sequence:
            missing.append(index)
            continue
        pattern = patterns.setdefault(canonical_json(sequence), {"sequence": sequence, "run_indexes": []})
        pattern["run_indexes"].append(index)
    return {"runs": runs, "patterns": list(patterns.values()), "without_exchanges": missing}


def service_sequences(baseline: tuple[EvidenceBundle, ...], candidate: tuple[EvidenceBundle, ...]) -> dict:
    """Compare recorded traces without inferring delivery, absence or cross-clock chronology."""
    return {
        "version": 1,
        "order_basis": "collector-source-sequence",
        "limitations": [
            "Patterns group exact recorded requests and service outcomes, including partial traces.",
            "A service write does not prove guest receipt. Empty traces establish no response pattern.",
            "Standalone request and reply share a send observation. Their timestamps cannot measure latency.",
            "Earlier same-name DNS queries do not establish resolution, delivery or a dependency.",
            "Clock domains are local to a run. Equal timestamps do not establish a time gap.",
        ],
        "baseline": _cohort(baseline), "candidate": _cohort(candidate),
    }


def compare_service_order(sequences: dict) -> dict:
    """Find the first ordinal with two different, unanimous recorded exchanges."""
    before, after = sequences["baseline"], sequences["candidate"]

    def patterns(cohort: dict) -> set[bytes]:
        return {canonical_json(pattern["sequence"]) for pattern in cohort["patterns"]}

    def example(cohort: dict, index: int, step: dict) -> dict:
        run = cohort["runs"][0]
        ref = run["exchanges"][index]["request_ref"]
        return {**step, "experiment_id": run["experiment_id"], "event_id": ref["event_id"],
                "raw_ref": ref["raw_ref"]}

    left, right = patterns(before), patterns(after)
    difference = None
    # Stop at the shortest trace, including empty runs. A missing exchange
    # cannot stand in for a different response or an intentional drop.
    runs = before["runs"] + after["runs"]
    common = min((len(run["exchanges"]) for run in runs), default=0)
    for i in range(common):
        a = [pattern["sequence"][i] for pattern in before["patterns"]]
        b = [pattern["sequence"][i] for pattern in after["patterns"]]
        if a[0] != b[0] and all(item == a[0] for item in a) and all(item == b[0] for item in b):
            difference = {"ordinal": i + 1, "baseline": example(before, i, a[0]), "candidate": example(after, i, b[0])}
            break
    return {
        "baseline_patterns": len(left), "candidate_patterns": len(right), "shared_patterns": len(left & right),
        "baseline_without_exchanges": before["without_exchanges"],
        "candidate_without_exchanges": after["without_exchanges"],
        "first_consistent_difference": difference,
    }
