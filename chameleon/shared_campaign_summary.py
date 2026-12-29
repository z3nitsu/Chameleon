# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded projections of reproduced shared campaign comparisons."""

from collections import Counter

from .application_sequences import compare_service_order, service_sequences
from .application_services import RESPONSE_FIELDS, SHAPING_FIELDS
from .comparison import MAX_REPORT_BYTES
from .config import ConfigurationError
from .evidence import EvidenceBundle
from .evidence_manifest import canonical_json


def _cohort(report: dict, side: str) -> dict:
    # Match by experiment ID. Strict comparisons sort by ID, while sessions
    # in the campaign index follow launch order.
    files = {item["experiment_id"]: item for scope in report["scopes"] if scope["event_type"] == "file-create"
             for item in scope["runs"]}
    network = {item["experiment_id"]: item for item in report.get("application_network", {}).get("runs", ())}
    runs = []
    for run in report[side]["runs"]:
        experiment = run["experiment_id"]
        scope = files.get(experiment)
        facts = network.get(experiment)
        runs.append({
            **{key: run[key] for key in (
                "experiment_id", "manifest_sha256", "outcome", "exit_code", "cleanup", "evidence_status",
            )},
            "file_create_coverage": (scope["coverage"] or {}).get("status") if scope else None,
            "file_create_absence_blocked_by": scope["absence_blocked_by"] if scope else "scope-not-retained",
            "simulator": {k: facts[k] for k in ("requests", "written", "dropped", "tls_starts")} if facts else None,
        })
    return {"world_sha256": report[side]["world_sha256"], "runs": runs}


def _response_example(rows: list[dict], other: list[dict]) -> dict:
    # Prefer a code exclusive to this side. With overlapping sets the first
    # entries on each side might otherwise show exactly the same code.
    common = {item["code"] for item in other}
    selected = next((item for item in rows if item["code"] not in common), rows[0])
    run = selected["runs"][0]
    return {
        "codes": [{"code": item["code"], "observed_runs": len(item["runs"])} for item in rows],
        "example": {"code": selected["code"], "experiment_id": run["experiment_id"],
                    "event_id": run["example"]["event_id"], "raw_ref": run["example"]["raw_ref"]},
    }


def _responses(rows: list[dict]) -> dict:
    result = {"different_code_sets": 0, "same_code_sets": 0, "unpaired": 0, "first_difference": None}
    for i, row in enumerate(rows):
        differs = row["observed_codes_differ"]
        if differs is None:
            result["unpaired"] += 1
        elif not differs:
            result["same_code_sets"] += 1
        else:
            result["different_code_sets"] += 1
            if result["first_difference"] is None:
                result["first_difference"] = {
                    "source": f"/application_responses/{i}", "event_type": row["event_type"],
                    "request": row["request"],
                    "baseline": _response_example(row["baseline"], row["candidate"]),
                    "candidate": _response_example(row["candidate"], row["baseline"]),
                }
    return result


def _findings(report: dict) -> dict:
    rows = report["findings"]
    counts = Counter(row["classification"] for row in rows)
    example = None
    for i, row in enumerate(rows):
        if row["classification"] == "indeterminate":
            example = {"source": f"/findings/{i}", "event_type": row["event_type"]}
            for side in ("baseline", "candidate"):
                cohort = row[side]
                example[side] = {
                    **{key: cohort[key] for key in ("observed_runs", "observed_absence_runs", "indeterminate_runs")},
                    "indeterminate_reasons": dict(Counter(
                        run["comparison_limited_by"] for run in cohort["runs"] if run["status"] == "indeterminate"
                    )),
                }
            break
    return {"retained": dict(counts), "omitted": report["omitted_findings"], "first_indeterminate": example}


def _policy(group: dict, machine: str) -> dict:
    service = group["machines"][machine]["plan"]["service"]
    fields = SHAPING_FIELDS | RESPONSE_FIELDS | {"broken", "http_outage"}
    return {key: service[key] for key in fields if key in service}


class SharedSummary:
    """Hold compact projections privately until the campaign index and inventories match."""

    def __init__(self) -> None:
        self._reports: dict[str, dict] = {}

    def collect(self, digest: str, report: dict, baseline: list[EvidenceBundle], candidate: list[EvidenceBundle]) -> None:
        # The cohort lists follow the session schedule. Resolve pattern indexes
        # against the exact experiment and manifest order of the strict report.
        def ordered(side: str, bundles: list[EvidenceBundle]) -> tuple[EvidenceBundle, ...]:
            by_pin = {(b.manifest.run.experiment_id, b.manifest.sha256): b for b in bundles}
            return tuple(by_pin[r["experiment_id"], r["manifest_sha256"]] for r in report[side]["runs"])

        sequences = service_sequences(ordered("baseline", baseline), ordered("candidate", candidate))
        self._reports[digest] = {
            "baseline": _cohort(report, "baseline"), "candidate": _cohort(report, "candidate"),
            "responses": _responses(report["application_responses"]), "findings": _findings(report),
            "service_order": compare_service_order(sequences),
            "omitted_scopes": report["omitted_scopes"],
        }

    def finish(self, plan: dict, index: dict, campaign_sha256: str) -> dict:
        comparisons = []
        for pair in index["comparisons"]:
            machine = pair["machine"]
            report = self._reports[pair["report_sha256"]]
            before, after = (plan["groups"][pair[side + "_group"] - 1] for side in ("baseline", "candidate"))
            original, current = _policy(before, machine), _policy(after, machine)
            guest = before["machines"][machine]["plan"]
            comparisons.append({
                **pair, **report, "application_sha256": guest["application_sha256"],
                "layer": "packet" if "scheduler" in guest else "response",
                "policy_changed": original != current,
                "baseline": {**report["baseline"], "policy": original},
                "candidate": {**report["candidate"], "policy": current},
            })
        summary = {
            "ok": True, "execution_allowed": False, "schema_version": 1, "kind": "shared-summary",
            "campaign_sha256": campaign_sha256, "plan_sha256": index["plan_sha256"], "repeat": plan["repeat"],
            "comparisons": comparisons,
            "limitations": [
                "Policy changes are local to each machine. Peers may differ even when this policy is unchanged.",
                "Code sets describe simulator writes. Unpaired observations and missing events cannot prove absence.",
                "A run may contribute to several codes. Writes do not prove guest delivery or causality.",
                "Order compares recorded exchanges, including partial traces. Missing exchanges cannot prove a change.",
                "Only retained findings are counted. Follow source pointers in the pinned JSON comparison.",
            ],
        }
        if len(canonical_json(summary)) + 1 > MAX_REPORT_BYTES:  # Include the CLI's final LF.
            raise ConfigurationError("Shared campaign summary exceeds its size limit")
        return summary
