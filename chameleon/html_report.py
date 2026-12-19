# SPDX-License-Identifier: GPL-3.0-or-later
"""Export an offline snapshot of a recomputed strict comparison."""

from base64 import b64encode
from collections import Counter
from hashlib import sha256
from html import escape
from io import BytesIO
import json
from pathlib import Path
import sys
from typing import Any, cast

from .comparison_verification import MAX_SAVED_REPORT_BYTES
from .config import ConfigurationError
from .evidence_manifest import EvidenceError
from .linux_file_publication import private_receipt_output
from .research_api import ResearchAPI, ResearchAPIError
from .saved_report import read_saved_report

MAX_HTML_BYTES = 16 * 1024 * 1024
_COHORTS = ("baseline", "candidate")
_LABELS = {
    "candidate-only": "Candidate only",
    "baseline-only": "Baseline only",
    "observed-in-both": "Observed in both",
    "indeterminate": "Indeterminate",
}
_STYLE = """
* { box-sizing: border-box }
body { margin: 0; color: #152e3f; background: #f3f5f5; font: 1rem/1.55 system-ui, sans-serif }
header { background: #102f40; color: white; border-bottom: .35rem solid #38c4ac }
main, header div { max-width: 72rem; margin: auto; padding: 2rem clamp(1rem, 4vw, 3rem) }
h1, h2, h3, p { margin: 0 0 .6rem; line-height: 1.4 }
h1 { font-size: clamp(1.6rem, 4vw, 2.6rem) }
h2 { margin-top: 2rem }
header p:first-child { color: #8ae6d1; text-transform: uppercase; letter-spacing: .12em; font-weight: 700 }
article, aside, dl { padding: 1rem; margin: 1rem 0; background: white; border: 1px solid #cbd6db; border-radius: .5rem }
aside { margin-top: 0; border-left: .3rem solid #bd7415; background: #fff9eb }
dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: 1rem }
dd { margin: 0; color: #036254; font: bold 2rem system-ui }
summary { cursor: pointer; color: #075e57; font-weight: bold; padding: .5rem 0 }
summary:focus-visible { outline: 3px solid #1675bc }
pre, code { white-space: pre-wrap; overflow-wrap: anywhere; font: .9rem/1.5 monospace }
pre { background: #edf3f5; padding: .8rem; border-radius: .3rem }
table { width: 100%; border-collapse: collapse; text-align: left; overflow-wrap: anywhere }
th, td { border-bottom: 1px solid #d5dfe4; padding: .45rem .35rem }
caption { text-align: left; font-weight: bold }
@media print { body, header { background: white; color: black } header p:first-child { color: black } }
"""
_STYLE_HASH = b64encode(sha256(_STYLE.encode()).digest()).decode("ascii")


def _text(value: str) -> str:
    # Make control and bidirectional characters visible even in plain labels.
    return escape(json.dumps(value, ensure_ascii=True)[1:-1])


def _record(value: object) -> str:
    return "<pre>" + escape(json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2)) + "</pre>"


def _render(report: dict[str, Any], digest: str) -> bytes:
    output = BytesIO()

    def emit(fragment: str) -> None:
        raw = fragment.encode("utf-8")
        if output.tell() + len(raw) > MAX_HTML_BYTES:
            raise ConfigurationError("The comparison exceeds the HTML export byte limit.")
        output.write(raw)

    emit(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Strict comparison | Chameleon</title><style>{_STYLE}</style></head>
<body><header><div><p>Chameleon / Strict comparison</p>
<h1>{_text(report['baseline']['world']['name'])} vs {_text(report['candidate']['world']['name'])}</h1>
<p>{len(report['baseline']['runs'])} baseline runs &middot; {len(report['candidate']['runs'])} candidate runs</p>
<p>Recomputed from sealed evidence at export. Saved report SHA-256<br><code>{_text(digest)}</code></p>
</div></header><main><aside><h2>Interpretation and limits</h2>
<p>These observations cannot establish causation. An indeterminate result leaves presence or absence unresolved.
This offline copy does not recheck evidence when opened. Treat its contents as sensitive.</p><ul>""")
    for limitation in report["limitations"]:
        emit(f"<li>{_text(limitation)}</li>")
    emit("</ul></aside>")
    if "application_network" in report:
        network = report["application_network"]
        emit(f"<h2>Application network</h2><p>{_text(network['environment'])} / {_text(network['machine'])}"
             f" &middot; {_text(network['layer'])} shaping</p>")
        emit("<p>Simulator writes do not establish guest delivery. Queue counts include all guest loopback traffic.</p>")
        for index, row in enumerate(network["runs"]):
            role = "Baseline" if index < len(report["baseline"]["runs"]) else "Candidate"
            emit(f"<article><h3>{role} &middot; {_text(row['experiment_id'])}</h3>")
            emit(f"<p>{row['delay_ms']} ms delay &middot; {row['loss_percent']}% loss &middot; seed {row['seed']}</p>")
            starts = "unavailable" if row["tls_starts"] is None else row["tls_starts"]
            emit(f"<p>Simulator &middot; {row['requests']} requests, {row['written']} responses written, "
                 f"{row['dropped']} responses dropped &middot; TLS starts {starts}</p>")
            if queue := row["packet_queue"]:
                emit(f"<p>Guest queue &middot; {queue['sent']} sent, {queue['dropped']} dropped, {queue['queued']} queued</p>")
            emit("<details><summary>Session and group plan</summary>" + _record(row) + "</details></article>")
    if "application_responses" in report:
        emit("<h2>Guest service responses</h2><p>Codes reported for the same request. "
             "A missing observation leaves the comparison unresolved.</p>")
        for row in report["application_responses"]:
            label = "HTTPS response" if row["request"].get("host", "").endswith(":443") else row["event_type"]
            emit(f"<article><h3>{_text(label)}</h3>")
            emit(_record(row["request"]))
            for side in _COHORTS:
                codes = ", ".join(str(item["code"]) for item in row[side]) or "No observation"
                emit(f"<p>{side.capitalize()} ({_text(report[side]['world']['name'])}) &middot; {_text(codes)}</p>")
            emit("<details><summary>Run counts and response references</summary>")
            emit(_record(row))
            emit("</details></article>")
    emit("<h2>Retained findings</h2><dl>")
    counts = Counter(row["classification"] for row in report["findings"])
    for key, label in _LABELS.items():
        emit(f"<div><dt>{label}</dt><dd>{counts[key]}</dd></div>")
    emit("</dl><p><strong>Omitted from the saved comparison</strong></p><ul>")
    for key in ("findings", "scopes", "resource_measurements", "broker_measurements"):
        if key in report:
            emit(f"<li>{key.replace('_', ' ').capitalize()} &middot; {report['omitted_' + key]}</li>")
    emit("</ul><p>Expand each record for per-run counts, coverage limits, event IDs and raw byte references. "
         "Counts of omitted references appear with each run. Text uses JSON escapes for non-ASCII characters.</p>")
    for index, finding in enumerate(report["findings"], 1):
        emit(f"<article><h3>{index}. {_text(finding['event_type'])} &middot; {_LABELS[finding['classification']]}</h3>"
             f"<p>Collector <code>{_text(finding['collector_id'])}</code></p>")
        emit(_record(finding["normalized"]))
        emit("<table><caption>Runs by observation status</caption><thead><tr>"
             "<th scope='col'>Cohort</th><th scope='col'>Observed</th><th scope='col'>Observed absence</th>"
             "<th scope='col'>Indeterminate</th></tr></thead><tbody>")
        for side in _COHORTS:
            cohort = finding[side]
            emit(f"<tr><th scope='row'>{side.capitalize()}</th><td>{cohort['observed_runs']}</td>"
                 f"<td>{cohort['observed_absence_runs']}</td><td>{cohort['indeterminate_runs']}</td></tr>")
        emit("</tbody></table><details><summary>Counts and event references</summary>"
             "<p>Matched controller window in microseconds (null if unmatched)</p>")
        emit(_record(finding["matched_controller_window_us"]))
        for side in _COHORTS:
            emit(f"<h4>{side.capitalize()}</h4>")
            emit(_record(finding[side]))
        emit("</details></article>")
    emit(f"<h2>Provenance</h2><p>Comparison schema {report['schema_version']} &middot; "
         f"Normalization version {report['normalization_version']}</p>"
         "<details><summary>Fixture, lab and collection policy</summary>")
    emit(_record(report["comparison_identity"]))
    emit("</details>")
    for side in _COHORTS:
        cohort = report[side]
        emit(f"<article><h3>{side.capitalize()}</h3><p>World SHA-256 <code>{_text(cohort['world_sha256'])}</code></p>"
             "<details><summary>World settings</summary>")
        emit(_record(cohort["world"]))
        emit("</details>")
        for run in cohort["runs"]:
            emit(f"<details><summary><code>{_text(run['experiment_id'])}</code> &middot; "
                 f"{_text(run['outcome'])} &middot; evidence {_text(run['evidence_status'])}</summary>")
            emit(_record(run))
            emit("</details>")
        emit("</article>")
    emit("<h2>Coverage and measurements</h2>")
    for key in ("scopes", "resource_measurements", "broker_measurements"):
        if key in report:
            emit(f"<details><summary>{key.replace('_', ' ').capitalize()} ({len(report[key])})</summary>")
            for record in report[key]:
                emit(_record(record))
            emit("</details>")
    emit("</main></body></html>\n")
    return output.getvalue()


def _verified_html(report: Path, root: Path, candidate_root: Path | None) -> tuple[str, bytes]:
    try:
        raw = read_saved_report(report, MAX_SAVED_REPORT_BYTES)
        verified = ResearchAPI(root, candidate_root=candidate_root).verify_saved_report(
            raw, candidate_source="candidate" if candidate_root is not None else "primary",
        )
    except (EvidenceError, ResearchAPIError) as exc:
        raise ConfigurationError(str(exc)) from None
    if verified["kind"] != "strict":
        raise ConfigurationError("HTML export supports only strict comparisons.")
    digest = cast(str, verified["report_sha256"])
    return digest, _render(cast(dict[str, Any], verified["report"]), digest)


def export_html_report(
    report: Path, root: Path, destination: Path, *, candidate_root: Path | None = None,
) -> dict[str, object]:
    """Publish once in a private Linux directory outside the trusted evidence roots."""
    if destination.suffix.lower() != ".html":
        raise ConfigurationError("Choose a new .html file for the comparison.")
    if sys.platform != "linux":
        raise ConfigurationError("Private HTML publication requires Linux.")
    try:
        target = destination.absolute()
        with private_receipt_output(target) as publish:
            for source in (root, candidate_root):
                if source is not None and any(parent.samefile(source) for parent in target.parents):
                    raise ConfigurationError("Choose an HTML destination outside both evidence roots.")
            digest, html = _verified_html(report, root, candidate_root)
            publish(html)
    except (EvidenceError, OSError, RuntimeError) as exc:
        raise ConfigurationError("HTML publication requires a new file in a private 0700 directory.") from exc
    return {
        "ok": True, "kind": "strict", "report_sha256": digest,
        "html_sha256": sha256(html).hexdigest(), "html_bytes": len(html),
    }
