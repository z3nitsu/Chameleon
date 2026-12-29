// SPDX-License-Identifier: GPL-3.0-or-later
import type { EvidenceSource } from "./api";
import { operations, type PlatformObservationReport } from "./platformObservations";
import { visibleText } from "./runEvidence";
import type { PinnedEvidenceSelection } from "./RunWorkspace";
import "./platform-observations.css";

const labels = { "root-start": "Process start", "root-exit": "Process exit", "file-removal": "File removal" };
const sides = ["baseline", "candidate"] as const;

export function PlatformObservationResults({ report, candidateSource, onEvidence, onExport }: {
  report: PlatformObservationReport;
  candidateSource: EvidenceSource;
  onEvidence: (selection: PinnedEvidenceSelection) => void;
  onExport: () => void;
}) {
  return <section className="panel compare-profile-results platform-observations">
    <div className="section-head">
      <h3>Platform observations</h3>
      <button className="button" type="button" onClick={onExport}>Export report JSON</button>
    </div>
    <p>Each count shows how many runs recorded the operation at least once. Linux and Windows runs are counted separately.</p>
    {report.schema_version === 1 && <p role="status">
      This earlier report can count the same Sysmon process more than once. Recompute it to check for repeated selections.
    </p>}
    <table className="data-table" aria-label="Observed runs by platform">
      <thead><tr>
        <th scope="col">Operation</th><th scope="col">Linux</th><th scope="col">Windows</th>
      </tr></thead>
      <tbody>{operations.map(operation => <tr key={operation}>
        <th scope="row">{labels[operation]}</th>
        {sides.map(side => {
          const { observed_runs: observed, total_runs: total } = report[side].summary[operation];
          return <td key={side}>
            <strong>{observed} of {total}</strong> observed
            <span className="subtle">{total - observed} unknown</span>
          </td>;
        })}
      </tr>)}</tbody>
    </table>
    <div className="compare-profile-limitations">
      <h4>Scope and limitations</h4>
      <ul>{report.limitations.map((text, index) => <li key={index}>{visibleText(text)}</li>)}</ul>
    </div>
    <div className="compare-two-columns">
      {sides.map(side => {
        const group = report[side];
        const baseline = side === "baseline";
        const platform = baseline ? "Linux" : "Windows";
        const source = baseline ? "primary" : candidateSource;
        const { id, version } = group.collector;
        return <section key={side}>
          <h4>{baseline ? "Linux · supervised application" : "Windows · selected Sysmon process"}</h4>
          <p>{baseline ? "Baseline" : "Candidate"} · {source} source · {group.world} · {id} v{version}</p>
          <details>
            <summary>Recorded SHA-256 digests</summary>
            <dl>
              <dt>Application</dt><dd className="mono">{group.application_sha256}</dd>
              <dt>Lab binding</dt><dd className="mono">{group.lab_binding_sha256}</dd>
              <dt>World</dt><dd className="mono">{group.world_sha256}</dd>
            </dl>
          </details>
          <table className="data-table" aria-label={`${platform} observations by run`}>
            {group.runs.map(run => <tbody key={run.experiment_id}>
              <tr><th scope="rowgroup" colSpan={2}>
                <code className="mono">{run.experiment_id}</code>
                <span>Outcome {run.outcome} · cleanup {run.cleanup}</span>
              </th></tr>
              {operations.map(operation => {
                const { example, coverage } = run.observations[operation];
                return <tr key={operation}>
                  <th scope="row">{labels[operation]}</th>
                  <td>
                    {example ? <button type="button" className="compare-evidence-link"
                      title={`${example.raw_ref.artifact_id}, offset ${example.raw_ref.offset}, ${example.raw_ref.length} bytes`}
                      onClick={() => onEvidence({
                        runId: run.experiment_id, manifestSha256: run.manifest_sha256, source,
                        eventId: example.event_id, rawRef: example.raw_ref,
                        anchor: { ...example, collector_id: id, collector_version: version },
                      })}>Open {example.event_id}</button> : "Unknown"}
                    <span className="subtle">Coverage {coverage}</span>
                  </td>
                </tr>;
              })}
            </tbody>)}
          </table>
        </section>;
      })}
    </div>
  </section>;
}
