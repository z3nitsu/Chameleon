// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react";
import type { ComparisonReport, EventReference } from "./api";
import type { CampaignPosition } from "./CompareWorkspace";
import type { TimelineFocus } from "./RunTimelines";
import "./finding-graph.css";

type Finding = ComparisonReport["findings"][number];
type Role = "baseline" | "candidate";
type Choice = { run: number; event: number };
const roles = ["baseline", "candidate"] as const;
const labels = { baseline: "Baseline", candidate: "Candidate" };

type Positions = ReadonlyMap<string, CampaignPosition>;

export function positionLabel(position: CampaignPosition) {
  return `Session ${position.session} · Repetition ${position.repetition} · ${position.machine}`;
}

export function orderedRuns(cohort: Finding["baseline"], positions?: Positions) {
  // Presentation follows the schedule. Evidence and manifest lookups use the original index.
  const rows = cohort.runs.map((run, index) => ({ run, index, position: positions?.get(run.experiment_id) }));
  if (positions) rows.sort((a, b) => a.position!.session - b.position!.session);
  return rows;
}

function firstChoices(finding: Finding, positions?: Positions) {
  function initialChoice(role: Role): Choice {
    const rows = orderedRuns(finding[role], positions);
    const first = rows.find(({ run }) => run.references.length > 0) ?? rows[0];
    return { run: first.index, event: 0 };
  }
  return { baseline: initialChoice("baseline"), candidate: initialChoice("candidate") };
}

export function findingTimeline(report: ComparisonReport, finding: Finding, positions?: Positions,
  choices = firstChoices(finding, positions)): TimelineFocus | null {
  const focus: TimelineFocus = {};
  const collector = report.comparison_identity.collectors.find(item => item.id === finding.collector_id)!;
  for (const role of roles) {
    const { run, event } = choices[role];
    const reference = finding[role].runs[run].references[event];
    if (reference) focus[role] = {
      ...reference, event_type: finding.event_type, collector_id: collector.id, collector_version: collector.version,
    };
  }
  return focus.baseline || focus.candidate ? focus : null;
}

type Observation = Finding["baseline"]["runs"][number];

function status(row: Observation) {
  if (row.status === "observed-absence") return "Observed absence";
  if (row.status === "indeterminate") return "Indeterminate";
  return `${row.observed_count} recorded${row.count_complete ? "" : " · incomplete count"}`;
}

export function FindingEvidenceGraph({ report, finding, positions, onEvidence, onTimeline, reasonText }: {
  positions?: Positions;
  report: ComparisonReport;
  finding: Finding;
  onEvidence: (reference: EventReference) => void;
  onTimeline: (focus: TimelineFocus) => void;
  reasonText: (reason: string) => string;
}) {
  const [choices, setChoices] = useState(() => firstChoices(finding, positions));
  const collector = report.comparison_identity.collectors.find(item => item.id === finding.collector_id)!;
  const focus = findingTimeline(report, finding, positions, choices);
  const anchors = focus ? Object.keys(focus).length : 0;

  return <section className="finding-graph" aria-label="Finding evidence graph">
    <div className="finding-root">
      <strong>{finding.event_type.replaceAll("-", " ")}</strong>
      <span className="mono">{collector.id} · {collector.version}</span>
    </div>
    <div className="finding-branches">
      {roles.map(role => {
        const cohort = finding[role];
        const { run, event } = choices[role];
        const row = cohort.runs[run];
        const position = positions?.get(row.experiment_id);
        const metadata = report[role].runs[run];
        const link = row.references[event];
        const label = labels[role];
        const change = (selection: Choice) => setChoices(current => ({ ...current, [role]: selection }));
        return <section key={role} className={`finding-branch finding-${role}`} aria-label={`${label} evidence`}>
          <div className="finding-cohort">
            <h5>{label} <span>{cohort.observed_runs} of {cohort.total_runs} observed</span></h5>
            <div className="subtle">{report[role].world.name}</div>
            <div className="finding-runs" role="group" aria-label={`${label} runs`}>
              {orderedRuns(cohort, positions).map(({ run: item, index }, ordinal) => (
                <button key={item.experiment_id} type="button" aria-pressed={run === index}
                  aria-label={`${label} run ${ordinal + 1} · ${status(item)}`} title={item.experiment_id}
                  className={`finding-run finding-${item.status}`} onClick={() => change({ run: index, event: 0 })}>
                  <span>{label[0]}{ordinal + 1}</span>
                  <strong>{item.observed_count ?? "?"}{item.observed_count !== null && !item.count_complete && "+"}</strong>
                </button>
              ))}
            </div>
          </div>
          <div className="finding-node">
            <strong aria-live="polite">{label[0]}{position?.repetition ?? run + 1} · {status(row)}</strong>
            {position && <p>{positionLabel(position)}</p>}
            <code>{row.experiment_id}</code>
            <details>
              <summary>Manifest SHA-256</summary>
              <code>{metadata.manifest_sha256}</code>
            </details>
            {row.comparison_limited_by && <p>{reasonText(row.comparison_limited_by)}</p>}
            {row.coverage_artifact_id && <p className="subtle">Coverage · {row.coverage_artifact_id}</p>}
          </div>
          {link && <>
            <div className="finding-node">
              <div className="finding-events" role="group" aria-label={`${label} events`}>
                {row.references.map((ref, index) => (
                  <button type="button" key={ref.event_id} aria-pressed={event === index}
                    onClick={() => change({ run, event: index })}>Event {index + 1}</button>
                ))}
              </div>
              <code>{link.event_id}</code>
              <code className="subtle">{link.observed_at.timestamp} · {link.observed_at.clock_domain} / {link.observed_at.basis}</code>
              {row.omitted_references > 0 && <p className="subtle">{row.omitted_references} more omitted from the report</p>}
            </div>
            <button type="button" className="finding-node finding-artifact" onClick={() => onEvidence(link)}
              aria-label={`Inspect ${label.toLowerCase()} bytes for ${link.event_id}`}>
              <strong>Inspect raw bytes <span aria-hidden="true">↗</span></strong>
              <code>{link.raw_ref.artifact_id}</code>
              <span>Offset {link.raw_ref.offset} · {link.raw_ref.length} bytes</span>
            </button>
          </>}
        </section>;
      })}
    </div>
    <div className="finding-actions">
      <p className="subtle">Run counts · 0 observed absence · ? unknown · + incomplete</p>
      <button type="button" className="button" disabled={!anchors} aria-controls="comparison-run-timelines"
        onClick={() => focus && onTimeline(focus)}>
        {anchors === 2 ? "Compare selected events" : anchors === 1 ? "View selected event timeline" : "No event selected"}
      </button>
    </div>
  </section>;
}
