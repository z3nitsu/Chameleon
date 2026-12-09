// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent } from "react";
import type { ComparisonReport, ResearchClient, RunSummary } from "./api";
import "./compare-workspace.css";
import { RunTimelines } from "./RunTimelines";

interface CompareWorkspaceProps {
  client: ResearchClient;
  runs: RunSummary[];
  onEvidence: (runId: string, eventId: string) => void;
}

type Finding = ComparisonReport["findings"][number];
type Scope = ComparisonReport["scopes"][number];
type ResultRun = ComparisonReport["baseline"]["runs"][number];
type EventReference = Finding["baseline"]["runs"][number]["references"][number];
type EvidenceHandler = CompareWorkspaceProps["onEvidence"];
type Role = "baseline" | "candidate";

interface WorldGroup {
  hash: string;
  name: string;
  runs: RunSummary[];
}

interface Draft {
  world: string;
  ids: string[];
}

type RequestState =
  | { client: ResearchClient; status: "loading" }
  | { client: ResearchClient; status: "error"; message: string }
  | { client: ResearchClient; status: "ready"; report: ComparisonReport };

const MAX_RUNS = 8;
const ROLES = ["baseline", "candidate"] as const;
const ROLE_NAMES = { baseline: "Baseline", candidate: "Candidate" };
const EMPTY_DRAFT: Draft = { world: "", ids: [] };
const FINDING_LABELS: Record<Finding["classification"], string> = {
  "baseline-only": "Baseline only",
  "candidate-only": "Candidate only",
  "observed-in-both": "Observed in both",
  indeterminate: "Indeterminate",
};
const REASON_LABELS: Record<string, string> = {
  "coverage-missing": "Coverage missing",
  "clock-domain-unqualified": "Unqualified clock",
  "fixture-completion-unconfirmed": "Completion unconfirmed",
  "observation-window-mismatch": "Observation windows differ",
  "unmatchable-observations": "Unmatchable observations",
  "possible-match-with-unknown-fields": "Possible match with unknown fields",
};
const milliseconds = new Intl.NumberFormat(undefined, { maximumFractionDigits: 3 });
const seconds = new Intl.NumberFormat(undefined, { maximumFractionDigits: 6 });

function readable(value: string) {
  return value.replaceAll("-", " ").replaceAll("_", " ");
}

function duration(microseconds: number | string) {
  if (typeof microseconds === "string") return `${microseconds} µs`;
  if (!Number.isSafeInteger(microseconds)) return "Precision unavailable";
  return Math.abs(microseconds) >= 1_000_000
    ? `${seconds.format(microseconds / 1_000_000)} s`
    : `${milliseconds.format(microseconds / 1_000)} ms`;
}

function reasonText(reason: string) {
  return REASON_LABELS[reason] ?? readable(reason);
}

function findingText(classification: string) {
  return FINDING_LABELS[classification] ?? readable(classification);
}

function worldGroups(runs: RunSummary[]): WorldGroup[] {
  const groups = new Map<string, WorldGroup>();
  const seen = new Set<string>();
  for (const run of runs) {
    if (run.availability !== "sealed" || !run.world_sha256 || !run.world || seen.has(run.experiment_id)) continue;
    seen.add(run.experiment_id);
    let group = groups.get(run.world_sha256);
    if (!group) {
      group = { hash: run.world_sha256, name: run.world, runs: [] };
      groups.set(group.hash, group);
    }
    group.runs.push(run);
  }
  return [...groups.values()].sort((left, right) =>
    left.name.localeCompare(right.name) || left.hash.localeCompare(right.hash)
  );
}

function CohortSelector({ role, groups, group, draft, other, disabled, onChange }: {
  role: Role;
  groups: WorldGroup[];
  group: WorldGroup | undefined;
  draft: Draft;
  other: string[];
  disabled: boolean;
  onChange: (draft: Draft) => void;
}) {
  const selected = new Set(draft.ids);
  const reserved = new Set(other);
  function toggle(id: string) {
    if (!group || reserved.has(id)) return;
    const ids = selected.has(id) ? draft.ids.filter((entry) => entry !== id) : [...draft.ids, id];
    if (ids.length <= MAX_RUNS) onChange({ world: group.hash, ids });
  }

  return (
    <fieldset className="compare-cohort" disabled={disabled}>
      <legend>{ROLE_NAMES[role]} <span className="subtle">{draft.ids.length} / {MAX_RUNS}</span></legend>
      <label className="field">
        World
        <select value={group?.hash ?? ""} onChange={(event) => onChange({ world: event.target.value, ids: [] })}>
          {!group && <option value="">Choose an available world</option>}
          {groups.map((item) => (
            <option key={item.hash} value={item.hash}>{readable(item.name)} · {item.hash.slice(0, 12)}</option>
          ))}
        </select>
      </label>
      {group ? (
        <ul className="compare-run-picker" aria-label={`${ROLE_NAMES[role]} runs`}>
          {group.runs.map((run) => {
            const id = run.experiment_id;
            const checked = selected.has(id);
            const assigned = reserved.has(id);
            return (
              <li key={id}>
                <label className="compare-run-option">
                  <input type="checkbox" checked={checked}
                    disabled={assigned || (!checked && selected.size === MAX_RUNS)} onChange={() => toggle(id)} />
                  <span className="compare-run-option-text">
                    <code className="mono">{id}</code>
                    <span className="subtle">
                      {run.fixture_id ?? "Fixture unavailable"} · {run.outcome ? readable(run.outcome) : "Outcome unavailable"}
                      {run.evidence_status && ` · evidence ${readable(run.evidence_status)}`}
                      {run.started_at && <> · <time dateTime={run.started_at}>{run.started_at}</time></>}
                      {assigned && ` · in ${role === "baseline" ? "candidate" : "baseline"}`}
                    </span>
                  </span>
                </label>
              </li>
            );
          })}
        </ul>
      ) : <p className="empty">Choose a world to see its sealed runs.</p>}
    </fieldset>
  );
}

function EvidenceLink({ reference, onEvidence, label }: {
  reference: EventReference;
  onEvidence: EvidenceHandler;
  label?: string;
}) {
  return (
    <button type="button" className="compare-evidence-link"
      title={`${reference.experiment_id} · ${reference.event_id} · ${reference.raw_ref.artifact_id}, offset ${reference.raw_ref.offset}, ${reference.raw_ref.length} bytes`}
      onClick={() => onEvidence(reference.experiment_id, reference.event_id)}>
      {label ?? reference.event_id}
    </button>
  );
}

function References({ references, omitted, onEvidence }: {
  references: EventReference[];
  omitted: number;
  onEvidence: EvidenceHandler;
}) {
  if (!references.length && !omitted) return null;
  return (
    <ul className="compare-references">
      {references.map((reference) => (
        <li key={reference.event_id}>
          <EvidenceLink reference={reference} onEvidence={onEvidence} />
          <span className="subtle mono">
            {reference.observed_at.timestamp} · {reference.observed_at.clock_domain} / {reference.observed_at.basis}
          </span>
        </li>
      ))}
      {omitted > 0 && <li className="subtle">{omitted} additional {omitted === 1 ? "reference" : "references"} omitted</li>}
    </ul>
  );
}

function CohortFinding({ role, cohort, onEvidence }: {
  role: Role;
  cohort: Finding["baseline"];
  onEvidence: EvidenceHandler;
}) {
  const segments = [
    { name: "Observed", count: cohort.observed_runs, style: "observed" },
    { name: "Observed absence", count: cohort.observed_absence_runs, style: "absent" },
    { name: "Indeterminate", count: cohort.indeterminate_runs, style: "unknown" },
  ];
  return (
    <section className="compare-finding-cohort" aria-label={`${ROLE_NAMES[role]} observations`}>
      <h4>{ROLE_NAMES[role]} <span className="subtle">{cohort.total_runs} {cohort.total_runs === 1 ? "run" : "runs"}</span></h4>
      <div className="compare-count-graph" aria-hidden="true">
        {segments.flatMap(({ style, count }) => Array.from({ length: Math.min(count, MAX_RUNS) }, (_, index) => (
          <span key={`${style}-${index}`} className={`compare-count-${style}`} />
        )))}
      </div>
      <dl className="compare-count-labels">
        {segments.map(({ name, count, style }) => (
          <div key={name}><dt><span aria-hidden="true" className={`compare-count-key compare-count-${style}`} />{name}</dt><dd>{count}</dd></div>
        ))}
      </dl>
      <p className="subtle compare-completeness">
        {cohort.complete_count_runs} complete counts · {cohort.complete_observed_runs} complete observations
        {cohort.observed_count_variability !== null &&
          ` · ${cohort.observed_count_variability ? "complete counts varied" : "complete counts matched"}`}
      </p>
      <ul className="compare-observations">
        {cohort.runs.map((run) => (
          <li key={run.experiment_id}>
            <code className="mono">{run.experiment_id}</code>
            <p>{readable(run.status)}
              {run.observed_count === null ? " · count unknown" : ` · ${run.observed_count} recorded`}
              {run.observed_count !== null && !run.count_complete && " · incomplete count"}
            </p>
            {run.comparison_limited_by && <p className="subtle">{reasonText(run.comparison_limited_by)}</p>}
            {run.coverage_artifact_id && <p className="mono subtle">Coverage {run.coverage_artifact_id}</p>}
            <References references={run.references} omitted={run.omitted_references} onEvidence={onEvidence} />
          </li>
        ))}
      </ul>
    </section>
  );
}

function RunCoverage({ scope, cohortRuns, onEvidence }: {
  scope: Scope;
  cohortRuns: ComparisonReport["baseline"]["runs"];
  onEvidence: EvidenceHandler;
}) {
  const runs = new Set(cohortRuns.map((run) => run.experiment_id));
  return (
    <ul className="compare-observations">
      {scope.runs.filter((run) => runs.has(run.experiment_id)).map((run) => {
        const start = run.coverage?.window_start;
        const end = run.coverage?.window_end;
        return (
          <li key={run.experiment_id}>
            <code className="mono">{run.experiment_id}</code>
            <p>Coverage {run.coverage?.status ?? "missing"}
              {run.absence_blocked_by && ` · ${reasonText(run.absence_blocked_by)}`}</p>
            {start && end && (
              <p className="subtle mono">{start.timestamp} to {end.timestamp} · {start.clock_domain} / {start.basis}</p>
            )}
            {run.coverage?.artifact_id && <p className="subtle mono">Artifact {run.coverage.artifact_id}</p>}
            {run.unmatchable_event_count > 0 && <p>{run.unmatchable_event_count} unmatchable events</p>}
            {run.distinct_keys_with_unknown_optional_fields > 0 &&
              <p>{run.distinct_keys_with_unknown_optional_fields} keys with unknown fields</p>}
            {run.normalization_limitations.map((text) => <p className="subtle" key={text}>{readable(text)}</p>)}
            <References references={run.unmatchable_examples} omitted={run.omitted_unmatchable_references}
              onEvidence={onEvidence} />
          </li>
        );
      })}
    </ul>
  );
}

function RecordedTiming({ report }: { report: ComparisonReport }) {
  const all = [...report.baseline.runs, ...report.candidate.runs];
  function graphValue(run: ResultRun) {
    const value = run.recorded_wall_duration_us;
    return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;
  }
  const scale = Math.max(0, ...all.map((run) => graphValue(run) ?? 0));
  return (
    <section className="panel">
      <div className="section-head"><h3>Recorded wall duration</h3></div>
      <p className="subtle compare-section-note">
        Runs share a zero-based scale. Durations include orchestration and can be affected by host clock changes.
      </p>
      <div className="compare-two-columns compare-timings">
        {ROLES.map((role) => (
          <div key={role}>
            <h4>{ROLE_NAMES[role]}</h4>
            {scale > 0 && <div className="compare-time-axis subtle"><span>0 ms</span><span>{duration(scale)}</span></div>}
            <ul className="compare-observations">
              {report[role].runs.map((run) => {
                const value = graphValue(run);
                return (
                  <li key={run.experiment_id}>
                    <div className="compare-duration-label">
                      <code className="mono">{run.experiment_id}</code>
                      <span>{duration(run.recorded_wall_duration_us)}</span>
                    </div>
                    {value !== null && scale > 0 &&
                      <progress aria-label={`Recorded wall duration for ${run.experiment_id}`}
                        className={`compare-duration-bar compare-${role}`} max={scale} value={value} />}
                    <p className="subtle">Outcome {readable(run.outcome)} · evidence {readable(run.evidence_status)} · cleanup {readable(run.cleanup)}
                      {run.exit_code !== null && ` · exit ${run.exit_code}`}</p>
                    {run.limitations.map((text) => <p key={text} className="subtle">{text}</p>)}
                    {run.process_resource_samples_not_aggregated > 0 &&
                      <p className="subtle">{run.process_resource_samples_not_aggregated} process samples excluded from extrema</p>}
                    {(run.omitted_limitations > 0 || run.shortened_limitations > 0) &&
                      <p className="subtle">{run.omitted_limitations} omitted and {run.shortened_limitations} shortened limitations</p>}
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </div>
    </section>
  );
}

function ComparisonResults({ client, report, onEvidence }: {
  client: ResearchClient;
  report: ComparisonReport;
  onEvidence: EvidenceHandler;
}) {
  const [classification, setClassification] = useState("all");
  const [findingIndex, setFindingIndex] = useState<number | null>(null);
  const [scopeIndex, setScopeIndex] = useState(0);
  const filtered = report.findings.map((finding, index) => ({ finding, index })).filter(
    ({ finding }) => classification === "all" || finding.classification === classification
  );
  const active = filtered.find(({ index }) => index === findingIndex) ?? filtered[0];
  const scope = report.scopes[scopeIndex];
  const matched = scope?.matched_controller_window_us;
  const resourceValue = (value: number | string) =>
    typeof value === "string" || Number.isSafeInteger(value) ? value.toLocaleString() : "See raw evidence";

  function selectFinding(finding: Finding, index: number) {
    setFindingIndex(index);
    const matchedScope = report.scopes.findIndex(
      (item) => item.collector_id === finding.collector_id && item.event_type === finding.event_type
    );
    if (matchedScope !== -1) setScopeIndex(matchedScope);
  }

  return (
    <>
      <section className="panel">
        <div className="section-head">
          <h3>Findings</h3>
          <label className="field compare-filter">
            <span>Classification</span>
            <select value={classification} onChange={(event) => setClassification(event.target.value)}>
              <option value="all">All findings</option>
              {Object.entries(FINDING_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
        </div>
        <p className="subtle compare-section-note">
          {ROLES.map((role) => (
            <span key={role}>
              {ROLE_NAMES[role]} {readable(report[role].world.name)}{" "}
              <code title={report[role].world_sha256} className="mono">{report[role].world_sha256.slice(0, 12)}</code>
              {" · "}
            </span>
          ))}
          {filtered.length} shown of {report.findings.length + report.omitted_findings}
          {report.omitted_findings > 0 && ` (${report.omitted_findings} omitted by report limits)`}
        </p>
        {active ? (
          <div className="compare-findings">
            <ul aria-label="Reported findings" className="compare-finding-list">
              {filtered.map(({ finding, index }) => (
                <li key={index}>
                  <button type="button" aria-pressed={index === active.index}
                    onClick={() => selectFinding(finding, index)}>
                    <span>{readable(finding.event_type)} <span className="subtle">· {finding.collector_id}</span></span>
                    <span className="compare-key mono">{JSON.stringify(finding.normalized)}</span>
                    <span className="subtle">{findingText(finding.classification)}</span>
                  </button>
                </li>
              ))}
            </ul>
            <div className="inspector compare-finding-detail">
              <h4>{findingText(active.finding.classification)}</h4>
              <pre className="mono compare-normalized">{JSON.stringify(active.finding.normalized, null, 2)}</pre>
              <div className="compare-two-columns">
                {ROLES.map((role) => <CohortFinding key={role} role={role} cohort={active.finding[role]} onEvidence={onEvidence} />)}
              </div>
            </div>
          </div>
        ) : <p className="empty">{report.findings.length ? "No retained findings match this filter." : "No normalized findings were retained in this report."}</p>}
        <details className="compare-limitations">
          <summary>Comparison limitations</summary>
          <ul>{report.limitations.map((text) => <li key={text}>{text}</li>)}</ul>
        </details>
      </section>
      <section className="panel">
        <div className="section-head">
          <h3>Coverage</h3>
          {scope && <label className="field compare-filter">
            <span>Scope</span>
            <select value={scopeIndex} onChange={(event) => setScopeIndex(Number(event.target.value))}>
              {report.scopes.map((item, index) => (
                <option key={index} value={index}>{item.collector_id} · {readable(item.event_type)}</option>
              ))}
            </select>
          </label>}
        </div>
        {report.omitted_scopes > 0 && <p className="subtle compare-section-note">{report.omitted_scopes} scopes omitted by report limits</p>}
        {scope ? (
          <>
            <p className="subtle compare-section-note">
              {matched
                ? `Matched controller UTC window for eligible runs starts ${duration(matched.start_offset)} from run start and lasts ${duration(matched.duration)}.`
                : "No matched controller UTC window for this scope."}
            </p>
            <div className="compare-two-columns">
              {ROLES.map((role) => (
                <div key={role}><h4>{ROLE_NAMES[role]}</h4>
                  <RunCoverage scope={scope} cohortRuns={report[role].runs} onEvidence={onEvidence} />
                </div>
              ))}
            </div>
          </>
        ) : <p className="empty">No retained coverage scopes.</p>}
      </section>
      <RunTimelines client={client} report={report} onEvidence={onEvidence} />
      <RecordedTiming report={report} />
      {(report.resource_measurements.length > 0 || report.omitted_resource_measurements > 0) &&
        <section className="panel">
          <div className="section-head"><h3>Resource measurements</h3></div>
          <p className="subtle compare-section-note">
            Extrema of available samples.
            {report.omitted_resource_measurements > 0 && ` ${report.omitted_resource_measurements} measurements omitted by report limits.`}
          </p>
          <div className="compare-table-scroll">
            <table className="data-table">
              <thead><tr><th scope="col">Run</th><th scope="col">Metric</th><th scope="col">Samples</th>
                <th scope="col">Minimum observed</th><th scope="col">Maximum observed</th></tr></thead>
              <tbody>{report.resource_measurements.map((item, index) => (
                <tr key={index}>
                  <td className="mono">{item.experiment_id}</td>
                  <td>{readable(item.metric)} <span className="subtle">· {item.collector_id} / {item.scope}</span></td>
                  <td>{item.observed_samples}</td>
                  <td><EvidenceLink reference={item.minimum_reference} onEvidence={onEvidence} label={resourceValue(item.minimum_observed)} /></td>
                  <td><EvidenceLink reference={item.maximum_reference} onEvidence={onEvidence} label={resourceValue(item.maximum_observed)} /></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </section>}
    </>
  );
}

export function CompareWorkspace({ client, runs, onEvidence }: CompareWorkspaceProps) {
  const [drafts, setDrafts] = useState<Record<Role, Draft>>({ baseline: EMPTY_DRAFT, candidate: EMPTY_DRAFT });
  const [requestState, setRequestState] = useState<RequestState | null>(null);
  const pending = useRef<AbortController | null>(null);
  const groups = useMemo(() => worldGroups(runs), [runs]);
  const chosenGroups = {
    baseline: groups.find((group) => group.hash === drafts.baseline.world) ?? groups[0],
    candidate: groups.find((group) => group.hash === drafts.candidate.world) ?? groups[1] ?? groups[0],
  };
  const selections = {
    baseline: chosenGroups.baseline?.runs.filter((run) => drafts.baseline.ids.includes(run.experiment_id)) ?? [],
    candidate: chosenGroups.candidate?.runs.filter((run) => drafts.candidate.ids.includes(run.experiment_id)) ?? [],
  };
  const fixtures = new Set([...selections.baseline, ...selections.candidate].flatMap(
    (run) => run.fixture_id ? [run.fixture_id] : []
  ));
  const fixtureConflict = fixtures.size > 1;
  const current = requestState?.client === client ? requestState : null;
  const loading = current?.status === "loading";
  const canCompare = Boolean(selections.baseline.length && selections.candidate.length && !fixtureConflict);

  useEffect(() => () => { pending.current?.abort(); }, [client]);

  function update(role: Role, draft: Draft) {
    setDrafts((previous) => ({ ...previous, [role]: draft }));
    setRequestState(null);
  }

  async function compare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canCompare || loading) return;
    const baseline = selections.baseline.map((run) => run.experiment_id);
    const candidate = selections.candidate.map((run) => run.experiment_id);
    if (new Set([...baseline, ...candidate]).size !== baseline.length + candidate.length) return;
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setRequestState({ client, status: "loading" });
    try {
      const report = await client.compare(baseline, candidate, controller.signal);
      if (!controller.signal.aborted) setRequestState({ client, status: "ready", report });
    } catch (error) {
      if (!controller.signal.aborted) setRequestState({
        client, status: "error", message: error instanceof Error ? error.message : "Comparison is unavailable.",
      });
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  }

  return (
    <div className="compare-workspace">
      <section className="panel">
        <div className="section-head"><h2>Compare runs</h2></div>
        {groups.length > 0 ? (
          <form onSubmit={compare} aria-busy={loading}>
            <div className="compare-two-columns">
              {ROLES.map((role) => <CohortSelector key={role} role={role} groups={groups} group={chosenGroups[role]}
                draft={{ ...drafts[role], ids: selections[role].map((run) => run.experiment_id) }}
                other={selections[role === "baseline" ? "candidate" : "baseline"].map((run) => run.experiment_id)}
                disabled={loading} onChange={(draft) => update(role, draft)} />)}
            </div>
            <div className="toolbar compare-submit">
              <button className="button primary" type="submit" disabled={!canCompare || loading}>
                {loading ? "Verifying evidence…" : "Compare"}
              </button>
              {fixtureConflict
                ? <p className="error" role="status">Choose runs from the same fixture.</p>
                : <p className="subtle">Use distinct runs and one effective world per cohort.</p>}
            </div>
            {current?.status === "error" && <p className="error" role="alert">{current.message}</p>}
          </form>
        ) : <p className="empty">No sealed runs are available for comparison.</p>}
      </section>
      {current?.status === "ready" && <ComparisonResults client={client} report={current.report} onEvidence={onEvidence} />}
    </div>
  );
}
