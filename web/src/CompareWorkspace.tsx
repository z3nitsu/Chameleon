// SPDX-License-Identifier: GPL-3.0-or-later
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { presenceChange } from "./comparisonFindings";
import { OfflineWindowsNotice } from "./OfflineWindowsNotice";
import { downloadReport } from "./downloadReport";
import { isDigest, SYNTHETIC_COMPARISON_FIXTURE } from "./api";
import type {
  ComparisonReport, EvidenceSource, FixtureProfileReport, RecordedWorldSelection, ReportDocument, ResearchClient, RunSummary, VerifiedSavedReport,
} from "./api";
import "./compare-workspace.css";
import { FixtureProfileResults } from "./FixtureProfileResults";
import { PlatformObservationResults } from "./PlatformObservationResults";
import type { PlatformObservationReport } from "./platformObservations";
import type { PinnedEvidenceSelection } from "./RunWorkspace";
import { FindingEvidenceGraph, findingTimeline, orderedRuns, positionLabel } from "./FindingEvidenceGraph";
import { RunTimelines, type TimelineFocus } from "./RunTimelines";

interface CompareWorkspaceProps {
  client: ResearchClient;
  runs: RunSummary[];
  onEvidence: (selection: PinnedEvidenceSelection) => void;
  onOpenWorld: (selection: RecordedWorldSelection) => void;
}

export interface CampaignPosition {
  session: number;
  repetition: number;
  machine: string;
}

type Finding = ComparisonReport["findings"][number];
type Scope = ComparisonReport["scopes"][number];
type ResultRun = ComparisonReport["baseline"]["runs"][number];
type EventReference = Finding["baseline"]["runs"][number]["references"][number];
type EvidenceHandler = (reference: EventReference) => void;
type Role = "baseline" | "candidate";
type ComparisonMode = VerifiedSavedReport["kind"];

interface WorldGroup {
  hash: string;
  name: string;
  runs: RunSummary[];
}

interface Draft {
  world: string;
  runs: RunSummary[];
}

type ReadyReport = { candidateSource: EvidenceSource; reopened?: boolean } & (
  | { status: "strict-ready"; document: ReportDocument<ComparisonReport> }
  | { status: "profiles-ready"; document: ReportDocument<FixtureProfileReport> }
  | { status: "platforms-ready"; document: ReportDocument<PlatformObservationReport> }
);

type RequestState = { client: ResearchClient; mode: ComparisonMode } & (
  | { status: "loading"; action: "compare" | "open" }
  | { status: "error"; message: string }
  | ReadyReport
);

interface ComparisonInventory {
  client: ResearchClient;
  mode: ComparisonMode;
  runs: RunSummary[];
  cursor: string | null;
  pages: number;
  loading: boolean;
  error: string;
}

const MAX_RUNS = 8;
const INVENTORY_PAGE_SIZE = 20;
const MAX_INVENTORY_PAGES = Math.ceil(512 / INVENTORY_PAGE_SIZE);
const ROLES = ["baseline", "candidate"] as const;
const ROLE_NAMES = { baseline: "Baseline", candidate: "Candidate" };
const EMPTY_DRAFT: Draft = { world: "", runs: [] };
const EMPTY_COHORTS = { baseline: EMPTY_DRAFT, candidate: EMPTY_DRAFT };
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
    if (run.availability !== "sealed" || !isDigest(run.manifest_sha256) || !run.world_sha256 || !run.world || seen.has(run.experiment_id)) continue;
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

function eligibleRun(run: RunSummary, mode: ComparisonMode, source: EvidenceSource) {
  if (run.availability !== "sealed") return false;
  if (mode === "fixture-profiles") return run.fixture_id === "network-smoke";
  if (mode !== "platform-observations" || run.collectors?.length !== 1) return false;
  const collector = run.collectors[0];
  return source === "primary"
    ? run.fixture_id === "application-guest" && collector?.id === "application-trace"
    : run.fixture_id === "windows-observations" && collector?.id === "windows-trace" && collector.version === "2";
}

function useComparisonInventory(client: ResearchClient, source: EvidenceSource, mode: ComparisonMode) {
  const [inventory, setInventory] = useState<ComparisonInventory | null>(null);
  const pending = useRef<AbortController | null>(null);

  const requestPage = useCallback(async (previous: ComparisonInventory | null) => {
    if (pending.current || (previous && previous.pages >= MAX_INVENTORY_PAGES)) return;
    const controller = new AbortController();
    pending.current = controller;
    const current = previous ?? { client, mode, runs: [], cursor: null, pages: 0, loading: false, error: "" };
    setInventory({ ...current, loading: true, error: "" });
    try {
      const page = await client.listRuns(current.cursor ?? undefined, controller.signal, source);
      if (page.runs.length > INVENTORY_PAGE_SIZE || (page.next_cursor !== null && page.next_cursor === current.cursor)) {
        throw new Error("The run inventory page exceeds its limit or did not advance.");
      }
      const runs = new Map(current.runs.map((run) => [run.experiment_id, run]));
      for (const run of page.runs) {
        if (eligibleRun(run, mode, source)) runs.set(run.experiment_id, run);
      }
      if (!controller.signal.aborted) setInventory({
        client, mode, runs: [...runs.values()], cursor: page.next_cursor, pages: current.pages + 1, loading: false, error: "",
      });
    } catch (error) {
      if (!controller.signal.aborted) setInventory({
        ...current, loading: false, error: error instanceof Error ? error.message : "Run inventory is unavailable.",
      });
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  }, [client, mode, source]);

  useEffect(() => {
    if (mode === "strict") {
      // Keep the draft's manifest pins, but never offer an old inventory on re-entry.
      setInventory(null);
      return;
    }
    void requestPage(null);
    return () => {
      pending.current?.abort();
      pending.current = null;
    };
  }, [mode, requestPage]);

  const current = inventory?.client === client && inventory.mode === mode ? inventory : null;
  return { inventory: current, loadMore: () => void requestPage(current) };
}

function InventoryControls({ role, inventory, loadMore }: {
  role: Role;
  inventory: ComparisonInventory | null;
  loadMore: () => void;
}) {
  if (!inventory || inventory.loading) return <p className="subtle" role="status">Loading {role} runs…</p>;
  if (inventory.error) return <div className="compare-profile-page">
    <p className="error" role="alert">{inventory.error}</p>
    <button className="button" type="button" onClick={loadMore}>Retry {role} inventory</button>
  </div>;
  if (inventory.cursor === null) return null;
  if (inventory.pages >= MAX_INVENTORY_PAGES) return <p className="subtle">The {role} inventory reached its scan limit.</p>;
  return <div className="compare-profile-page">
    <button className="button" type="button" onClick={loadMore}>Load more {role} runs</button>
  </div>;
}

function CohortSelector({ role, groups, group, draft, other, disabled, onChange, pagination }: {
  role: Role;
  groups: WorldGroup[];
  group: WorldGroup | undefined;
  draft: Draft;
  other: string[];
  disabled: boolean;
  onChange: (draft: Draft) => void;
  pagination?: ReactNode;
}) {
  const selected = new Set(draft.runs.map((run) => run.experiment_id));
  const reserved = new Set(other);
  function toggle(run: RunSummary) {
    const id = run.experiment_id;
    if (!group || reserved.has(id)) return;
    const runs = selected.has(id) ? draft.runs.filter((entry) => entry.experiment_id !== id) : [...draft.runs, run];
    if (runs.length <= MAX_RUNS) onChange({ world: group.hash, runs });
  }

  return (
    <fieldset className="compare-cohort" disabled={disabled}>
      <legend>{ROLE_NAMES[role]} <span className="subtle">{draft.runs.length} / {MAX_RUNS}</span></legend>
      <label className="field">
        World
        <select value={group?.hash ?? ""} onChange={(event) => onChange({ world: event.target.value, runs: [] })}>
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
                    disabled={assigned || (!checked && selected.size === MAX_RUNS)} onChange={() => toggle(run)} />
                  <span className="compare-run-option-text">
                    <code className="mono">{id}</code>
                    <span className="subtle">
                      {run.fixture_id === SYNTHETIC_COMPARISON_FIXTURE ? <strong>Synthetic demo</strong> : run.fixture_id ?? "Fixture unavailable"} · {run.outcome ? readable(run.outcome) : "Outcome unavailable"}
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
      ) : <p className="empty">{pagination ? "No selectable world in the loaded pages." : "Choose a world to see its sealed runs."}</p>}
      {pagination}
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
      onClick={() => onEvidence(reference)}>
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

function presenceRange(lower: number, upper: number, denominator: number, signed = false) {
  const fraction = (n: number) => `${n < 0 ? "−" : signed && n > 0 ? "+" : ""}${Math.abs(n)}/${denominator}`;
  return lower === upper ? fraction(lower) : `${fraction(lower)} to ${fraction(upper)}`;
}

function FindingPresence({ finding }: { finding: Finding }) {
  const change = presenceChange(finding);
  return (
    <section className="compare-presence" aria-label="Presence across runs">
      <h4>Presence across runs</h4>
      <div className="compare-presence-values">
        {ROLES.map(role => {
          const { observed_runs, indeterminate_runs, total_runs } = finding[role];
          return <strong key={role}>{ROLE_NAMES[role]} {presenceRange(observed_runs, observed_runs + indeterminate_runs, total_runs)}</strong>;
        })}
        <strong>Change {presenceRange(change.lower, change.upper, change.denominator, true)}</strong>
      </div>
      <p className="subtle">
        Change is the candidate fraction minus the baseline fraction across all selected runs.
        {change.lower !== change.upper && " Missing evidence leaves some runs indeterminate. Ranges include every possible outcome for those runs."}
        {" "}Equal fractions can hide differences in counts or order.
      </p>
    </section>
  );
}

function CohortFinding({ role, cohort, onEvidence, positions }: {
  positions?: ReadonlyMap<string, CampaignPosition>;
  role: Role;
  cohort: Finding["baseline"];
  onEvidence: EvidenceHandler;
}) {
  const observations = orderedRuns(cohort, positions);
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
        {observations.map(({ run, position }) => (
          <li key={run.experiment_id}>
            {position && <p><strong>{positionLabel(position)}</strong></p>}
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

function ApplicationNetwork({ report }: { report: ComparisonReport }) {
  const network = report.application_network;
  if (!network) return null;
  const packet = network.layer === "packet";
  return <section className="panel" aria-label="Application network">
    <div className="section-head"><h3>Application network</h3></div>
    <p className="subtle compare-section-note">
      {packet ? "Packet shaping" : "Response shaping"} · Environment <code>{network.environment}</code> · Machine <code>{network.machine}</code>
    </p>
    <p className="subtle compare-section-note">
      Simulator writes do not confirm delivery.{" "}
      {packet ? "Delay and loss apply to all guest loopback packets. Packets still queued at the final sample have unknown outcomes."
        : "Delay and loss apply to simulator replies only."}
    </p>
    <div className="compare-table-scroll" role="region" aria-label="Application network measurements" tabIndex={0}>
      <table className="data-table" aria-label="Application network by run">
        <thead><tr>
          <th scope="col">Run</th><th scope="col">Configured shaping</th>
          <th scope="col">Simulator</th><th scope="col">Simulator replies</th>
          {packet && <th scope="col">Guest packet queue</th>}
        </tr></thead>
        <tbody>{network.runs.map((row, index) => (
          <tr key={row.experiment_id}>
            <th scope="row">
              {index < report.baseline.runs.length ? "Baseline" : "Candidate"} · <code>{row.experiment_id.slice(0, 8)}</code>
              <details><summary>Run identifiers</summary>
                <div>Run <code>{row.experiment_id}</code></div>
                <div>Session <code>{row.session}</code></div>
                <div>Group SHA-256 <code>{row.group_sha256}</code></div>
              </details>
            </th>
            <td>{row.delay_ms} ms delay · {row.loss_percent}% loss<div className="subtle">Seed {row.seed}</div></td>
            <td>{row.requests} requests<div className="subtle">TLS starts · {row.tls_starts ?? "Unrecorded"}</div></td>
            <td>{row.written} written · {row.dropped} dropped</td>
            {row.packet_queue && <td>{row.packet_queue.sent} sent · {row.packet_queue.dropped} dropped
              <div className="subtle">{row.packet_queue.queued} still queued</div>
            </td>}
          </tr>
        ))}</tbody>
      </table>
    </div>
  </section>;
}

function BrokerMeasurements({ report, onEvidence }: { report: ComparisonReport; onEvidence: EvidenceHandler }) {
  if (report.schema_version !== 2) return null;
  const { broker_measurements: rows, omitted_broker_measurements: omitted } = report;
  if (rows.length === 0 && omitted === 0) return null;
  const baselineRunIds = new Set(report.baseline.runs.map((run) => run.experiment_id));
  return (
    <section className="panel">
      <div className="section-head"><h3>Broker measurements</h3></div>
      <p className="subtle compare-section-note">
        Counts and wait ranges describe retained broker observations.
        {omitted > 0 && ` ${omitted} ${omitted === 1 ? "measurement" : "measurements"} omitted by report limits.`}
      </p>
      {rows.length > 0 && <div className="compare-table-scroll">
        <table className="data-table" aria-label="Broker measurements">
          <thead><tr><th scope="col">Cohort</th><th scope="col">Run</th><th scope="col">Ingress</th>
            <th scope="col">Configured shaping</th><th scope="col">Observed writes</th><th scope="col">Simulated losses</th>
            <th scope="col">No output</th><th scope="col">Observed broker wait range</th></tr></thead>
          <tbody>{rows.map((row) => (
            <tr key={`${row.experiment_id}/${row.environment_id}/${row.ingress_machine}`}>
              <td>{baselineRunIds.has(row.experiment_id) ? ROLE_NAMES.baseline : ROLE_NAMES.candidate}</td>
              <th scope="row"><code className="mono">{row.experiment_id}</code></th>
              <td>
                <div>{row.environment_id} / {row.ingress_machine}</div>
                <div className="subtle">{row.ingress_network} · Plan <code title={row.plan_sha256} className="mono">{row.plan_sha256.slice(0, 12)}</code></div>
              </td>
              <td>
                <div>{row.configured_delay_ms} ms · {row.configured_loss_percent}% loss</div>
                {row.configured_rate_bps !== undefined && <div>{row.configured_rate_bps} bit/s cap</div>}
                {row.configured_loss_seed !== null && <div className="subtle">Seed {row.configured_loss_seed}</div>}
              </td>
              <td>{row.observed_writes}</td>
              <td>{row.simulated_loss_reference
                ? <EvidenceLink reference={row.simulated_loss_reference} onEvidence={onEvidence}
                    label={`Inspect simulated loss (${row.observed_simulated_losses})`} />
                : row.observed_simulated_losses}</td>
              <td>{row.observed_no_outputs}</td>
              <td>{row.wait ? <>
                <div><EvidenceLink reference={row.wait.min_reference} onEvidence={onEvidence} label={`Minimum ${row.wait.min_ns} ns`} />
                  {" · "}<EvidenceLink reference={row.wait.max_reference} onEvidence={onEvidence} label={`Maximum ${row.wait.max_ns} ns`} /></div>
                <div className="subtle">{row.wait.sample_count} {row.wait.sample_count === 1 ? "sample" : "samples"}</div>
              </> : <span className="subtle">No recorded waits</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>}
    </section>
  );
}

function selectedRuns(group: WorldGroup | undefined, draft: Draft) {
  return group?.runs.filter((run) => draft.runs.some((selected) =>
    selected.experiment_id === run.experiment_id && selected.manifest_sha256 === run.manifest_sha256
  )) ?? [];
}

function matchesCohort(runs: readonly Pick<ResultRun, "experiment_id" | "manifest_sha256">[], selected: readonly RunSummary[]) {
  const pins = new Map(selected.map((run) => [run.experiment_id, run.manifest_sha256]));
  const expected = [...pins.keys()].sort();
  return runs.length === expected.length && runs.every((run, index) => (
    run.experiment_id === expected[index] && isDigest(run.manifest_sha256) && run.manifest_sha256 === pins.get(run.experiment_id)
  ));
}

function matchesPlatformMetadata(report: PlatformObservationReport, selected: Record<Role, readonly RunSummary[]>) {
  return ROLES.every(role => {
    const cohort = report[role];
    const inventory = new Map(selected[role].map(run => [run.experiment_id, run]));
    return cohort.runs.every(run => {
      const entry = inventory.get(run.experiment_id);
      return entry && entry.world === cohort.world && entry.world_sha256 === cohort.world_sha256
        && entry.collectors[0]?.id === cohort.collector.id && entry.collectors[0]?.version === cohort.collector.version
        && entry.outcome === run.outcome && entry.cleanup === run.cleanup;
    });
  });
}

function matchesStrictMetadata(report: ComparisonReport, selected: Record<Role, readonly RunSummary[]>) {
  return ROLES.every(role => {
    const cohort = report[role];
    const inventory = new Map(selected[role].map(run => [run.experiment_id, run]));
    return cohort.runs.every(run => {
      const entry = inventory.get(run.experiment_id);
      return entry && entry.fixture_id === report.comparison_identity.fixture.id
        && entry.world === cohort.world.name && entry.world_sha256 === cohort.world_sha256
        && entry.started_at === run.started_at && entry.ended_at === run.ended_at
        && entry.outcome === run.outcome && entry.exit_code === run.exit_code
        && entry.cleanup === run.cleanup && entry.evidence_status === run.evidence_status;
    });
  });
}

export function ComparisonResults({ client, report, candidateSource, onEvidence: openEvidence, onExport, positions }: {
  positions?: ReadonlyMap<string, CampaignPosition>;
  client: ResearchClient;
  report: ComparisonReport;
  candidateSource: EvidenceSource;
  onEvidence: CompareWorkspaceProps["onEvidence"];
  onExport: () => void;
}) {
  const [classification, setClassification] = useState("all");
  const [graph, setGraph] = useState(false);
  const [findingIndex, setFindingIndex] = useState<number | null>(null);
  const [scopeIndex, setScopeIndex] = useState(0);
  const [timelineFocus, setTimelineFocus] = useState<TimelineFocus | null>(null);
  const timelineSection = useRef<HTMLElement>(null);
  const syntheticDemo = report.comparison_identity.fixture.id === SYNTHETIC_COMPARISON_FIXTURE;
  function onEvidence(selection: PinnedEvidenceSelection) {
    openEvidence({ ...selection, syntheticDemo });
  }
  const filtered = report.findings.map((finding, index) => ({ finding, index })).filter(
    ({ finding }) => classification === "all" || finding.classification === classification
  );
  const active = filtered.find(({ index }) => index === findingIndex) ?? filtered[0];
  const focusForFinding = active ? findingTimeline(report, active.finding, positions) : null;
  const scope = report.scopes[scopeIndex];
  const matched = scope?.matched_controller_window_us;
  const resourceValue = (value: number | string) =>
    typeof value === "string" || Number.isSafeInteger(value) ? value.toLocaleString() : "See raw evidence";

  function evidenceFor({ collector_id, event_type }: Pick<Finding, "collector_id" | "event_type">): EvidenceHandler {
    const version = report.comparison_identity.collectors.find((item) => item.id === collector_id)?.version;
    return (reference) => {
      const { experiment_id: runId, event_id: eventId, raw_ref: rawRef } = reference;
      const baseline = report.baseline.runs.find((item) => item.experiment_id === runId);
      const run = baseline ?? report.candidate.runs.find((item) => item.experiment_id === runId);
      if (run) onEvidence({
        runId, eventId, rawRef, manifestSha256: run.manifest_sha256, source: baseline ? "primary" : candidateSource,
        anchor: { ...reference, collector_id, collector_version: version, event_type },
      });
    };
  }

  function selectFinding(finding: Finding, index: number) {
    setFindingIndex(index);
    const matchedScope = report.scopes.findIndex(
      (item) => item.collector_id === finding.collector_id && item.event_type === finding.event_type
    );
    if (matchedScope !== -1) setScopeIndex(matchedScope);
  }

  function showTimeline(focus: TimelineFocus | null) {
    setTimelineFocus(focus);
    timelineSection.current?.focus({ preventScroll: true });
    timelineSection.current?.scrollIntoView({ block: "start" });
  }

  return (
    <>
      <section className="panel">
        <div className="section-head">
          <h3>Findings</h3>
          <div className="toolbar">
            <label className="field compare-filter">
              <span>Classification</span>
              <select value={classification} onChange={(event) => setClassification(event.target.value)}>
                <option value="all">All findings</option>
                {Object.entries(FINDING_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
              </select>
            </label>
            <button className="button" type="button" onClick={onExport}>Export report JSON</button>
          </div>
        </div>
        {syntheticDemo && <p><strong>Synthetic demo</strong> · No VM ran.</p>}
        <OfflineWindowsNotice collector={report.comparison_identity.collectors[0]} />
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
              <div className="section-head">
                <h4>{findingText(active.finding.classification)}</h4>
                <div className="toolbar">
                  <button type="button" className="button finding-toggle" aria-pressed={graph}
                    onClick={() => setGraph(!graph)}>Evidence graph</button>
                  {!graph && focusForFinding && <button type="button" className="button" aria-controls="comparison-run-timelines"
                    onClick={() => showTimeline(focusForFinding)}>
                    View finding timeline
                  </button>}
                </div>
              </div>
              <pre className="mono compare-normalized">{JSON.stringify(active.finding.normalized, null, 2)}</pre>
              <FindingPresence finding={active.finding} />
              {graph ? (
                <FindingEvidenceGraph key={active.index} report={report} finding={active.finding} positions={positions}
                  onEvidence={evidenceFor(active.finding)} onTimeline={showTimeline} reasonText={reasonText} />
              ) : (
                <div className="compare-two-columns">
                  {ROLES.map((role) => <CohortFinding key={role} role={role} cohort={active.finding[role]} positions={positions} onEvidence={evidenceFor(active.finding)} />)}
                </div>
              )}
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
                  <RunCoverage scope={scope} cohortRuns={report[role].runs} onEvidence={evidenceFor(scope)} />
                </div>
              ))}
            </div>
          </>
        ) : <p className="empty">No retained coverage scopes.</p>}
      </section>
      <RunTimelines client={client} report={report} candidateSource={candidateSource} onEvidence={onEvidence} focus={timelineFocus}
        sectionRef={timelineSection} onClearFocus={() => showTimeline(null)} />
      <ApplicationNetwork report={report} />
      {report.application_responses && <section className="panel">
        <div className="section-head"><h3>Guest service responses</h3></div>
        <p className="subtle compare-section-note">
          This table compares sets of observed codes. Each link shows the count and opens one recorded reply for that run.
          A send does not confirm delivery. Use <code>summarize-report</code> to check the order of application exchanges.
        </p>
        {report.application_responses.length ? <div className="compare-table-scroll">
          <table className="data-table">
            <thead><tr><th scope="col">Request</th>{ROLES.map(role => (
              <th scope="col" key={role}>{ROLE_NAMES[role]} · {readable(report[role].world.name)}</th>
            ))}<th scope="col">Observed codes</th></tr></thead>
            <tbody>{report.application_responses.map((row, index) => (
              <tr key={index}>
                <th scope="row" className="mono">{"name" in row.request
                  ? `DNS A ${row.request.name}`
                  : `${row.request.host.endsWith(":443") ? "HTTPS " : ""}GET ${row.request.host}${row.request.target}`}</th>
                {ROLES.map(role => <td key={role}>{row[role].length ? row[role].map(result => (
                  <div key={result.code}><strong>{result.code}</strong>
                    {result.runs.map(run => <div key={run.experiment_id}>
                      <EvidenceLink reference={run.example} label={`${run.experiment_id.slice(0, 8)} · ×${run.observations}`}
                        onEvidence={evidenceFor({ collector_id: "application-trace", event_type: row.event_type })} />
                    </div>)}
                  </div>
                )) : "No observation"}</td>)}
                <td>{row.observed_codes_differ === null ? "Unresolved" : row.observed_codes_differ ? "Different observed codes" : "Same observed codes"}</td>
              </tr>
            ))}</tbody>
          </table>
        </div> : <p className="empty">No service responses recorded.</p>}
      </section>}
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
                  <td><EvidenceLink reference={item.minimum_reference}
                    onEvidence={evidenceFor({ collector_id: item.collector_id, event_type: "resource-sample" })} label={resourceValue(item.minimum_observed)} /></td>
                  <td><EvidenceLink reference={item.maximum_reference}
                    onEvidence={evidenceFor({ collector_id: item.collector_id, event_type: "resource-sample" })} label={resourceValue(item.maximum_observed)} /></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </section>}
      <BrokerMeasurements report={report} onEvidence={evidenceFor({ collector_id: "ethernet-broker", event_type: "ethernet-exchange" })} />
    </>
  );
}

export function CompareWorkspace({ client, runs, onEvidence, onOpenWorld }: CompareWorkspaceProps) {
  const [mode, setMode] = useState<ComparisonMode>("strict");
  const [allDrafts, setAllDrafts] = useState<Record<ComparisonMode, Record<Role, Draft>>>(
    { strict: EMPTY_COHORTS, "fixture-profiles": EMPTY_COHORTS, "platform-observations": EMPTY_COHORTS },
  );
  const [requestState, setRequestState] = useState<RequestState | null>(null);
  const [savedFile, setSavedFile] = useState<File>();
  const [savedCandidateSource, setSavedCandidateSource] = useState<EvidenceSource>();
  const pending = useRef<AbortController | null>(null);
  const descriptive = mode !== "strict";
  const platforms = mode === "platform-observations";
  const baselineInventory = useComparisonInventory(client, "primary", mode);
  const candidateInventory = useComparisonInventory(client, "candidate", mode);
  const strictGroups = useMemo(() => worldGroups(runs), [runs]);
  const baselineGroups = descriptive ? worldGroups(baselineInventory.inventory?.runs ?? []) : strictGroups;
  const candidateGroups = descriptive ? worldGroups(candidateInventory.inventory?.runs ?? []) : strictGroups;
  const drafts = allDrafts[mode];
  const chosenGroups = {
    baseline: baselineGroups.find((group) => group.hash === drafts.baseline.world) ?? baselineGroups[0],
    candidate: candidateGroups.find((group) => group.hash === drafts.candidate.world)
      ?? (descriptive ? candidateGroups[0] : candidateGroups[1] ?? candidateGroups[0]),
  };
  const selections = {
    baseline: selectedRuns(chosenGroups.baseline, drafts.baseline),
    candidate: selectedRuns(chosenGroups.candidate, drafts.candidate),
  };
  const fixtures = new Set([...selections.baseline, ...selections.candidate].flatMap(
    (run) => run.fixture_id ? [run.fixture_id] : []
  ));
  const fixtureConflict = !platforms && fixtures.size > 1;
  const current = requestState?.client === client && requestState.mode === mode ? requestState : null;
  const loading = current?.status === "loading";
  const missingSelection = ROLES.some((role) => selections[role].length !== drafts[role].runs.length);
  const canCompare = Boolean(selections.baseline.length && selections.candidate.length && !fixtureConflict && !missingSelection);

  useEffect(() => () => { pending.current?.abort(); }, [client]);

  function clearRequest() {
    pending.current?.abort();
    pending.current = null;
    setRequestState(null);
  }

  function update(role: Role, draft: Draft) {
    setAllDrafts((previous) => ({ ...previous, [mode]: { ...previous[mode], [role]: draft } }));
    clearRequest();
  }

  function startRequest(action: "compare" | "open") {
    const controller = new AbortController();
    pending.current = controller;
    setRequestState({ client, mode, status: "loading", action });
    return controller;
  }

  async function compare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canCompare || pending.current) return;
    const baseline = selections.baseline.map((run) => run.experiment_id);
    const candidate = selections.candidate.map((run) => run.experiment_id);
    if (new Set([...baseline, ...candidate]).size !== baseline.length + candidate.length) return;
    const controller = startRequest("compare");
    try {
      const settled: RequestState = platforms
        ? { client, mode, status: "platforms-ready", candidateSource: "candidate", document: await client.platformObservations(baseline, candidate, controller.signal) }
        : mode === "fixture-profiles"
        ? { client, mode, status: "profiles-ready", candidateSource: "candidate", document: await client.fixtureProfiles(baseline, candidate, controller.signal) }
        : { client, mode, status: "strict-ready", candidateSource: "primary", document: await client.compare(baseline, candidate, controller.signal) };
      const report = settled.document.report;
      if (!matchesCohort(report.baseline.runs, selections.baseline) || !matchesCohort(report.candidate.runs, selections.candidate)
        || (settled.status === "strict-ready" && !matchesStrictMetadata(settled.document.report, selections))
        || (settled.status === "platforms-ready" && !matchesPlatformMetadata(settled.document.report, selections))) {
        throw new Error("The comparison does not match the selected evidence. Refresh the run inventory and select the runs again.");
      }
      if (!controller.signal.aborted) setRequestState(settled);
    } catch (error) {
      if (!controller.signal.aborted) setRequestState({
        client, mode, status: "error", message: error instanceof Error ? error.message : "Comparison is unavailable.",
      });
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  }

  async function openSavedReport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!savedFile || pending.current) return;
    const controller = startRequest("open");
    try {
      const restored = await client.verifySavedReport(savedFile, savedCandidateSource, controller.signal);
      if (controller.signal.aborted) return;
      const { candidateSource, kind } = restored;
      const selection = { client, mode: kind, candidateSource, reopened: true };
      setMode(kind);
      setRequestState(kind === "strict"
        ? { ...selection, status: "strict-ready", document: restored.document }
        : kind === "platform-observations"
        ? { ...selection, status: "platforms-ready", document: restored.document }
        : { ...selection, status: "profiles-ready", document: restored.document });
    } catch (error) {
      if (!controller.signal.aborted) setRequestState({
        client, mode, status: "error", message: error instanceof Error ? error.message : "The saved report could not be verified.",
      });
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  }

  return (
    <div className="compare-workspace">
      <section className="panel">
        <div className="section-head"><h2>Compare runs</h2></div>
        <label className="field compare-mode">
          Comparison mode
          <select aria-label="Comparison mode" value={mode} onChange={(event) => {
            clearRequest();
            const value = event.target.value;
            setMode(value === "fixture-profiles" || value === "platform-observations" ? value : "strict");
          }}>
            <option value="strict">Strict comparison</option>
            <option value="fixture-profiles">Fixture profiles</option>
            <option value="platform-observations">Linux and Windows observations</option>
          </select>
        </label>
        {platforms && <p>Choose supervised Linux applications as the baseline and offline Windows Sysmon selections as the candidate. Each side is counted separately.</p>}
        {descriptive || strictGroups.length > 0 ? (
          <form onSubmit={compare} aria-busy={loading}>
            <div className="compare-two-columns">
              {ROLES.map((role) => <CohortSelector key={role} role={role}
                groups={role === "baseline" ? baselineGroups : candidateGroups} group={chosenGroups[role]}
                draft={{ ...drafts[role], runs: selections[role] }}
                other={selections[role === "baseline" ? "candidate" : "baseline"].map((run) => run.experiment_id)}
                disabled={loading} onChange={(draft) => update(role, draft)}
                pagination={descriptive && <InventoryControls role={role}
                  {...(role === "baseline" ? baselineInventory : candidateInventory)} />} />)}
            </div>
            <div className="toolbar compare-submit">
              <button className="button primary" type="submit" disabled={!canCompare || loading}>
                {current?.status === "loading" && current.action === "compare" ? "Verifying evidence…" : "Compare"}
              </button>
              {missingSelection
                ? <p className="error" role="status">A selected revision is missing from the loaded inventory. Load more runs or update your selection.</p>
                : fixtureConflict
                ? <p className="error" role="status">Choose runs from the same fixture.</p>
                : <p className="subtle">{platforms
                  ? "Keep the application, collector, deployment and world fixed within each platform."
                  : mode === "fixture-profiles"
                  ? "Choose distinct network-smoke runs with one world, deployment, and collector policy per cohort."
                  : "Use distinct runs and one effective world per cohort."}</p>}
            </div>
          </form>
        ) : <p className="empty">No sealed runs are available for comparison.</p>}
        <form className="toolbar compare-open-report" aria-label="Reopen a comparison" onSubmit={openSavedReport}
          aria-busy={current?.status === "loading" && current.action === "open"}>
          <label className="field">Saved report
            <input type="file" accept=".json,application/json" disabled={loading}
              onChange={(event) => {
                setSavedFile(event.currentTarget.files?.[0]);
                clearRequest();
              }} />
          </label>
          <div className="field">
            <label htmlFor="saved-candidate-source">Candidate evidence source</label>
            <select id="saved-candidate-source" value={savedCandidateSource ?? ""} disabled={loading} onChange={(event) => {
              const source = event.currentTarget.value;
              setSavedCandidateSource(source === "primary" || source === "candidate" ? source : undefined);
              clearRequest();
            }}>
              <option value="">Use report default</option>
              <option value="primary">Primary evidence root</option>
              <option value="candidate">Candidate evidence root</option>
            </select>
          </div>
          <button className="button" type="submit" disabled={!savedFile || loading}>Open saved report</button>
        </form>
        {current?.status === "loading" && current.action === "open" && <p role="status">Verifying saved report…</p>}
        {current?.status === "error" && <p className="error" role="alert">{current.message}</p>}
        {current && "reopened" in current && current.reopened &&
          <p role="status">Saved report verified.</p>}
      </section>
      {current?.status === "strict-ready" && <ComparisonResults client={client} report={current.document.report}
        candidateSource={current.candidateSource} onEvidence={onEvidence} onExport={() => downloadReport(current.document, "comparison")} />}
      {current?.status === "profiles-ready" && <FixtureProfileResults client={client} report={current.document.report}
        candidateSource={current.candidateSource} onEvidence={onEvidence} onOpenWorld={onOpenWorld}
        onExport={() => downloadReport(current.document, "fixture-profiles")} />}
      {current?.status === "platforms-ready" && <PlatformObservationResults report={current.document.report}
        candidateSource={current.candidateSource} onEvidence={onEvidence}
        onExport={() => downloadReport(current.document, "platform-observations")} />}
    </div>
  );
}
