// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useMemo, useState } from "react";
import type { ComparisonReport, EventPage, ObservationTime, ResearchClient, ResearchEvent } from "./api";
import "./run-timelines.css";

interface RunTimelinesProps {
  client: ResearchClient;
  report: ComparisonReport;
  onEvidence: (runId: string, eventId: string) => void;
}

type Role = "baseline" | "candidate";
type Result =
  | { client: ResearchClient; runId: string; attempt: number; status: "ready"; page: EventPage }
  | { client: ResearchClient; runId: string; attempt: number; status: "error"; message: string };

interface SourceGroup {
  collector: ResearchEvent["collector"];
  basis: ObservationTime["basis"];
  domain: string;
  events: ResearchEvent[];
}

interface TimelineRow {
  event: ResearchEvent;
  offset: bigint | null;
}

interface TimelineScale {
  min: bigint;
  max: bigint;
  steps: number;
}

const ROLES = ["baseline", "candidate"] as const;
const ROLE_NAMES = { baseline: "Baseline", candidate: "Candidate" };
const PAGE_LIMIT = 64;
const BUCKETS = 12;
const MAX_MONOTONIC = 2n ** 63n - 1n;
const UTC = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(?:Z|\+00:00)$/;

function useFirstPage(client: ResearchClient, runId: string | undefined) {
  const [result, setResult] = useState<Result | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (!runId) return;
    const controller = new AbortController();
    const identity = { client, runId, attempt };
    client.events(runId, { limit: PAGE_LIMIT }, controller.signal).then((page) => {
      if (page.experiment_id !== runId || page.events.length > PAGE_LIMIT ||
          page.events.some((event) => event.experiment_id !== runId)) {
        throw new Error("The event page does not match the selected run or page limit.");
      }
      if (!controller.signal.aborted) setResult({ ...identity, status: "ready", page });
    }).catch((error: unknown) => {
      if (!controller.signal.aborted) setResult({
        ...identity, status: "error",
        message: error instanceof Error ? error.message : "Verified events are unavailable.",
      });
    });
    return () => controller.abort();
  }, [client, runId, attempt]);
  const current = result?.client === client && result.runId === runId && result.attempt === attempt ? result : null;
  return {
    page: current?.status === "ready" ? current.page : null,
    error: current?.status === "error" ? current.message : null,
    loading: Boolean(runId && !current),
    retry: () => setAttempt((value) => value + 1),
  };
}

function groupSources(page: EventPage) {
  const groups = new Map<string, SourceGroup>();
  for (const event of page.events) {
    const { id, version } = event.collector;
    const { basis, clock_domain: domain } = event.observed_at;
    const key = JSON.stringify([id, version, basis, domain]);
    let group = groups.get(key);
    if (!group) {
      group = { collector: event.collector, basis, domain, events: [] };
      groups.set(key, group);
    }
    group.events.push(event);
  }
  return groups;
}

function exactNanoseconds(clock: ObservationTime): bigint | null {
  const { timestamp, basis } = clock;
  if (basis === "monotonic") {
    if (typeof timestamp === "number") {
      return Number.isSafeInteger(timestamp) && timestamp >= 0 ? BigInt(timestamp) : null;
    }
    if (!/^(0|[1-9]\d{0,18})$/.test(timestamp)) return null;
    const value = BigInt(timestamp);
    return value <= MAX_MONOTONIC ? value : null;
  }
  if (basis !== "utc" || typeof timestamp !== "string") return null;
  const match = UTC.exec(timestamp);
  if (!match) return null;
  const [, whole, fraction = ""] = match;
  const milliseconds = Date.parse(`${whole}Z`);
  if (!Number.isSafeInteger(milliseconds) || whole.startsWith("0000") ||
      new Date(milliseconds).toISOString().slice(0, 19) !== whole) return null;
  // Date only handles the whole-second portion. The stored fractional
  // microseconds stay exact through the integer conversion.
  return BigInt(milliseconds) * 1_000_000n + BigInt(fraction.padEnd(6, "0")) * 1_000n;
}

function relativeRows(events: ResearchEvent[]) {
  const times = events.map((event) => exactNanoseconds(event.observed_at));
  const anchor = times.find((value) => value !== null) ?? null;
  return events.map((event, index): TimelineRow => ({
    event,
    offset: anchor === null || times[index] === null ? null : times[index] - anchor,
  }));
}

function offsetLabel(value: bigint) {
  const sign = value < 0n ? "−" : "";
  const absolute = value < 0n ? -value : value;
  if (absolute < 1_000_000n) return `${sign}${absolute} ns`;
  const [unit, size, digits] = absolute >= 1_000_000_000n
    ? ["s", 1_000_000_000n, 9] as const : ["ms", 1_000_000n, 6] as const;
  const fraction = (absolute % size).toString().padStart(digits, "0").replace(/0+$/, "");
  return `${sign}${absolute / size}${fraction ? `.${fraction}` : ""} ${unit}`;
}

function sourceTime(clock: ObservationTime) {
  if (typeof clock.timestamp === "number" && !Number.isSafeInteger(clock.timestamp)) return "Exact value unavailable";
  return clock.basis === "monotonic" ? `${clock.timestamp} ns` : String(clock.timestamp);
}

function makeScale(rows: TimelineRow[]): TimelineScale | null {
  let min = 0n;
  let max = 0n;
  let known = false;
  for (const { offset } of rows) {
    if (offset === null) continue;
    known = true;
    if (offset < min) min = offset;
    if (offset > max) max = offset;
  }
  return known ? { min, max, steps: min === max ? 1 : BUCKETS } : null;
}

function bucketIndex(offset: bigint, scale: TimelineScale) {
  if (scale.steps === 1) return 0;
  return Math.min(scale.steps - 1, Number((offset - scale.min) * BigInt(scale.steps) / (scale.max - scale.min)));
}

function bucketText(index: number, { min, max, steps }: TimelineScale) {
  if (steps === 1) return offsetLabel(min);
  const divisor = BigInt(steps);
  const edge = (position: number) => min + ((max - min) * BigInt(position) + divisor - 1n) / divisor;
  const start = edge(index);
  if (start === max) return offsetLabel(start);
  const end = index === steps - 1 ? offsetLabel(max) : `less than ${offsetLabel(edge(index + 1))}`;
  return `${offsetLabel(start)} to ${end}`;
}

function TimelineTable({ rows, scale, activeBucket, onEvidence }: {
  rows: Record<Role, TimelineRow[]>;
  scale: TimelineScale | null;
  activeBucket: number | null;
  onEvidence: RunTimelinesProps["onEvidence"];
}) {
  return (
    <div className="run-timelines-table">
      <table className="data-table" aria-label="Exact timeline observations">
        <thead><tr>
          <th scope="col">Cohort</th><th scope="col">Event</th><th scope="col">Source time</th>
          <th scope="col">Relative offset</th><th scope="col">Evidence</th>
        </tr></thead>
        <tbody>
          {ROLES.flatMap((role) => rows[role].filter(({ offset }) =>
            activeBucket === null || (scale !== null && offset !== null && bucketIndex(offset, scale) === activeBucket)
          ).map(({ event, offset }) => (
            <tr key={`${role}-${event.event_id}`}>
              <td>{ROLE_NAMES[role]}</td>
              <td>{event.event_type.replaceAll("-", " ")} <span className="mono subtle">#{event.source_sequence}</span></td>
              <td className="mono">{sourceTime(event.observed_at)}</td>
              <td className="mono">{offset === null ? "Unavailable" : offsetLabel(offset)}</td>
              <td>
                <button type="button" className="run-timelines-evidence"
                  title={`${event.experiment_id} · ${event.raw_ref.artifact_id} · ${event.raw_ref.offset} + ${event.raw_ref.length} bytes`}
                  onClick={() => onEvidence(event.experiment_id, event.event_id)}>
                  {event.event_id}
                </button>
              </td>
            </tr>
          )))}
        </tbody>
      </table>
    </div>
  );
}

function RelativeChart({ rows, scale, activeBucket, onBucket }: {
  rows: Record<Role, TimelineRow[]>;
  scale: TimelineScale;
  activeBucket: number | null;
  onBucket: (bucket: number | null) => void;
}) {
  return (
    <figure className="run-timelines-chart">
      <figcaption>Relative source offsets</figcaption>
      <p className="subtle">Each lane uses its first usable timestamp in stored order as zero. Equal offsets do not establish simultaneity or causation.</p>
      <div className="run-timelines-lanes">
        <div className="run-timelines-axis subtle">
          <span>{offsetLabel(scale.min)}</span>{scale.max !== scale.min && <span>{offsetLabel(scale.max)}</span>}
        </div>
        {ROLES.map((role) => {
          const counts = Array<number>(scale.steps).fill(0);
          for (const { offset } of rows[role]) {
            if (offset !== null) counts[bucketIndex(offset, scale)] += 1;
          }
          return (
            <div className="run-timelines-lane" key={role}>
              <span>{ROLE_NAMES[role]}</span>
              <div className={`run-timelines-track ${scale.steps === 1 ? "run-timelines-single" : ""}`}>
                {counts.map((count, index) => {
                  if (!count) return <span className="run-timelines-cell" key={index} aria-hidden="true" />;
                  const marker = `${ROLE_NAMES[role]} · ${count} ${count === 1 ? "event" : "events"} · ${bucketText(index, scale)}`;
                  return (
                    <button type="button" className="run-timelines-cell" key={index} title={marker}
                      aria-pressed={activeBucket === index} aria-label={marker}
                      onClick={() => onBucket(activeBucket === index ? null : index)}>
                      {count}
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
      {activeBucket !== null && (
        <div className="run-timelines-filter">
          <span className="subtle">Showing both lanes at {bucketText(activeBucket, scale)}</span>
          <button type="button" className="button" onClick={() => onBucket(null)}>Show all offsets</button>
        </div>
      )}
    </figure>
  );
}

export function RunTimelines({ client, report, onEvidence }: RunTimelinesProps) {
  const [chosenRuns, setChosenRuns] = useState<Partial<Record<Role, string>>>({});
  const [chosenSource, setChosenSource] = useState("");
  const [activeBucket, setActiveBucket] = useState<number | null>(null);
  const runId = (role: Role) => report[role].runs.find((run) => run.experiment_id === chosenRuns[role])?.experiment_id
    ?? report[role].runs[0]?.experiment_id;
  const baselineId = runId("baseline");
  const candidateId = runId("candidate");
  const baseline = useFirstPage(client, baselineId);
  const candidate = useFirstPage(client, candidateId);
  const pages = { baseline, candidate };
  const sources = useMemo(() => {
    if (!baseline.page || !candidate.page) return [];
    const left = groupSources(baseline.page);
    const right = groupSources(candidate.page);
    return [...left].flatMap(([key, source]) => {
      const other = right.get(key);
      return other ? [{ key, baseline: source, candidate: other }] : [];
    });
  }, [baseline.page, candidate.page]);
  const current = sources.find((item) => item.key === chosenSource) ?? sources[0];
  const rows = current && {
    baseline: relativeRows(current.baseline.events), candidate: relativeRows(current.candidate.events),
  };
  const scale = rows && ROLES.every((role) => rows[role].some(({ offset }) => offset !== null))
    ? makeScale([...rows.baseline, ...rows.candidate]) : null;
  const unplaced = rows ? [...rows.baseline, ...rows.candidate].filter(({ offset }) => offset === null).length : 0;
  const loading = baseline.loading || candidate.loading;

  return (
    <section className="panel run-timelines" aria-busy={loading}>
      <div className="section-head"><h3>Run timelines</h3></div>
      <p className="subtle">First {PAGE_LIMIT} stored events per selected run, before filtering by source.</p>
      <div className="compare-two-columns run-timelines-controls">
        {ROLES.map((role) => {
          const { page, error, loading: pageLoading, retry } = pages[role];
          return (
            <div key={role}>
              <label className="field">
                {ROLE_NAMES[role]} timeline run
                <select value={runId(role) ?? ""} onChange={(event) => {
                  const id = event.target.value;
                  setChosenRuns((previous) => ({ ...previous, [role]: id }));
                  setActiveBucket(null);
                }}>
                  {report[role].runs.map((run) => (
                    <option key={run.experiment_id} value={run.experiment_id}>{run.experiment_id}</option>
                  ))}
                </select>
              </label>
              {pageLoading && <p className="subtle" role="status">Verifying stored events…</p>}
              {page && <p className="subtle">{page.events.length} of {page.matching_count} stored events loaded.
                {page.next_cursor !== null && " Later events omitted."}</p>}
              {error && <div className="run-timelines-error">
                <p className="error" role="alert">{error}</p>
                <button type="button" className="button" onClick={retry}>Retry {role} timeline</button>
              </div>}
            </div>
          );
        })}
      </div>
      {current && rows ? (
        <>
          <label className="field run-timelines-source">
            Timeline source
            <select value={current.key} onChange={(event) => {
              setChosenSource(event.target.value);
              setActiveBucket(null);
            }}>
              {sources.map(({ key, baseline: source }) => (
                <option key={key} value={key}>
                  {source.collector.id} {source.collector.version} · {source.basis} · {source.domain}
                </option>
              ))}
            </select>
          </label>
          {scale
            ? <RelativeChart rows={rows} scale={scale} activeBucket={activeBucket} onBucket={setActiveBucket} />
            : <p className="empty">A shared scale requires an exact timestamp in each lane.</p>}
          {unplaced > 0 && <p className="subtle">{unplaced} {unplaced === 1 ? "observation has" : "observations have"} no exact offset available.</p>}
          <TimelineTable rows={rows} scale={scale} activeBucket={scale ? activeBucket : null} onEvidence={onEvidence} />
        </>
      ) : baseline.page && candidate.page && (
        <p className="empty">No common collector ID, version, clock basis and domain in the loaded pages.</p>
      )}
    </section>
  );
}
