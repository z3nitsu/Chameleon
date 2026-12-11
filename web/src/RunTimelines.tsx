// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useMemo, useState } from "react";
import type { Ref } from "react";
import type { ComparisonReport, EventPage, EventReference, EventWindow, EvidenceSource, ObservationTime, ResearchClient, ResearchEvent } from "./api";
import type { PinnedEvidenceSelection } from "./RunWorkspace";
import "./run-timelines.css";

interface RunTimelinesProps {
  client: ResearchClient;
  report: ComparisonReport;
  candidateSource: EvidenceSource;
  onEvidence: (selection: PinnedEvidenceSelection) => void;
  focus: TimelineFocus | null;
  onClearFocus: () => void;
  sectionRef: Ref<HTMLElement>;
}

type Role = "baseline" | "candidate";
type TimelineRun = ComparisonReport[Role]["runs"][number];
interface TimelineAnchor extends EventReference {
  collector_id: string;
  event_type: string;
}
export type TimelineFocus = Partial<Record<Role, TimelineAnchor>>;

type Result = { client: ResearchClient; runId: string; manifestSha256: string; source: EvidenceSource; reference?: TimelineAnchor; attempt: number } & (
  | { status: "ready"; page: EventPage | EventWindow }
  | { status: "error"; message: string }
);

interface SourceGroup {
  collector: ResearchEvent["collector"];
  basis: ObservationTime["basis"];
  domain: string;
  events: ResearchEvent[];
}

interface TimelineRow {
  event: ResearchEvent;
  offset: bigint | null;
  anchor: boolean;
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

function useTimelinePage(client: ResearchClient, run: TimelineRun | undefined, source: EvidenceSource, reference: TimelineAnchor | undefined) {
  const [result, setResult] = useState<Result | null>(null);
  const [attempt, setAttempt] = useState(0);
  const runId = run?.experiment_id;
  const manifestSha256 = run?.manifest_sha256;
  const anchorId = reference?.event_id;
  useEffect(() => {
    if (!runId || !manifestSha256) return;
    const controller = new AbortController();
    const identity = { client, runId, manifestSha256, source, reference, attempt };
    const request = anchorId === undefined
      ? client.events(runId, { limit: PAGE_LIMIT, manifest_sha256: manifestSha256, source }, controller.signal)
      : client.eventWindow(runId, anchorId, PAGE_LIMIT, controller.signal, manifestSha256, source);
    request.then((page) => {
      if (page.experiment_id !== runId || page.events.length > PAGE_LIMIT ||
          page.events.some((event) => event.experiment_id !== runId)) {
        throw new Error("The event page does not match the selected run or page limit.");
      }
      if (anchorId !== undefined) {
        const anchor = page.events.find((event) => event.event_id === anchorId);
        if (!("anchor_event_id" in page) || page.anchor_event_id !== anchorId || !anchor || !reference ||
            !Number.isSafeInteger(page.start_index) || page.start_index < 0 ||
            !Number.isSafeInteger(page.matching_count) || page.start_index + page.events.length > page.matching_count ||
            page.events.some((event) => sourceKey(event) !== sourceKey(anchor)) || !matchesReference(anchor, reference)) {
          throw new Error("The event window does not match the selected anchor or source.");
        }
      }
      if (!controller.signal.aborted) setResult({ ...identity, status: "ready", page });
    }).catch((error: unknown) => {
      if (!controller.signal.aborted) setResult({
        ...identity, status: "error",
        message: error instanceof Error ? error.message : "Verified events are unavailable.",
      });
    });
    return () => controller.abort();
  }, [client, runId, manifestSha256, source, anchorId, reference, attempt]);
  const current = result?.client === client && result.runId === runId && result.manifestSha256 === manifestSha256 &&
    result.source === source && result.reference === reference && result.attempt === attempt ? result : null;
  return {
    page: current?.status === "ready" ? current.page : null,
    error: current?.status === "error" ? current.message : null,
    loading: Boolean(runId && manifestSha256 && !current),
    retry: () => setAttempt((value) => value + 1),
  };
}

function matchesReference(event: ResearchEvent, reference: TimelineAnchor): boolean {
  const original = reference.raw_ref;
  const clock = reference.observed_at;
  return event.collector.id === reference.collector_id && event.event_type === reference.event_type &&
    event.raw_ref.artifact_id === original.artifact_id && event.raw_ref.offset === original.offset &&
    event.raw_ref.length === original.length && event.observed_at.basis === clock.basis &&
    event.observed_at.clock_domain === clock.clock_domain && event.observed_at.timestamp === clock.timestamp;
}

function sourceKey(event: ResearchEvent): string {
  const { id, version } = event.collector;
  const { basis, clock_domain } = event.observed_at;
  return JSON.stringify([id, version, basis, clock_domain]);
}

function groupSources(page: EventPage | EventWindow) {
  const groups = new Map<string, SourceGroup>();
  for (const event of page.events) {
    const { basis, clock_domain: domain } = event.observed_at;
    const key = sourceKey(event);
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

function relativeRows(events: ResearchEvent[], anchorId?: string) {
  const times = events.map((event) => exactNanoseconds(event.observed_at));
  const anchorTime = (anchorId === undefined ? times.find((value) => value !== null)
    : times[events.findIndex((event) => event.event_id === anchorId)]) ?? null;
  return events.map((event, index): TimelineRow => ({
    event,
    offset: anchorTime === null || times[index] === null ? null : times[index] - anchorTime,
    anchor: event.event_id === anchorId,
  }));
}

function orderedOffsets(rows: TimelineRow[]): boolean {
  let previous: bigint | null = null;
  for (const { offset } of rows) {
    if (offset === null) continue;
    if (previous !== null && offset < previous) return false;
    previous = offset;
  }
  return true;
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

function TimelineTable({ rows, showOffsets, scale, activeBucket, onEvidence }: {
  rows: Record<Role, TimelineRow[]>;
  showOffsets: boolean;
  scale: TimelineScale | null;
  activeBucket: number | null;
  onEvidence: (role: Role, event: ResearchEvent) => void;
}) {
  return (
    <div className="run-timelines-table">
      <table className="data-table" aria-label="Exact timeline observations">
        <thead><tr>
          <th scope="col">Cohort</th><th scope="col">Event</th><th scope="col">Source time</th>
          {showOffsets && <th scope="col">Relative offset</th>}<th scope="col">Evidence</th>
        </tr></thead>
        <tbody>
          {ROLES.flatMap((role) => rows[role].filter(({ offset }) =>
            activeBucket === null || (scale !== null && offset !== null && bucketIndex(offset, scale) === activeBucket)
          ).map(({ event, offset, anchor }) => (
            <tr key={`${role}-${event.event_id}`} className={anchor ? "run-timelines-anchor" : undefined}>
              <td>{ROLE_NAMES[role]}</td>
              <td>{event.event_type.replaceAll("-", " ")} <span className="mono subtle">#{event.source_sequence}</span>
                {anchor && <span className="run-timelines-anchor-label">Anchor</span>}</td>
              <td className="mono">{sourceTime(event.observed_at)}
                {!showOffsets && <div className="subtle">
                  {event.collector.id} {event.collector.version} · {event.observed_at.basis} · {event.observed_at.clock_domain}
                </div>}
              </td>
              {showOffsets && <td className="mono">{offset === null ? "Unavailable" : offsetLabel(offset)}</td>}
              <td>
                <button type="button" className="run-timelines-evidence"
                  title={`${event.experiment_id} · ${event.raw_ref.artifact_id} · ${event.raw_ref.offset} + ${event.raw_ref.length} bytes`}
                  onClick={() => onEvidence(role, event)}>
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

function RelativeChart({ rows, scale, activeBucket, onBucket, focused }: {
  rows: Record<Role, TimelineRow[]>;
  scale: TimelineScale;
  activeBucket: number | null;
  onBucket: (bucket: number | null) => void;
  focused: boolean;
}) {
  return (
    <figure className="run-timelines-chart">
      <figcaption>Relative source offsets</figcaption>
      <p className="subtle">{focused
        ? "Each lane uses its selected anchor’s recorded timestamp as zero. The offsets describe timing within each run."
        : "Each lane uses its first usable timestamp in stored order as zero. Equal offsets do not establish simultaneity or causation."}</p>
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

export function RunTimelines({ client, report, candidateSource, onEvidence, focus, onClearFocus, sectionRef }: RunTimelinesProps) {
  const [chosenRuns, setChosenRuns] = useState<Partial<Record<Role, string>>>({});
  const [chosenSource, setChosenSource] = useState("");
  const [activeBucket, setActiveBucket] = useState<number | null>(null);
  useEffect(() => setActiveBucket(null), [focus]);
  function selectedRun(role: Role) {
    const id = focus ? focus[role]?.experiment_id : chosenRuns[role];
    const selected = report[role].runs.find((run) => run.experiment_id === id);
    return selected ?? (focus ? undefined : report[role].runs[0]);
  }
  const runs = { baseline: selectedRun("baseline"), candidate: selectedRun("candidate") };
  const baseline = useTimelinePage(client, runs.baseline, "primary", focus?.baseline);
  const candidate = useTimelinePage(client, runs.candidate, candidateSource, focus?.candidate);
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
  const current = (focus ? undefined : sources.find((item) => item.key === chosenSource)) ?? sources[0];
  function rowsFor(role: Role): TimelineRow[] {
    const events = pages[role].page?.events ?? [];
    if (focus) return relativeRows(events, focus[role]?.event_id);
    if (current) return relativeRows(current[role].events);
    return events.map((event) => ({ event, offset: null, anchor: false }));
  }
  const rows = { baseline: rowsFor("baseline"), candidate: rowsFor("candidate") };
  const allRows = [...rows.baseline, ...rows.candidate];
  const showOffsets = Boolean(focus || current);
  const usable = ROLES.every((role) => rows[role].some(({ offset }) => offset !== null));
  const ordered = ROLES.every((role) => orderedOffsets(rows[role]));
  const scale = current && usable && ordered ? makeScale(allRows) : null;
  const unplaced = showOffsets ? allRows.filter(({ offset }) => offset === null).length : 0;
  const loading = baseline.loading || candidate.loading;
  let chartReason = "";
  if (!current) {
    chartReason = rows.baseline.length && rows.candidate.length
      ? "No common collector ID, version, clock basis and domain in the loaded pages."
      : "A shared chart requires stored events in both cohorts.";
  } else if (!usable) {
    chartReason = "A shared chart requires an exact timestamp in each lane.";
  } else if (!ordered) {
    chartReason = "Source timestamps go backward in stored order.";
  }

  function openTimelineEvidence(role: Role, event: ResearchEvent) {
    const run = runs[role];
    if (run?.experiment_id === event.experiment_id) {
      onEvidence({
        runId: event.experiment_id, eventId: event.event_id, rawRef: event.raw_ref,
        manifestSha256: run.manifest_sha256, source: role === "baseline" ? "primary" : candidateSource,
      });
    }
  }

  return (
    <section id="comparison-run-timelines" ref={sectionRef} className="panel run-timelines" tabIndex={-1}
      aria-labelledby="run-timelines-heading" aria-busy={loading}>
      <div className="section-head">
        <h3 id="run-timelines-heading">Run timelines</h3>
        {focus && <button type="button" className="button" onClick={onClearFocus}>Show run start</button>}
      </div>
      {!focus && <p className="subtle">First {PAGE_LIMIT} stored events per selected run, before filtering by source.</p>}
      <div className="compare-two-columns run-timelines-controls">
        {ROLES.map((role) => {
          const { page, error, loading: pageLoading, retry } = pages[role];
          const reference = focus?.[role];
          const source = page?.events[0];
          return (
            <div key={role}>
              {focus ? <>
                <h4>{ROLE_NAMES[role]} anchor</h4>
                {reference ? <p className="mono run-timelines-reference">
                  {reference.event_id}<br /><span className="subtle">{reference.experiment_id}</span>
                </p> : <p className="subtle">Anchor unavailable</p>}
                {source && <p className="subtle">{source.collector.id} {source.collector.version} · {source.observed_at.basis} · {source.observed_at.clock_domain}</p>}
              </> : <label className="field">
                {ROLE_NAMES[role]} timeline run
                <select value={runs[role]?.experiment_id ?? ""} onChange={(event) => {
                  const id = event.target.value;
                  setChosenRuns((previous) => ({ ...previous, [role]: id }));
                  setActiveBucket(null);
                }}>
                  {report[role].runs.map((run) => (
                    <option key={run.experiment_id} value={run.experiment_id}>{run.experiment_id}</option>
                  ))}
                </select>
              </label>}
              {pageLoading && <p className="subtle" role="status">Verifying stored events…</p>}
              {page && ("anchor_event_id" in page
                ? <p className="subtle">{page.start_index + 1}–{page.start_index + page.events.length} of {page.matching_count} stored events in this source.</p>
                : <p className="subtle">{page.events.length} of {page.matching_count} stored events loaded.
                  {page.next_cursor !== null && " Later events omitted."}</p>)}
              {error && <div className="run-timelines-error">
                <p className="error" role="alert">{error}</p>
                <button type="button" className="button" onClick={retry}>Retry {role} timeline</button>
              </div>}
            </div>
          );
        })}
      </div>
      {allRows.length > 0 ? (
        <>
          {!focus && current && <label className="field run-timelines-source">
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
          </label>}
          {scale ? <RelativeChart rows={rows} scale={scale} activeBucket={activeBucket} onBucket={setActiveBucket} focused={focus !== null} />
            : !loading && <p className="subtle">{chartReason}</p>}
          {unplaced > 0 && <p className="subtle">{unplaced} {unplaced === 1 ? "observation has" : "observations have"} no exact offset available.</p>}
          <TimelineTable rows={rows} showOffsets={showOffsets} scale={scale} activeBucket={scale ? activeBucket : null}
            onEvidence={openTimelineEvidence} />
        </>
      ) : !loading && (baseline.page || candidate.page) && (
        <p className="empty">No stored observations in the loaded pages.</p>
      )}
    </section>
  );
}
