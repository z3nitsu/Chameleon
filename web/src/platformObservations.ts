// SPDX-License-Identifier: GPL-3.0-or-later
import { isDigest, isRunId, type EventReference, type RecordedInteger } from "./api";

export const operations = ["root-start", "root-exit", "file-removal"] as const;
type Operation = typeof operations[number];
const kinds = { "root-start": "process-start", "root-exit": "process-exit", "file-removal": "file-delete" };
type Example = EventReference & { source_sequence: number; event_type: string };
type Observation = { coverage: string } & (
  | { status: "observed"; example: Example }
  | { status: "unknown"; example: null }
);

interface PlatformRun {
  experiment_id: string;
  manifest_sha256: string;
  outcome: string;
  cleanup: string;
  observations: Record<Operation, Observation>;
}

interface Cohort {
  platform: "linux" | "windows";
  collector: { id: string; version: string };
  application_sha256: string;
  lab_binding_sha256: string;
  world: string;
  world_sha256: string;
  runs: PlatformRun[];
  summary: Record<Operation, { observed_runs: number; total_runs: number }>;
}

export interface PlatformObservationReport {
  schema_version: 1 | 2;
  scope: "descriptive-platform-observations";
  baseline: Cohort;
  candidate: Cohort;
  limitations: string[];
}

function fields(value: unknown, ...keys: string[]): boolean {
  return !!value && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

// Report decoding preserves integers beyond browser precision as decimal text.
function counter(value: RecordedInteger): boolean {
  return typeof value === "number" ? Number.isSafeInteger(value) && value >= 0
    : typeof value === "string" && /^[1-9]\d{15,18}$/.test(value)
      && BigInt(value) > BigInt(Number.MAX_SAFE_INTEGER) && BigInt(value) < 2n ** 63n - 1n;
}

function validExample(example: Example, linux: boolean, runId: string, operation: Operation): boolean {
  if (!fields(example, "experiment_id", "source_sequence", "event_id", "event_type", "observed_at", "raw_ref")
    || example.experiment_id !== runId || example.event_type !== kinds[operation]) return false;
  const { source_sequence: sequence, raw_ref: ref, observed_at: clock } = example;
  if (!Number.isSafeInteger(sequence) || sequence < 1 || example.event_id !== `${linux ? "application" : "windows"}-${sequence}`
    || !fields(ref, "artifact_id", "offset", "length") || !Number.isSafeInteger(ref.offset) || ref.offset < 0
    || !Number.isSafeInteger(ref.length) || ref.length <= 0 || ref.length > 32768
    || !fields(clock, "basis", "clock_domain", "timestamp")) return false;
  if (linux) return (operation === "root-start") === (sequence === 1)
    && ref.artifact_id === "application-console" && ref.offset + ref.length < 16384
    && clock.basis === "monotonic" && clock.clock_domain === "guest" && counter(clock.timestamp);
  return ref.artifact_id === "windows-trace" && ref.offset + ref.length <= 4 * 1024 * 1024
    && clock.basis === "utc" && clock.clock_domain === "windows-guest" && typeof clock.timestamp === "string"
    && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(clock.timestamp)
    && Number.isFinite(Date.parse(clock.timestamp)) && new Date(clock.timestamp).toISOString() === clock.timestamp;
}

function validRun(run: PlatformRun, linux: boolean, version: string, seen: Set<string>): boolean {
  if (!fields(run, "experiment_id", "manifest_sha256", "outcome", "cleanup", "observations")
    || !isRunId(run.experiment_id) || seen.has(run.experiment_id) || !isDigest(run.manifest_sha256)
    || !fields(run.observations, ...operations)) return false;
  seen.add(run.experiment_id);
  if (linux) {
    if (!["completed", "failed"].includes(run.outcome) || run.cleanup !== "verified") return false;
  } else if (run.outcome !== "unverified" || run.cleanup !== "unverified") return false;

  // Only console v3 interleaves DNS and HTTP pairs before the exit.
  // Version 7 records a possible child lifecycle instead of a resource sample.
  const lastSequence = version === "3" ? 35 : version === "7" ? 20 : 19;
  let previous: Example | undefined;
  for (const operation of ["root-start", "file-removal", "root-exit"] as const) {
    const item = run.observations[operation];
    if (!fields(item, "status", "coverage", "example")) return false;
    if (linux) {
      if (item.coverage !== "complete" && !(operation === "file-removal" && item.coverage === "partial")) return false;
    } else if (item.coverage !== (item.status === "observed" ? "partial" : "unavailable")) return false;
    if (item.status === "unknown") {
      if (operation === "root-start" || (linux && operation === "root-exit") || item.example !== null) return false;
    } else {
      if (item.status !== "observed" || !validExample(item.example, linux, run.experiment_id, operation)) return false;
      const current = item.example;
      if (linux && current.source_sequence > lastSequence) return false;
      if (previous && (current.source_sequence <= previous.source_sequence
        || current.raw_ref.offset < previous.raw_ref.offset + previous.raw_ref.length
        || (linux && BigInt(current.observed_at.timestamp) < BigInt(previous.observed_at.timestamp)))) return false;
      previous = current;
    }
  }
  return true;
}

function validCohort(group: Cohort, platform: Cohort["platform"], seen: Set<string>): boolean {
  const linux = platform === "linux";
  if (!fields(group, "platform", "application_sha256", "lab_binding_sha256", "collector", "world", "world_sha256", "runs", "summary")
    || group.platform !== platform || !isDigest(group.application_sha256) || !isDigest(group.lab_binding_sha256)
    || !isDigest(group.world_sha256) || !["blackout", "ghost-internet", "broken-internet", "slow-internet", "custom"].includes(group.world)
    || !fields(group.collector, "id", "version") || typeof group.collector.version !== "string"
    || !fields(group.summary, ...operations) || !Array.isArray(group.runs)
    || group.runs.length < 1 || group.runs.length > 8) return false;
  if (linux ? group.collector.id !== "application-trace" || !/^[2-7]$/.test(group.collector.version)
    : group.collector.id !== "windows-trace" || group.collector.version !== "2") return false;
  let previous = "";
  for (const run of group.runs) {
    if (!validRun(run, linux, group.collector.version, seen) || run.experiment_id <= previous) return false;
    previous = run.experiment_id;
  }
  return operations.every(operation => {
    const count = group.summary[operation];
    return fields(count, "observed_runs", "total_runs") && count.total_runs === group.runs.length
      && count.observed_runs === group.runs.filter(run => run.observations[operation].status === "observed").length;
  });
}

export function isPlatformObservationReport(value: unknown): value is PlatformObservationReport {
  if (!fields(value, "schema_version", "scope", "baseline", "candidate", "limitations")) return false;
  const report = value as PlatformObservationReport;
  const seen = new Set<string>();
  return (report.schema_version === 1 || report.schema_version === 2) && report.scope === "descriptive-platform-observations"
    && Array.isArray(report.limitations) && report.limitations.length === (report.schema_version === 1 ? 5 : 6)
    && report.limitations.every(text => typeof text === "string" && text.length <= 512 && text.trim().length > 0)
    && validCohort(report.baseline, "linux", seen) && validCohort(report.candidate, "windows", seen);
}
