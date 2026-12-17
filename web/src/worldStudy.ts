// SPDX-License-Identifier: GPL-3.0-or-later
import {
  canonicalConfigJson, isCorroborationRange, isDigest, isRunId, matchesCorroborationReport, ResearchError, sha256Hex,
  type EvidenceSource, type FixtureCorroborationStatus, type FixtureNetworkCorroborationReport,
  type FixtureProfileRun, type RawReference, type RecordedInteger, type ReportDocument, type ResearchClient,
  type ResearchEvent, type WorldConfig,
} from './api';
import { integer, validEventEnvelope } from './processTree';
import { sameLocator } from './runEvidence';
import { isWorkloadCounter } from './workloadCounters';

export const WORLD_LABELS = {
  blackout: 'Blackout', 'ghost-internet': 'Ghost Internet', 'broken-internet': 'Broken Internet',
  'slow-internet': 'Slow Internet', custom: 'Custom',
};
export const RESULT_LABELS = {
  corroborated: 'corroborated', 'expected-unavailable': 'unavailable as expected',
  'recorded-timeout': 'timed out', 'not-met': 'unmet',
};
type Name = keyof typeof WORLD_LABELS;
type Result = keyof typeof RESULT_LABELS;
type Protocol = 'dns' | 'http';
type Network = FixtureNetworkCorroborationReport;
type Observation<K extends Protocol> = Omit<Network[K], 'status'> & {
  status: Result;
  corroboration_status: FixtureCorroborationStatus;
  expected_code: number | null;
};
type Pin = { experiment_id: string; manifest_sha256: string };
type Selection = { world_sha256: string; runs: Pin[] };
type Plan = { version: 1; worlds: Record<Name, Selection> };
type Reference = { event_id: string; raw_ref: RawReference };
type Binding = 'admission-bound' | 'legacy-unbound';
interface Samples {
  collector_id: string;
  first_sample: Reference | null;
  last_sample: Reference | null;
  sample_interval_ns: RecordedInteger | null;
  status: 'sampled' | 'unavailable' | 'not-selected';
  sample_count: number;
  cpu_counter_delta_ns: RecordedInteger | null;
  peak_sampled_rss_bytes: RecordedInteger | null;
  peak_rss_sample: Reference | null;
}

export interface StudyRun extends Omit<FixtureProfileRun, 'trace'> {
  schema_version: 1;
  scope: 'recorded-world-repeatability-run';
  fixture: Network['fixture'];
  world_sha256: string;
  matches: boolean;
  issues: string[];
  trace_exit: ResearchEvent | null;
  supervisor_wait: { exit_code: number } | null;
  paired_readiness: { link: RawReference; service: RawReference } | null;
  expected_exit_code: number | null;
  dns: Observation<'dns'>;
  http: Observation<'http'>;
  tcp_tap: Network['tcp_tap'];
  limitations: string[];
  timing: { started_at: string; ended_at: string; recorded_wall_duration_us: RecordedInteger };
  qemu_resources: Pin & {
    schema_version: 1;
    scope: 'unpaired-network-smoke' | 'retained-qemu-resource-samples';
    resources: Record<string, Samples>;
    retained_bytes: { raw_artifacts: number; normalized_events: number };
    paired_generation_verification?: Binding;
    zero_nic_generation_verification?: Binding;
  };
}

export type StudyRole = 'analysis' | 'simulator';
interface RoleSummary {
  status_counts: Record<Samples['status'], number>;
  sample_count: number;
  interval_runs: number;
  peak_sampled_rss_bytes: RecordedInteger | null;
  peak_rss_runs: string[];
}

export interface StudyWorld {
  collectors: { id: string; version: string }[];
  resource_summary: {
    roles: Partial<Record<StudyRole, RoleSummary>>;
    generation_verification_counts: Record<Binding, number>;
    retained_bytes: StudyRun['qemu_resources']['retained_bytes'];
  };
  name: Name;
  world: WorldConfig;
  world_sha256: string;
  runs: StudyRun[];
  recorded_outcomes_met: boolean;
  issues: string[];
  protocols: Record<Protocol, { counts: Record<Result, number>; expected_code: number | null }>;
}

export interface WorldStudy {
  schema_version: 6;
  scope: 'recorded-world-repeatability';
  fixture: Network['fixture'];
  plan_sha256: string;
  ok: boolean;
  recorded_outcomes_met: boolean;
  resource_intervals_required?: true;
  resource_intervals_met?: boolean;
  resource_interval_issues?: { experiment_id: string; role: StudyRole; reason: string }[];
  timing_summary: { run_count: number; chronological_experiment_ids: string[] };
  worlds: StudyWorld[];
  limitations: string[];
}

// A protocol can agree across collectors yet still violate the selected world's policy.
export function networkForRun(run: StudyRun): Network {
  return {
    schema_version: 1, scope: 'fixture-network-corroboration',
    experiment_id: run.experiment_id, manifest_sha256: run.manifest_sha256,
    fixture: run.fixture, world_sha256: run.world_sha256, limitations: run.limitations,
    dns: { ...run.dns, status: run.dns.corroboration_status },
    http: { ...run.http, status: run.http.corroboration_status },
    tcp_tap: run.tcp_tap,
  };
}

function messages(lines: string[]) {
  return Array.isArray(lines) && lines.length <= 32
    && lines.every(line => typeof line === 'string' && line.length > 0 && line.length <= 1024);
}

function counter(value: unknown): value is RecordedInteger {
  return isWorkloadCounter(value, (1n << 63n) - 1n)
    && (typeof value !== 'string' || BigInt(value) > BigInt(Number.MAX_SAFE_INTEGER));
}

// Preserve sub-millisecond ordering and UTC ties from the controller clock.
function instant(timestamp: string) {
  const parts = typeof timestamp === 'string' && /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?(?:Z|\+00:00)$/.exec(timestamp);
  if (!parts || timestamp.startsWith('0000')) return null;
  const time = new Date(parts[1] + 'Z');
  if (!Number.isFinite(time.valueOf()) || time.toISOString().slice(0, 19) !== parts[1]) return null;
  return BigInt(time.valueOf()) * 1000n + BigInt((parts[2] ?? '').padEnd(6, '0'));
}

// CHAMQRC1 stores a 30-byte record header and 1–4096 bytes from /proc/<pid>/stat.
// CHAMQRP1 adds an 88-byte header to each sealed role's single-process capture.
const recordHeader = 30;
const maxStatBytes = 4096;
function validSamples(row: Samples, role: StudyRole | 'zero-nic') {
  const collector = role === 'zero-nic' ? 'host-qemu-stat' : 'host-qemu-stat-' + role;
  const artifact = role === 'zero-nic' ? collector : 'paired-qemu-resources-' + role;
  if (row?.collector_id !== collector || !integer(row.sample_count, 0, 64)) return false;
  const { peak_rss_sample: peak, peak_sampled_rss_bytes: rss, cpu_counter_delta_ns: cpu,
    sample_count: count, first_sample: first, last_sample: last, sample_interval_ns: interval } = row;
  if (!count) return (row.status === 'not-selected' || row.status === 'unavailable')
    && [first, last, interval, peak, rss, cpu].every(value => value === null);
  if (row.status !== 'sampled' || !counter(rss) || !first || !last || !peak
    || [first, last, peak].some(ref => ref.raw_ref?.artifact_id !== artifact || !isCorroborationRange(ref.raw_ref)
      || !integer(ref.raw_ref.length, recordHeader + 1, recordHeader + maxStatBytes))
    || first.raw_ref.offset !== 25 + (role === 'zero-nic' ? 0 : 88)
    || first.event_id !== collector + '-1' || last.event_id !== collector + '-' + count) return false;

  // Managed captures number each role's contiguous records from one.
  if (typeof peak.event_id !== 'string') return false;
  const sequence = Number(peak.event_id.slice(collector.length + 1));
  if (!integer(sequence, 1, count) || peak.event_id !== collector + '-' + sequence
    || (sequence === 1 && !sameLocator(first.raw_ref, peak.raw_ref))
    || (sequence === count && !sameLocator(last.raw_ref, peak.raw_ref))) return false;
  if (count === 1) return interval === null && cpu === null;
  if (!counter(interval) || BigInt(interval) < BigInt(count - 1) || !counter(cpu)) return false;
  const before = (a: RawReference, b: RawReference, distance: number) => {
    const gap = b.offset - (a.offset + a.length);
    return integer(gap, (distance - 1) * (recordHeader + 1), (distance - 1) * (recordHeader + maxStatBytes));
  };
  return (sequence === 1 || before(first.raw_ref, peak.raw_ref, sequence - 1))
    && (sequence === count || before(peak.raw_ref, last.raw_ref, count - sequence));
}

function validResources(run: StudyRun, blackout: boolean) {
  const data = run.qemu_resources;
  if (data?.schema_version !== 1 || data.experiment_id !== run.experiment_id || data.manifest_sha256 !== run.manifest_sha256
    || !integer(data.retained_bytes?.raw_artifacts, 0, 256 * 1024 * 1024)
    || !integer(data.retained_bytes.normalized_events, 0, 32 * 1024 * 1024)
    || !data.resources || typeof data.resources !== 'object' || Array.isArray(data.resources)) return false;
  const { analysis, simulator } = data.resources;
  const roles = Object.keys(data.resources).length;
  const { paired_generation_verification: paired, zero_nic_generation_verification: single } = data;
  if (data.scope === 'unpaired-network-smoke') return blackout && roles === 0 && paired === undefined && single === undefined;
  if (data.scope !== 'retained-qemu-resource-samples') return false;
  if (blackout) return roles === 1 && paired === undefined && validSamples(analysis, 'zero-nic')
    && analysis.status !== 'not-selected' && single === (analysis.sample_count ? 'admission-bound' : undefined);
  return roles === 2 && single === undefined && validSamples(analysis, 'analysis')
    && validSamples(simulator, 'simulator')
    && (analysis.status === 'not-selected') === (simulator.status === 'not-selected')
    && (analysis.sample_count || simulator.sample_count
      ? paired === 'admission-bound' || paired === 'legacy-unbound' : paired === undefined);
}

function validResourceSummary(world: StudyWorld) {
  const summary = world.resource_summary;
  if (!summary?.roles || typeof summary.roles !== 'object' || Array.isArray(summary.roles)
    || !Array.isArray(world.collectors) || world.collectors.some(row => typeof row?.id !== 'string')) return false;

  const readings = world.runs.map(run => run.qemu_resources);
  const blackout = world.name === 'blackout';
  const collectors = world.collectors.filter(row => row.id.startsWith('host-qemu-stat'));
  const selected = collectors.length > 0;
  const expected = !selected ? [] : blackout ? ['host-qemu-stat'] : ['host-qemu-stat-analysis', 'host-qemu-stat-simulator'];
  if (collectors.length !== expected.length || !expected.every(id => collectors.some(c => c.id === id && c.version === '1'))) return false;
  const roles: StudyRole[] = blackout ? (selected ? ['analysis'] : []) : ['analysis', 'simulator'];
  if (Object.keys(summary.roles).length !== roles.length || readings.some(row =>
    Object.keys(row.resources).length !== roles.length)) return false;

  for (const role of roles) {
    const totals = summary.roles[role];
    const samples = readings.map(row => row.resources[role]);
    if (!totals || samples.some(row => !row || (row.status !== 'not-selected') !== selected)) return false;
    const statuses = ['sampled', 'unavailable', 'not-selected'] as const;
    if (statuses.some(status => totals.status_counts?.[status] !== samples.filter(row => row.status === status).length)
      || totals.sample_count !== samples.reduce((sum, row) => sum + row.sample_count, 0)
      || totals.interval_runs !== samples.filter(row => row.cpu_counter_delta_ns !== null).length) return false;

    // Compare exact bytes and retain all ties in the report's run order, including a measured zero.
    const peak = samples.reduce<RecordedInteger | null>((highest, row) => {
      const value = row.peak_sampled_rss_bytes;
      return value !== null && (highest === null || BigInt(value) > BigInt(highest)) ? value : highest;
    }, null);
    const ids = readings.filter(row => peak !== null && row.resources[role].peak_sampled_rss_bytes === peak)
      .map(row => row.experiment_id);
    if (totals.peak_sampled_rss_bytes !== peak || !Array.isArray(totals.peak_rss_runs)
      || totals.peak_rss_runs.length !== ids.length || ids.some((id, i) => totals.peak_rss_runs[i] !== id)) return false;
  }
  return (['admission-bound', 'legacy-unbound'] as const).every(binding =>
    summary.generation_verification_counts?.[binding] === readings.filter(row =>
      (row.paired_generation_verification ?? row.zero_nic_generation_verification) === binding).length)
    && (['raw_artifacts', 'normalized_events'] as const).every(kind =>
      summary.retained_bytes?.[kind] === readings.reduce((total, row) => total + row.retained_bytes[kind], 0));
}

function validIntervalDecision(study: WorldStudy, required: boolean) {
  const { resource_intervals_required: requested, resource_intervals_met: met, resource_interval_issues: issues } = study;
  if (!required) return requested === undefined && met === undefined && issues === undefined;
  if (requested !== true || !Array.isArray(issues)) return false;

  // Reconstruct each issue in canonical run order, including roles without a selected collector.
  let index = 0;
  for (const world of study.worlds) {
    const blackout = world.name === 'blackout';
    const roles: StudyRole[] = blackout ? ['analysis'] : ['analysis', 'simulator'];
    for (const run of world.runs) {
      const data = run.qemu_resources;
      const binding = blackout ? data.zero_nic_generation_verification : data.paired_generation_verification;
      for (const role of roles) {
        const sample = data.resources[role];
        let reason: string;
        if (!sample) reason = 'missing-role';
        else if (sample.status !== 'sampled') reason = sample.status;
        else if (binding !== 'admission-bound') reason = 'unbound-generation';
        else if (sample.sample_count < 2 || sample.sample_interval_ns === null
          || BigInt(sample.sample_interval_ns) <= 0n || sample.cpu_counter_delta_ns === null) reason = 'missing-interval';
        else continue;
        const issue = issues[index++];
        if (issue?.experiment_id !== run.experiment_id || issue.role !== role || issue.reason !== reason
          || Object.keys(issue).length !== 3) return false;
      }
    }
  }
  return index === issues.length && met === (index === 0);
}

function protocolResult(run: StudyRun, kind: Protocol, shaped: boolean): Result {
  const { fixture_receipt: receipt, independent, corroboration_status, expected_code: code } = run[kind];
  if (!receipt || run.fixture_receipts.status !== 'complete') return 'not-met';
  if (code === null) {
    return receipt.outcome === 'unavailable' && (receipt.error === 'timeout' || receipt.error === 'socket-error')
      && (independent.status === 'not-selected' || independent.status === 'no-linked-exchange')
      ? 'expected-unavailable' : 'not-met';
  }
  // The reviewed address policy requires the simulator's single TEST-NET-1 answer.
  const [pair] = independent.pairs;
  const reply = independent.status === 'matched' && pair.code === code
    && (kind !== 'dns' || code !== 0 || (pair.answers?.length === 1 && pair.answers[0] === '192.0.2.2'));
  if (corroboration_status === 'corroborated' && reply) return 'corroborated';
  return shaped && receipt.error === 'timeout' && (reply || independent.status === 'no-linked-exchange')
    ? 'recorded-timeout' : 'not-met';
}

function validRun(run: StudyRun, world: StudyWorld, fixture: Network['fixture']) {
  const blackout = world.name === 'blackout';
  const { supervisor_wait: wait, paired_readiness: ready, trace_exit: trace } = run;
  if (run.schema_version !== 1 || run.scope !== 'recorded-world-repeatability-run'
    || run.world_sha256 !== world.world_sha256 || run.fixture?.sha256 !== fixture.sha256
    || !messages(run.issues) || run.matches !== (run.issues.length === 0)
    || !['completed', 'rejected', 'failed', 'cancelled', 'timed-out', 'interrupted'].includes(run.outcome)
    || !['verified', 'failed', 'not-required'].includes(run.cleanup)
    || !['complete', 'partial', 'unavailable'].includes(run.evidence_status)
    || (run.recorded_exit_code !== null && !integer(run.recorded_exit_code, -(2 ** 31), 2 ** 31 - 1))
    || !validResources(run, blackout)
    || (trace !== null && (!validEventEnvelope(trace, run.experiment_id) || trace.event_type !== 'fixture-exit'
      || trace.payload.fixture_id !== fixture.id || trace.payload.exit_code !== run.recorded_exit_code))
    || (wait !== null && (run.evidence_status !== 'complete' || wait?.exit_code !== run.recorded_exit_code))
    || (ready !== null && (blackout || !isCorroborationRange(ready?.link) || !isCorroborationRange(ready.service)))
    || !run.dns || !run.http || !matchesCorroborationReport(networkForRun(run), run.experiment_id, run.manifest_sha256)) return false;
  const receipts = run.fixture_receipts;
  if (!['complete', 'missing', 'missing-artifact', 'incomplete'].includes(receipts?.status)
    || (receipts.terminal !== null && (receipts.terminal?.raw_ref?.artifact_id !== 'fixture-stdout'
      || !isCorroborationRange(receipts.terminal.raw_ref)))) return false;
  const expected = receipts.status === 'complete' && receipts.dns && receipts.http
    ? Number(receipts.dns.outcome === 'unavailable' || receipts.http.outcome === 'unavailable') : null;
  const met = run.outcome === 'completed' && run.cleanup === 'verified' && !!wait && !!trace && (blackout || !!ready)
    && expected !== null && receipts.terminal?.event === 'fixture_completed' && receipts.terminal.exit_code === expected
    && run.recorded_exit_code === expected && run.dns.status !== 'not-met' && run.http.status !== 'not-met';
  return run.expected_exit_code === expected && run.matches === met;
}

function validCounts(world: StudyWorld, kind: Protocol, policy: WorldConfig['network']) {
  const summary = world.protocols?.[kind];
  const results = Object.keys(RESULT_LABELS) as Result[];
  const dns = policy.dns?.mode === 'simulated' ? (policy.dns.response === 'address' ? 0 : 3) : null;
  const http = policy.http?.enabled ? policy.http.status_code : null;
  const shaped = Boolean(policy.latency_ms || policy.packet_loss_percent);
  return !!summary && summary.expected_code === (kind === 'dns' ? dns : http)
    && world.runs.every(run => run[kind].expected_code === summary.expected_code
      && JSON.stringify(run.fixture_receipts[kind]) === JSON.stringify(run[kind].fixture_receipt)
      && run[kind].status === protocolResult(run, kind, shaped))
    && results.every(status => summary.counts?.[status] === world.runs.filter(run => run[kind].status === status).length);
}

async function matchesStudy(study: WorldStudy, plan: Plan, digest: string, signal: AbortSignal, requireResourceIntervals: boolean) {
  const names = Object.keys(WORLD_LABELS) as Name[];
  if (plan?.version !== 1 || !plan.worlds || Object.keys(plan.worlds).length !== names.length
    || study?.schema_version !== 6 || study.scope !== 'recorded-world-repeatability'
    || study.plan_sha256 !== digest
    || study.fixture?.id !== 'network-smoke' || !isDigest(study.fixture.sha256)
    || !messages(study.limitations) || !Array.isArray(study.worlds) || study.worlds.length !== names.length) return false;

  const starts = new Map<string, bigint>();
  for (const [index, name] of names.entries()) {
    const world = study.worlds[index];
    const selected = plan.worlds[name];
    if (world?.name !== name || world.world?.name !== name || !world.world.network
      || !isDigest(selected?.world_sha256) || world.world_sha256 !== selected.world_sha256
      || !Array.isArray(selected.runs) || !Array.isArray(world.runs) || world.runs.length !== selected.runs.length
      || world.runs.length < (name === 'blackout' ? 3 : 1) || world.runs.length > 8 || !messages(world.issues)) return false;
    const config = new TextEncoder().encode(canonicalConfigJson(world.world));
    if (await sha256Hex(config, 'Cannot hash the world configuration.', signal) !== selected.world_sha256) return false;
    for (const [position, run] of world.runs.entries()) {
      const start = instant(run?.timing?.started_at);
      const end = instant(run?.timing?.ended_at);
      if (start === null || end === null || !counter(run.timing.recorded_wall_duration_us)
        || end - start !== BigInt(run.timing.recorded_wall_duration_us)
        || !isRunId(run.experiment_id) || starts.has(run.experiment_id) || !isDigest(run.manifest_sha256)
        || (position > 0 && world.runs[position - 1].experiment_id >= run.experiment_id)
        || !selected.runs.some(pin => pin?.experiment_id === run.experiment_id && pin.manifest_sha256 === run.manifest_sha256)
        || !validRun(run, world, study.fixture)) return false;
      starts.set(run.experiment_id, start);
    }
    if (!validResourceSummary(world) || !validCounts(world, 'dns', world.world.network) || !validCounts(world, 'http', world.world.network)) return false;
    const missing = [world.protocols.dns, world.protocols.http].filter(s => s.expected_code !== null && !s.counts.corroborated);
    if (world.issues.length !== missing.length || world.recorded_outcomes_met !== (!missing.length && world.runs.every(run => run.matches))) return false;
  }
  const summary = study.timing_summary;
  const ordered = [...starts].sort(([a, left], [b, right]) => Number(left - right) || a.localeCompare(b));
  return starts.size <= 16 && summary?.run_count === starts.size && Array.isArray(summary.chronological_experiment_ids)
    && summary.chronological_experiment_ids.length === starts.size && ordered.every(([id], i) => summary.chronological_experiment_ids[i] === id)
    && study.recorded_outcomes_met === study.worlds.every(world => world.recorded_outcomes_met)
    && validIntervalDecision(study, requireResourceIntervals)
    && study.ok === (study.recorded_outcomes_met && (!requireResourceIntervals || study.resource_intervals_met === true));
}

export async function reviewStudy(client: ResearchClient, file: File, pin: string, source: EvidenceSource,
  signal: AbortSignal, requireResourceIntervals = false): Promise<ReportDocument<WorldStudy>> {
  if (!file.size || file.size > 64 * 1024) throw new ResearchError('invalid_request', 'Select a nonempty study plan up to 64 KiB.');
  const bytes = await file.arrayBuffer();
  signal.throwIfAborted();
  // Post the original selection without rounding any independent DNS scope identifiers.
  const result = await client.verifyWorldStudy(new Blob([bytes]), pin, source, signal, requireResourceIntervals);
  const plan = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as Plan;
  const study = result.report as WorldStudy;
  if (!await matchesStudy(study, plan, pin, signal, requireResourceIntervals)) {
    throw new ResearchError('response', 'The returned world study does not match the pinned selection.');
  }
  signal.throwIfAborted();
  return { ...result, report: study };
}
