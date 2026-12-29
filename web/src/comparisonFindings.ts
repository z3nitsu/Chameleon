// SPDX-License-Identifier: GPL-3.0-or-later
import type { ComparisonReport, Coverage, EventReference, ObservationTime } from './api';
import { SYSMON_FILE_WRITE } from './fileActivity';
import { integer, validPath } from './processTree';
import { isWorkloadCounter } from './workloadCounters';

type Run = ComparisonReport['baseline']['runs'][number];
type Finding = ComparisonReport['findings'][number];
type Scope = ComparisonReport['scopes'][number];
type Evidence = { seen: Set<string>; count: number; sysmon: boolean };
type World = ComparisonReport['baseline']['world'];
type OutageWorld = Extract<World, { version: 2 }>;
type ServiceWorld = Extract<World, { version: 3 }>;
type ResponseRow = NonNullable<ComparisonReport['application_responses']>[number];

export function presenceChange({ baseline, candidate }: Finding) {
  // Use both cohort sizes so unequal and incomplete samples retain exact bounds.
  const denominator = baseline.total_runs * candidate.total_runs;
  const observed = candidate.observed_runs * baseline.total_runs - baseline.observed_runs * candidate.total_runs;
  return {
    lower: observed - baseline.indeterminate_runs * candidate.total_runs,
    upper: observed + candidate.indeterminate_runs * baseline.total_runs,
    denominator,
  };
}

export function validRegistryFinding(kind: string, fields: Record<string, unknown>): boolean {
  const value = kind === 'registry-value-set' || kind === 'registry-value-delete';
  if (!value && kind !== 'registry-key-create' && kind !== 'registry-key-delete') return false;
  const { key_path, view, value_name, process } = fields;
  if (!validPath(key_path) || (view !== '32-bit' && view !== '64-bit' && view !== 'shared')) return false;
  const [hive, ...parts] = key_path.split('\\');
  if ((hive !== 'HKEY_LOCAL_MACHINE' && hive !== 'HKEY_USERS') || !parts.length || parts.some(part => !part)) return false;
  if (value && value_name !== '' && !validPath(value_name)) return false;
  if (process !== undefined) {
    if (!process || typeof process !== 'object' || Array.isArray(process) || !('lineage' in process)) return false;
    const { lineage } = process;
    if (!Array.isArray(lineage) || !lineage.length || lineage.length > 16 || !lineage.every(validPath)) return false;
    if ('anchor' in process && !validPath(process.anchor)) return false;
    if (Object.keys(process).length !== ('anchor' in process ? 2 : 1)) return false;
  }
  return Object.keys(fields).length === 2 + Number(value) + Number(process !== undefined);
}

const MAX_EVENTS = 20_000;
const outcomes = new Set(['completed', 'rejected', 'failed', 'cancelled', 'timed-out', 'interrupted']);
const registryEventTypes = ['registry-key-create', 'registry-key-delete', 'registry-value-set', 'registry-value-delete'];
const windowsEventTypes = new Set([
  'process-start', 'process-exit', 'file-create', 'file-modify', 'file-delete',
  ...registryEventTypes, 'connection-attempt', 'connection-outcome',
]);
// Each optional operation adds a scope only if observed in at least one selection.
const optionalSysmonKinds = new Set([SYSMON_FILE_WRITE, 'connection-inbound']);
const extendedSysmonScopes = new Set([...windowsEventTypes, ...optionalSysmonKinds]);
const sysmonEventTypes = new Set([
  'process-start', 'process-exit', 'connection-attempt', 'file-delete', ...registryEventTypes, ...optionalSysmonKinds,
]);
const eventTypes = new Set([
  ...windowsEventTypes, 'dns-query', 'dns-response', 'http-request', 'http-response', 'ethernet-exchange',
  'fixture-exit', 'resource-sample', 'lifecycle',
]);
const limitations = new Set([
  'coverage-missing', 'coverage-partial', 'coverage-unavailable', 'coverage-unsupported',
  'fixture-completion-unconfirmed', 'clock-domain-unqualified', 'observation-window-mismatch',
  'unmatchable-observations', 'possible-match-with-unknown-fields',
]);

function literalIp(value: unknown): value is string {
  if (typeof value !== 'string' || !/^[0-9a-fA-F:.]{2,45}$/.test(value)) return false;
  if (value.includes(':')) return URL.canParse(`http://[${value}]/`);
  const parts = value.split('.');
  return parts.length === 4 && parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function validInboundFinding(fields: Record<string, unknown>): boolean {
  const { process, protocol, source_ip, source_port, destination_ip, destination_port } = fields;
  return Object.keys(fields).length === 6 && (protocol === 'tcp' || protocol === 'udp')
    && literalIp(source_ip) && literalIp(destination_ip)
    && source_ip.includes(':') === destination_ip.includes(':')
    && integer(source_port, 0, 65535) && integer(destination_port, 0, 65535)
    && !!process && typeof process === 'object' && Object.keys(process).length === 2
    && 'anchor' in process && process.anchor === 'selected-sysmon-process'
    && 'lineage' in process && Array.isArray(process.lineage) && process.lineage.length === 1 && validPath(process.lineage[0]);
}

function id(value: unknown): value is string {
  return typeof value === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(value);
}

function counter(value: unknown) {
  return isWorkloadCounter(value, (1n << 63n) - 1n)
    && (typeof value !== 'string' || BigInt(value) > BigInt(Number.MAX_SAFE_INTEGER));
}

// The controller's half-open windows use microseconds. Date alone loses their last three digits.
function utc(value: unknown): bigint | null {
  const parts = typeof value === 'string' && /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?(?:Z|\+00:00)$/.exec(value);
  if (!parts || parts[1].startsWith('0000')) return null;
  const date = new Date(parts[1] + 'Z');
  if (!Number.isFinite(date.valueOf()) || date.toISOString().slice(0, 19) !== parts[1]) return null;
  return BigInt(date.valueOf()) * 1000n + BigInt((parts[2] ?? '').padEnd(6, '0'));
}

function instant(time: ObservationTime | null): bigint | null {
  if (!time || !id(time.clock_domain) || Object.keys(time).length !== 3) return null;
  if (time.basis === 'utc') return utc(time.timestamp);
  return time.basis === 'monotonic' && counter(time.timestamp) ? BigInt(time.timestamp) : null;
}

function claimsReplay(value: object): boolean {
  return ('replay_of' in value && value.replay_of !== null)
    || ('replay_source_manifest_sha256' in value && value.replay_source_manifest_sha256 !== null);
}

function validRunSummary(run: Run, offline: boolean): boolean {
  const start = utc(run.started_at), end = utc(run.ended_at);
  if (start === null || end === null || !counter(run.recorded_wall_duration_us)
    || end - start !== BigInt(run.recorded_wall_duration_us)
    || (run.exit_code !== null && !integer(run.exit_code, -(2 ** 31), 2 ** 31 - 1))) return false;
  if (offline) {
    if (run.outcome !== 'unverified' || run.cleanup !== 'unverified' || run.evidence_status !== 'partial'
      || run.exit_code !== null || run.process_resource_samples_not_aggregated !== 0 || claimsReplay(run)) return false;
  } else if (!outcomes.has(run.outcome) || !['partial', 'complete', 'unavailable'].includes(run.evidence_status)
    || !['verified', 'not-required', 'failed'].includes(run.cleanup)) return false;
  if (run.outcome === 'completed'
    && (run.cleanup !== 'verified' || run.evidence_status !== 'complete' || run.exit_code === null)) return false;
  return Array.isArray(run.limitations) && run.limitations.length <= 4
    && run.limitations.every(text => typeof text === 'string' && text.length > 0 && [...text].length <= 256)
    && integer(run.omitted_limitations, 0, 60) && (!run.omitted_limitations || run.limitations.length === 4)
    && integer(run.shortened_limitations, 0, run.limitations.length)
    && integer(run.process_resource_samples_not_aggregated, 0, run.evidence_status === 'unavailable' ? 0 : MAX_EVENTS);
}

function validReference(run: Run, ref: EventReference, coverage?: Coverage | null, sysmon = false): boolean {
  if (ref?.experiment_id !== run.experiment_id || !id(ref.event_id) || Object.keys(ref).length !== 4) return false;
  const raw = ref.raw_ref;
  const time = instant(ref.observed_at);
  if (time === null || !id(raw?.artifact_id) || Object.keys(raw).length !== 3
    || !integer(raw.length, 1, 32 * 1024) || !integer(raw.offset, 0, 64 * 1024 * 1024 - raw.length)) return false;
  if (run.outcome === 'unverified') {
    const maximum = sysmon ? BigInt(Number.MAX_SAFE_INTEGER) : (1n << 63n) - 1n;
    if (raw.artifact_id !== 'windows-trace' || raw.offset + raw.length > 4 * 1024 * 1024
      || ref.observed_at.basis !== 'utc' || ref.observed_at.clock_domain !== 'windows-guest'
      || !/^windows-[1-9][0-9]{0,18}$/.test(ref.event_id) || BigInt(ref.event_id.slice(8)) > maximum) return false;
  }
  if (!coverage) return true;
  const start = coverage.window_start;
  const lower = instant(start);
  const upper = instant(coverage.window_end);
  return !!start && lower !== null && upper !== null && ref.observed_at.basis === start.basis
    && ref.observed_at.clock_domain === start.clock_domain && time >= lower && time < upper;
}

function validReferences(evidence: Evidence, run: Run, count: number, refs: EventReference[], omitted: number,
  coverage?: Coverage | null): boolean {
  if (!integer(count, 0, MAX_EVENTS) || !Array.isArray(refs) || refs.length !== Math.min(2, count)
    || omitted !== count - refs.length || (count && run.evidence_status === 'unavailable')) return false;
  evidence.count += count;
  if (evidence.count > MAX_EVENTS) return false;
  for (const ref of refs) {
    if (!validReference(run, ref, coverage, evidence.sysmon)) return false;
    const identity = ref.experiment_id + '/' + ref.event_id;
    if (evidence.seen.has(identity)) return false;
    evidence.seen.add(identity);
  }
  return true;
}

function windowKey(window: Finding['matched_controller_window_us']) {
  if (window === null) return null;
  if (!counter(window?.start_offset) || !counter(window.duration) || BigInt(window.duration) === 0n) return undefined;
  return window.start_offset + '/' + window.duration;
}

function validScope(scope: Scope, runs: Run[], baselineSize: number, evidence: Evidence): boolean {
  const matched = windowKey(scope.matched_controller_window_us);
  if (matched === undefined || !Array.isArray(scope.runs) || scope.runs.length !== runs.length) return false;
  const optional = optionalSysmonKinds.has(scope.event_type);
  if (optional && !scope.runs.some(row => row?.coverage?.status === 'partial')) return false;
  const windows = new Set<string>();
  let baseline = false, candidate = false;
  for (const [index, run] of runs.entries()) {
    const row = scope.runs[index];
    if (row?.experiment_id !== run.experiment_id || !Array.isArray(row.normalization_limitations)
      || !row.normalization_limitations.every(text => typeof text === 'string')
      || !integer(row.distinct_keys_with_unknown_optional_fields, 0, MAX_EVENTS)) return false;
    const coverage = row.coverage;
    if (evidence.sysmon && scope.event_type === 'process-start' && coverage?.status !== 'partial') return false;
    if (scope.collector_id === 'windows-trace') {
      if (coverage === null || coverage?.status === 'unavailable') {
        if (optional !== (coverage === null) || row.unmatchable_event_count !== 0
          || row.distinct_keys_with_unknown_optional_fields !== 0 || row.normalization_limitations.length) return false;
      } else if ((evidence.sysmon && !sysmonEventTypes.has(scope.event_type))
        || coverage?.status !== 'partial' || coverage.artifact_id !== 'windows-trace'
        || coverage.window_start?.basis !== 'utc' || coverage.window_start.clock_domain !== 'windows-guest') return false;
    }
    let reason: string | null = 'coverage-missing';
    if (coverage !== null) {
      if (coverage?.collector_id !== scope.collector_id || coverage.event_type !== scope.event_type) return false;
      const { status, window_start: start, window_end: end, artifact_id } = coverage;
      if (status === 'unavailable' || status === 'unsupported') {
        if (start !== null || end !== null || artifact_id !== null) return false;
        reason = 'coverage-' + status;
      } else {
        const from = instant(start), to = instant(end);
        if (!start || !end || !id(artifact_id) || run.evidence_status === 'unavailable'
          || (status !== 'complete' && status !== 'partial')
          || start.basis !== end.basis || start.clock_domain !== end.clock_domain
          || from === null || to === null || from >= to) return false;
        const controller = start.basis === 'utc' && start.clock_domain === 'controller';
        const origin = utc(run.started_at), finish = utc(run.ended_at);
        if (origin === null || finish === null || (controller && (from < origin || to > finish))) return false;
        if (status === 'partial') reason = 'coverage-partial';
        else if (run.outcome !== 'completed') reason = 'fixture-completion-unconfirmed';
        else if (!controller) reason = 'clock-domain-unqualified';
        else {
          windows.add((from - origin) + '/' + (to - from));
          if (index < baselineSize) baseline = true;
          else candidate = true;
          reason = !matched ? 'observation-window-mismatch' : row.unmatchable_event_count ? 'unmatchable-observations' : null;
        }
      }
    }
    if (row.absence_blocked_by !== reason || !validReferences(evidence, run, row.unmatchable_event_count,
      row.unmatchable_examples, row.omitted_unmatchable_references, coverage)) return false;
  }
  return baseline && candidate && windows.size === 1 ? matched !== null && windows.has(matched) : matched === null;
}

function validCohort(cohort: Finding['baseline'], runs: Run[], scope: Scope | undefined, offset: number,
  matched: boolean, evidence: Evidence, optional: boolean): boolean {
  if (cohort?.total_runs !== runs.length || !Array.isArray(cohort.runs) || cohort.runs.length !== runs.length) return false;
  let observed = 0, absent = 0, completeObserved = 0;
  const complete: number[] = [];
  for (const [index, run] of runs.entries()) {
    const row = cohort.runs[index];
    if (row?.experiment_id !== run.experiment_id) return false;
    const { observed_count: count, comparison_limited_by: reason, count_complete: full } = row;
    const entry = scope?.runs[index + offset];
    if (full !== (reason === null) || (reason !== null && !limitations.has(reason))
      || (run.outcome === 'unverified' && reason !== 'coverage-partial'
        && (reason !== (optional ? 'coverage-missing' : 'coverage-unavailable') || count !== null))
      || (entry && entry.absence_blocked_by !== (reason === 'possible-match-with-unknown-fields' ? null : reason))
      || !validReferences(evidence, run, count === null ? 0 : count, row.references, row.omitted_references, entry?.coverage)) return false;
    if (full) {
      if (count === null || !matched || run.outcome !== 'completed' || run.evidence_status === 'unavailable'
        || !id(row.coverage_artifact_id)
        || (entry && entry.coverage?.artifact_id !== row.coverage_artifact_id)) return false;
      complete.push(count);
      if (count) completeObserved++;
    } else if (count === 0 || row.coverage_artifact_id !== null
      || (count && (reason === 'coverage-unavailable' || reason === 'coverage-unsupported'))) return false;
    if (row.status !== (count === null ? 'indeterminate' : count === 0 ? 'observed-absence' : 'observed')) return false;
    if (count === 0) absent++;
    else if (count !== null) observed++;
  }
  return cohort.observed_runs === observed && cohort.observed_absence_runs === absent
    && cohort.indeterminate_runs === runs.length - observed - absent
    && cohort.complete_count_runs === complete.length && cohort.complete_observed_runs === completeObserved
    && cohort.observed_count_variability === (complete.length < 2 ? null : new Set(complete).size > 1);
}

function validResources(report: ComparisonReport, runs: Run[], collectors: Set<string>, scopes: Map<string, Scope>): boolean {
  const measurements = report.resource_measurements;
  const metrics = new Set(['cpu_time_ns', 'memory_bytes', 'read_bytes', 'written_bytes']);
  const identity = report.comparison_identity;
  const applicationTrace = identity.fixture.id === 'application-guest' && identity.collectors.some(
    collector => collector.id === 'application-trace' && ['2', '3', '4', '5'].includes(collector.version)
  );
  const capacity = runs.length * collectors.size * 2 * metrics.size;
  if (!Array.isArray(measurements) || measurements.length > 128
    || !integer(report.omitted_resource_measurements, 0, capacity - measurements.length)) return false;
  const groups = new Set<string>();
  for (const row of measurements) {
    const index = runs.findIndex(run => run.experiment_id === row?.experiment_id);
    const run = runs[index];
    if (!run || run.evidence_status === 'unavailable' || !collectors.has(row.collector_id)
      || !metrics.has(row.metric)
      || !integer(row.observed_samples, 1, MAX_EVENTS)
      || !counter(row.minimum_observed) || !counter(row.maximum_observed)) return false;
    if (row.scope === 'process') {
      // The supervised application contributes one terminal wait4 sample.
      if (!applicationTrace || row.collector_id !== 'application-trace' || row.observed_samples !== 1
        || !['cpu_time_ns', 'memory_bytes'].includes(row.metric)) return false;
    } else if (row.scope !== 'guest' && row.scope !== 'host') return false;
    const key = [row.experiment_id, row.collector_id, row.scope, row.metric].join('/');
    if (groups.has(key)) return false;
    groups.add(key);
    // One sample may provide multiple metrics and may be both extrema.
    const coverage = scopes.get(row.collector_id + '/resource-sample')?.runs[index].coverage;
    const low = BigInt(row.minimum_observed), high = BigInt(row.maximum_observed);
    if (!validReference(run, row.minimum_reference, coverage) || !validReference(run, row.maximum_reference, coverage)
      || low > high || (row.observed_samples === 1 && low !== high)
      || (low === high) !== (row.minimum_reference.event_id === row.maximum_reference.event_id)) return false;
    if (low === high) {
      const { observed_at: a, raw_ref: x } = row.minimum_reference;
      const { observed_at: b, raw_ref: y } = row.maximum_reference;
      if (a.timestamp !== b.timestamp || a.clock_domain !== b.clock_domain || a.basis !== b.basis
        || x.artifact_id !== y.artifact_id || x.offset !== y.offset || x.length !== y.length) return false;
    }
  }
  return true;
}

export function validHttpOutage(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const { first, count } = value as Partial<OutageWorld['network']['http']['outage']>;
  return integer(first, 1, 7) && integer(count, 1, 8 - first) && Object.keys(value).length === 2;
}

export function validOutageWorld(world: unknown): world is OutageWorld {
  if (!world || typeof world !== 'object' || Array.isArray(world)) return false;
  const { version, name, experiment, network } = world as Partial<OutageWorld>;
  const dns = network?.dns, http = network?.http, outage = http?.outage;
  return version === 2 && name === 'custom' && Object.keys(world).length === 4
    && experiment?.timeout_seconds === 3 && experiment.restore_snapshot === true && Object.keys(experiment).length === 2
    && network?.external_access === false && network.latency_ms === 0 && network.packet_loss_percent === 0
    && Object.keys(network).length === 5
    && dns?.mode === 'simulated' && dns.response === 'address' && Object.keys(dns).length === 2
    && http?.enabled === true && http.status_code === 200 && Object.keys(http).length === 3
    && validHttpOutage(outage);
}

export function validServiceWorld(world: unknown): world is ServiceWorld {
  if (!world || typeof world !== 'object' || Array.isArray(world)) return false;
  const { version, name, experiment, network } = world as Partial<ServiceWorld>;
  const dns = network?.dns;
  const service = (value: ServiceWorld['network']['http']) => value?.enabled === true
    && (value.status_code === 200 || value.status_code === 503) && Object.keys(value).length === 2;
  return version === 3 && name === 'custom' && Object.keys(world).length === 4
    && experiment?.timeout_seconds === 3 && experiment.restore_snapshot === true && Object.keys(experiment).length === 2
    && network?.external_access === false && integer(network.latency_ms, 0, 250)
    && integer(network.packet_loss_percent, 0, 100)
    && (network.packet_loss_percent === 0 ? Object.keys(network).length === 6
      : Object.keys(network).length === 7 && integer(network.loss_seed, 1, 0xffff_ffff))
    && dns?.mode === 'simulated' && (dns.response === 'address' || dns.response === 'nxdomain')
    && Object.keys(dns).length === 2 && service(network.http) && service(network.https);
}

function validApplicationNetwork(report: ComparisonReport, version: string): boolean {
  const network = report.application_network;
  if (network === undefined) return true;
  const serviceId = (value: unknown) => typeof value === 'string' && /^[a-z][a-z0-9-]{0,31}$/.test(value);
  const packet = version === '5';
  if ((!packet && version !== '4') || network?.version !== 1 || network.layer !== (packet ? 'packet' : 'response')
    || !serviceId(network.environment) || !serviceId(network.machine) || !Array.isArray(network.runs)
    || network.runs.length !== report.baseline.runs.length + report.candidate.runs.length) return false;
  const sessions = new Set<string>();
  let index = 0;
  for (const cohort of [report.baseline, report.candidate]) {
    const policy = cohort.world.network;
    if (!policy || typeof policy !== 'object' || Array.isArray(policy)) return false;
    const seed = 'loss_seed' in policy ? policy.loss_seed : undefined;
    for (const run of cohort.runs) {
      const row = network.runs[index++];
      if (row?.experiment_id !== run.experiment_id
        || typeof row.session !== 'string' || !/^[0-9a-f]{32}$/.test(row.session) || sessions.has(row.session)
        || typeof row.group_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(row.group_sha256)
        || !integer(row.delay_ms, 0, 250) || row.delay_ms !== (policy.latency_ms ?? 0)
        || !integer(row.loss_percent, 0, 100) || row.loss_percent !== (policy.packet_loss_percent ?? 0)
        || !integer(row.seed, 1, row.loss_percent ? 0xffff_ffff : 1)
        || row.seed !== (row.loss_percent ? seed : seed ?? 1)
        || !integer(row.requests, 0, 8) || !integer(row.written, 0, 8)
        || !integer(row.dropped, 0, packet || cohort.world.version === 2 ? 0 : 8)
        || row.written + row.dropped !== row.requests
        || (cohort.world.version === 3 && ((row.loss_percent === 0 && row.dropped !== 0)
          || (row.loss_percent === 100 && row.written !== 0)))
        || ((cohort.world.version === 2 || cohort.world.version === 3) && row.tls_starts === null)
        || (row.tls_starts !== null && !integer(row.tls_starts, 0, row.requests))) return false;
      sessions.add(row.session);
      const queue = row.packet_queue;
      if (packet ? !queue || !integer(queue.sent, row.requests ? 1 : 0, 0xffff_ffff)
        || (row.loss_percent === 100 && (queue.sent !== 0 || queue.queued !== 0))
        || !integer(queue.dropped, 0, 0xffff_ffff) || !integer(queue.queued, 0, 128)
        : queue !== null) return false;
    }
  }
  return true;
}

function validResponseCodes(world: World, shared: boolean, request: ResponseRow['request'],
  results: ResponseRow['baseline']): boolean {
  const dns = 'name' in request;
  if (world.version === 3) {
    const { network } = world;
    const code = dns ? (network.dns.response === 'address' ? 0 : 3)
      : (request.host.endsWith(':443') ? network.https : network.http).status_code;
    return results.length === 1 && results[0].code === code;
  }
  if (world.version === 2 && !dns && request.host === 'fixture.test') {
    // Only plain HTTP advances the outage. Each run starts again at request one.
    const counts = new Map<string, { total: number; failed: number }>();
    for (const result of results) {
      if (result.code !== 200 && result.code !== 503) return false;
      for (const item of result.runs) {
        const count = counts.get(item.experiment_id) ?? { total: 0, failed: 0 };
        count.total += item.observations;
        if (result.code === 503) count.failed += item.observations;
        counts.set(item.experiment_id, count);
      }
    }
    const { first, count } = world.network.http.outage;
    for (const { total, failed } of counts.values()) {
      if (failed !== Math.min(count, Math.max(0, total - first + 1))) return false;
    }
    return true;
  }
  const normal = world.version === 2 || world.name === 'ghost-internet' || (shared && world.name === 'slow-internet');
  const broken = world.name === 'broken-internet' || (shared && world.name === 'custom');
  const code = normal ? (dns ? 0 : 200) : broken ? (dns ? 3 : 503) : null;
  return code !== null && results.length === 1 && results[0].code === code;
}

function validApplicationResponses(report: ComparisonReport, scopes: Map<string, Scope>): boolean {
  const rows = report.application_responses;
  const { fixture, collectors } = report.comparison_identity;
  const traced = fixture.id === 'application-guest' && collectors.length === 1
    && collectors[0].id === 'application-trace' && ['3', '4', '5'].includes(collectors[0].version);
  for (const { world } of [report.baseline, report.candidate]) {
    if (world.version === 2 || world.version === 3) {
      if (!traced || collectors[0].version !== '4' || !report.application_network
        || report.comparison_identity.timeout_seconds !== 3
        || !(validOutageWorld(world) || validServiceWorld(world))) return false;
    } else if ((world.version !== undefined && world.version !== 1)
      || (world.network && Object.hasOwn(world.network, 'https'))
      || (world.network?.http && Object.hasOwn(world.network.http, 'outage'))) return false;
  }
  if (!traced) return rows === undefined && report.application_network === undefined;
  if (!validApplicationNetwork(report, collectors[0].version)) return false;
  const shared = ['4', '5'].includes(collectors[0].version);
  if (!Array.isArray(rows) || rows.length > 128) return false;
  const totals = new Map<string, number>();
  const secure = new Map<string, number>();
  const seen = new Set<string>();
  const requests = new Set<string>();
  const runs = [...report.baseline.runs, ...report.candidate.runs];
  for (const row of rows) {
    const dns = row?.event_type === 'dns-response';
    if ((!dns && row?.event_type !== 'http-response') || !row.request || typeof row.request !== 'object') return false;
    const request = row.request;
    if (shared && (dns ? !('name' in request && ['fixture.test', 'api.fixture.test'].includes(request.name))
      : !('host' in request && (
        (['fixture.test', 'fixture.test:443'].includes(request.host) && request.target === '/fixture')
        || (['fixture.test:443', 'api.fixture.test:443'].includes(request.host)
            && ['/health', '/version'].includes(request.target))
      )))) return false;
    if (dns ? !('name' in request && typeof request.name === 'string' && request.query_type === 1)
      : !('host' in request && typeof request.host === 'string' && request.method === 'GET'
          && typeof request.target === 'string')) return false;
    if (dns !== ('name' in request)) return false;
    if (shared) {
      if (Object.keys(request).length !== (dns ? 2 : 3)) return false;
      const key = 'name' in request ? request.name : request.host + request.target;
      if (requests.has(key)) return false;
      requests.add(key);
    }
    const scope = scopes.get('application-trace/' + row.event_type);
    for (const side of ['baseline', 'candidate'] as const) {
      const results = row[side];
      if (!Array.isArray(results) || results.length > 2) return false;
      if (!results.length) continue;
      for (const [index, result] of results.entries()) {
        if (!integer(result?.code, 0, 503) || (index > 0 && results[index - 1].code >= result.code)
          || !Array.isArray(result.runs) || !integer(result.runs.length, 1, report[side].runs.length)) return false;
        const ids = new Set<string>();
        for (const item of result.runs) {
          const run = report[side].runs.find(r => r.experiment_id === item?.experiment_id);
          if (!run || ids.has(run.experiment_id) || !integer(item.observations, 1, 8)
            || !validReference(run, item.example, scope?.runs[runs.indexOf(run)].coverage)
            || item.example.observed_at.basis !== 'monotonic'
            || item.example.observed_at.clock_domain !== (shared ? 'simulator' : 'guest')
            || item.example.raw_ref.artifact_id !== (shared ? 'application-retired' : 'application-console')) return false;
          const identity = run.experiment_id + '/' + item.example.event_id;
          const count = (totals.get(run.experiment_id) ?? 0) + item.observations;
          if (seen.has(identity) || count > 8) return false;
          ids.add(run.experiment_id);
          seen.add(identity);
          totals.set(run.experiment_id, count);
          if ('host' in request && request.host.endsWith(':443')) {
            secure.set(run.experiment_id, (secure.get(run.experiment_id) ?? 0) + item.observations);
          }
        }
      }
      if (!validResponseCodes(report[side].world, shared, request, results)) return false;
    }
    if (!row.baseline.length && !row.candidate.length) return false;
    const differ = row.baseline.length && row.candidate.length
      ? row.baseline.length !== row.candidate.length || row.baseline.some((entry, i) => entry.code !== row.candidate[i].code)
      : null;
    if (row.observed_codes_differ !== differ) return false;
  }
  for (const row of report.application_network?.runs ?? []) {
    const tlsWrites = secure.get(row.experiment_id) ?? 0;
    if (row.written !== (totals.get(row.experiment_id) ?? 0)
      || (row.tls_starts !== null && (row.tls_starts < tlsWrites || row.tls_starts > tlsWrites + row.dropped))) return false;
  }
  return true;
}

export function validComparisonFindings(report: ComparisonReport): boolean {
  if (!Array.isArray(report?.findings) || report.findings.length > 256 || !integer(report.omitted_findings, 0, MAX_EVENTS)
    || !Array.isArray(report.limitations) || !report.limitations.every(text => typeof text === 'string')
    || !Array.isArray(report.scopes) || report.scopes.length > 128 || !integer(report.omitted_scopes, 0, MAX_EVENTS)) return false;
  const fixture = report.comparison_identity?.fixture;
  if (!id(fixture?.id) || typeof fixture.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(fixture.sha256)) return false;
  const offline = fixture.id === 'windows-observations';
  const ids = new Set<string>();
  for (const cohort of [report.baseline, report.candidate]) {
    if (typeof cohort?.world?.name !== 'string' || typeof cohort.world_sha256 !== 'string'
      || !/^[0-9a-f]{64}$/.test(cohort.world_sha256)) return false;
    const runs = cohort.runs;
    if (!Array.isArray(runs) || !integer(runs.length, 1, 8)) return false;
    for (const [i, run] of runs.entries()) {
      if (typeof run?.experiment_id !== 'string' || !/^[0-9a-f]{32}$/.test(run.experiment_id)
        || ids.has(run.experiment_id) || (i > 0 && runs[i - 1].experiment_id >= run.experiment_id)
        || !validRunSummary(run, offline)
        || typeof run.manifest_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(run.manifest_sha256)) return false;
      ids.add(run.experiment_id);
    }
  }
  const roster = report.comparison_identity.collectors;
  if (!Array.isArray(roster) || roster.length > 128 || !roster.every(item => id(item?.id)
    && typeof item.version === 'string' && /^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$/.test(item.version))) return false;
  const collectors = new Set(roster.map(item => item.id));
  if (collectors.size !== roster.length || offline !== collectors.has('windows-trace')) return false;
  const scopeCount = report.scopes.length + report.omitted_scopes;
  const sysmon = offline && roster[0]?.version === '2';
  const kinds = !offline ? eventTypes : sysmon ? extendedSysmonScopes : windowsEventTypes;
  if (scopeCount > collectors.size * kinds.size) return false;
  if (offline) {
    const required = report.comparison_identity.required_coverage;
    if (roster.length !== 1 || !['1', '2'].includes(roster[0].version) || !Array.isArray(required) || required.length
      || claimsReplay(report) || claimsReplay(report.comparison_identity) || scopeCount < windowsEventTypes.size
      || report.resource_measurements?.length !== 0 || report.omitted_resource_measurements !== 0
      || ('broker_measurements' in report && report.broker_measurements?.length !== 0)
      || ('omitted_broker_measurements' in report && report.omitted_broker_measurements !== 0)) return false;
  }
  const before = report.baseline.runs, after = report.candidate.runs;
  const runs = [...before, ...after];
  // Every omitted group represents at least one additional event.
  const evidence: Evidence = { seen: new Set(), count: report.omitted_findings, sysmon };
  const scopes = new Map<string, Scope>();
  for (const scope of report.scopes) {
    if (!collectors.has(scope?.collector_id) || !kinds.has(scope.event_type)) return false;
    const key = scope.collector_id + '/' + scope.event_type;
    if (scopes.has(key) || !validScope(scope, runs, before.length, evidence)) return false;
    scopes.set(key, scope);
  }
  // Findings are retained first, so the report byte limit may omit a finding's scope.
  const missing = new Set<string>();
  const observedOptional = new Set<string>();
  for (const finding of report.findings) {
    if (!collectors.has(finding?.collector_id) || !kinds.has(finding.event_type) || finding.event_type === 'resource-sample'
      || (sysmon && !sysmonEventTypes.has(finding.event_type))
      || !finding.normalized || typeof finding.normalized !== 'object' || Array.isArray(finding.normalized)) return false;
    if (finding.event_type.startsWith('registry-') && !validRegistryFinding(finding.event_type, finding.normalized)) return false;
    const key = finding.collector_id + '/' + finding.event_type;
    const scope = scopes.get(key);
    if (!scope) missing.add(key);
    const window = windowKey(finding.matched_controller_window_us);
    const { baseline, candidate } = finding;
    const optional = optionalSysmonKinds.has(finding.event_type);
    if (finding.event_type === SYSMON_FILE_WRITE && !validPath(finding.normalized.path)) return false;
    if (finding.event_type === 'connection-inbound' && !validInboundFinding(finding.normalized)) return false;
    if (window === undefined || (offline && window !== null) || (scope && windowKey(scope.matched_controller_window_us) !== window)
      || !validCohort(baseline, before, scope, 0, window !== null, evidence, optional)
      || !validCohort(candidate, after, scope, before.length, window !== null, evidence, optional)
      || !(baseline.observed_runs || candidate.observed_runs)) return false;
    const classification = baseline.observed_runs && candidate.observed_runs ? 'observed-in-both'
      : baseline.observed_absence_runs === before.length && candidate.complete_observed_runs ? 'candidate-only'
      : candidate.observed_absence_runs === after.length && baseline.complete_observed_runs ? 'baseline-only'
      : 'indeterminate';
    if (finding.classification !== classification) return false;
    if (optional) {
      for (const row of [...baseline.runs, ...candidate.runs]) {
        if (row.observed_count !== null) observedOptional.add(key + '/' + row.experiment_id);
      }
    }
  }
  if (sysmon) {
    // Even omitted scopes must leave room for all eleven original operations.
    for (const kind of windowsEventTypes) {
      const key = 'windows-trace/' + kind;
      if (!scopes.has(key)) missing.add(key);
    }
    if (!report.omitted_findings && missing.size !== report.omitted_scopes) return false;
    for (const kind of optionalSysmonKinds) {
      const key = 'windows-trace/' + kind;
      if (!report.omitted_findings && scopes.get(key)?.runs.some(row => row.coverage !== null
        && !row.unmatchable_event_count && !observedOptional.has(key + '/' + row.experiment_id))) return false;
    }
  }
  return missing.size <= report.omitted_scopes && validResources(report, runs, collectors, scopes)
    && validApplicationResponses(report, scopes);
}
