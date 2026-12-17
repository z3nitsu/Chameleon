// SPDX-License-Identifier: GPL-3.0-or-later
import type { EvidenceSource, RawReference } from './api';

type Row = Record<string, unknown>;
type Digest = (text: string) => Promise<string>;

interface ControlPins {
  before_run_id: string;
  paused_run_id: string;
  after_run_id: string;
  before_report_sha256: string;
  paused_report_sha256: string;
  after_report_sha256: string;
  ruleset_sha256: string;
  link_started_ns: string;
  finished: {
    observed_at_ns: string;
    clock: { boot_id: string; time_namespace_device: string; time_namespace_inode: string };
  };
}

export interface StartupReport {
  experiment_id: string;
  manifest_sha256: string;
  source: EvidenceSource;
  deployment_sha256: string;
  world_sha256: string;
  status: 'unavailable' | 'guest-only' | 'admitted' | 'qualified';
  startup: null | {
    index_json: string; index_sha256: string; prefix_sha256: string; prefix_bytes: number;
    link: RawReference; service: RawReference;
  };
  admission: null | {
    version: number; before_start_sha256: string; readiness_sha256: string;
    provider_sha256: string; host_policy_sha256: string;
  };
  qualification: ControlPins | null;
}

function requireValid(ok: unknown): asserts ok {
  if (!ok) throw new Error('The startup record does not match the selected evidence.');
}

function row(value: unknown): Row {
  requireValid(value && typeof value === 'object' && !Array.isArray(value));
  return value as Row;
}

function digest(value: unknown): string {
  requireValid(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value));
  return value;
}

function positive(value: unknown, bits = 64): string {
  requireValid(typeof value === 'bigint' || (typeof value === 'number' && Number.isSafeInteger(value)));
  requireValid(value > 0 && BigInt(value) < (1n << BigInt(bits)));
  return String(value);
}

// The index contains ASCII tokens and unsigned integers. Rebuild the sorted
// encoding so rounded numbers and duplicate keys cannot change a digest input.
function canonical(value: unknown): string {
  if (typeof value === 'bigint') return String(value);
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const object = row(value);
  return '{' + Object.keys(object).sort().map(k => JSON.stringify(k) + ':' + canonical(object[k])).join(',') + '}';
}

function parseIndex(text: string): Row {
  const index = JSON.parse(text, (_key: string, value: unknown, context?: { source: string }) => {
    if (typeof value !== 'number') return value;
    if (Number.isSafeInteger(value) && value >= 0) return value;
    requireValid(context && /^[1-9][0-9]{0,19}$/.test(context.source));
    return BigInt(context.source);
  });
  requireValid(canonical(index) + '\n' === text);
  return row(index);
}

function locator(raw: unknown, size: number): RawReference {
  const { artifact_id, offset, length } = row(raw);
  requireValid(artifact_id === 'paired-simulator-console'
    && typeof offset === 'number' && Number.isSafeInteger(offset) && offset >= 0
    && typeof length === 'number' && Number.isSafeInteger(length) && length > 0 && offset + length <= size);
  return { artifact_id, offset, length };
}

function controls(before: Row, runId: string): ControlPins {
  const q = row(before.qualification);
  const { before_run_id, paused_run_id, after_run_id } = q;
  const ids = [runId, before_run_id, paused_run_id, after_run_id];
  requireValid(ids.every(id => typeof id === 'string' && /^[a-f0-9]{32}$/.test(id)) && new Set(ids).size === 4);
  const pins = [q.before_report_sha256, q.paused_report_sha256, q.after_report_sha256, q.ruleset_sha256].map(digest);
  requireValid(new Set(pins).size === 4);
  const end = row(q.finished);
  const clock = row(end.clock);
  const boot_id = clock.boot_id;
  requireValid(typeof boot_id === 'string' && boot_id === before.host_boot_id);
  const observed_at_ns = positive(end.observed_at_ns, 63);
  const link_started_ns = positive(q.link_started_ns, 63);
  requireValid(BigInt(link_started_ns) > BigInt(observed_at_ns));
  return {
    before_run_id: String(before_run_id), paused_run_id: String(paused_run_id), after_run_id: String(after_run_id),
    before_report_sha256: pins[0], paused_report_sha256: pins[1], after_report_sha256: pins[2], ruleset_sha256: pins[3],
    link_started_ns, finished: { observed_at_ns, clock: {
      boot_id, time_namespace_device: positive(clock.time_namespace_device),
      time_namespace_inode: positive(clock.time_namespace_inode),
    } },
  };
}

export async function startupReport(
  raw: unknown, runId: string, manifest: string, source: EvidenceSource, hash: Digest,
): Promise<StartupReport> {
  const data = row(raw);
  requireValid(data.scope === 'sealed-paired-startup' && data.schema_version === 1 && data.source === source
    && data.experiment_id === runId && data.manifest_sha256 === manifest
    && data.live_containment_verified === false && data.journals_verified === false && data.reports_verified === false);
  const base = {
    experiment_id: runId, manifest_sha256: manifest, source,
    deployment_sha256: digest(data.deployment_sha256), world_sha256: digest(data.world_sha256),
  };
  if (data.status === 'unavailable') {
    requireValid(data.index_json === null && data.index_sha256 === null);
    return { ...base, status: 'unavailable', startup: null, admission: null, qualification: null };
  }
  const { index_json, index_sha256 } = data;
  requireValid(typeof index_json === 'string' && index_json.length <= 4096 && /^[\x20-\x7e]+\n$/.test(index_json)
    && typeof index_sha256 === 'string' && await hash(index_json) === index_sha256);
  const index = parseIndex(index_json);
  const { prefix_bytes } = index;
  requireValid(index.experiment_id === runId && index.scope === 'simulator-guest-local-startup'
    && typeof prefix_bytes === 'number' && Number.isSafeInteger(prefix_bytes) && prefix_bytes > 0 && prefix_bytes <= 262144);
  const link = locator(index.link, prefix_bytes);
  const service = locator(index.service, prefix_bytes);
  requireValid(link.offset + link.length <= service.offset);
  const startup = { index_json, index_sha256, prefix_bytes, prefix_sha256: digest(index.prefix_sha256), link, service };
  if (index.schema_version === 1) {
    requireValid(data.status === 'guest-only' && !('host_admission' in index));
    return { ...base, status: 'guest-only', startup, admission: null, qualification: null };
  }
  requireValid(index.schema_version === 2);
  const host = row(index.host_admission);
  const version = host.schema_version;
  const before = row(host.before_start);
  requireValid(typeof version === 'number' && [1, 2, 3, 4].includes(version)
    && before.run_id === runId && before.deployment_sha256 === base.deployment_sha256
    && before.world_sha256 === base.world_sha256 && (version === 4) === ('qualification' in before));
  const before_start_sha256 = await hash(canonical(before));
  const observed = host.observed_size_bytes;
  requireValid(typeof observed === 'number' && Number.isSafeInteger(observed) && observed >= prefix_bytes && observed <= 262144);
  const readiness_sha256 = await hash(canonical([
    runId, before_start_sha256, digest(host.analysis_identity_sha256), digest(host.simulator_identity_sha256),
    startup.prefix_sha256, observed, link.offset, link.length, service.offset, service.length,
  ]));
  requireValid(readiness_sha256 === host.readiness_sha256);
  const admission = {
    version, before_start_sha256, readiness_sha256, provider_sha256: digest(before.provider_sha256),
    host_policy_sha256: digest(before.host_policy_sha256),
  };
  const qualification = version === 4 ? controls(before, runId) : null;
  const status = qualification ? 'qualified' : 'admitted';
  requireValid(data.status === status);
  return { ...base, status, startup, admission, qualification };
}
