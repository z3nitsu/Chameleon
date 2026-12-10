// SPDX-License-Identifier: GPL-3.0-or-later

export interface RunSummary {
  experiment_id: string;
  availability: 'sealed' | 'unavailable';
  fixture_id: string | null;
  world: string | null;
  world_sha256: string | null;
  started_at: string | null;
  ended_at: string | null;
  outcome: string | null;
  cleanup: string | null;
  evidence_status: string | null;
  event_count: number | null;
  artifact_count: number | null;
  exit_code: number | null;
  replay_of: string | null;
}

export interface RunPage {
  runs: RunSummary[];
  next_cursor: string | null;
  verification: 'manifest-only';
}

export interface UdpProbePage {
  configured: boolean;
  run_ids: string[];
  next_after_run_id: string | null;
}

export type UdpProbeOutcome = 'probe-forwarded' | 'reply-denied' | 'control-forwarded';

export interface UdpProbeExchange {
  outcome: UdpProbeOutcome;
  offset: number;
  length: number;
  ingress_sha256: string;
  egress_sha256: string | null;
}

export interface UdpProbePacket {
  run_id: string;
  manifest_sha256: string;
  environment_sha256: string;
  instance_id: string;
  exchanges: UdpProbeExchange[];
}

export interface RawUdpProbeExchange {
  run_id: string;
  manifest_sha256: string;
  outcome: UdpProbeOutcome;
  artifact: 'broker.jsonl';
  offset: number;
  length: number;
  text: string;
}

export type ControllerObservation = { configured: false } | {
  configured: true;
  status: 'in-progress' | 'pending' | 'recovery-required' | 'publication-pending' | 'finished' | 'no-pending-run';
  lease: 'observed' | 'not-observed' | 'unavailable';
  record: {
    run_id: string;
    spec: { fixture_id: string };
    start_utc: string;
    outcome: string | null;
    evidence: string;
    cleanup: string;
  } | null;
  latest_event: { phase: string; timestamp_utc: string; error: string | null } | null;
};

/** Exact large integers are represented as decimal text at the browser boundary. */
export type RecordedInteger = number | string;

export interface ObservationTime {
  basis: 'utc' | 'monotonic';
  clock_domain: string;
  timestamp: RecordedInteger;
}

export interface RawReference {
  artifact_id: string;
  length: number;
  offset: number;
}

export interface EventReference {
  event_id: string;
  experiment_id: string;
  observed_at: ObservationTime;
  raw_ref: RawReference;
}

export interface ResearchEvent extends EventReference {
  schema_version: number;
  event_type: string;
  source_sequence: RecordedInteger;
  collector: { id: string; version: string };
  payload: Record<string, unknown>;
}

export interface Coverage {
  collector_id: string;
  event_type: string;
  status: string;
  window_start: ObservationTime | null;
  window_end: ObservationTime | null;
  artifact_id: string | null;
}

export interface EventPage {
  experiment_id: string;
  events: ResearchEvent[];
  next_cursor: number | null;
  matching_count: number;
  outcome: string;
  cleanup: string;
  evidence_status: string;
  coverage: Coverage[];
  collectors: { id: string; version: string }[];
}

export interface EventWindow {
  experiment_id: string;
  anchor_event_id: string;
  events: ResearchEvent[];
  start_index: number;
  matching_count: number;
}

export interface RawInspection {
  experiment_id: string;
  event_id: string;
  raw_ref: RawReference;
  encoding: 'base64';
  data: string;
}

export type EvidenceSource = 'primary' | 'candidate';
export type FixtureReceiptKind = 'dns' | 'http' | 'terminal';

export interface WorldConfig {
  name: 'blackout' | 'ghost-internet' | 'broken-internet' | 'slow-internet' | 'custom';
  version: 1;
  network: {
    external_access: false;
    dns: { mode: 'disabled' } | { mode: 'simulated'; response: 'address' | 'nxdomain' };
    http: { enabled: false } | { enabled: true; status_code: 200 | 503 };
    latency_ms?: number;
    packet_loss_percent?: number;
    loss_seed?: number;
  };
  experiment: { restore_snapshot: true; timeout_seconds: number };
}

export interface WorldValidation {
  world: WorldConfig;
  world_sha256: string;
}

export interface RecordedWorld extends WorldValidation {
  experiment_id: string;
}

export interface RecordedWorldSelection {
  runId: string;
  worldSha256: string;
  source: EvidenceSource;
}

export interface ReplayPlan extends WorldValidation {
  schema_version: number;
  scope: 'preparation-only';
  source_experiment_id: string;
  fixture: { id: string; sha256: string };
  lab: { binding_sha256: string; vm_uuid: string; snapshot_name: string; baseline_sha256: string };
  collectors: { id: string; version: string }[];
  required_coverage: { collector_id: string; event_type: string }[];
}

export interface FixtureReceipt {
  source: 'fixture';
  event: string;
  raw_ref: RawReference;
  outcome?: 'observed' | 'unavailable';
  rcode?: number;
  status_code?: number;
  error?: string;
  exit_code?: number;
  error_type?: string;
}

export interface FixtureProfileRun {
  experiment_id: string;
  manifest_sha256: string;
  outcome: string;
  cleanup: string;
  evidence_status: string;
  recorded_exit_code: number | null;
  fixture_receipts: Record<FixtureReceiptKind, FixtureReceipt | null> & {
    artifact_id: string | null;
    status: string;
    issues: { code: string; raw_ref: RawReference | null }[];
  };
  trace: { references: ResearchEvent[]; recorded_exit_reference: ResearchEvent | null };
}

export interface FixtureProfileIdentity extends WorldValidation {
  fixture: ReplayPlan['fixture'];
  lab: ReplayPlan['lab'];
  collectors: ReplayPlan['collectors'];
  required_coverage: ReplayPlan['required_coverage'];
  timeout_seconds: number;
}

export interface FixtureProfileReport {
  schema_version: 1;
  scope: 'descriptive-fixture-profiles';
  fixture: ReplayPlan['fixture'];
  baseline: { identity: FixtureProfileIdentity; runs: FixtureProfileRun[] };
  candidate: { identity: FixtureProfileIdentity; runs: FixtureProfileRun[] };
  differences: { field: string; baseline: unknown; candidate: unknown }[];
  limitations: string[];
}

interface MatchedWindow {
  start_offset: RecordedInteger;
  duration: RecordedInteger;
}

interface ComparisonRun {
  experiment_id: string;
  manifest_sha256: string;
  outcome: string;
  exit_code: number | null;
  evidence_status: string;
  cleanup: string;
  started_at: string;
  ended_at: string;
  recorded_wall_duration_us: RecordedInteger;
  limitations: string[];
  omitted_limitations: number;
  shortened_limitations: number;
  process_resource_samples_not_aggregated: number;
}

interface CohortFinding {
  total_runs: number;
  observed_runs: number;
  observed_absence_runs: number;
  indeterminate_runs: number;
  complete_count_runs: number;
  complete_observed_runs: number;
  observed_count_variability: boolean | null;
  runs: {
    experiment_id: string;
    status: string;
    observed_count: number | null;
    count_complete: boolean;
    comparison_limited_by: string | null;
    coverage_artifact_id: string | null;
    references: EventReference[];
    omitted_references: number;
  }[];
}

export interface ComparisonReport {
  schema_version: number;
  normalization_version: number | string;
  comparison_identity: Record<string, unknown>;
  baseline: WorldValidation & { runs: ComparisonRun[] };
  candidate: WorldValidation & { runs: ComparisonRun[] };
  limitations: string[];
  findings: {
    collector_id: string;
    event_type: string;
    normalized: Record<string, unknown>;
    classification: string;
    matched_controller_window_us: MatchedWindow | null;
    baseline: CohortFinding;
    candidate: CohortFinding;
  }[];
  scopes: {
    collector_id: string;
    event_type: string;
    matched_controller_window_us: MatchedWindow | null;
    runs: {
      experiment_id: string;
      coverage: Coverage | null;
      absence_blocked_by: string | null;
      unmatchable_event_count: number;
      unmatchable_examples: EventReference[];
      omitted_unmatchable_references: number;
      normalization_limitations: string[];
      distinct_keys_with_unknown_optional_fields: number;
    }[];
  }[];
  resource_measurements: {
    experiment_id: string;
    collector_id: string;
    scope: string;
    metric: string;
    observed_samples: number;
    minimum_observed: RecordedInteger;
    maximum_observed: RecordedInteger;
    minimum_reference: EventReference;
    maximum_reference: EventReference;
  }[];
  omitted_findings: number;
  omitted_scopes: number;
  omitted_resource_measurements: number;
}

export interface EventFilters {
  event_type?: string;
  collector_id?: string;
  after?: number;
  limit?: number;
}

export interface ReportDocument<T> {
  readonly report: T;
  readonly file: Blob;
  readonly sha256: string;
}

const MAX_REPORT_BYTES = 2 * 1024 * 1024;

export class ResearchError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = 'ResearchError';
  }
}

function decode(text: string): unknown {
  return JSON.parse(text, (_key: string, value: unknown, context?: { source: string }) => {
    if (typeof value === 'number' && Number.isInteger(value) && !Number.isSafeInteger(value)) {
      if (context === undefined) {
        throw new ResearchError('precision', 'This browser cannot preserve an exact integer in the evidence.');
      }
      return context.source;
    }
    return value;
  });
}

function responseError(response: Response, data: unknown): ResearchError {
  const detail = (data as { error?: { code?: string; message?: string } } | null)?.error;
  return new ResearchError(detail?.code ?? 'response', detail?.message ?? `Request failed (${response.status}).`);
}

async function readReportBytes(response: Response, signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
  if (response.body === null) throw new ResearchError('response', 'The comparison report response was empty.');
  const reader = response.body.getReader();
  const bytes = new Uint8Array(MAX_REPORT_BYTES);
  let length = 0;
  try {
    for (;;) {
      signal?.throwIfAborted();
      const chunk = await reader.read();
      if (chunk.done) return bytes.subarray(0, length);
      if (chunk.value.byteLength > bytes.byteLength - length) {
        throw new ResearchError('limit_exceeded', 'The comparison report exceeds the response size limit.');
      }
      bytes.set(chunk.value, length);
      length += chunk.value.byteLength;
    }
  } catch (error) {
    void reader.cancel().catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
  }
}

function query(values: Record<string, string | number | undefined>): string {
  const result = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== '') result.set(key, String(value));
  }
  return result.size ? `?${result}` : '';
}

export class ResearchClient {
  constructor(private readonly token: string) {}

  private send(path: string, signal?: AbortSignal, body?: unknown): Promise<Response> {
    return fetch(`/api/v1${path}`, {
      method: body === undefined ? 'GET' : 'POST',
      headers: body === undefined
        ? { Authorization: `Bearer ${this.token}` }
        : { Authorization: `Bearer ${this.token}`, 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal,
    });
  }

  private async request<T>(path: string, signal?: AbortSignal, body?: unknown): Promise<T> {
    const response = await this.send(path, signal, body);
    const data = decode(await response.text());
    if (!response.ok) throw responseError(response, data);
    return data as T;
  }

  private async requestReport<T>(path: string, signal: AbortSignal | undefined, body: unknown): Promise<ReportDocument<T>> {
    const response = await this.send(path, signal, body);
    if (!response.ok) throw responseError(response, decode(await response.text()));
    const bytes = await readReportBytes(response, signal);
    signal?.throwIfAborted();
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const report = decode(text) as T;
    const subtle = globalThis.crypto?.subtle;
    if (subtle === undefined) throw new ResearchError('response', 'This browser cannot hash the comparison report bytes.');
    const digest = new Uint8Array(await subtle.digest('SHA-256', bytes));
    signal?.throwIfAborted();
    return {
      report,
      file: new Blob([bytes], { type: 'application/json' }),
      sha256: Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join(''),
    };
  }

  listRuns(afterRunId?: string, signal?: AbortSignal, source?: EvidenceSource): Promise<RunPage> {
    return this.request(`/runs${query({ after_run_id: afterRunId, limit: 20, source })}`, signal);
  }

  listUdpProbes(afterRunId?: string, signal?: AbortSignal): Promise<UdpProbePage> {
    return this.request(`/udp-probes${query({ after_run_id: afterRunId, limit: 20 })}`, signal);
  }

  async udpProbePacket(runId: string, signal?: AbortSignal): Promise<UdpProbePacket> {
    const packet = await this.request<UdpProbePacket>(`/udp-probes/${encodeURIComponent(runId)}`, signal);
    if (packet?.run_id !== runId || !/^[0-9a-f]{64}$/.test(packet.manifest_sha256) || !Array.isArray(packet.exchanges)) {
      throw new ResearchError('response', 'The packet response does not match the selected run.');
    }
    return packet;
  }

  async inspectUdpProbeExchange(packet: UdpProbePacket, exchange: UdpProbeExchange, signal?: AbortSignal): Promise<RawUdpProbeExchange> {
    const path = `/udp-probes/${encodeURIComponent(packet.run_id)}/exchanges/${encodeURIComponent(exchange.outcome)}`;
    const raw = await this.request<RawUdpProbeExchange>(`${path}${query({ manifest_sha256: packet.manifest_sha256 })}`, signal);
    if (raw?.run_id !== packet.run_id || raw.manifest_sha256 !== packet.manifest_sha256 || raw.outcome !== exchange.outcome
      || raw.artifact !== 'broker.jsonl' || raw.offset !== exchange.offset || raw.length !== exchange.length
      || typeof raw.text !== 'string' || new TextEncoder().encode(raw.text).byteLength !== exchange.length) {
      throw new ResearchError('response', 'The raw exchange does not match the selected packet and byte range.');
    }
    return raw;
  }

  controllerStatus(signal?: AbortSignal): Promise<ControllerObservation> {
    return this.request('/controller/status', signal);
  }

  events(runId: string, filters: EventFilters = {}, signal?: AbortSignal): Promise<EventPage> {
    return this.request(`/runs/${encodeURIComponent(runId)}/events${query({ ...filters })}`, signal);
  }

  eventWindow(runId: string, eventId: string, limit: number, signal?: AbortSignal): Promise<EventWindow> {
    return this.request(`/runs/${encodeURIComponent(runId)}/event-window${query({ anchor_event_id: eventId, limit })}`, signal);
  }

  recordedWorld(runId: string, source: EvidenceSource, signal?: AbortSignal): Promise<RecordedWorld> {
    return this.request(`/runs/${encodeURIComponent(runId)}/world${query({ source })}`, signal);
  }

  inspect(runId: string, eventId: string, signal?: AbortSignal, source?: EvidenceSource): Promise<RawInspection> {
    return this.request(`/runs/${encodeURIComponent(runId)}/events/${encodeURIComponent(eventId)}/raw${query({ source })}`, signal);
  }

  inspectFixtureReceipt(runId: string, kind: FixtureReceiptKind, source: EvidenceSource, signal?: AbortSignal): Promise<RawInspection> {
    return this.request(`/runs/${encodeURIComponent(runId)}/fixture-receipts/${kind}/raw${query({ source })}`, signal);
  }

  compare(baseline: string[], candidate: string[], signal?: AbortSignal): Promise<ReportDocument<ComparisonReport>> {
    return this.requestReport('/compare', signal, { baseline, candidate });
  }

  fixtureProfiles(baseline: string[], candidate: string[], signal?: AbortSignal): Promise<ReportDocument<FixtureProfileReport>> {
    return this.requestReport('/fixture-profiles', signal, { baseline, candidate });
  }

  prepareReplay(runId: string, signal?: AbortSignal): Promise<ReplayPlan> {
    return this.request('/replay/prepare', signal, { run_id: runId });
  }

  validateWorld(world: unknown, signal?: AbortSignal): Promise<WorldValidation> {
    return this.request('/world/validate', signal, world);
  }
}
