// SPDX-License-Identifier: GPL-3.0-or-later
import { startupReport, type StartupReport } from './startupEvidence';
import { matchesCampaignIndex } from './campaignIndex';
import { isPlatformObservationReport, type PlatformObservationReport } from './platformObservations';
import { validComparisonFindings, validHttpOutage, validOutageWorld, validServiceWorld } from './comparisonFindings';
import { matchesRecordBytes, matchesSelection, validCapture, type PacketCapture, type SelectedPacket } from './pairedPackets';
import { appendFilePage, FILE_PAGE_SIZE, type FileActivity, type FileActivityPage } from './fileActivity';
import { appendProcessPage, PROCESS_PAGE_SIZE, type ProcessTree, type ProcessTreePage } from './processTree';
import {
  isWorkloadCounter, matchesMemorySamples, matchesObserverNamespaces, MAX_UINT64, MEMORY_EVENTS, validMemoryControl,
  validObserverNamespaces, type MemoryControl, type ObserverNamespaces, type WorkloadSample,
} from './workloadCounters';

export const SYNTHETIC_COMPARISON_FIXTURE = 'synthetic-comparison-demo';

export interface RunSummary {
  experiment_id: string;
  availability: 'sealed' | 'unavailable';
  fixture_id: string | null;
  collectors: { id: string; version: string }[];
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
  manifest_sha256: string | null;
  replay_source_manifest_sha256: string | null;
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
  offset: RecordedInteger;
  length: RecordedInteger;
  ingress_sha256: string;
  egress_sha256: string | null;
}

interface UdpProbePacketIdentity {
  run_id: string;
  manifest_sha256: string;
}

export interface UdpProbeEnvironment {
  instance_id: string;
  environment_sha256: string;
  traffic_tag_sha256?: string;
  exchanges: UdpProbeExchange[];
}

interface NativeGuest {
  instance_id: string;
  machine_id: string;
  domain_uuid: string;
}

interface NativeExit {
  owner: { run_id: string; boot_id: string; member: NativeGuest; launch_id: string };
  generation: { pid: number; start_ticks: RecordedInteger; argv_sha256: string };
}

interface UdpProbePair extends UdpProbeEnvironment {
  recorded_clean_exits: (NativeExit & { role: 'sender' | 'receiver' })[];
}

interface UdpProbeSinglePacket extends UdpProbePacketIdentity, UdpProbePair {
  version: 1;
  scope: 'retained-native-udp-peer-probe';
}

interface UdpProbeBatchEnvironment extends UdpProbePair {
  traffic_tag_sha256: string;
  artifacts: { 'broker.jsonl': string };
}

interface UdpProbeResumeAcknowledgment extends NativeGuest {
  monotonic_ns: RecordedInteger;
}

export interface NativeWorkloadGuest {
  vcpus: number;
  memory_mib: number;
  pci_slot: number;
  kernel_sha256: string;
  initrd_sha256: string;
  kernel_cmdline_sha256: string;
}

export interface NativeWorkloadProfile {
  qemu_version: number[];
  executable_sha256: string;
  firmware: Record<string, string>;
  serial_limit_bytes: number;
  max_vcpus: number;
  max_memory_mib: number;
  guests: Record<string, NativeWorkloadGuest>;
}

export interface UdpProbeWorkloadResources {
  launch_profile?: NativeWorkloadProfile;
  memory_control?: MemoryControl;
  observer_namespaces?: ObserverNamespaces;
  scope: 'native-udp-batch-cgroup-v2';
  scope_sha256: string;
  window_start_ns: RecordedInteger;
  window_end_ns: RecordedInteger;
  guest_count: number;
  membership_verification: 'count-only' | 'exact-pid-set';
  cpu_usage_delta_usec: RecordedInteger;
  memory_peak_before_bytes: RecordedInteger;
  lifetime_memory_peak_bytes: RecordedInteger;
  peak_increased_during_observation: boolean;
  artifact: 'workload-resources.json';
  artifact_sha256: string;
}

export interface UdpProbeBatchPacket extends UdpProbePacketIdentity {
  version: 1 | 2;
  scope: 'retained-native-udp-peer-probe-batch';
  boot_id: string;
  window_start_ns: RecordedInteger;
  window_end_ns: RecordedInteger;
  receiver_barrier_ns: RecordedInteger;
  resume_ack_ns: UdpProbeResumeAcknowledgment[];
  pairs: UdpProbeBatchEnvironment[];
  workload_resources?: UdpProbeWorkloadResources;
}

export type UdpProbePacket = UdpProbeSinglePacket | UdpProbeBatchPacket;

export interface RawUdpProbeExchange {
  run_id: string;
  manifest_sha256: string;
  outcome: UdpProbeOutcome;
  instance_id?: string;
  artifact: string;
  offset: RecordedInteger;
  length: RecordedInteger;
  text: string;
}

export type DnsStudyPage = UdpProbePage;
export type DnsStudyArtifactKind = 'broker' | 'console';

interface DnsStudyByteRange {
  offset: number;
  length: number;
}

interface DnsStudyArtifactReference extends DnsStudyByteRange {
  artifact: string;
}

export interface DnsStudyExchange {
  machine_id: string;
  network_id: string;
  frontend_address: string;
  response: 'address' | 'nxdomain';
  completed_ns: string;
  broker: DnsStudyArtifactReference & { ingress_sha256: string; egress_sha256: string };
  console: DnsStudyArtifactReference & { sha256: string; routes: DnsStudyByteRange };
}

export interface DnsStudyEnvironment {
  instance_id: string;
  dns_service_id: string;
  environment_sha256: string;
  broker_artifact: string;
  broker_sha256: string;
  exchanges: DnsStudyExchange[];
}

export interface DnsStudyPacket {
  version: 1;
  scope: 'retained-native-dns-frontend-study';
  run_id: string;
  manifest_sha256: string;
  boot_id: string;
  window_start_ns: string;
  window_end_ns: string;
  resume_ack_ns: (NativeGuest & { monotonic_ns: string })[];
  recorded_clean_exits: NativeExit[];
  environments: DnsStudyEnvironment[];
}

export interface RawDnsStudyArtifact extends DnsStudyArtifactReference {
  run_id: string;
  manifest_sha256: string;
  instance_id: string;
  machine_id: string;
  encoding: 'base64';
  data: string;
}

export type IsolationStudyPage = UdpProbePage;
export type IsolationInstance = 'alpha' | 'beta';
export type IsolationRole = 'sender' | 'receiver' | 'witness';
export type IsolationConsolePhase = 'routes' | 'started' | 'success' | 'startup-prefix';
export type IsolationControlCase = keyof typeof ISOLATION_CASE_ROUTES;

export type IsolationArtifactSelection =
  | { kind: 'broker'; instance_id: IsolationInstance; case: IsolationControlCase }
  | { kind: 'console'; instance_id: IsolationInstance; role: IsolationRole; phase: IsolationConsolePhase }
  | { kind: 'workload' };

export interface IsolationStudyControl {
  instance_id: IsolationInstance;
  case: IsolationControlCase;
  ingress_machine: IsolationRole;
  egress_machine: IsolationRole | null;
  completed_ns: string;
  broker: DnsStudyArtifactReference;
}

export interface IsolationStudyConsole extends Record<Exclude<IsolationConsolePhase, 'startup-prefix'>, DnsStudyByteRange> {
  instance_id: IsolationInstance;
  role: IsolationRole;
  artifact: string;
  sha256: string;
  image_sha256: string;
  topology_sha256: string;
}

interface IsolationListenerStartup extends NativeGuest {
  instance_id: IsolationInstance;
  machine_id: Exclude<IsolationRole, 'sender'>;
  monotonic_ns: string;
  length: number;
  sha256: string;
}

export interface IsolationStudyWorkload extends Omit<UdpProbeWorkloadResources, 'scope' | 'membership_verification'> {
  scope: 'native-udp-isolation-study-cgroup-v2';
  memory_control?: MemoryControl<string>;
  membership_verification: 'exact-pid-set';
  window_start_ns: string;
  window_end_ns: string;
  cpu_usage_delta_usec: string;
  memory_peak_before_bytes: string;
  lifetime_memory_peak_bytes: string;
}

export interface IsolationStudyPacket {
  version: 1 | 2 | 3;
  scope: 'retained-native-udp-isolation-study';
  run_id: string;
  manifest_sha256: string;
  boot_id: string;
  window_start_ns: string;
  window_end_ns: string;
  listener_barrier_ns: string;
  resume_ack_ns: (NativeGuest & { monotonic_ns: string })[];
  listener_startup?: IsolationListenerStartup[];
  recorded_clean_exits: NativeExit[];
  controls: IsolationStudyControl[];
  consoles: IsolationStudyConsole[];
  workload_resources?: IsolationStudyWorkload;
}

export type RawIsolationStudyArtifact = DnsStudyArtifactReference & IsolationArtifactSelection & {
  run_id: string;
  manifest_sha256: string;
  encoding: 'base64';
  data: string;
  sha256: string;
};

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
  observed_absence: Coverage[];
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

type HttpOutage = { first: number; count: number };

export type RecordedWorldConfig = WorldConfig | {
  version: 2;
  name: 'custom';
  network: {
    external_access: false;
    dns: { mode: 'simulated'; response: 'address' };
    http: { enabled: true; status_code: 200; outage: HttpOutage };
    latency_ms: 0;
    packet_loss_percent: 0;
  };
  experiment: { restore_snapshot: true; timeout_seconds: 3 };
} | {
  version: 3;
  name: 'custom';
  network: {
    external_access: false;
    dns: { mode: 'simulated'; response: 'address' | 'nxdomain' };
    http: { enabled: true; status_code: 200 | 503 };
    https: { enabled: true; status_code: 200 | 503 };
    latency_ms: number;
    packet_loss_percent: number;
    loss_seed?: number;
  };
  experiment: { restore_snapshot: true; timeout_seconds: 3 };
};

interface WorldRecord {
  world: RecordedWorldConfig;
  world_sha256: string;
}

export interface TopologyNetwork {
  id: string;
  subnet: string;
}

export interface TopologyMachine {
  id: string;
  rate_bps?: number | null;
  http_proxy?: boolean;
  http_outage?: HttpOutage | null;
  network: string | null;
  address: string | null;
  dns: string | null;
  http: string | null;
  world: WorldConfig;
}

export interface TopologyService {
  id: string;
  kind: 'dns' | 'http';
  frontends: { network: string; address: string }[];
}

export interface TopologyRule {
  source: string;
  destination: string;
  protocol: 'tcp' | 'udp';
  port: number;
}

export interface NetworkTopology {
  version: 1 | 2 | 3 | 4;
  name: string;
  networks: TopologyNetwork[];
  machines: TopologyMachine[];
  services: TopologyService[];
  allow: TopologyRule[];
}

export interface TopologyValidation {
  environment: NetworkTopology;
  environment_sha256: string;
  file: Blob;
}

export interface TopologyFlow {
  source: string;
  destination_address: string;
  protocol: 'tcp' | 'udp';
  port: number;
}

type TopologyFlowDecision =
  | { kind: 'denied'; reason: 'detached-source' | 'no-matching-policy' }
  | { kind: 'peer'; destination: string; network_id: string }
  | { kind: 'dns'; service: string; response: 'address' | 'nxdomain'; answer_address: string | null }
  | { kind: 'http' | 'http-proxy'; service: string; status_code: 200 | 503; http_outage?: HttpOutage };

export interface TopologyFlowInspection {
  scope: 'configured-network-policy';
  environment_sha256: string;
  flow: TopologyFlow;
  source: { network_id: string | null; address: string | null };
  decision: TopologyFlowDecision;
  shaping: { delay_ms: number; packet_loss_percent: number; loss_seed: number | null; rate_bps?: number } | null;
}

export const MAX_TOPOLOGY_BYTES = 64 * 1024;

export interface RecordedWorld extends WorldRecord {
  experiment_id: string;
}

export interface RecordedWorldSelection {
  runId: string;
  worldSha256: string;
  source: EvidenceSource;
}

export interface ReplayNetworkEnvironment {
  instance_id: string;
  plan_sha256: string;
}

export interface ReplayNetworkPlan {
  plan_sha256: string;
  plan: NetworkTopology;
}

interface ReplayPlanFields extends WorldRecord {
  scope: 'preparation-only';
  source_experiment_id: string;
  source_manifest_sha256: string;
  fixture: { id: string; sha256: string };
  lab: { binding_sha256: string; vm_uuid: string; snapshot_name: string; baseline_sha256: string };
  collectors: { id: string; version: string }[];
  required_coverage: { collector_id: string; event_type: string }[];
}

export type ReplayPlan = ReplayPlanFields & (
  | { schema_version: 1 }
  | { schema_version: 2; network_environments: ReplayNetworkEnvironment[]; network_plans: ReplayNetworkPlan[] }
);

export interface ReplayLineageSelection {
  runId: string;
  manifestSha256: string;
  exitCode: number;
  sourceRunId: string;
  sourceManifestSha256: string;
}

interface ReplayLineageRun {
  experiment_id: string;
  manifest_sha256: string;
  exit_code: number;
}

interface ReplayLineageFields {
  scope: 'verified-replay-lineage';
  source: ReplayLineageRun;
  replay: ReplayLineageRun;
  fixture: ReplayPlan['fixture'];
  world_sha256: string;
  lab_binding_sha256: string;
  collectors: ReplayPlan['collectors'];
  required_coverage: ReplayPlan['required_coverage'];
  paired_enrollment_sha256: string | null;
}

export type ReplayLineage = ReplayLineageFields & (
  | { schema_version: 1 }
  | { schema_version: 2; network_environments: ReplayNetworkEnvironment[] }
);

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

export type FixtureCorroborationStatus = typeof CORROBORATION_STATUSES[number];
export type FixtureCorroborationIndependentStatus = typeof CORROBORATION_INDEPENDENT_STATUSES[number];
export type FixtureCorroborationReference = Pick<ResearchEvent, 'event_id' | 'collector' | 'observed_at' | 'raw_ref'>;

interface CaptureHealth { status: string; capture_completeness: 'unknown' }

interface PacketCaptureHealth extends CaptureHealth {
  packet_records: number;
  kernel_packets: number;
  kernel_drops: number;
  capture_limit: 'capture-limit' | 'record-limit' | null;
}

export interface FixtureCorroborationProtocol<Health extends CaptureHealth = CaptureHealth> {
  status: FixtureCorroborationStatus;
  fixture_receipt: (FixtureReceipt & { outcome: 'observed' | 'unavailable' }) | null;
  independent: {
    status: FixtureCorroborationIndependentStatus;
    matching_pairs: number;
    pairs: {
      code: number;
      request: FixtureCorroborationReference;
      response: FixtureCorroborationReference;
      answers?: string[] | null;
    }[];
    issues: { code: string; count: number }[];
    health: Health | null;
  };
}

type TapRecord = { raw_ref: RawReference; timestamp_ns: string };
type TapEvent = TapRecord & { event_id: string };

export interface FixtureDnsTapObservation {
  status: typeof CORROBORATION_TAP_STATUSES[number];
  clock: 'host-realtime';
  request: TapEvent | null;
  response: TapEvent | null;
  timestamp_delta_ns: RecordedInteger | null;
}

export interface FixtureTcpTapObservation {
  status: typeof TCP_TAP_STATUSES[number];
  clock: 'host-realtime';
  capture_completeness: 'unknown';
  syn: TapEvent | null;
  syn_ack: TapRecord | null;
  ack: TapEvent | null;
  syn_to_syn_ack_ns: RecordedInteger | null;
}

export interface FixtureNetworkCorroborationReport {
  schema_version: 1;
  scope: 'fixture-network-corroboration';
  experiment_id: string;
  manifest_sha256: string;
  fixture: { id: 'network-smoke'; sha256: string };
  world_sha256: string;
  dns: FixtureCorroborationProtocol<PacketCaptureHealth> & { tap_observation: FixtureDnsTapObservation };
  http: FixtureCorroborationProtocol;
  tcp_tap?: FixtureTcpTapObservation | null;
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

export interface BrokerMeasurement {
  experiment_id: string;
  environment_id: string;
  ingress_machine: string;
  ingress_network: string;
  plan_sha256: string;
  configured_delay_ms: number;
  configured_rate_bps?: number;
  configured_loss_percent: number;
  configured_loss_seed: number | null;
  observed_writes: number;
  observed_simulated_losses: number;
  observed_no_outputs: number;
  simulated_loss_reference: EventReference | null;
  wait: {
    sample_count: number;
    min_ns: RecordedInteger;
    max_ns: RecordedInteger;
    min_reference: EventReference;
    max_reference: EventReference;
  } | null;
}

interface ApplicationResponse {
  code: number;
  runs: { experiment_id: string; observations: number; example: EventReference }[];
}

interface ComparisonReportFields {
  application_network?: {
    version: 1;
    layer: 'packet' | 'response';
    environment: string;
    machine: string;
    runs: {
      experiment_id: string;
      session: string;
      group_sha256: string;
      delay_ms: number;
      loss_percent: number;
      seed: number;
      requests: number;
      written: number;
      dropped: number;
      tls_starts: number | null;
      packet_queue: { sent: number; dropped: number; queued: number } | null;
    }[];
  };
  application_responses?: {
    event_type: 'dns-response' | 'http-response';
    request: { name: string; query_type: number } | { host: string; method: string; target: string };
    baseline: ApplicationResponse[];
    candidate: ApplicationResponse[];
    observed_codes_differ: boolean | null;
  }[];
  normalization_version: number | string;
  comparison_identity: Record<string, unknown> & {
    fixture: { id: string; sha256: string };
    collectors: { id: string; version: string }[];
  };
  baseline: WorldRecord & { runs: ComparisonRun[] };
  candidate: WorldRecord & { runs: ComparisonRun[] };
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

export type ComparisonReport = ComparisonReportFields & (
  | { schema_version: 1 }
  | { schema_version: 2; broker_measurements: BrokerMeasurement[]; omitted_broker_measurements: number }
);

export interface EventFilters {
  event_type?: string;
  collector_id?: string;
  after?: number;
  limit?: number;
  manifest_sha256?: string;
  source?: EvidenceSource;
}

export interface ReportDocument<T> {
  readonly report: T;
  readonly file: Blob;
  readonly sha256: string;
}

export type VerifiedSavedReport = { candidateSource: EvidenceSource } & (
  | { kind: 'strict'; document: ReportDocument<ComparisonReport> }
  | { kind: 'fixture-profiles'; document: ReportDocument<FixtureProfileReport> }
  | { kind: 'platform-observations'; document: ReportDocument<PlatformObservationReport> }
);
type SavedReport = VerifiedSavedReport['document']['report'];

export interface BrokerIsolationControl {
  case: string;
  ingress_machine: string;
  egress_machine: string | null;
  offset: number;
  length: number;
  raw_row: string;
}

export interface BrokerIsolationReport {
  ok: true;
  version: 1;
  scope: 'local-udp-broker-isolation';
  packet_sha256: string;
  window_start_ns: string;
  window_end_ns: string;
  environments: {
    instance_id: string;
    topology_sha256: string;
    controls: BrokerIsolationControl[];
  }[];
}

export type EnterpriseDemoMachineId = 'workstation-a' | 'workstation-b' | 'application-server';

export interface EnterpriseDemoExchange {
  completed_ns: string;
  ingress: string;
  egress_machine: EnterpriseDemoMachineId | null;
  egress: string | null;
}

export interface EnterpriseDemoPort {
  machine_id: EnterpriseDemoMachineId;
  exchanges: EnterpriseDemoExchange[];
  received: string[];
}

export interface EnterpriseDemoInstance {
  instance_id: string;
  clients: {
    machine_id: Exclude<EnterpriseDemoMachineId, 'application-server'>;
    dns_response: 'address' | 'nxdomain';
    http_status: 200 | 503;
    http_proxy?: boolean;
    http_port?: 3128 | 8080;
  }[];
  peer_deliveries: 1;
  peer_denials: 1;
  ports: EnterpriseDemoPort[];
}

export interface EnterpriseDemoReport {
  ok: true;
  version: 1 | 2;
  scope: 'local-enterprise-network-demo';
  packet_sha256: string;
  instance_count: number;
  window_start_ns: string;
  window_end_ns: string;
  instances: EnterpriseDemoInstance[];
}

interface EnterpriseDemoCapture extends Pick<EnterpriseDemoReport, 'version' | 'scope' | 'instance_count' | 'window_start_ns' | 'window_end_ns'> {
  topology: NetworkTopology;
  instances: Pick<EnterpriseDemoInstance, 'instance_id' | 'ports'>[];
}

const MAX_REPORT_BYTES = 2 * 1024 * 1024;
const MAX_SAVED_REPORT_BYTES = MAX_REPORT_BYTES + 12;
const MAX_VERIFIED_REPORT_RESPONSE_BYTES = MAX_REPORT_BYTES + 1024;
const MAX_BROKER_MEASUREMENTS = 128;
const MAX_REPLAY_NETWORK_ENVIRONMENTS = 32;
const MAX_BROKER_ISOLATION_BYTES = 128 * 1024;
const MAX_ENTERPRISE_DEMO_BYTES = 4 * 1024 * 1024;
const ENTERPRISE_STAGE_NS = 10_000_000_000n;
const MAX_CORROBORATION_REPORT_BYTES = 64 * 1024;
const MAX_CORROBORATION_PAIRS = 4;
const CORROBORATION_STATUSES = [
  'ambiguous', 'corroborated', 'invalid', 'mismatch', 'missing-fixture', 'missing-independent', 'scope-required', 'unavailable',
] as const;
const CORROBORATION_INDEPENDENT_STATUSES = [
  'ambiguous', 'interrupted', 'invalid', 'matched', 'missing-artifacts', 'no-linked-exchange', 'not-selected', 'scope-required',
] as const;
const CORROBORATION_TAP_STATUSES = [
  'ambiguous', 'capture-gaps', 'paired-timestamps', 'query-observed', 'timestamps-not-increasing', 'unavailable',
] as const;
const TCP_TAP_STATUSES = [
  'ambiguous', 'capture-gaps', 'paired-timestamps', 'timestamps-not-increasing', 'unavailable',
] as const;
const ENTERPRISE_MACHINES = ['workstation-a', 'workstation-b', 'application-server'] as const;
const ENTERPRISE_CLOCK_FIELDS = new Set(['window_start_ns', 'window_end_ns', 'completed_ns']);
const LOGICAL_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const UDP_OUTCOMES: ReadonlySet<string> = new Set(['probe-forwarded', 'reply-denied', 'control-forwarded']);
const UDP_WORKLOAD_ARTIFACT = 'workload-resources.json';
const MAX_UDP_WORKLOAD_BYTES = 128 * 1024;
const MAX_UDP_WORKLOAD_BASE64_BYTES = 4 * Math.ceil(MAX_UDP_WORKLOAD_BYTES / 3);
const MAX_UDP_WORKLOAD_RESPONSE_BYTES = MAX_UDP_WORKLOAD_BASE64_BYTES + 1024;
const MAX_MONOTONIC_NS = 9_223_372_036_854_775_807n;
const DNS_MAX_BROKER_BYTES = 1024 * 1024;
const DNS_MAX_CONSOLE_BYTES = 128 * 1024;
const DNS_MAX_ENVIRONMENTS = 32;
const DNS_MAX_CLIENTS = 128;
const DNS_MAX_CLOCK_NS = 9_223_372_036_854_775_807n;
const DNS_CLOCK_FIELDS: ReadonlySet<string> = new Set(['window_start_ns', 'window_end_ns', 'monotonic_ns', 'completed_ns']);
const ISOLATION_CASE_ROUTES = {
  'peer-before': ['sender', 'receiver'],
  'ungranted-peer': ['sender', null],
  'other-environment': ['sender', null],
  'outside-topology': ['sender', null],
  'peer-after': ['sender', 'receiver'],
  'return-control': ['receiver', 'sender'],
  'witness-control': ['receiver', 'witness'],
} as const;
const ISOLATION_PORTS = ['alpha/sender', 'alpha/receiver', 'alpha/witness', 'beta/sender', 'beta/receiver', 'beta/witness'];
const ISOLATION_LISTENER_ORDER = ['alpha/receiver', 'alpha/witness', 'beta/receiver', 'beta/witness'];
const ISOLATION_RESUME_ORDER = [...ISOLATION_LISTENER_ORDER, 'alpha/sender', 'beta/sender'];
const NAMESPACE_ID_FIELDS = new Set(['device', 'inode']);
const ISOLATION_DECIMAL_FIELDS: ReadonlySet<string> = new Set([
  ...DNS_CLOCK_FIELDS, 'listener_barrier_ns', 'start_ticks', 'cpu_usage_delta_usec',
  'memory_peak_before_bytes', 'lifetime_memory_peak_bytes', 'limit_bytes', ...MEMORY_EVENTS, ...NAMESPACE_ID_FIELDS,
]);
const ISOLATION_MAX_BROKER_BYTES = 64 * 1024;
const ISOLATION_MAX_CONSOLE_BYTES = 128 * 1024;

function isUdpCounter(value: unknown): value is RecordedInteger {
  return typeof value === 'number' ? Number.isSafeInteger(value) && value >= 0
    : typeof value === 'string' && /^(?:0|[1-9][0-9]{0,18})$/.test(value);
}

export function isDigest(value: unknown): value is string {
  return typeof value === 'string' && SHA256.test(value);
}

function isExitCode(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= -(2 ** 31) && value < 2 ** 31;
}

export function isLogicalId(value: unknown): value is string {
  return typeof value === 'string' && LOGICAL_ID.test(value);
}

function isUdpEnvironment(environment: UdpProbeEnvironment): boolean {
  return isLogicalId(environment?.instance_id) && isDigest(environment.environment_sha256)
    && (environment.traffic_tag_sha256 === undefined || isDigest(environment.traffic_tag_sha256))
    && Array.isArray(environment.exchanges) && environment.exchanges.length === UDP_OUTCOMES.size
    && environment.exchanges.every(exchange => exchange && UDP_OUTCOMES.has(exchange.outcome)
      && isUdpCounter(exchange.offset) && isUdpCounter(exchange.length) && String(exchange.length) !== '0'
      && isDigest(exchange.ingress_sha256) && (exchange.egress_sha256 === null || isDigest(exchange.egress_sha256)))
    && new Set(environment.exchanges.map(exchange => exchange.outcome)).size === UDP_OUTCOMES.size;
}

function validLaunchProfile(profile: NativeWorkloadProfile, members: NativeGuest[]): boolean {
  const inRange = (value: number, low: number, high: number) => Number.isSafeInteger(value) && value >= low && value <= high;
  if (!profile || Object.keys(profile).length !== 7 || !isDigest(profile.executable_sha256)
    || !Array.isArray(profile.qemu_version) || profile.qemu_version.length !== 3
    || !profile.qemu_version.every(Number.isSafeInteger) || !['10.2.1', '11.0.0'].includes(profile.qemu_version.join('.'))
    || !inRange(profile.serial_limit_bytes, 1, 1024 * 1024) || !inRange(profile.max_vcpus, 1, 128 * 2)
    || !inRange(profile.max_memory_mib, 128, 128 * 3072)
    || !profile.firmware || Object.keys(profile.firmware).length !== 3
    || !['bios-256k.bin', 'kvmvapic.bin', 'linuxboot_dma.bin'].every(name => isDigest(profile.firmware[name]))
    || !profile.guests || Object.keys(profile.guests).length !== members.length) return false;
  const images = new Set<string>();
  const commands = new Set<string>();
  let memory = 0;
  let cpus = 0;
  for (const member of members) {
    if (!isUuid(member?.domain_uuid)) return false;
    const guest = profile.guests[member.domain_uuid];
    if (!guest || Object.keys(guest).length !== 6 || !inRange(guest.vcpus, 1, 2)
      || !inRange(guest.memory_mib, 128, 3072) || !inRange(guest.pci_slot, 1, 30)
      || !isDigest(guest.kernel_sha256) || !isDigest(guest.initrd_sha256) || !isDigest(guest.kernel_cmdline_sha256)) return false;
    memory += guest.memory_mib;
    cpus += guest.vcpus;
    images.add(guest.initrd_sha256);
    commands.add(guest.kernel_cmdline_sha256);
  }
  return cpus <= profile.max_vcpus && memory <= profile.max_memory_mib && images.size === members.length && commands.size === 1;
}

function validNativeExits(exits: NativeExit[], runId: string, bootId: string): boolean {
  if (!isRunId(runId) || !isUuid(bootId)) return false;
  const members = new Set<string>();
  const domains = new Set<string>();
  const launches = new Set<string>();
  const pids = new Set<number>();
  const digests = new Set<string>();
  for (const exit of exits) {
    const owner = exit?.owner;
    const generation = exit?.generation;
    const member = owner?.member;
    if (owner?.run_id !== runId || owner.boot_id !== bootId || !isRunId(owner.launch_id)
      || !isLogicalId(member?.instance_id) || !isLogicalId(member.machine_id) || !isUuid(member.domain_uuid)
      || !isDigest(generation?.argv_sha256) || !isPositiveUint64(generation.start_ticks)
      || !Number.isSafeInteger(generation.pid) || generation.pid < 1 || generation.pid > 2_147_483_647) return false;
    members.add(memberKey(member));
    domains.add(member.domain_uuid);
    launches.add(owner.launch_id);
    pids.add(generation.pid);
    digests.add(generation.argv_sha256);
  }
  // Compare the journal's ASCII keys independently. Resume and exit order can differ.
  const starts = [...exits].sort(({ owner: { member: a } }, { owner: { member: b } }) => {
    if (a.instance_id !== b.instance_id) return a.instance_id < b.instance_id ? -1 : 1;
    return a.machine_id === b.machine_id ? 0 : a.machine_id < b.machine_id ? -1 : 1;
  });
  for (let i = 1; i < starts.length; i++) {
    if (BigInt(starts[i].generation.start_ticks) < BigInt(starts[i - 1].generation.start_ticks)) return false;
  }
  // The native launcher includes a unique launch ID in every QEMU command.
  return [members, domains, launches, pids, digests].every(set => set.size === exits.length);
}

function isUdpPair(pair: UdpProbePair): boolean {
  return isUdpEnvironment(pair) && Array.isArray(pair.recorded_clean_exits) && pair.recorded_clean_exits.length === 2
    && pair.recorded_clean_exits.every(exit => exit?.owner?.member?.instance_id === pair.instance_id)
    && pair.recorded_clean_exits[0].role === 'sender' && pair.recorded_clean_exits[1].role === 'receiver';
}

function isUdpSingle(packet: UdpProbeSinglePacket): boolean {
  return packet.version === 1 && isUdpPair(packet)
    && validNativeExits(packet.recorded_clean_exits, packet.run_id, packet.recorded_clean_exits[0].owner.boot_id);
}

function matchesUdpLaunchRoster(packet: UdpProbeBatchPacket): boolean {
  if (!validNativeExits(packet.pairs.flatMap(pair => pair.recorded_clean_exits), packet.run_id, packet.boot_id)) return false;
  const count = packet.pairs.length;
  const end = BigInt(packet.window_end_ns);
  const barrier = BigInt(packet.receiver_barrier_ns);
  let previous = BigInt(packet.window_start_ns);
  // Each pair lists its sender first. All receivers resume before the first sender.
  for (const [index, ack] of packet.resume_ack_ns.entries()) {
    if (!isWorkloadCounter(ack?.monotonic_ns, MAX_MONOTONIC_NS)) return false;
    const when = BigInt(ack.monotonic_ns);
    const receiver = index < count;
    const pair = packet.pairs[index % count];
    const member = pair.recorded_clean_exits[receiver ? 1 : 0].owner.member;
    if (ack.instance_id !== member.instance_id || ack.machine_id !== member.machine_id || ack.domain_uuid !== member.domain_uuid
      || when < previous || when >= end || (receiver ? when > barrier : when < barrier)) return false;
    previous = when;
  }
  const profile = packet.workload_resources?.launch_profile;
  return profile === undefined || (packet.workload_resources?.membership_verification === 'exact-pid-set'
    && validLaunchProfile(profile, packet.resume_ack_ns));
}

function validWorkloadObservations(workload: UdpProbeWorkloadResources | IsolationStudyWorkload): boolean {
  const { memory_control: memory, observer_namespaces: namespaces } = workload;
  if (memory === undefined) return namespaces === undefined;
  return !!workload.launch_profile && validMemoryControl(memory, workload.scope === 'native-udp-isolation-study-cgroup-v2')
    && (namespaces === undefined || validObserverNamespaces(namespaces));
}

function isUdpWorkload(packet: UdpProbeBatchPacket): boolean {
  const workload = packet.workload_resources;
  if (packet.version === 1) return workload === undefined;
  if (packet.version !== 2 || workload?.scope !== 'native-udp-batch-cgroup-v2' || !isDigest(workload.scope_sha256)
      || workload.artifact !== UDP_WORKLOAD_ARTIFACT || !isDigest(workload.artifact_sha256)
      || workload.guest_count !== packet.pairs.length * 2
      || (workload.membership_verification !== 'count-only' && workload.membership_verification !== 'exact-pid-set')
      || !validWorkloadObservations(workload)
      || !isWorkloadCounter(workload.window_start_ns, MAX_MONOTONIC_NS)
      || !isWorkloadCounter(workload.window_end_ns, MAX_MONOTONIC_NS)
      || !isWorkloadCounter(workload.cpu_usage_delta_usec, MAX_UINT64)
      || !isWorkloadCounter(workload.memory_peak_before_bytes, MAX_UINT64)
      || !isWorkloadCounter(workload.lifetime_memory_peak_bytes, MAX_UINT64)) return false;
  const start = BigInt(workload.window_start_ns);
  const end = BigInt(workload.window_end_ns);
  const before = BigInt(workload.memory_peak_before_bytes);
  const after = BigInt(workload.lifetime_memory_peak_bytes);
  return start < end && start <= BigInt(packet.window_start_ns) && BigInt(packet.window_end_ns) <= end
    && before <= after && workload.peak_increased_during_observation === (before < after);
}

function isUdpBatch(packet: UdpProbeBatchPacket): boolean {
  return isWorkloadCounter(packet.receiver_barrier_ns, MAX_MONOTONIC_NS)
    && isWorkloadCounter(packet.window_start_ns, MAX_MONOTONIC_NS) && isWorkloadCounter(packet.window_end_ns, MAX_MONOTONIC_NS)
    && Array.isArray(packet.pairs) && packet.pairs.length >= 2 && packet.pairs.length <= 32
    && packet.pairs.every(pair => isUdpPair(pair) && isDigest(pair.traffic_tag_sha256)
      && pair.artifacts?.['broker.jsonl'] === `${pair.instance_id}.broker.jsonl`)
    && new Set(packet.pairs.map(pair => pair.instance_id)).size === packet.pairs.length
    && new Set(packet.pairs.map(pair => pair.traffic_tag_sha256)).size === packet.pairs.length
    && Array.isArray(packet.resume_ack_ns) && packet.resume_ack_ns.length === 2 * packet.pairs.length
    && isUdpWorkload(packet) && matchesUdpLaunchRoster(packet);
}

export function isRunId(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
}

function isUuid(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)
    && value !== '00000000-0000-0000-0000-000000000000';
}

function isDnsClock(value: unknown): value is string {
  return typeof value === 'string' && /^(?:0|[1-9][0-9]{0,18})$/.test(value) && BigInt(value) <= DNS_MAX_CLOCK_NS;
}

function isPositiveUint64(value: unknown): boolean {
  return typeof value === 'number' ? Number.isSafeInteger(value) && value > 0
    : typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 18_446_744_073_709_551_615n;
}

function isDnsRange(range: DnsStudyByteRange | undefined, limit: number): boolean {
  return !!range && Number.isSafeInteger(range.offset) && Number.isSafeInteger(range.length)
    && range.offset >= 0 && range.length > 0 && range.offset + range.length <= limit;
}

function isIpv4Address(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const octets = value.split('.');
  return octets.length === 4 && octets.every(octet => {
    const number = Number(octet);
    return Number.isInteger(number) && number >= 0 && number <= 255 && String(number) === octet;
  });
}

export function isCorroborationRange(reference: RawReference | undefined): boolean {
  return !!reference && isLogicalId(reference.artifact_id) && isDnsRange(reference, 64 * 1024 * 1024)
    && reference.length <= 32 * 1024;
}

function isCorroborationReference(reference: FixtureCorroborationReference): boolean {
  if (!reference || !isLogicalId(reference.event_id) || !isCorroborationRange(reference.raw_ref)
    || !isLogicalId(reference.collector?.id) || typeof reference.collector.version !== 'string'
    || !/^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$/.test(reference.collector.version)) return false;
  const time = reference.observed_at;
  if (!isLogicalId(time?.clock_domain)) return false;
  return time.basis === 'utc' ? typeof time.timestamp === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(time.timestamp)
    : time.basis === 'monotonic' && isWorkloadCounter(time.timestamp, MAX_MONOTONIC_NS);
}

function isCorroborationProtocol(protocol: FixtureCorroborationProtocol, kind: 'dns' | 'http'): boolean {
  if (!protocol || !CORROBORATION_STATUSES.includes(protocol.status)) return false;
  const isCode = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value)
    && (kind === 'dns' ? value >= 0 && value <= 15 : value >= 100 && value <= 599);
  const receipt = protocol.fixture_receipt;
  const receiptCode = kind === 'dns' ? receipt?.rcode : receipt?.status_code;
  if (receipt !== null && (!receipt || receipt.source !== 'fixture' || receipt.event !== `${kind}_reply`
    || receipt.raw_ref?.artifact_id !== 'fixture-stdout' || !isCorroborationRange(receipt.raw_ref)
    || (receipt.outcome === 'observed' ? !isCode(receiptCode) || receipt.error !== undefined
      : receipt.outcome !== 'unavailable' || receiptCode !== undefined || !isLogicalId(receipt.error)))) {
    return false;
  }
  const independent = protocol.independent;
  if (!independent || !CORROBORATION_INDEPENDENT_STATUSES.includes(independent.status)
    || !Number.isSafeInteger(independent.matching_pairs) || independent.matching_pairs < 0
    || !Array.isArray(independent.pairs) || independent.pairs.length !== Math.min(independent.matching_pairs, MAX_CORROBORATION_PAIRS)
    || (independent.status === 'matched' && independent.matching_pairs !== 1)
    || !independent.pairs.every(pair => pair && isCode(pair.code)
      && isCorroborationReference(pair.request) && isCorroborationReference(pair.response)
      && (pair.answers === undefined || pair.answers === null
        || (kind === 'dns' && Array.isArray(pair.answers) && pair.answers.length <= 16 && pair.answers.every(isIpv4Address))))
    || !Array.isArray(independent.issues) || independent.issues.length > 32
    || !independent.issues.every(issue => isLogicalId(issue?.code) && Number.isSafeInteger(issue.count) && issue.count > 0)
    || (independent.health !== null && (!isLogicalId(independent.health?.status)
      || independent.health.capture_completeness !== 'unknown'))) return false;
  if (independent.status === 'interrupted') {
    return kind === 'dns' && independent.matching_pairs === 0 && independent.health === null
      && ['missing-independent', 'missing-fixture', 'invalid', 'unavailable'].includes(protocol.status);
  }
  if (protocol.status === 'corroborated' || protocol.status === 'mismatch') {
    return receipt?.outcome === 'observed' && independent.status === 'matched'
      && (receiptCode === independent.pairs[0].code) === (protocol.status === 'corroborated');
  }
  return true;
}

function isCorroborationTap(tap: FixtureDnsTapObservation): boolean {
  if (tap?.clock !== 'host-realtime' || !CORROBORATION_TAP_STATUSES.includes(tap.status)) return false;
  const { request, response, timestamp_delta_ns: delta } = tap;
  const isPacket = (packet: TapEvent | null) => !!packet && isLogicalId(packet.event_id)
    && isCorroborationRange(packet.raw_ref) && isDnsClock(packet.timestamp_ns);
  if ((request !== null && !isPacket(request)) || (response !== null && (!request || !isPacket(response)))) return false;
  if (tap.status === 'paired-timestamps') {
    return !!request && !!response && isWorkloadCounter(delta, MAX_MONOTONIC_NS) && BigInt(delta) > 0n
      && BigInt(response.timestamp_ns) - BigInt(request.timestamp_ns) === BigInt(delta);
  }
  return delta === null;
}

function isTransportRange(ref: RawReference): boolean {
  // Classic nanosecond PCAP has a 24-byte file header and a 16-byte record header.
  return ref?.artifact_id === 'paired-transport-pcap' && isDnsRange(ref, 256 * 1024)
    && ref.offset >= 24 && ref.length >= 16 + 14 + 20 + 20 && ref.length <= 16 + 576;
}

function isTcpTap({ tcp_tap: tap, dns }: FixtureNetworkCorroborationReport): boolean {
  if (tap === undefined || tap === null) return true;
  if (tap.clock !== 'host-realtime' || tap.capture_completeness !== 'unknown' || !TCP_TAP_STATUSES.includes(tap.status)) return false;
  const health = dns.independent.health;
  if (!health || ![health.packet_records, health.kernel_packets, health.kernel_drops].every(
    value => Number.isSafeInteger(value) && value >= 0 && value <= 0xffff_ffff,
  ) || health.packet_records > 512 || health.kernel_packets - health.kernel_drops < health.packet_records
    || ![null, 'capture-limit', 'record-limit'].includes(health.capture_limit)) return false;
  const { status, syn, syn_ack: reply, ack, syn_to_syn_ack_ns: delta } = tap;
  if (syn === null && reply === null && ack === null) {
    return delta === null && (status === 'ambiguous' || status === 'unavailable' || status === 'timestamps-not-increasing');
  }
  if (!syn || !reply || !ack || ![syn, reply, ack].every(packet => isTransportRange(packet.raw_ref)
    && isDnsClock(packet.timestamp_ns) && BigInt(packet.timestamp_ns) < (1n << 32n) * 1_000_000_000n)
    || 'event_id' in reply) return false;
  const ordinal = (packet: TapEvent) => typeof packet.event_id === 'string'
    ? Number(/^pcap-tcp-([1-9][0-9]{0,2})$/.exec(packet.event_id)?.[1]) : NaN;
  const first = ordinal(syn), last = ordinal(ack);
  if (!(first + 2 <= last && last <= health.packet_records)
    || syn.raw_ref.offset + syn.raw_ref.length > reply.raw_ref.offset
    || reply.raw_ref.offset + reply.raw_ref.length > ack.raw_ref.offset) return false;
  const start = BigInt(syn.timestamp_ns), response = BigInt(reply.timestamp_ns), end = BigInt(ack.timestamp_ns);
  if (start > response || response > end) return false;
  const gaps = health.capture_limit !== null || health.kernel_packets !== health.packet_records || health.kernel_drops > 0;
  if (gaps) return status === 'capture-gaps' && delta === null;
  if (status === 'paired-timestamps') {
    return start < response && response < end && isWorkloadCounter(delta, MAX_MONOTONIC_NS)
      && BigInt(delta) === response - start;
  }
  return delta === null && status === 'timestamps-not-increasing' && (start === response || response === end);
}

export function matchesCorroborationReport(report: FixtureNetworkCorroborationReport, runId: string, manifestSha256: string): boolean {
  return report?.schema_version === 1 && report.scope === 'fixture-network-corroboration'
    && report.experiment_id === runId && report.manifest_sha256 === manifestSha256
    && report.fixture?.id === 'network-smoke' && isDigest(report.fixture.sha256) && isDigest(report.world_sha256)
    && isCorroborationProtocol(report.dns, 'dns') && isCorroborationTap(report.dns.tap_observation)
    && (report.dns.independent.status !== 'interrupted' || (report.dns.tap_observation.status === 'unavailable'
      && report.dns.tap_observation.request === null && report.dns.tap_observation.response === null && report.tcp_tap === null))
    && isCorroborationProtocol(report.http, 'http') && isTcpTap(report) && Array.isArray(report.limitations)
    && report.limitations.length > 0 && report.limitations.length <= 16
    && report.limitations.every(line => typeof line === 'string' && line.length > 0 && line.length <= 512);
}

function isBrokerMeasurementReference(reference: EventReference, runId: string): boolean {
  return reference?.experiment_id === runId && isLogicalId(reference.event_id)
    && isCorroborationRange(reference.raw_ref) && reference.observed_at?.clock_domain === 'ethernet-broker'
    && reference.observed_at.basis === 'monotonic' && isWorkloadCounter(reference.observed_at.timestamp, MAX_MONOTONIC_NS);
}

function isBrokerMeasurement(row: BrokerMeasurement, runIds: ReadonlySet<string>): boolean {
  if (!row || !isRunId(row.experiment_id) || !runIds.has(row.experiment_id)
    || !isLogicalId(row.environment_id) || !isLogicalId(row.ingress_machine) || !isLogicalId(row.ingress_network)
    || !isDigest(row.plan_sha256)) return false;
  const counts = [row.observed_writes, row.observed_simulated_losses, row.observed_no_outputs];
  const rate = row.configured_rate_bps;
  if (rate !== undefined && (!validLinkRate(rate)
    || (row.observed_writes > 0 && row.wait?.sample_count !== row.observed_writes))) return false;
  const delay = row.configured_delay_ms;
  const loss = row.configured_loss_percent;
  const seed = row.configured_loss_seed;
  if (!counts.every(count => Number.isSafeInteger(count) && count >= 0)
    || !Number.isSafeInteger(delay) || delay < 0 || delay > 2000
    || !Number.isSafeInteger(loss) || loss < 0 || loss > 100
    || (seed !== null && (!Number.isSafeInteger(seed) || seed < 1 || seed >= 2 ** 32))
    || (row.simulated_loss_reference !== null && !isBrokerMeasurementReference(row.simulated_loss_reference, row.experiment_id))) {
    return false;
  }
  const wait = row.wait;
  return wait === null || (!!wait && Number.isSafeInteger(wait.sample_count) && wait.sample_count > 0
    && wait.sample_count <= row.observed_writes
    && isWorkloadCounter(wait.min_ns, MAX_MONOTONIC_NS) && isWorkloadCounter(wait.max_ns, MAX_MONOTONIC_NS)
    && BigInt(wait.min_ns) <= BigInt(wait.max_ns)
    && isBrokerMeasurementReference(wait.min_reference, row.experiment_id)
    && isBrokerMeasurementReference(wait.max_reference, row.experiment_id));
}

function isComparisonReport(report: SavedReport | undefined): report is ComparisonReport {
  if (!report || typeof report !== 'object' || !('normalization_version' in report)
    || !validComparisonFindings(report)) return false;
  if (report.schema_version === 1) return true;
  if (report.schema_version !== 2 || !Array.isArray(report.broker_measurements)
    || report.broker_measurements.length > MAX_BROKER_MEASUREMENTS
    || !Number.isSafeInteger(report.omitted_broker_measurements) || report.omitted_broker_measurements < 0
    || !Array.isArray(report.baseline?.runs) || !Array.isArray(report.candidate?.runs)) return false;
  const runIds = new Set([...report.baseline.runs, ...report.candidate.runs].map(run => run?.experiment_id));
  return report.broker_measurements.every(row => isBrokerMeasurement(row, runIds));
}

function validLinkRate(rate: unknown): rate is number {
  return typeof rate === 'number' && Number.isInteger(rate) && rate >= 8_000 && rate <= 1_000_000_000;
}

export function hasHttpFrontend(machine: TopologyMachine, services: readonly TopologyService[]) {
  return !!machine.network && machine.world?.network?.http?.enabled === true && !!machine.http &&
    Array.isArray(services) && services.some(service => service?.id === machine.http && service.kind === 'http' &&
      Array.isArray(service.frontends) && service.frontends.some((frontend: TopologyService['frontends'][number]) =>
        frontend?.network === machine.network));
}

export function canScheduleOutage(machine: TopologyMachine, services: readonly TopologyService[]) {
  const http = machine.world?.network?.http;
  return http?.enabled === true && http.status_code === 200 && hasHttpFrontend(machine, services);
}

function validTopologyOptions({ version, machines, services }: NetworkTopology): boolean {
  if (![1, 2, 3, 4].includes(version)) return false;
  for (const machine of machines) {
    if (!machine || typeof machine !== 'object') return false;
    if (version === 1 && Object.hasOwn(machine, 'rate_bps')) return false;
    if (version >= 2 && machine.rate_bps !== null
      && (machine.network === null || !validLinkRate(machine.rate_bps))) return false;
    if (version >= 3) {
      if (typeof machine.http_proxy !== 'boolean' || (machine.http_proxy && !hasHttpFrontend(machine, services))) return false;
    } else if (Object.hasOwn(machine, 'http_proxy')) return false;
    if (version === 4) {
      if (machine.http_outage !== null && (!validHttpOutage(machine.http_outage) || !canScheduleOutage(machine, services))) return false;
    } else if (Object.hasOwn(machine, 'http_outage')) return false;
  }
  if (version === 4) return machines.some(machine => machine.http_outage !== null);
  if (version === 3) return machines.some(machine => machine.http_proxy);
  return version === 1 || machines.some(machine => machine.rate_bps !== null);
}

function isFlowDecision(result: TopologyFlowInspection, source: TopologyMachine, settings: NetworkTopology): boolean {
  const decision = result.decision;
  if (decision && decision.kind !== 'http' && decision.kind !== 'http-proxy' && Object.hasOwn(decision, 'http_outage')) return false;
  if (decision?.kind === 'denied') {
    return result.shaping === null
      && decision.reason === (source.network === null ? 'detached-source' : 'no-matching-policy');
  }
  const shaping = result.shaping;
  if (source.network === null || !shaping || shaping.rate_bps !== (source.rate_bps ?? undefined)
    || !Number.isInteger(shaping.delay_ms) || shaping.delay_ms < 0 || shaping.delay_ms > 2000
    || !Number.isInteger(shaping.packet_loss_percent) || shaping.packet_loss_percent < 0 || shaping.packet_loss_percent > 100
    || (shaping.loss_seed !== null && (!Number.isInteger(shaping.loss_seed) || shaping.loss_seed < 1 || shaping.loss_seed > 0xffff_ffff))) {
    return false;
  }
  switch (decision?.kind) {
    case 'peer':
      return settings.machines.some(machine => machine.id === decision.destination
        && machine.network === decision.network_id && machine.address === result.flow.destination_address);
    case 'dns':
      return isLogicalId(decision.service) && decision.service === source.dns
        && ((decision.response === 'address' && isIpv4Address(decision.answer_address))
          || (decision.response === 'nxdomain' && decision.answer_address === null));
    case 'http':
    case 'http-proxy':
      return isLogicalId(decision.service) && decision.service === source.http
        && decision.kind === (source.http_proxy ? 'http-proxy' : 'http') && result.flow.protocol === 'tcp'
        && result.flow.port === (source.http_proxy ? 3128 : 8080)
        && (source.http_outage == null ? !Object.hasOwn(decision, 'http_outage')
          : decision.status_code === 200 && validHttpOutage(decision.http_outage)
            && decision.http_outage?.first === source.http_outage.first && decision.http_outage.count === source.http_outage.count)
        && settings.services.some(service => service.id === decision.service && service.kind === 'http'
          && service.frontends.some(endpoint => endpoint.network === source.network
            && endpoint.address === result.flow.destination_address))
        && source.world.network.http.enabled && decision.status_code === source.world.network.http.status_code;
    default:
      return false;
  }
}

function isDnsExchange(exchange: DnsStudyExchange, environment: DnsStudyEnvironment): boolean {
  return isLogicalId(exchange?.machine_id) && isLogicalId(exchange.network_id) && isIpv4Address(exchange.frontend_address)
    && (exchange.response === 'address' || exchange.response === 'nxdomain')
    && isDnsClock(exchange.completed_ns)
    && isDnsRange(exchange.broker, DNS_MAX_BROKER_BYTES) && exchange.broker.artifact === environment.broker_artifact
    && isDigest(exchange.broker.ingress_sha256) && isDigest(exchange.broker.egress_sha256)
    && isDnsRange(exchange.console, DNS_MAX_CONSOLE_BYTES)
    && exchange.console.artifact === `${environment.instance_id}.${exchange.machine_id}.console.raw`
    && isDigest(exchange.console.sha256) && isDnsRange(exchange.console.routes, DNS_MAX_CONSOLE_BYTES)
    && exchange.console.routes.offset + exchange.console.routes.length <= exchange.console.offset;
}

function memberKey(member: NativeGuest): string {
  return `${member.instance_id}/${member.machine_id}`;
}

function isDnsStudy(packet: DnsStudyPacket): boolean {
  if (packet.version !== 1 || packet.scope !== 'retained-native-dns-frontend-study' || !isUuid(packet.boot_id)
    || !isDnsClock(packet.window_start_ns) || !isDnsClock(packet.window_end_ns)
    || !Array.isArray(packet.environments) || packet.environments.length < 1 || packet.environments.length > DNS_MAX_ENVIRONMENTS) return false;

  let previous = BigInt(packet.window_start_ns);
  const end = BigInt(packet.window_end_ns);
  if (previous >= end) return false;
  const instances = new Set<string>();
  const clients = new Map<string, DnsStudyExchange>();
  for (const environment of packet.environments) {
    if (!isLogicalId(environment?.instance_id) || !isLogicalId(environment.dns_service_id)
      || instances.has(environment.instance_id) || !isDigest(environment.environment_sha256)
      || environment.broker_artifact !== `${environment.instance_id}.broker.bin` || !isDigest(environment.broker_sha256)
      || !Array.isArray(environment.exchanges) || environment.exchanges.length < 2
      || clients.size + environment.exchanges.length > DNS_MAX_CLIENTS) return false;
    instances.add(environment.instance_id);
    const modes = new Set<DnsStudyExchange['response']>();
    for (const exchange of environment.exchanges) {
      if (!isDnsExchange(exchange, environment)) return false;
      const key = `${environment.instance_id}/${exchange.machine_id}`;
      if (clients.has(key)) return false;
      clients.set(key, exchange);
      modes.add(exchange.response);
    }
    if (modes.size !== 2) return false;
  }

  if (!Array.isArray(packet.resume_ack_ns) || packet.resume_ack_ns.length !== clients.size
    || !Array.isArray(packet.recorded_clean_exits) || packet.recorded_clean_exits.length !== clients.size
    || !validNativeExits(packet.recorded_clean_exits, packet.run_id, packet.boot_id)) return false;
  // Resume order follows the enrollment groups. Exchanges within each group can finish out of order.
  const roster = packet.environments.flatMap(environment => environment.exchanges.map(() => environment.instance_id));
  for (const [index, ack] of packet.resume_ack_ns.entries()) {
    if (!isDnsClock(ack?.monotonic_ns)) return false;
    const member = packet.recorded_clean_exits[index].owner.member;
    const key = memberKey(member);
    const stamp = BigInt(ack.monotonic_ns);
    if (!clients.has(key) || member.instance_id !== roster[index] || stamp < previous || stamp >= end
      || member.instance_id !== ack.instance_id || member.machine_id !== ack.machine_id
      || member.domain_uuid !== ack.domain_uuid) return false;
    previous = stamp;
  }
  return [...clients.values()].every(exchange => {
    const stamp = BigInt(exchange.completed_ns);
    return stamp >= previous && stamp < end;
  });
}

function isExactBase64(data: unknown, length: number): boolean {
  if (typeof data !== 'string' || data.length !== 4 * Math.ceil(length / 3)) return false;
  try {
    const decoded = atob(data);
    return decoded.length === length && btoa(decoded) === data;
  } catch {
    return false;
  }
}

function isIsolationWorkload(packet: IsolationStudyPacket, start: bigint, end: bigint): boolean {
  const workload = packet.workload_resources;
  if (packet.version === 1) return workload === undefined;
  if (packet.version === 3 && workload === undefined) return true;
  if (workload?.scope !== 'native-udp-isolation-study-cgroup-v2' || !isDigest(workload.scope_sha256)
    || !isDigest(workload.artifact_sha256) || workload.artifact !== UDP_WORKLOAD_ARTIFACT
    || workload.guest_count !== ISOLATION_PORTS.length || workload.membership_verification !== 'exact-pid-set'
    || !validWorkloadObservations(workload)
    || !isDnsClock(workload.window_start_ns) || !isDnsClock(workload.window_end_ns)
    || ![workload.cpu_usage_delta_usec, workload.memory_peak_before_bytes, workload.lifetime_memory_peak_bytes]
      .every(value => typeof value === 'string' && isWorkloadCounter(value, MAX_UINT64))) return false;
  const before = BigInt(workload.memory_peak_before_bytes);
  const after = BigInt(workload.lifetime_memory_peak_bytes);
  return BigInt(workload.window_start_ns) <= start && end <= BigInt(workload.window_end_ns)
    && before <= after && workload.peak_increased_during_observation === (before < after);
}

function isIsolationListenerStartup(packet: IsolationStudyPacket, members: Map<string, string>, barrier: bigint): boolean {
  const samples = packet.listener_startup;
  if (packet.version !== 3) return samples === undefined;
  if (!Array.isArray(samples) || samples.length !== ISOLATION_LISTENER_ORDER.length) return false;
  const lastListenerAck = BigInt(packet.resume_ack_ns[ISOLATION_LISTENER_ORDER.length - 1].monotonic_ns);
  for (const [index, sample] of samples.entries()) {
    const key = ISOLATION_LISTENER_ORDER[index];
    if (!sample || memberKey(sample) !== key || sample.domain_uuid !== members.get(key)
      || Object.keys(sample).length !== 6 || !isDnsClock(sample.monotonic_ns) || !isDigest(sample.sha256)
      || !Number.isSafeInteger(sample.length) || sample.length <= 0 || sample.length > ISOLATION_MAX_CONSOLE_BYTES) return false;
    const when = BigInt(sample.monotonic_ns);
    if (when < lastListenerAck || when > barrier) return false;
  }
  return true;
}

function isIsolationStudy(packet: IsolationStudyPacket): boolean {
  if ((packet.version !== 1 && packet.version !== 2 && packet.version !== 3)
    || packet.scope !== 'retained-native-udp-isolation-study' || !isUuid(packet.boot_id)
    || !isDnsClock(packet.window_start_ns) || !isDnsClock(packet.window_end_ns) || !isDnsClock(packet.listener_barrier_ns)
    || !Array.isArray(packet.recorded_clean_exits) || packet.recorded_clean_exits.length !== ISOLATION_PORTS.length
    || !validNativeExits(packet.recorded_clean_exits, packet.run_id, packet.boot_id)
    || !Array.isArray(packet.resume_ack_ns) || packet.resume_ack_ns.length !== ISOLATION_PORTS.length
    || !Array.isArray(packet.consoles) || packet.consoles.length !== ISOLATION_PORTS.length
    || !Array.isArray(packet.controls) || packet.controls.length !== 2 * Object.keys(ISOLATION_CASE_ROUTES).length) return false;

  const start = BigInt(packet.window_start_ns);
  const end = BigInt(packet.window_end_ns);
  const barrier = BigInt(packet.listener_barrier_ns);
  if (start >= end || barrier < start || barrier >= end || !isIsolationWorkload(packet, start, end)) return false;
  const members = new Map<string, string>();
  for (const [index, exit] of packet.recorded_clean_exits.entries()) {
    const member = exit.owner.member;
    if (memberKey(member) !== ISOLATION_PORTS[index] || typeof exit.generation.start_ticks !== 'string') return false;
    members.set(ISOLATION_PORTS[index], member.domain_uuid);
  }

  let previous = start;
  for (const [index, acknowledgment] of packet.resume_ack_ns.entries()) {
    const key = ISOLATION_RESUME_ORDER[index];
    if (!acknowledgment || memberKey(acknowledgment) !== key || acknowledgment.domain_uuid !== members.get(key)
      || !isDnsClock(acknowledgment.monotonic_ns)) return false;
    const when = BigInt(acknowledgment.monotonic_ns);
    if (when < previous || when >= end || (acknowledgment.machine_id === 'sender' ? when < barrier : when > barrier)) return false;
    previous = when;
  }
  if (!isIsolationListenerStartup(packet, members, barrier)) return false;

  const cases = new Set<string>();
  let offset = 0;
  for (const control of packet.controls) {
    if (!control || (control.instance_id !== 'alpha' && control.instance_id !== 'beta')
      || typeof control.case !== 'string' || !Object.hasOwn(ISOLATION_CASE_ROUTES, control.case)
      || !isDnsClock(control.completed_ns) || !isDnsRange(control.broker, ISOLATION_MAX_BROKER_BYTES)
      || control.broker.artifact !== 'broker.jsonl' || control.broker.offset !== offset) return false;
    const [ingress, egress] = ISOLATION_CASE_ROUTES[control.case];
    const key = `${control.instance_id}/${control.case}`;
    const when = BigInt(control.completed_ns);
    if (control.ingress_machine !== ingress || control.egress_machine !== egress || cases.has(key)
      || when < previous || when >= end) return false;
    cases.add(key);
    offset += control.broker.length;
  }

  const profile = packet.workload_resources?.launch_profile;
  if (profile !== undefined && !validLaunchProfile(profile, packet.resume_ack_ns)) return false;
  return packet.consoles.every((console, index) => console && `${console.instance_id}/${console.role}` === ISOLATION_PORTS[index]
    && (!profile || profile.guests[packet.recorded_clean_exits[index].owner.member.domain_uuid].initrd_sha256 === console.image_sha256)
    && console.artifact === `${console.instance_id}.${console.role}.console`
    && isDigest(console.sha256) && isDigest(console.image_sha256) && isDigest(console.topology_sha256)
    && isDnsRange(console.routes, ISOLATION_MAX_CONSOLE_BYTES) && isDnsRange(console.started, ISOLATION_MAX_CONSOLE_BYTES)
    && isDnsRange(console.success, ISOLATION_MAX_CONSOLE_BYTES)
    && console.routes.offset + console.routes.length <= console.started.offset
    && console.started.offset + console.started.length <= console.success.offset);
}

export class ResearchError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = 'ResearchError';
  }
}

function exactInteger(value: unknown, context?: { source: string }): unknown {
  if (typeof value === 'number' && Number.isInteger(value) && !Number.isSafeInteger(value)) {
    if (context === undefined) {
      throw new ResearchError('precision', 'This browser cannot preserve an exact integer in the evidence.');
    }
    return context.source;
  }
  return value;
}

function decodeReport(text: string): unknown {
  return JSON.parse(text, (key: string, value: unknown, context?: { source: string }) => {
    // Check the wire token before rounding can turn a fractional count or offset into an integer.
    if (typeof value === 'number' && (!context || !/^(?:0|-?[1-9][0-9]{0,19})$/.test(context.source))) {
      throw new ResearchError('response', 'The comparison response contains an invalid numeric token.');
    }
    if (key === 'timestamp' && typeof value === 'string' && /^[0-9]+$/.test(value)) {
      throw new ResearchError('response', 'The comparison response contains a quoted numeric timestamp.');
    }
    return exactInteger(value, context);
  });
}

function decode(text: string): unknown {
  return JSON.parse(text, (_key: string, value: unknown, context?: { source: string }) => exactInteger(value, context));
}

const studyCounters = new Set([
  'peak_sampled_rss_bytes', 'cpu_counter_delta_ns', 'sample_interval_ns', 'recorded_wall_duration_us',
]);

function decodeCorroboration(text: string, worldStudy = false): unknown {
  return JSON.parse(text, (key: string, value: unknown, context?: { source: string }) => {
    // Check integer tokens before converting large counters to decimal strings for display.
    if (worldStudy) {
      if (typeof value === 'number') {
        if (!context) {
          throw new ResearchError('precision', 'This browser cannot verify the original numeric tokens in a world study.');
        }
        if (!/^(?:0|-?[1-9][0-9]{0,19})$/.test(context.source)) {
          throw new ResearchError('response', 'The world study contains an invalid integer.');
        }
      } else if (studyCounters.has(key) && value !== null) {
        throw new ResearchError('response', 'The world study contains an invalid integer.');
      }
    }
    // Keep the wire distinction between decimal timestamp strings and integer intervals.
    if (key === 'timestamp_ns') return value;
    if (key === 'syn_to_syn_ack_ns' && value !== null) {
      return typeof value === 'number' ? context?.source ?? exactInteger(value, context) : undefined;
    }
    return exactInteger(value, context);
  });
}

function nativeInteger(value: unknown, context?: { source: string }): unknown {
  // JSON.parse can round a decimal or exponent to a safe integer before the reviver sees it.
  if (typeof value !== 'number') return value;
  if (context === undefined) {
    throw new ResearchError('precision', 'This browser cannot verify the original numeric tokens in native evidence.');
  }
  if (!/^(?:0|[1-9][0-9]{0,19})$/.test(context.source)) {
    throw new ResearchError('response', 'The packet response has an invalid evidence layout.');
  }
  return exactInteger(value, context);
}

function decodeUdpPacket(text: string): unknown {
  return JSON.parse(text, (key: string, value: unknown, context?: { source: string }) => {
    // UDP reports and both retained workload formats use numeric namespace IDs on the wire.
    if (NAMESPACE_ID_FIELDS.has(key)) return typeof value === 'number' ? String(nativeInteger(value, context)) : null;
    return nativeInteger(value, context);
  });
}

function decodeDnsStudy(text: string): unknown {
  // The DNS endpoint requires decimal strings for clocks. Preserve an invalid numeric wire type for validation.
  return JSON.parse(text, (key: string, value: unknown, context?: { source: string }) => (
    DNS_CLOCK_FIELDS.has(key) ? value : nativeInteger(value, context)
  ));
}

function decodeIsolationStudy(text: string): unknown {
  return JSON.parse(text, (key: string, value: unknown, context?: { source: string }) => (
    ISOLATION_DECIMAL_FIELDS.has(key) ? value : nativeInteger(value, context)
  ));
}

function decodeEnterpriseCapture(bytes: Uint8Array<ArrayBuffer>): EnterpriseDemoCapture | null {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  return JSON.parse(text, (key: string, value: unknown, context?: { source: string }) => {
    if (!ENTERPRISE_CLOCK_FIELDS.has(key)) return value;
    if (typeof value !== 'number') return null;
    const token = context?.source;
    return token === '-0' ? '0' : token ?? (Number.isSafeInteger(value) ? String(value) : null);
  });
}

function isEnterpriseFrame(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 2 * 14 && value.length <= 2 * 1514
    && value.length % 2 === 0 && !/[^0-9a-f]/.test(value);
}

function matchesEnterprisePort(
  port: EnterpriseDemoPort, original: EnterpriseDemoPort, machine: EnterpriseDemoMachineId, start: bigint, end: bigint,
): boolean {
  const server = machine === 'application-server';
  if (port?.machine_id !== machine || original?.machine_id !== machine || Object.keys(port).length !== 3
    || !Array.isArray(port.exchanges) || port.exchanges.length !== (server ? 0 : 5)
    || !Array.isArray(original.exchanges) || original.exchanges.length !== port.exchanges.length
    || !Array.isArray(port.received) || port.received.length !== (server ? 1 : 3)
    || !Array.isArray(original.received) || original.received.length !== port.received.length) return false;
  let previous = start;
  for (const [index, exchange] of port.exchanges.entries()) {
    const retained = original.exchanges[index];
    const egress = index < 3 ? machine : index === 4 && machine === 'workstation-a' ? 'application-server' : null;
    if (!exchange || !retained || Object.keys(exchange).length !== 4 || !isDnsClock(exchange.completed_ns)
      || exchange.completed_ns !== retained.completed_ns || !isEnterpriseFrame(exchange.ingress)
      || exchange.ingress !== retained.ingress || exchange.egress_machine !== egress || exchange.egress_machine !== retained.egress_machine
      || (egress === null ? exchange.egress !== null : !isEnterpriseFrame(exchange.egress)) || exchange.egress !== retained.egress) return false;
    const when = BigInt(exchange.completed_ns);
    if (when < previous || when >= end || when - start >= ENTERPRISE_STAGE_NS) return false;
    previous = when;
  }
  return port.received.every((frame, index) => isEnterpriseFrame(frame) && frame === original.received[index]
    && (server || frame === port.exchanges[index].egress));
}

function matchesEnterpriseReport(
  report: EnterpriseDemoReport | null, original: EnterpriseDemoCapture | null, sha256: string,
): report is EnterpriseDemoReport {
  if (report?.ok !== true || (report.version !== 1 && report.version !== 2) || report.scope !== 'local-enterprise-network-demo'
    || Object.keys(report).length !== 8 || report.packet_sha256 !== sha256
    || !Number.isSafeInteger(report.instance_count) || report.instance_count < 2 || report.instance_count > 32
    || !isDnsClock(report.window_start_ns) || !isDnsClock(report.window_end_ns)
    || original?.version !== report.version || original.scope !== report.scope || original.instance_count !== report.instance_count
    || original.window_start_ns !== report.window_start_ns || original.window_end_ns !== report.window_end_ns
    || !Array.isArray(report.instances) || report.instances.length !== report.instance_count
    || !Array.isArray(original.instances) || original.instances.length !== report.instance_count) return false;
  const { topology } = original;
  if (!Array.isArray(topology?.machines) || topology.version === 4 || !validTopologyOptions(topology)
    || (report.version === 2) !== (topology.version === 3)
    || topology.machines.some(machine => machine.http_proxy && machine.id !== 'workstation-a' && machine.id !== 'workstation-b')) return false;
  const machines = new Map(topology.machines.map(machine => [machine.id, machine]));
  if (machines.size !== topology.machines.length) return false;
  const start = BigInt(report.window_start_ns);
  const end = BigInt(report.window_end_ns);
  if (start >= end) return false;
  return report.instances.every((instance, index) => {
    const instanceId = `instance-${String(index + 1).padStart(2, '0')}`;
    const retained = original.instances[index];
    return instance?.instance_id === instanceId && retained?.instance_id === instanceId && Object.keys(instance).length === 5
      && instance.peer_deliveries === 1 && instance.peer_denials === 1 && Array.isArray(instance.clients) && instance.clients.length === 2
      && instance.clients.every((client, clientIndex) => {
        if (client?.machine_id !== ENTERPRISE_MACHINES[clientIndex]
          || client.dns_response !== (clientIndex === 0 ? 'address' : 'nxdomain')
          || client.http_status !== (clientIndex === 0 ? 200 : 503)) return false;
        const machine = machines.get(client.machine_id);
        const network = machine?.world?.network;
        if (!network?.http?.enabled || network.http.status_code !== client.http_status
          || network.dns?.mode !== 'simulated' || network.dns.response !== client.dns_response) return false;
        if (report.version === 1) return Object.keys(client).length === 3;
        return Object.keys(client).length === 5 && client.http_proxy === machine?.http_proxy
          && client.http_port === (machine?.http_proxy ? 3128 : 8080);
      })
      && Array.isArray(instance.ports) && instance.ports.length === ENTERPRISE_MACHINES.length
      && Array.isArray(retained.ports) && retained.ports.length === ENTERPRISE_MACHINES.length
      && ENTERPRISE_MACHINES.every((machine, port) => matchesEnterprisePort(instance.ports[port], retained.ports[port], machine, start, end))
      && instance.ports[2].received[0] === instance.ports[0].exchanges[4].egress;
  });
}

function responseError(response: Response, data: unknown): ResearchError {
  const detail = (data as { error?: { code?: string; message?: string } } | null)?.error;
  return new ResearchError(detail?.code ?? 'response', detail?.message ?? `Request failed (${response.status}).`);
}

export function canonicalConfigJson(config: RecordedWorldConfig | NetworkTopology | NativeWorkloadProfile): string {
  // Validated configuration uses ASCII values and lexicographically sorted keys.
  return JSON.stringify(config, (_, value: unknown) => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return value;
    const entries = Object.entries(value) as [string, unknown][];
    return Object.fromEntries(entries.sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0));
  });
}

function verifyWorkloadBytes(bytes: Uint8Array<ArrayBuffer>, workload: UdpProbeWorkloadResources | IsolationStudyWorkload): void {
  const record = decodeJsonBytes(bytes, decodeUdpPacket) as {
    schema_version: number; launch_profile?: NativeWorkloadProfile;
    before: WorkloadSample; admitted: WorkloadSample; retired: WorkloadSample;
  } | null;
  const profile = workload.launch_profile;
  if (!record || (profile === undefined
    ? record.schema_version !== (workload.membership_verification === 'count-only' ? 1 : 2) || record.launch_profile !== undefined
    : ![3, 4, 5].includes(record.schema_version) || !record.launch_profile
      || canonicalConfigJson(record.launch_profile) !== canonicalConfigJson(profile))) {
    throw new ResearchError('response', 'The launch profile differs from the original workload record.');
  }
  const samples: [WorkloadSample, WorkloadSample, WorkloadSample] = [record.before, record.admitted, record.retired];
  const namespaces = workload.observer_namespaces;
  if ((record.schema_version === 5) !== (namespaces !== undefined)
    || !samples.every(sample => matchesObserverNamespaces(namespaces, sample))) {
    throw new ResearchError('response', 'The observer namespaces differ from the original workload record.');
  }
  const memory = workload.memory_control;
  if (memory === undefined ? record.schema_version >= 4 : record.schema_version < 4
    || !matchesMemorySamples(memory, samples)) {
    throw new ResearchError('response', 'The memory limit or local event counts differ from the original workload record.');
  }
}

export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>, message: string, signal?: AbortSignal): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle === undefined) throw new ResearchError('response', message);
  const digest = new Uint8Array(await subtle.digest('SHA-256', bytes));
  signal?.throwIfAborted();
  return Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
}

function isReplayNetworkRoster(environments: ReplayNetworkEnvironment[]): boolean {
  return Array.isArray(environments) && environments.length > 0 && environments.length <= MAX_REPLAY_NETWORK_ENVIRONMENTS
    && environments.every(item => item && Object.keys(item).length === 2 && isLogicalId(item.instance_id) && isDigest(item.plan_sha256))
    && new Set(environments.map(item => item.instance_id)).size === environments.length;
}

async function matchesReplayNetworkPlans(report: Extract<ReplayPlan, { schema_version: 2 }>, signal?: AbortSignal): Promise<boolean> {
  if (!isReplayNetworkRoster(report.network_environments) || !Array.isArray(report.network_plans)) return false;
  const remaining = new Set(report.network_environments.map(environment => environment.plan_sha256));
  if (remaining.size !== report.network_plans.length) return false;
  const encoder = new TextEncoder();
  for (const entry of report.network_plans) {
    const plan = entry?.plan;
    if (plan?.version !== 1 || Object.keys(entry).length !== 2 || Object.keys(plan).length !== 6
      || !isLogicalId(plan.name) || !Array.isArray(plan.networks) || !Array.isArray(plan.machines)
      || !Array.isArray(plan.services) || !Array.isArray(plan.allow) || !remaining.delete(entry.plan_sha256)) return false;
    const bytes = encoder.encode(canonicalConfigJson(plan));
    if (bytes.byteLength > MAX_TOPOLOGY_BYTES
      || await sha256Hex(bytes, 'This browser cannot hash the recorded topology bytes.', signal) !== entry.plan_sha256) return false;
  }
  return remaining.size === 0;
}

async function readResponseBytes(response: Response, limit: number, label: string, signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
  if (response.body === null) throw new ResearchError('response', `The ${label} response was empty.`);
  const reader = response.body.getReader();
  const bytes = new Uint8Array(limit);
  let length = 0;
  try {
    for (;;) {
      signal?.throwIfAborted();
      const chunk = await reader.read();
      if (chunk.done) return bytes.subarray(0, length);
      if (chunk.value.byteLength > bytes.byteLength - length) {
        throw new ResearchError('limit_exceeded', `The ${label} exceeds the response size limit.`);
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

function decodeJsonBytes(bytes: Uint8Array<ArrayBuffer>, parse = decode): unknown {
  return parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
}

function query(values: Record<string, string | number | undefined>): string {
  const result = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== '') result.set(key, String(value));
  }
  return result.size ? `?${result}` : '';
}

function pinnedEvidenceQuery(runId: string, manifestSha256: string, source: EvidenceSource, record?: number): string {
  if (!isRunId(runId) || !isDigest(manifestSha256) || (source !== 'primary' && source !== 'candidate')) {
    throw new ResearchError('invalid_request', 'Select a recorded experiment with its exact manifest and evidence source.');
  }
  return query({ manifest_sha256: manifestSha256, source, record });
}

export interface CampaignPolicy {
  id: string;
  delay_ms: number;
  loss_percent: number;
  seed: number;
  broken: boolean;
}

export type ResponsePolicy = Omit<CampaignPolicy, 'broken'> & {
  dns_response: 'address' | 'nxdomain';
  http_status: 200 | 503;
  https_status: 200 | 503;
};

export type CampaignSchedule =
  | { version: 1; kind: 'standalone'; repeat: number; worlds: string[] }
  | { version: 1; kind: 'shared'; repeat: number; groups: { machines: CampaignPolicy[] }[] }
  | { version: 2; kind: 'shared'; repeat: number; groups: { machines: ResponsePolicy[] }[] };

export interface CampaignMember {
  machine: string;
  run_id: string | null;
  outcome: string;
  run_ok: boolean;
  cleanup: string;
  service_complete: boolean | null;
  manifest_sha256?: string;
  observations?: { requests: number; responses_written: number; responses_dropped: number; tls_starts?: number };
  packet_queue?: { sent: number; dropped: number; queued: number };
}

export interface CampaignSummary {
  configured: true;
  plan_sha256: string;
  campaign_sha256?: string;
  phase: 'partial' | 'attention' | 'published' | 'verified';
  layer: 'response' | 'packet' | 'standalone';
  kind: 'shared' | 'standalone';
  repeat: number;
  groups: { number: number; plan_sha256: string; machines: CampaignMachine[] }[];
  sessions: { number: number; group: number; session: string | null; members: CampaignMember[] }[];
  comparisons: { machine: string; baseline_group: number; candidate_group: number; report_sha256: string }[];
}

type CampaignMachine = { machine: string; world: string; http_outage?: HttpOutage }
  & Partial<Omit<CampaignPolicy & ResponsePolicy, 'id'>>;

export type CampaignStatus = { configured: false } | { configured: true; phase: 'waiting'; plan_sha256: string } | CampaignSummary;

function decodeSchedule(text: string): unknown {
  // The service checks the original tokens. All schedule integers fit in 32 bits,
  // even in browsers without JSON.parse reviver source context.
  return JSON.parse(text, (_key: string, value: unknown, context?: { source: string }) => {
    if (typeof value === 'number' && (!Number.isInteger(value) || value < 0 || value > 0xffffffff
        || (context && !/^(?:0|[1-9][0-9]{0,9})$/.test(context.source)))) {
      throw new ResearchError('response', 'Invalid campaign schedule number.');
    }
    return value;
  });
}

export function scheduleJson(schedule: CampaignSchedule): string {
  // Schedules use only ASCII fields and bounded integers.
  return JSON.stringify(schedule, (_, value) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))
      : value);
}

function validMachinePolicy(m: CampaignMachine, summary: CampaignSummary, independent: boolean) {
  const { dns_response: dns, http_status: http, https_status: https } = m;
  if (independent) {
    return summary.kind === 'shared' && summary.layer === 'response' && m.world === 'custom'
      && !Object.hasOwn(m, 'broken') && !Object.hasOwn(m, 'http_outage')
      && (dns === 'address' || dns === 'nxdomain') && (http === 200 || http === 503) && (https === 200 || https === 503)
      && Number.isInteger(m.delay_ms) && m.delay_ms! >= 0 && m.delay_ms! <= 250
      && Number.isInteger(m.loss_percent) && m.loss_percent! >= 0 && m.loss_percent! <= 100
      && Number.isInteger(m.seed) && m.seed! >= 1 && m.seed! <= (m.loss_percent ? 0xffffffff : 1);
  }
  return dns === undefined && http === undefined && https === undefined
    && (m.http_outage === undefined || (summary.layer === 'response' && m.world === 'custom'
      && m.broken === false && m.delay_ms === 0 && m.loss_percent === 0 && m.seed === 1
      && validHttpOutage(m.http_outage)));
}

function validCampaign(summary: CampaignSummary, digest?: string): boolean {
  if (!summary?.configured || !isDigest(summary.plan_sha256)
    || !Number.isInteger(summary.repeat) || summary.repeat < 2 || summary.repeat > 8
    || !Array.isArray(summary.groups) || summary.groups.length < 2 || summary.groups.length > 8
    || !Array.isArray(summary.sessions) || !Array.isArray(summary.comparisons)) return false;
  const { phase, groups, sessions, comparisons, repeat } = summary;
  const roster = groups[0]?.machines;
  if (!Array.isArray(roster) || !roster.length || roster.length > 16
    || new Set(roster.map(m => m?.machine)).size !== roster.length
    || !groups.every((g, i) => g?.number === i + 1 && isDigest(g.plan_sha256)
      && Array.isArray(g.machines) && g.machines.length === roster.length
      && g.machines.every((m, j) => isLogicalId(m?.machine) && m.machine === roster[j].machine && isLogicalId(m.world)
        && validMachinePolicy(m, summary, roster[0].dns_response !== undefined)))) return false;
  const seen = new Set<string>();
  if (sessions.length > groups.length * repeat || !sessions.every((s, i) =>
    s?.number === i + 1 && s.group === Math.floor(i / repeat) + 1
    && Array.isArray(s.members) && s.members.length === roster.length && s.members.every((m, j) => {
      if (m?.machine !== roster[j].machine || typeof m.outcome !== 'string' || typeof m.cleanup !== 'string'
        || (digest && !isDigest(m.manifest_sha256))) return false;
      if (m.run_id === null) return !digest;
      if (!isRunId(m.run_id) || seen.has(m.run_id)) return false;
      seen.add(m.run_id);
      return true;
    }))) return false;
  if (!digest) return ['partial', 'attention', 'published'].includes(phase) && comparisons.length === 0;
  return phase === 'verified' && summary.campaign_sha256 === digest && sessions.length === groups.length * repeat
    && comparisons.length === (groups.length - 1) * roster.length
    && new Set(comparisons.map(p => p?.candidate_group + '/' + p?.machine)).size === comparisons.length
    && comparisons.every(pair => pair?.baseline_group === 1 && Number.isInteger(pair.candidate_group)
      && pair.candidate_group >= 2 && pair.candidate_group <= groups.length
      && roster.some(m => m.machine === pair.machine) && isDigest(pair.report_sha256));
}

export class ResearchClient {
  constructor(private readonly token: string) {}

  private send(path: string, signal?: AbortSignal, body?: string | Blob): Promise<Response> {
    return fetch(`/api/v1${path}`, {
      method: body === undefined ? 'GET' : 'POST',
      headers: body === undefined
        ? { Authorization: `Bearer ${this.token}` }
        : { Authorization: `Bearer ${this.token}`, 'Content-Type': 'application/json' },
      body,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal,
    });
  }

  private async request<T>(path: string, signal?: AbortSignal, body?: string, parse = decode): Promise<T> {
    const response = await this.send(path, signal, body);
    const data = parse(await response.text());
    if (!response.ok) throw responseError(response, data);
    return data as T;
  }

  private async boundedGet<T>(path: string, limit: number, label: string, signal?: AbortSignal, parse = decode): Promise<T> {
    const response = await this.send(path, signal);
    const bytes = await readResponseBytes(response, limit, label, signal);
    signal?.throwIfAborted();
    const data = parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
    if (!response.ok) throw responseError(response, data);
    return data as T;
  }

  private async requestReport<T>(path: string, signal: AbortSignal | undefined, body: unknown): Promise<ReportDocument<T>> {
    const response = await this.send(path, signal, JSON.stringify(body));
    if (!response.ok) throw responseError(response, decode(await response.text()));
    const bytes = await readResponseBytes(response, MAX_REPORT_BYTES, 'comparison report', signal);
    signal?.throwIfAborted();
    const report = decodeJsonBytes(bytes, decodeReport) as T;
    return {
      report,
      file: new Blob([bytes], { type: 'application/json' }),
      sha256: await sha256Hex(bytes, 'This browser cannot hash the comparison report bytes.', signal),
    };
  }

  listRuns(afterRunId?: string, signal?: AbortSignal, source?: EvidenceSource): Promise<RunPage> {
    return this.request(`/runs${query({ after_run_id: afterRunId, limit: 20, source })}`, signal);
  }

  listUdpProbes(afterRunId?: string, signal?: AbortSignal): Promise<UdpProbePage> {
    return this.request(`/udp-probes${query({ after_run_id: afterRunId, limit: 20 })}`, signal);
  }

  async udpProbePacket(runId: string, signal?: AbortSignal): Promise<UdpProbePacket> {
    const packet = await this.request<UdpProbePacket>(`/udp-probes/${encodeURIComponent(runId)}`, signal, undefined, decodeUdpPacket);
    if (packet?.run_id !== runId || !isDigest(packet.manifest_sha256)) {
      throw new ResearchError('response', 'The packet response does not match the selected run.');
    }
    if (packet.scope === 'retained-native-udp-peer-probe-batch' ? !isUdpBatch(packet)
      : packet.scope !== 'retained-native-udp-peer-probe' || !isUdpSingle(packet)) {
      throw new ResearchError('response', 'The packet response has an invalid evidence layout.');
    }
    return packet;
  }

  async inspectUdpProbeExchange(
    packet: UdpProbePacket, exchange: UdpProbeExchange, signal?: AbortSignal, instanceId?: string,
  ): Promise<RawUdpProbeExchange> {
    const pair = packet.scope === 'retained-native-udp-peer-probe-batch'
      ? packet.pairs.find(candidate => candidate.instance_id === instanceId) : undefined;
    if (packet.scope === 'retained-native-udp-peer-probe-batch' ? !pair?.exchanges.includes(exchange) : instanceId !== undefined) {
      throw new ResearchError('response', 'Select an exact packet environment before opening its raw exchange.');
    }
    const artifact = pair?.artifacts['broker.jsonl'] ?? 'broker.jsonl';
    const path = `/udp-probes/${encodeURIComponent(packet.run_id)}/exchanges/${encodeURIComponent(exchange.outcome)}`;
    const raw = await this.request<RawUdpProbeExchange>(
      `${path}${query({ manifest_sha256: packet.manifest_sha256, instance_id: instanceId })}`, signal,
    );
    const instanceMatches = packet.scope === 'retained-native-udp-peer-probe-batch' ? raw?.instance_id === instanceId
      : raw?.instance_id === undefined || raw.instance_id === packet.instance_id;
    if (raw?.run_id !== packet.run_id || raw.manifest_sha256 !== packet.manifest_sha256 || raw.outcome !== exchange.outcome
      || !instanceMatches || raw.artifact !== artifact || !isUdpCounter(raw.offset) || !isUdpCounter(raw.length)
      || String(raw.offset) !== String(exchange.offset) || String(raw.length) !== String(exchange.length)
      || typeof raw.text !== 'string' || String(new TextEncoder().encode(raw.text).byteLength) !== String(exchange.length)) {
      throw new ResearchError('response', 'The raw exchange does not match the selected packet and byte range.');
    }
    return raw;
  }

  async inspectUdpProbeWorkload(packet: UdpProbeBatchPacket, signal?: AbortSignal): Promise<string> {
    const workload = packet.workload_resources;
    if (packet.version !== 2 || !workload) {
      throw new ResearchError('invalid_request', 'This packet does not retain a kernel counter record.');
    }
    const response = await this.send(`/udp-probes/${encodeURIComponent(packet.run_id)}/workload-resources${
      query({ manifest_sha256: packet.manifest_sha256 })}`, signal);
    const envelope = await readResponseBytes(response, MAX_UDP_WORKLOAD_RESPONSE_BYTES, 'kernel counter record', signal);
    const raw = decodeJsonBytes(envelope) as {
      run_id?: unknown; manifest_sha256?: unknown; artifact?: unknown; artifact_sha256?: unknown; data?: unknown;
    } | null;
    if (!response.ok) throw responseError(response, raw);
    if (raw?.run_id !== packet.run_id || raw.manifest_sha256 !== packet.manifest_sha256 || raw.artifact !== workload.artifact
      || raw.artifact_sha256 !== workload.artifact_sha256 || Object.keys(raw).length !== 5
      || typeof raw.data !== 'string' || raw.data.length > MAX_UDP_WORKLOAD_BASE64_BYTES) {
      throw new ResearchError('response', 'The kernel counter record does not match the selected packet.');
    }
    let decoded: string;
    try {
      decoded = atob(raw.data);
    } catch {
      throw new ResearchError('response', 'The kernel counter record has invalid base64 bytes.');
    }
    if (!decoded.length || decoded.length > MAX_UDP_WORKLOAD_BYTES || btoa(decoded) !== raw.data) {
      throw new ResearchError('response', 'The kernel counter record has invalid base64 bytes.');
    }
    const bytes = Uint8Array.from(decoded, character => character.charCodeAt(0));
    const digest = await sha256Hex(bytes, 'This browser cannot hash the kernel counter record.', signal);
    if (digest !== workload.artifact_sha256) {
      throw new ResearchError('response', 'The kernel counter record failed its SHA-256 check.');
    }
    verifyWorkloadBytes(bytes, workload);
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  }

  async listDnsStudies(afterRunId?: string, signal?: AbortSignal): Promise<DnsStudyPage> {
    if (afterRunId !== undefined && !isRunId(afterRunId)) {
      throw new ResearchError('invalid_request', 'Use a canonical DNS study cursor.');
    }
    const page = await this.request<DnsStudyPage>(`/dns-studies${query({ after_run_id: afterRunId, limit: 20 })}`, signal);
    if (typeof page?.configured !== 'boolean' || !Array.isArray(page.run_ids) || page.run_ids.length > 20
      || page.run_ids.some((id, index) => !isRunId(id) || id <= (index === 0 ? afterRunId ?? '' : page.run_ids[index - 1]))
      || (page.next_after_run_id !== null && (!isRunId(page.next_after_run_id) || page.next_after_run_id !== page.run_ids.at(-1)))
      || (!page.configured && (page.run_ids.length > 0 || page.next_after_run_id !== null))) {
      throw new ResearchError('response', 'The DNS study inventory page is invalid.');
    }
    return page;
  }

  async dnsStudyPacket(runId: string, signal?: AbortSignal): Promise<DnsStudyPacket> {
    if (!isRunId(runId)) throw new ResearchError('invalid_request', 'Use a canonical DNS study run ID.');
    const packet = await this.request<DnsStudyPacket>(`/dns-studies/${encodeURIComponent(runId)}`, signal, undefined, decodeDnsStudy);
    if (packet?.run_id !== runId || !isDigest(packet.manifest_sha256) || !isDnsStudy(packet)) {
      throw new ResearchError('response', 'The DNS study response does not match the selected run and evidence layout.');
    }
    return packet;
  }

  async inspectDnsStudyArtifact(
    packet: DnsStudyPacket, instanceId: string, machineId: string, kind: DnsStudyArtifactKind, signal?: AbortSignal,
  ): Promise<RawDnsStudyArtifact> {
    const exchange = packet.environments.find(environment => environment.instance_id === instanceId)
      ?.exchanges.find(item => item.machine_id === machineId);
    if (!exchange || (kind !== 'broker' && kind !== 'console')) {
      throw new ResearchError('invalid_request', 'Select an exact DNS study environment, client, and artifact.');
    }
    const expected = exchange[kind];
    const path = `/dns-studies/${encodeURIComponent(packet.run_id)}/artifacts/${kind}`;
    const raw = await this.request<RawDnsStudyArtifact>(`${path}${query({
      manifest_sha256: packet.manifest_sha256, instance_id: instanceId, machine_id: machineId,
    })}`, signal);
    if (raw?.run_id !== packet.run_id || raw.manifest_sha256 !== packet.manifest_sha256 || raw.instance_id !== instanceId
      || raw.machine_id !== machineId || raw.artifact !== expected.artifact || raw.encoding !== 'base64'
      || raw.offset !== expected.offset || raw.length !== expected.length || !isExactBase64(raw.data, expected.length)) {
      throw new ResearchError('response', 'The raw DNS study response does not match the selected artifact and byte range.');
    }
    return raw;
  }

  async listIsolationStudies(afterRunId?: string, signal?: AbortSignal): Promise<IsolationStudyPage> {
    if (afterRunId !== undefined && !isRunId(afterRunId)) {
      throw new ResearchError('invalid_request', 'Use a canonical isolation study cursor.');
    }
    const path = `/isolation-studies${query({ after_run_id: afterRunId, limit: 20 })}`;
    const page = await this.boundedGet<IsolationStudyPage>(path, 4096, 'isolation study inventory', signal);
    if (typeof page?.configured !== 'boolean' || !Array.isArray(page.run_ids) || page.run_ids.length > 20
      || page.run_ids.some((id, index) => !isRunId(id) || id <= (index === 0 ? afterRunId ?? '' : page.run_ids[index - 1]))
      || (page.next_after_run_id !== null && (!isRunId(page.next_after_run_id) || page.next_after_run_id !== page.run_ids.at(-1)))
      || (!page.configured && (page.run_ids.length > 0 || page.next_after_run_id !== null))) {
      throw new ResearchError('response', 'The isolation study inventory page is invalid.');
    }
    return page;
  }

  async isolationStudyPacket(runId: string, signal?: AbortSignal): Promise<IsolationStudyPacket> {
    if (!isRunId(runId)) throw new ResearchError('invalid_request', 'Use a canonical isolation study run ID.');
    const packet = await this.boundedGet<IsolationStudyPacket>(`/isolation-studies/${encodeURIComponent(runId)}`,
      64 * 1024, 'isolation study report', signal, decodeIsolationStudy);
    if (packet?.run_id !== runId || !isDigest(packet.manifest_sha256) || !isIsolationStudy(packet)) {
      throw new ResearchError('response', 'The isolation study response does not match the selected run and evidence layout.');
    }
    return packet;
  }

  async inspectIsolationStudyArtifact(
    packet: IsolationStudyPacket, selection: IsolationArtifactSelection, signal?: AbortSignal,
  ): Promise<RawIsolationStudyArtifact> {
    const { kind, ...selectors } = selection;
    let expected: { artifact: string; offset: number; length?: number; sha256?: string } | undefined;
    if (selection.kind === 'broker') {
      expected = packet.controls.find(control => control.instance_id === selection.instance_id && control.case === selection.case)?.broker;
    } else if (selection.kind === 'console') {
      const console = packet.consoles.find(item => item.instance_id === selection.instance_id && item.role === selection.role);
      if (console && selection.phase === 'startup-prefix' && packet.version === 3) {
        const sample = packet.listener_startup?.find(item => item.instance_id === selection.instance_id
          && item.machine_id === selection.role);
        if (sample) expected = { artifact: console.artifact, offset: 0, length: sample.length, sha256: sample.sha256 };
      } else if (console && (selection.phase === 'routes' || selection.phase === 'started' || selection.phase === 'success')) {
        expected = { artifact: console.artifact, ...console[selection.phase] };
      }
    } else if (selection.kind === 'workload' && packet.workload_resources) {
      const workload = packet.workload_resources;
      expected = { artifact: workload.artifact, offset: 0, sha256: workload.artifact_sha256 };
    }
    if (!expected || !isRunId(packet.run_id) || !isDigest(packet.manifest_sha256)) {
      throw new ResearchError('invalid_request', 'Select an exact isolation study artifact from the verified packet.');
    }

    const path = `/isolation-studies/${encodeURIComponent(packet.run_id)}/artifacts/${kind}`;
    const limit = expected.length ?? MAX_UDP_WORKLOAD_BYTES;
    const responseLimit = 4 * Math.ceil(limit / 3) + 1024;
    const raw = await this.boundedGet<RawIsolationStudyArtifact>(`${path}${query({
      manifest_sha256: packet.manifest_sha256, ...selectors,
    })}`, responseLimit, 'isolation study artifact', signal);
    const dimensionsMatch = raw?.offset === expected.offset && Number.isSafeInteger(raw.length) && raw.length > 0
      && (expected.length === undefined ? raw.length <= limit : raw.length === expected.length);
    const entries = Object.entries(selectors);
    if (raw?.run_id !== packet.run_id || raw.manifest_sha256 !== packet.manifest_sha256 || raw.kind !== kind
      || raw.artifact !== expected.artifact || !dimensionsMatch || raw.encoding !== 'base64' || !isDigest(raw.sha256)
      || (expected.sha256 !== undefined && raw.sha256 !== expected.sha256) || Object.keys(raw).length !== 9 + entries.length
      || entries.some(([name, value]) => (raw as unknown as Record<string, unknown>)[name] !== value)
      || !isExactBase64(raw.data, raw.length)) {
      throw new ResearchError('response', 'The raw isolation response does not match the selected artifact and byte range.');
    }
    const bytes = Uint8Array.from(atob(raw.data), character => character.charCodeAt(0));
    const digest = await sha256Hex(bytes, 'This browser cannot hash the original isolation bytes.', signal);
    if (digest !== raw.sha256) throw new ResearchError('response', 'The original isolation bytes failed their SHA-256 check.');
    if (kind === 'workload' && packet.workload_resources) verifyWorkloadBytes(bytes, packet.workload_resources);
    return raw;
  }

  controllerStatus(signal?: AbortSignal): Promise<ControllerObservation> {
    return this.request('/controller/status', signal);
  }

  events(runId: string, filters: EventFilters = {}, signal?: AbortSignal): Promise<EventPage> {
    return this.request(`/runs/${encodeURIComponent(runId)}/events${query({ ...filters })}`, signal);
  }

  async searchEvents(runId: string, filters: EventFilters, text: string, signal?: AbortSignal): Promise<EventPage> {
    const { manifest_sha256: pin, source = 'primary', after = 0, limit = 32 } = filters;
    if (!isRunId(runId) || !isDigest(pin) || (source !== 'primary' && source !== 'candidate')
      || !text.trim() || [...text].length > 256) {
      throw new ResearchError('invalid_request', 'Select a pinned run and enter up to 256 characters.');
    }
    const body = JSON.stringify({ ...filters, source, text });
    const response = await this.send(`/runs/${runId}/events/search`, signal, body);
    const bytes = await readResponseBytes(response, 4 * 1024 * 1024, 'timeline search', signal);
    if (!response.ok) throw responseError(response, decodeJsonBytes(bytes));
    const page = decodeJsonBytes(bytes) as EventPage & { source: EvidenceSource; manifest_sha256: string };
    const count = page?.matching_count;
    if (page?.experiment_id !== runId || page.source !== source || page.manifest_sha256 !== pin
      || !Number.isSafeInteger(count) || count < 0 || count > 25_000
      || !Array.isArray(page.events) || page.events.length !== Math.max(0, Math.min(count - after, limit))
      || page.next_cursor !== (after + limit < count ? after + limit : null)
      || !Array.isArray(page.collectors) || !Array.isArray(page.coverage) || !Array.isArray(page.observed_absence)
      || !page.events.every(event => event?.experiment_id === runId && isLogicalId(event.event_id)
        && (!filters.event_type || event.event_type === filters.event_type)
        && (!filters.collector_id || event.collector?.id === filters.collector_id)
        && page.collectors.some(item => item.id === event.collector?.id && item.version === event.collector.version))
      || new Set(page.events.map(event => event.event_id)).size !== page.events.length) {
      throw new ResearchError('response', 'Search results do not match the selected evidence or page.');
    }
    return page;
  }

  async fileActivity(runId: string, manifest: string, source: EvidenceSource, previous?: FileActivity, signal?: AbortSignal): Promise<FileActivity> {
    const parameters = pinnedEvidenceQuery(runId, manifest, source);
    const after = previous?.records.length ?? 0;
    const page = await this.boundedGet<FileActivityPage>(
      `/runs/${runId}/file-activity${parameters}&after=${after}&limit=${FILE_PAGE_SIZE}`, 4 * 1024 * 1024, 'file activity', signal,
    );
    const result = appendFilePage(previous, page, runId, manifest, source);
    if (!result) throw new ResearchError('response', 'File activity does not match the selected evidence.');
    return result;
  }

  async processTree(runId: string, manifest: string, source: EvidenceSource, previous?: ProcessTree, signal?: AbortSignal): Promise<ProcessTree> {
    const parameters = pinnedEvidenceQuery(runId, manifest, source);
    const after = previous?.nodes.length ?? 0;
    const page = await this.boundedGet<ProcessTreePage>(
      `/runs/${runId}/process-tree${parameters}&after=${after}&limit=${PROCESS_PAGE_SIZE}`, 4 * 1024 * 1024, 'process tree', signal,
    );
    const result = appendProcessPage(previous, page, runId, manifest, source);
    if (!result) throw new ResearchError('response', 'The process tree does not match the selected evidence.');
    return result;
  }

  eventWindow(runId: string, eventId: string, limit: number, signal?: AbortSignal, manifestSha256?: string, source?: EvidenceSource): Promise<EventWindow> {
    const parameters = query({ anchor_event_id: eventId, limit, manifest_sha256: manifestSha256, source });
    return this.request(`/runs/${encodeURIComponent(runId)}/event-window${parameters}`, signal);
  }

  async recordedWorld(runId: string, source: EvidenceSource, signal?: AbortSignal): Promise<RecordedWorld> {
    const result = await this.request<RecordedWorld>(`/runs/${encodeURIComponent(runId)}/world${query({ source })}`, signal);
    if (result?.world?.version !== 1 && !validOutageWorld(result?.world) && !validServiceWorld(result?.world)) {
      throw new ResearchError('response', 'The recorded world has an unsupported configuration.');
    }
    return result;
  }

  inspect(runId: string, eventId: string, signal?: AbortSignal, source?: EvidenceSource, manifestSha256?: string): Promise<RawInspection> {
    const parameters = query({ source, manifest_sha256: manifestSha256 });
    return this.request(`/runs/${encodeURIComponent(runId)}/events/${encodeURIComponent(eventId)}/raw${parameters}`, signal);
  }

  inspectFixtureReceipt(runId: string, kind: FixtureReceiptKind, source: EvidenceSource, signal?: AbortSignal, manifestSha256?: string): Promise<RawInspection> {
    const parameters = query({ source, manifest_sha256: manifestSha256 });
    return this.request(`/runs/${encodeURIComponent(runId)}/fixture-receipts/${kind}/raw${parameters}`, signal);
  }

  async pairedStartup(runId: string, manifest: string, source: EvidenceSource, signal?: AbortSignal): Promise<StartupReport> {
    const parameters = pinnedEvidenceQuery(runId, manifest, source);
    const data = await this.boundedGet<unknown>(
      `/runs/${runId}/paired-startup${parameters}`, 12 * 1024, 'paired startup', signal, decodeReport,
    );
    try {
      return await startupReport(data, runId, manifest, source,
        text => sha256Hex(new TextEncoder().encode(text), 'Cannot hash the startup evidence.', signal));
    } catch {
      signal?.throwIfAborted();
      throw new ResearchError('response', 'The startup record does not match the selected evidence.');
    }
  }

  async pairedPackets(runId: string, manifest: string, source: EvidenceSource, signal?: AbortSignal): Promise<PacketCapture> {
    const parameters = pinnedEvidenceQuery(runId, manifest, source);
    const report = await this.boundedGet<PacketCapture>(
      `/runs/${runId}/paired-packets${parameters}`, 512 * 1024, 'paired packet overview', signal, JSON.parse,
    );
    if (!validCapture(report, runId, manifest, source)) {
      throw new ResearchError('response', 'The capture does not match the selected experiment and manifest.');
    }
    return report;
  }

  async inspectPairedPacket(capture: PacketCapture, number: number, signal?: AbortSignal): Promise<Uint8Array> {
    if (!Number.isInteger(number) || number < 1 || number > capture.packet_records) {
      throw new ResearchError('invalid_request', 'Select a packet in the retained capture.');
    }
    const parameters = pinnedEvidenceQuery(capture.experiment_id, capture.manifest_sha256, capture.source, number);
    const result = await this.boundedGet<SelectedPacket>(
      `/runs/${capture.experiment_id}/paired-packets${parameters}`, 4096, 'paired packet record', signal, JSON.parse,
    );
    const row = capture.records[number - 1];
    const mismatch = new ResearchError('response', 'The packet bytes do not match the selected capture record.');
    if (!matchesSelection(capture, number, result)) throw mismatch;
    const encoded = result.records[0].raw_base64;
    if (!isExactBase64(encoded, row.raw_ref.length)) throw mismatch;
    const bytes = Uint8Array.from(atob(encoded), char => char.charCodeAt(0));
    if (!matchesRecordBytes(row, bytes)
      || await sha256Hex(bytes.subarray(16), 'This browser cannot hash the selected frame.', signal) !== row.frame_sha256) throw mismatch;
    return bytes;
  }

  async inspectTcpSynAck(runId: string, manifestSha256: string, source: EvidenceSource, signal?: AbortSignal): Promise<RawInspection> {
    const parameters = pinnedEvidenceQuery(runId, manifestSha256, source);
    const raw = await this.boundedGet<RawInspection>(
      `/runs/${encodeURIComponent(runId)}/network-corroboration/syn-ack/raw${parameters}`, 4096, 'TCP SYN-ACK record', signal,
    );
    if (raw?.experiment_id !== runId || raw.event_id !== 'syn-ack' || raw.encoding !== 'base64'
      || !isTransportRange(raw.raw_ref) || !isExactBase64(raw.data, raw.raw_ref.length)) {
      throw new ResearchError('response', 'The returned bytes do not match the selected TCP SYN-ACK record.');
    }
    return raw;
  }

  async networkCorroboration(runId: string, manifestSha256: string, source: EvidenceSource, signal?: AbortSignal): Promise<FixtureNetworkCorroborationReport> {
    const parameters = pinnedEvidenceQuery(runId, manifestSha256, source);
    const report = await this.boundedGet<FixtureNetworkCorroborationReport>(
      `/runs/${encodeURIComponent(runId)}/network-corroboration${parameters}`, MAX_CORROBORATION_REPORT_BYTES,
      'network corroboration report', signal, decodeCorroboration,
    );
    if (!matchesCorroborationReport(report, runId, manifestSha256)) {
      throw new ResearchError('response', 'The network corroboration does not match the selected fixture evidence.');
    }
    return report;
  }

  async validateCampaign(input: CampaignSchedule | Blob, signal?: AbortSignal) {
    if (input instanceof Blob && (!input.size || input.size > 64 * 1024)) {
      throw new ResearchError('invalid_request', 'Choose a nonempty campaign schedule up to 64 KiB.');
    }
    // Keep the original file bytes for the service's strict UTF-8 and duplicate-key checks.
    const original = input instanceof Blob ? new Uint8Array(await input.arrayBuffer()) : null;
    signal?.throwIfAborted();
    const response = await this.send('/campaign/validate', signal, original ? new Blob([original]) : JSON.stringify(input));
    const bytes = await readResponseBytes(response, 80 * 1024, 'campaign schedule', signal);
    if (!response.ok) throw responseError(response, decodeJsonBytes(bytes));
    const result = decodeJsonBytes(bytes, decodeSchedule) as {
      schedule: CampaignSchedule; schedule_sha256: string; guest_count: number; session_count: number; execution_allowed: false;
    };
    const schedule = (original ? decodeJsonBytes(original, decodeSchedule) : input) as CampaignSchedule;
    signal?.throwIfAborted();
    const normalized = structuredClone(schedule);
    if (normalized.kind === 'shared') {
      for (const group of normalized.groups) group.machines.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    }
    const sessions = schedule.repeat * (schedule.kind === 'standalone' ? schedule.worlds.length : schedule.groups.length);
    const json = scheduleJson(normalized);
    if (result?.execution_allowed !== false || result.session_count !== sessions
      || result.guest_count !== sessions * (schedule.kind === 'standalone' ? 1 : schedule.groups[0].machines.length)
      || scheduleJson(result.schedule) !== json || result.schedule_sha256 !== await sha256Hex(
        new TextEncoder().encode(json), 'This browser cannot hash the schedule.', signal)) {
      throw new ResearchError('response', 'The validated schedule differs from the requested configuration.');
    }
    return result;
  }

  async campaignStatus(signal?: AbortSignal): Promise<CampaignStatus> {
    const result = await this.boundedGet<CampaignStatus>('/campaign/status', 2 * 1024 * 1024, 'campaign status', signal);
    if (result?.configured === false || (result?.configured === true && (result.phase === 'waiting'
      ? isDigest(result.plan_sha256) : validCampaign(result)))) return result;
    throw new ResearchError('response', 'Invalid campaign status.');
  }

  async verifyCampaign(pin: string, signal?: AbortSignal): Promise<CampaignSummary> {
    if (!isDigest(pin)) throw new ResearchError('invalid_request', 'Use a lowercase campaign SHA-256.');
    const response = await this.send('/campaign/verify', signal, JSON.stringify({ campaign_sha256: pin }));
    // Reserve space for the summary and a quoted, at most 2 MiB canonical index.
    const bytes = await readResponseBytes(response, 6 * 1024 * 1024, 'campaign verification', signal);
    const data = decodeJsonBytes(bytes);
    if (!response.ok) throw responseError(response, data);
    if (!data || typeof data !== 'object') throw new ResearchError('response', 'Invalid campaign verification response.');
    const { index_json: raw, ...result } = data as CampaignSummary & { index_json?: string };
    if (!validCampaign(result, pin)) throw new ResearchError('response', 'Invalid campaign verification response.');
    if (typeof raw !== 'string' || raw.length > 2 * 1024 * 1024
      || await sha256Hex(new TextEncoder().encode(raw), 'This browser cannot hash the campaign index.', signal) !== pin
      || !matchesCampaignIndex(result, decode(raw))) {
      throw new ResearchError('response', 'Campaign order or evidence differs from the pinned index.');
    }
    return result;
  }

  async compare(baseline: string[], candidate: string[], signal?: AbortSignal): Promise<ReportDocument<ComparisonReport>> {
    const result = await this.requestReport<ComparisonReport>('/compare', signal, { baseline, candidate });
    if (!isComparisonReport(result.report)) throw new ResearchError('response', 'The response is not a supported strict comparison report.');
    return result;
  }

  fixtureProfiles(baseline: string[], candidate: string[], signal?: AbortSignal): Promise<ReportDocument<FixtureProfileReport>> {
    return this.requestReport('/fixture-profiles', signal, { baseline, candidate });
  }

  async platformObservations(baseline: string[], candidate: string[], signal?: AbortSignal): Promise<ReportDocument<PlatformObservationReport>> {
    const result = await this.requestReport<PlatformObservationReport>('/platform-observations', signal, { baseline, candidate });
    if (!isPlatformObservationReport(result.report) || result.report.schema_version !== 2) {
      throw new ResearchError('response', 'The platform observation report is inconsistent.');
    }
    return result;
  }

  async verifyWorldStudy(plan: Blob, pin: string, source: EvidenceSource, signal?: AbortSignal,
    requireResourceIntervals = false): Promise<ReportDocument<unknown>> {
    if (typeof requireResourceIntervals !== 'boolean') {
      throw new ResearchError('invalid_request', 'The resource interval requirement must be a boolean.');
    }
    if (!isDigest(pin) || (source !== 'primary' && source !== 'candidate') || !plan.size || plan.size > 64 * 1024) {
      throw new ResearchError('invalid_request', 'Select a study plan up to 64 KiB, its canonical digest and an evidence source.');
    }
    const path = '/studies/worlds/verify' + query({
      plan_sha256: pin, connected_source: source, require_resource_intervals: requireResourceIntervals ? 'true' : undefined,
    });
    const response = await this.send(path, signal, plan);
    const bytes = await readResponseBytes(response, MAX_SAVED_REPORT_BYTES, 'world study', signal);
    signal?.throwIfAborted();
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    if (!response.ok) throw responseError(response, decode(text));
    // Match --canonical output byte for byte, including large integers and the trailing LF.
    const file = new Blob([bytes, '\n'], { type: 'application/json' });
    const sha256 = await sha256Hex(new Uint8Array(await file.arrayBuffer()), 'Cannot hash the study report.', signal);
    return { report: decodeCorroboration(text, true), file, sha256 };
  }

  async verifySavedReport(input: File, candidateSource?: EvidenceSource, signal?: AbortSignal): Promise<VerifiedSavedReport> {
    if (input.size === 0) throw new ResearchError('invalid_request', 'The saved report is empty.');
    if (input.size > MAX_SAVED_REPORT_BYTES) {
      throw new ResearchError('limit_exceeded', 'The saved report exceeds the comparison byte limit.');
    }
    const bytes = new Uint8Array(await input.arrayBuffer());
    const sha256 = await sha256Hex(bytes, 'This browser cannot hash the saved report bytes.', signal);
    const file = new Blob([bytes], { type: 'application/json' });
    const response = await this.send(`/reports/verify${query({ candidate_source: candidateSource })}`, signal, file);
    if (!response.ok) throw responseError(response, decode(await response.text()));
    const verifiedBytes = await readResponseBytes(response, MAX_VERIFIED_REPORT_RESPONSE_BYTES, 'comparison report', signal);
    signal?.throwIfAborted();
    const verified = decodeJsonBytes(verifiedBytes, decodeReport) as {
      kind?: unknown; report_sha256?: unknown; candidate_source?: unknown;
      report?: SavedReport;
    } | null;
    const kind = verified?.kind;
    const source = candidateSource ?? (kind === 'strict' ? 'primary' : 'candidate');
    const report = verified?.report;
    if (verified?.report_sha256 === sha256 && verified.candidate_source === source) {
      if (kind === 'strict' && isComparisonReport(report)) {
        return { kind, candidateSource: source, document: { report, file, sha256 } };
      }
      if (kind === 'fixture-profiles' && report?.schema_version === 1 && 'scope' in report && report.scope === 'descriptive-fixture-profiles') {
        return { kind, candidateSource: source, document: { report, file, sha256 } };
      }
      if (kind === 'platform-observations' && isPlatformObservationReport(report)) {
        return { kind, candidateSource: source, document: { report, file, sha256 } };
      }
    }
    throw new ResearchError('response', 'The verification response does not match the selected report and evidence source.');
  }

  async verifyBrokerIsolation(input: File, signal?: AbortSignal): Promise<BrokerIsolationReport> {
    if (input.size === 0) throw new ResearchError('invalid_request', 'The isolation packet is empty.');
    if (input.size > MAX_BROKER_ISOLATION_BYTES) {
      throw new ResearchError('limit_exceeded', 'The isolation packet exceeds 128 KiB.');
    }
    const bytes = new Uint8Array(await input.arrayBuffer());
    const sha256 = await sha256Hex(bytes, 'This browser cannot hash the isolation packet bytes.', signal);
    const response = await this.send('/network/broker-isolation/verify', signal, new Blob([bytes], { type: 'application/json' }));
    if (!response.ok) throw responseError(response, decode(await response.text()));
    const verifiedBytes = await readResponseBytes(response, MAX_BROKER_ISOLATION_BYTES, 'isolation report', signal);
    const verified = decodeJsonBytes(verifiedBytes) as BrokerIsolationReport | null;
    if (verified?.ok === true && verified.version === 1 && verified.scope === 'local-udp-broker-isolation'
        && verified.packet_sha256 === sha256 && Array.isArray(verified.environments) && verified.environments.length === 2
        && verified.environments.every(environment => isLogicalId(environment?.instance_id)
          && isDigest(environment.topology_sha256) && Array.isArray(environment.controls)
          && environment.controls.every(control => isLogicalId(control?.case) && isLogicalId(control.ingress_machine)
            && (control.egress_machine === null || isLogicalId(control.egress_machine))
            && Number.isSafeInteger(control.offset) && control.offset >= 0 && Number.isSafeInteger(control.length)
            && typeof control.raw_row === 'string' && control.raw_row.length === control.length
            && control.raw_row.endsWith('\n')))) {
      return verified;
    }
    throw new ResearchError('response', 'The verification response does not match the selected isolation packet.');
  }

  async verifyEnterpriseDemo(input: File, signal?: AbortSignal): Promise<EnterpriseDemoReport> {
    if (input.size === 0) throw new ResearchError('invalid_request', 'The enterprise packet is empty.');
    if (input.size > MAX_ENTERPRISE_DEMO_BYTES) {
      throw new ResearchError('limit_exceeded', 'The enterprise packet exceeds 4 MiB.');
    }
    signal?.throwIfAborted();
    const bytes = new Uint8Array(await input.arrayBuffer());
    const sha256 = await sha256Hex(bytes, 'This browser cannot hash the enterprise packet bytes.', signal);
    const response = await this.send('/network/enterprise-demo/verify', signal, new Blob([bytes], { type: 'application/json' }));
    const verifiedBytes = await readResponseBytes(response, MAX_ENTERPRISE_DEMO_BYTES, 'enterprise report', signal);
    signal?.throwIfAborted();
    let report: EnterpriseDemoReport | null;
    try {
      report = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(verifiedBytes));
    } catch {
      throw new ResearchError('response', 'The enterprise verification response is invalid JSON.');
    }
    if (!response.ok) throw responseError(response, report);
    const mismatch = 'The verification response does not match the selected enterprise packet.';
    let original: EnterpriseDemoCapture | null;
    try {
      original = decodeEnterpriseCapture(bytes);
    } catch {
      throw new ResearchError('response', mismatch);
    }
    if (!matchesEnterpriseReport(report, original, sha256)) throw new ResearchError('response', mismatch);
    return report;
  }

  async prepareReplay(runId: string, signal?: AbortSignal, manifestSha256?: string): Promise<ReplayPlan> {
    const plan = await this.request<ReplayPlan>('/replay/prepare', signal, JSON.stringify({ run_id: runId, manifest_sha256: manifestSha256 }));
    if (plan?.scope !== 'preparation-only' || plan.source_experiment_id !== runId || !isDigest(plan.source_manifest_sha256)
        || (manifestSha256 !== undefined && plan.source_manifest_sha256 !== manifestSha256)) {
      throw new ResearchError('response', 'The replay plan does not match the selected source evidence.');
    }
    const validNetworks = plan.schema_version === 2 ? await matchesReplayNetworkPlans(plan, signal)
      : plan.schema_version === 1 && !('network_environments' in plan) && !('network_plans' in plan);
    if (!validNetworks) throw new ResearchError('response', 'The replay plan has invalid recorded network inputs.');
    return plan;
  }

  async verifyReplay(selection: ReplayLineageSelection, signal?: AbortSignal): Promise<ReplayLineage> {
    const { runId, manifestSha256, exitCode, sourceRunId, sourceManifestSha256 } = selection;
    if (!isRunId(runId) || !isRunId(sourceRunId) || sourceRunId === runId || !isDigest(manifestSha256)
        || !isDigest(sourceManifestSha256) || !isExitCode(exitCode)) {
      throw new ResearchError('invalid_request', 'Select a sealed replay with a source manifest to verify.');
    }
    const report = await this.request<ReplayLineage>('/replay/verify', signal,
      JSON.stringify({ run_id: runId, manifest_sha256: manifestSha256 }));
    const validRoster = report?.schema_version === 2 ? isReplayNetworkRoster(report.network_environments)
      : report?.schema_version === 1 && !('network_environments' in report);
    if (!validRoster || 'network_plans' in report || report.scope !== 'verified-replay-lineage'
        || report.replay?.experiment_id !== runId || report.replay.manifest_sha256 !== manifestSha256
        || report.replay.exit_code !== exitCode || report.source?.experiment_id !== sourceRunId
        || report.source.manifest_sha256 !== sourceManifestSha256 || !isExitCode(report.source.exit_code)
        || !isLogicalId(report.fixture?.id) || !isDigest(report.fixture.sha256)
        || !isDigest(report.world_sha256) || !isDigest(report.lab_binding_sha256)
        || (report.paired_enrollment_sha256 !== null && !isDigest(report.paired_enrollment_sha256))
        || !Array.isArray(report.collectors) || !report.collectors.every(item => isLogicalId(item?.id)
          && typeof item.version === 'string')
        || !Array.isArray(report.required_coverage) || !report.required_coverage.every(item => isLogicalId(item?.collector_id)
          && isLogicalId(item.event_type))) {
      throw new ResearchError('response', 'The verification response does not match the selected replay evidence.');
    }
    return report;
  }

  validateWorld(world: unknown, signal?: AbortSignal): Promise<WorldValidation> {
    return this.request('/world/validate', signal, JSON.stringify(world));
  }

  async validateTopology(source: string, signal?: AbortSignal): Promise<TopologyValidation> {
    const encoder = new TextEncoder();
    if (encoder.encode(source).byteLength > MAX_TOPOLOGY_BYTES) {
      throw new ResearchError('limit_exceeded', 'Topology JSON exceeds 64 KiB.');
    }
    // Keep import bytes intact so the server can reject duplicate JSON properties.
    const validation = await this.request<Omit<TopologyValidation, 'file'>>('/network/validate', signal, source);
    const environment = validation?.environment;
    if (!isDigest(validation?.environment_sha256) || !environment
      || !isLogicalId(environment.name) || !Array.isArray(environment.networks) || !Array.isArray(environment.machines)
      || !Array.isArray(environment.services) || !Array.isArray(environment.allow) || !validTopologyOptions(environment)) {
      throw new ResearchError('response', 'The topology validation response is incomplete.');
    }
    const bytes = encoder.encode(canonicalConfigJson(environment));
    const sha256 = await sha256Hex(bytes, 'This browser cannot hash the topology bytes.', signal);
    if (bytes.byteLength > MAX_TOPOLOGY_BYTES || sha256 !== validation.environment_sha256) {
      throw new ResearchError('response', 'The validated topology bytes do not match the reported digest.');
    }
    return { ...validation, file: new Blob([bytes], { type: 'application/json' }) };
  }

  async inspectTopologyFlow(
    validation: TopologyValidation, flow: TopologyFlow, signal?: AbortSignal,
  ): Promise<TopologyFlowInspection> {
    const source = validation.environment.machines.find(machine => machine.id === flow.source);
    if (!source || !isIpv4Address(flow.destination_address)
      || !Number.isInteger(flow.port) || flow.port < 1 || flow.port > 65535
      || (flow.protocol !== 'tcp' && flow.protocol !== 'udp')) {
      throw new ResearchError('invalid_request', 'Choose a source machine, a canonical IPv4 address, TCP or UDP, and a port from 1 to 65535.');
    }
    const result = await this.request<TopologyFlowInspection>('/network/inspect-flow', signal, JSON.stringify({
      environment: validation.environment, environment_sha256: validation.environment_sha256, flow,
    }));
    if (result?.scope !== 'configured-network-policy' || result.environment_sha256 !== validation.environment_sha256
      || result.flow?.source !== flow.source || result.flow.destination_address !== flow.destination_address
      || result.flow.protocol !== flow.protocol || result.flow.port !== flow.port
      || result.source?.network_id !== source.network || result.source.address !== source.address
      || !isFlowDecision(result, source, validation.environment)) {
      throw new ResearchError('response', 'The flow policy response does not match the checked topology or query.');
    }
    return result;
  }
}
