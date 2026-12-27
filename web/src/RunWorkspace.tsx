// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useMemo, useRef, useState } from 'react';
import { canonicalConfigJson, SYNTHETIC_COMPARISON_FIXTURE } from './api';
import { hexDump, matchesAnchor, sameLocator, useLoad, visibleText, type EvidenceAnchor, type Request } from './runEvidence';
import { PairedStartup } from './PairedStartup';
import { isSysmon, OfflineWindowsNotice } from './OfflineWindowsNotice';
import { PacketWorkspace } from './PacketWorkspace';
import { FileActivityView, type FileFocus } from './FileActivityView';
import { matchesFileEvent, SYSMON_FILE_WRITE, validFileEvent } from './fileActivity';
import { ProcessTreeView } from './ProcessTreeView';
import { matchesProcessEvent } from './processTree';
import type {
  EvidenceSource, FixtureNetworkCorroborationReport, RawReference, RecordedWorldSelection, ReplayLineage, ReplayLineageSelection, ReplayNetworkEnvironment,
  ReplayNetworkPlan, ReplayPlan, ResearchClient, RunSummary,
} from './api';
import './run-workspace.css';

type Page = Awaited<ReturnType<ResearchClient['events']>>;
type Observation = Page['events'][number];
type Raw = Awaited<ReturnType<ResearchClient['inspect']>>;
type InspectedEvidence = { raw: Raw; observation?: Observation };
type Filter = NonNullable<Parameters<ResearchClient['events']>[1]>;
type EventKind = NonNullable<Filter['event_type']>;
type Clock = Observation['observed_at'];

const processKinds = ['process-start', 'process-exit'] as const;
const quietFileKinds = ['file-create', 'file-modify', 'file-delete'] as const;
const fileKinds = [...quietFileKinds, SYSMON_FILE_WRITE] as const;
const registryKinds = ['registry-key-create', 'registry-key-delete', 'registry-value-set', 'registry-value-delete'] as const;
const networkKinds = ['dns-query', 'dns-response', 'http-request', 'http-response',
  'connection-attempt', 'connection-inbound', 'connection-outcome', 'ethernet-exchange'] as const;
const views = {
  Timeline: [...processKinds, ...fileKinds, ...registryKinds, ...networkKinds, 'fixture-exit', 'resource-sample', 'lifecycle'],
  Processes: processKinds,
  'Process tree': processKinds,
  Filesystem: fileKinds,
  Network: networkKinds,
} satisfies Record<string, readonly EventKind[]>;
type View = keyof typeof views;

export type PinnedEvidenceSelection = {
  syntheticDemo?: boolean;
  campaignReplayEligible?: boolean;
  runId: string;
  manifestSha256: string;
  source: EvidenceSource;
} & ({ eventId: string; rawRef: RawReference; anchor?: EvidenceAnchor }
  | { capture: FixtureNetworkCorroborationReport }
  | { campaignMember: { session: number; machine: string } });

export interface RunWorkspaceProps {
  client: ResearchClient;
  run: RunSummary | undefined;
  pin?: PinnedEvidenceSelection;
  onOpenWorld: (selection: RecordedWorldSelection) => void;
}

function safeInteger(value: number | string): string {
  return typeof value === 'string' || Number.isSafeInteger(value) ? String(value) : 'Beyond browser integer precision';
}

function clockValue(clock: Clock): string {
  if (clock.basis === 'utc') return String(clock.timestamp);
  if (typeof clock.timestamp === 'number' && !Number.isSafeInteger(clock.timestamp)) return safeInteger(clock.timestamp);
  return `${clock.timestamp} ns`;
}

function clockLabel(clock: Clock): string {
  return `${clockValue(clock)} · ${clock.basis} · ${clock.clock_domain}`;
}

function kindLabel(kind: string): string {
  return kind.replaceAll('-', ' ');
}

const fileOperations = { 'file-create': 'file creation', 'file-modify': 'file modification', 'file-delete': 'file deletion' };

function traceTime(time: Clock | null): string | undefined {
  if (time?.clock_domain !== 'guest-strace' || time.basis !== 'utc' || typeof time.timestamp !== 'string') return;
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{6}))?\+00:00$/.exec(time.timestamp);
  if (!match) return;
  const instant = new Date(time.timestamp);
  if (Number.isFinite(instant.valueOf()) && instant.toISOString().slice(0, 19) === match[1]) {
    return match[1] + '.' + (match[2] ?? '000000');
  }
}

function checkFileAbsence(page: Page, kind: string, collector: string) {
  const claims = page.observed_absence;
  if (claims === undefined || (Array.isArray(claims) && claims.length === 0)) return;
  const quiet = 'blackout-quiet-strace';
  const expected = quietFileKinds.filter(key => !kind || key === kind);
  const start = traceTime(claims?.[0]?.window_start);
  const end = traceTime(claims?.[0]?.window_end);
  function matches(rows: Page['coverage']) {
    return expected.every(key => {
      const scopes = rows.filter(row => row?.event_type === key);
      const scope = scopes[0];
      return scopes.length === 1 && scope.collector_id === quiet && scope.status === 'complete'
        && scope.artifact_id === 'smoke-trace' && traceTime(scope.window_start) === start && traceTime(scope.window_end) === end;
    });
  }
  if (!Array.isArray(claims) || !start || !end || start >= end || page.evidence_status !== 'complete'
      || (collector && collector !== quiet) || !page.collectors.some(item => item.id === quiet && item.version === '1')
      || claims.length !== expected.length || !matches(claims) || !matches(page.coverage)
      || page.events.some(event => fileKinds.some(key => key === event.event_type))) {
    throw new Error('The reported file absence does not match the verified collection coverage.');
  }
}

function FileAbsence({ page }: { page: Page }) {
  const scope = page.observed_absence[0];
  const kinds = quietFileKinds.filter(key => page.observed_absence.some(item => item.event_type === key));
  const actions = new Intl.ListFormat('en', { type: 'disjunction' }).format(kinds.map(key => fileOperations[key]));
  return <section className="run-absence" aria-label="Observed file absence">
    <h3>No {actions} observed</h3>
    <p>Applies only to the reviewed quiet process during the complete trace window.</p>
    <dl className="run-facts">
      <div><dt>Start (inclusive)</dt><dd className="mono">{scope.window_start?.timestamp}</dd></div>
      <div><dt>End (exclusive)</dt><dd className="mono">{scope.window_end?.timestamp}</dd></div>
      <div><dt>Clock</dt><dd className="mono">{scope.window_start?.clock_domain} · UTC</dd></div>
      <div><dt>Artifact</dt><dd className="mono">{scope.artifact_id}</dd></div>
    </dl>
  </section>;
}

function payload(event: Observation): Record<string, unknown> {
  return event.payload;
}

function describe(event: Observation): string {
  const data = payload(event);
  const string = (key: string) => typeof data[key] === 'string' ? visibleText(data[key]) : '';
  const number = (key: string) => typeof data[key] === 'number' ? safeInteger(data[key]) : '';
  switch (event.event_type) {
    case 'process-start': return `${string('executable') || 'Executable unobserved'} · PID ${number('pid')}`;
    case 'process-exit': return `PID ${number('pid')}${number('exit_code') ? ` · Exit ${number('exit_code')}` : ''}${number('signal') ? ` · Signal ${number('signal')}` : ''}`;
    case 'file-create': case 'file-modify': case 'file-delete': case SYSMON_FILE_WRITE: return string('path');
    case 'registry-key-create': case 'registry-key-delete':
      return `${string('key_path')} · ${string('view')} view`;
    case 'registry-value-set': case 'registry-value-delete': {
      const name = data.value_name === '' ? 'Unnamed value' : 'Value ' + JSON.stringify(string('value_name'));
      return `${string('key_path')} · ${string('view')} view · ${name}`;
    }
    case 'dns-query': return `${string('name')} · Type ${number('query_type')}`;
    case 'dns-response': return `${string('name')} · RCODE ${number('response_code')}`;
    case 'http-request': return `${string('method')} ${string('target')}`;
    case 'http-response': return `HTTP ${number('status_code')}`;
    case 'connection-attempt': return `${string('protocol')} · ${string('destination_ip')} · Port ${number('destination_port')}`;
    case 'connection-inbound': return `Inbound ${string('protocol')} · Source ${string('source_ip')} port ${number('source_port')}`
      + ` · Destination ${string('destination_ip')} port ${number('destination_port')} · PID ${number('pid')}`;
    case 'connection-outcome': return string('outcome');
    case 'ethernet-exchange': {
      const disposition = data.disposition;
      const outcome = disposition === 'written' ? 'Broker write' : disposition === 'simulated-loss' ? 'Simulated loss'
        : disposition === 'no-output' ? 'No output' : 'Broker disposition unavailable';
      const fields = [outcome, `Environment ${string('environment_id')}`, `Ingress ${string('ingress_network')} / ${string('ingress_machine')}`];
      const outputNetwork = string('egress_network');
      const outputMachine = string('egress_machine');
      if (outputNetwork && outputMachine) {
        fields.push(`${disposition === 'simulated-loss' ? 'Intended output' : 'Output'} ${outputNetwork} / ${outputMachine}`);
      }
      return fields.join(' · ');
    }
    case 'fixture-exit': return `${string('fixture_id')} · Exit ${number('exit_code')}`;
    case 'resource-sample': return string('scope');
    case 'lifecycle': return string('phase');
    default: return event.event_id;
  }
}

type ProcessRelation = { depth: number; detail: string };

function observedProcesses(events: readonly Observation[], includesBothKinds: boolean): Map<string, ProcessRelation> {
  const active = new Map<string, { sequence: bigint; processes: Map<number, ProcessRelation | null> }>();
  const result = new Map<string, ProcessRelation>();
  for (const event of events) {
    const collector = `${event.collector.id}@${event.collector.version}`;
    const sequence = BigInt(event.source_sequence);
    const previous = active.get(collector);
    // A verified Sysmon selection binds each retained record to the same process GUID.
    const processes = previous && (sequence === previous.sequence + 1n
      || (isSysmon(event.collector) && sequence > previous.sequence))
      ? previous.processes : new Map<number, ProcessRelation | null>();
    active.set(collector, { sequence, processes });
    if (event.event_type !== 'process-start' && event.event_type !== 'process-exit') continue;
    const { pid, parent_pid: parentPid } = payload(event);
    if (typeof pid !== 'number') continue;
    if (event.event_type === 'process-exit') {
      const start = processes.get(pid);
      processes.delete(pid);
      result.set(event.event_id, { depth: start?.depth ?? 0, detail: start ? 'Start observed on this page' : 'Start unavailable on this page' });
      continue;
    }
    const parent = includesBothKinds && typeof parentPid === 'number' && parentPid > 0 && parentPid !== pid
      ? processes.get(parentPid) : undefined;
    const relation = {
      depth: parent ? parent.depth + 1 : 0,
      detail: parent ? `Parent PID ${parentPid} · Matching start on this page`
        : typeof parentPid === 'number' && parentPid > 0 ? `Reported parent PID ${parentPid} · Link unobserved on this page`
          : parentPid === 0 ? 'Reported parent PID 0' : 'Parent unavailable',
    };
    result.set(event.event_id, relation);
    // An overlapping PID generation cannot establish parentage for later observations.
    processes.set(pid, processes.has(pid) ? null : relation);
  }
  return result;
}

function Coverage({ page, view }: { page: Page; view: View }) {
  const kinds: readonly string[] = views[view];
  const records = view === 'Timeline' ? page.coverage : page.coverage.filter(record => kinds.includes(record.event_type));
  return <details className="run-coverage">
    <summary>Collection coverage <span className="subtle">{records.length} scopes</span></summary>
    {records.length === 0 ? <p className="empty">Coverage is unavailable for the selected view and filters.</p> :
      <div className="run-table-scroll">
        <table className="data-table" aria-label="Collection coverage">
          <thead><tr><th>Collector</th><th>Kind</th><th>Status</th><th>Observation window</th><th>Artifact</th></tr></thead>
          <tbody>{records.map(record => <tr key={`${record.collector_id}/${record.event_type}`}>
            <td className="mono">{record.collector_id}</td><td>{kindLabel(record.event_type)}</td><td>{record.status}</td>
            <td>{record.window_start && record.window_end ? <>{clockLabel(record.window_start)}<br />{clockLabel(record.window_end)}</> : 'Unavailable'}</td>
            <td className="mono">{record.artifact_id ?? 'Unavailable'}</td>
          </tr>)}</tbody>
        </table>
      </div>}
  </details>;
}

function Timeline({ rows, selectedId, relations, view, onSelect }: {
  rows: Observation[];
  selectedId: string | undefined;
  relations: Map<string, ProcessRelation> | undefined;
  view: View;
  onSelect: (event: Observation, opener: HTMLButtonElement) => void;
}) {
  if (rows.length === 0) return <p className="empty">No matching observations on this page. Check collection coverage for the selected scope.</p>;
  return <div className="run-table-scroll">
    <table className="data-table run-timeline" aria-label={`${view} observations`}>
      <thead><tr><th>Observation</th><th>Kind</th><th>Collector</th><th>Source time</th></tr></thead>
      <tbody>{rows.map(event => {
        const relation = relations?.get(event.event_id);
        const selected = event.event_id === selectedId;
        return <tr key={event.event_id} data-selected={selected}>
          <td className={relation ? `run-process-depth-${Math.min(relation.depth, 4)}` : undefined}>
            <button className="run-event-link" type="button" aria-expanded={selected}
              aria-controls={selected ? 'run-selected-evidence' : undefined}
              onClick={action => onSelect(event, action.currentTarget)}>
              {describe(event)}
            </button>
            {relation && <span className="run-row-note subtle">{relation.detail}</span>}
          </td>
          <td>{kindLabel(event.event_type)}</td>
          <td className="mono">{event.collector.id}</td>
          <td className="mono run-clock-value">{clockValue(event.observed_at)}
            <span className="run-row-note subtle">{event.observed_at.basis} · {event.observed_at.clock_domain}</span>
          </td>
        </tr>;
      })}</tbody>
    </table>
  </div>;
}

function rawBytes(raw: Raw): Uint8Array {
  if (raw.encoding !== 'base64' || raw.data.length > 43_692) throw new Error('The raw byte span is invalid.');
  const binary = atob(raw.data);
  if (binary.length !== raw.raw_ref.length || binary.length > 32_768) throw new Error('The raw byte span has an unexpected length.');
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function RawPreview({ raw }: { raw: Raw }) {
  const [mode, setMode] = useState<'text' | 'hex'>('text');
  const preview = useMemo(() => {
    try {
      const bytes = rawBytes(raw);
      let text: string | null = null;
      try {
        text = visibleText(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
      } catch {
        // Binary spans remain viewable in hex.
      }
      return { text, hex: hexDump(bytes, raw.raw_ref.offset) };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'The raw byte span is invalid.' };
    }
  }, [raw]);
  if ('error' in preview) return <p className="error" role="alert">{preview.error}</p>;
  const showText = mode === 'text' && preview.text !== null;
  return <>
    <dl className="run-facts run-raw-facts">
      <div><dt>Artifact</dt><dd className="mono">{raw.raw_ref.artifact_id}</dd></div>
      <div><dt>Byte offset</dt><dd className="mono">{raw.raw_ref.offset}</dd></div>
      <div><dt>Length</dt><dd className="mono">{raw.raw_ref.length} bytes</dd></div>
    </dl>
    <div className="run-tab-list" aria-label="Raw byte display">
      <button type="button" aria-pressed={showText} disabled={preview.text === null} onClick={() => setMode('text')}>UTF-8</button>
      <button type="button" aria-pressed={!showText} onClick={() => setMode('hex')}>Hex</button>
    </div>
    <pre className={showText ? 'run-preview run-preview-text' : 'run-preview'} tabIndex={0}>{showText ? preview.text : preview.hex}</pre>
  </>;
}

function downloadJson(content: string, filename: string) {
  const url = URL.createObjectURL(new Blob([content], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  try {
    link.click();
  } finally {
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}

function downloadReplayJson(report: ReplayPlan | ReplayLineage, runId: string, kind: 'plan' | 'verification') {
  downloadJson(`${JSON.stringify(report, null, 2)}\n`, `chameleon-${runId.replace(/[^a-z0-9-]/gi, '')}-replay-${kind}.json`);
}

function ReplayEnvironments({ environments, plans }: {
  environments: ReplayNetworkEnvironment[];
  plans?: ReplayNetworkPlan[];
}) {
  const memberships = new Map<string, string[]>();
  for (const { instance_id, plan_sha256 } of environments) {
    const instances = memberships.get(plan_sha256);
    if (instances) instances.push(instance_id);
    else memberships.set(plan_sha256, [instance_id]);
  }
  return <section aria-label="Recorded network environments">
    <h4>Recorded network environments</h4>
    <dl className="run-facts">
      {Array.from(memberships, ([digest, instances]) => {
        const plan = plans?.find(entry => entry.plan_sha256 === digest)?.plan;
        return <div key={digest}>
          <dt>Instances</dt>
          {instances.map(instance => <dd key={instance} className="mono">{instance}</dd>)}
          <dt>Topology SHA-256</dt><dd className="mono">{digest}</dd>
          {plan && <dd><button type="button" className="button" onClick={() => downloadJson(
            canonicalConfigJson(plan), `${plan.name}.v1.${digest}.json`,
          )}>Export topology JSON</button></dd>}
        </div>;
      })}
    </dl>
  </section>;
}

function RunSession({ client, runId, run, pin, onOpenWorld }: RunWorkspaceProps & { runId: string }) {
  const focusEventId = pin && 'eventId' in pin ? pin.eventId : undefined;
  const reportCapture = pin && 'capture' in pin ? pin.capture : undefined;
  const manifestSha256 = pin?.manifestSha256 ?? run?.manifest_sha256 ?? undefined;
  const source = pin?.source;
  const [view, setView] = useState<View>('Timeline');
  const [fileFocus, setFileFocus] = useState<FileFocus>();
  const [startup, setStartup] = useState(false);
  const [packets, setPackets] = useState<{ anchor?: RawReference } | undefined>(reportCapture ? {} : undefined);
  const [eventType, setEventType] = useState<EventKind | ''>('');
  const [collector, setCollector] = useState('');
  const [search, setSearch] = useState('');
  const [queryDraft, setQueryDraft] = useState('');
  const [query, setQuery] = useState('');
  const fullTimeline = view === 'Timeline' && !!manifestSha256;
  const [history, setHistory] = useState([0]);
  const [retry, setRetry] = useState(0);
  const [rawRetry, setRawRetry] = useState(0);
  const [lineageRequest, setLineageRequest] = useState<{ client: ResearchClient; selection: ReplayLineageSelection }>();
  const [selection, setSelection] = useState<{ client: ResearchClient; id: string | undefined; event?: Observation }>({ client, id: focusEventId });
  const replayAnchor = pin ? selection : undefined;
  const [replayRequest, setReplayRequest] = useState<{ client: ResearchClient; manifestSha256: string; anchor: typeof replayAnchor }>();
  const opener = useRef<HTMLButtonElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const inspector = useRef<HTMLElement>(null);
  const canReadEvidence = pin !== undefined || run?.availability === 'sealed';
  const syntheticDemo = pin ? pin.syntheticDemo : run?.fixture_id === SYNTHETIC_COMPARISON_FIXTURE;
  const worldSha256 = run?.availability === 'sealed' ? run.world_sha256 : null;
  const after = history.at(-1) ?? 0;
  const selectedId = selection.client === client ? selection.id : focusEventId;
  const linkedEvent = (view === 'Process tree' || view === 'Filesystem' || !!query) && selection.client === client
    ? selection.event : undefined;

  useEffect(() => {
    if (pin && !('eventId' in pin)) heading.current?.focus();
  }, [pin]);

  useEffect(() => {
    if (!selectedId) return;
    inspector.current?.focus({ preventScroll: true });
    inspector.current?.scrollIntoView({ block: 'nearest' });
  }, [selectedId]);

  const showEvents = canReadEvidence && !(reportCapture && packets);
  const fetchPage = useMemo<Request<Page> | null>(() => showEvents ? async signal => {
    const filters = {
      event_type: eventType || undefined, collector_id: collector || undefined, after, limit: 32, manifest_sha256: manifestSha256,
      source,
    };
    const page = query ? await client.searchEvents(runId, filters, query, signal) : await client.events(runId, filters, signal);
    if (page.experiment_id !== runId) throw new Error('The service returned observations for a different run.');
    checkFileAbsence(page, eventType, collector);
    return page;
  } : null, [client, runId, showEvents, eventType, collector, after, retry, manifestSha256, source, query]);
  const fetchRaw = useMemo<Request<InspectedEvidence> | null>(() => canReadEvidence && selectedId ? async signal => {
    let observation: Observation | undefined;
    if (pin || linkedEvent) {
      const context = await client.eventWindow(runId, selectedId, 1, signal, manifestSha256, source);
      const anchor = context.events[0];
      if (context.experiment_id !== runId || context.anchor_event_id !== selectedId || context.events.length !== 1 || !anchor ||
          anchor.experiment_id !== runId || anchor.event_id !== selectedId ||
          (pin && 'eventId' in pin && selectedId === pin.eventId &&
            (!sameLocator(anchor.raw_ref, pin.rawRef) || (pin.anchor && !matchesAnchor(anchor, pin.anchor))))) {
        throw new Error('The selected observation does not match its report reference.');
      }
      if (linkedEvent && query) {
        if (!matchesAnchor(anchor, { ...linkedEvent, collector_id: linkedEvent.collector.id,
          collector_version: linkedEvent.collector.version }) || linkedEvent.source_sequence !== anchor.source_sequence
          || JSON.stringify(linkedEvent.payload) !== JSON.stringify(anchor.payload)) {
          throw new Error('The search result does not match its original event.');
        }
      } else if (linkedEvent && fileKinds.some(kind => kind === linkedEvent.event_type)) {
        if (!matchesFileEvent(linkedEvent, anchor)) throw new Error('The file observation does not match its recorded event.');
      } else if (linkedEvent && !matchesProcessEvent(linkedEvent, anchor)) {
        throw new Error('The process observation does not match its recorded event.');
      }
      observation = anchor;
    }
    const raw = await client.inspect(runId, selectedId, signal, source, manifestSha256);
    if (raw.experiment_id !== runId || raw.event_id !== selectedId ||
        (observation && !sameLocator(raw.raw_ref, observation.raw_ref))) {
      throw new Error('The service returned a different raw evidence reference.');
    }
    return { raw, observation };
  } : null, [client, runId, canReadEvidence, selectedId, rawRetry, source, manifestSha256, pin, linkedEvent, query]);
  const replaySource = !syntheticDemo && (pin
    ? pin.source === 'primary' && pin.campaignReplayEligible && ('eventId' in pin || 'campaignMember' in pin)
    : run?.availability === 'sealed' && run.exit_code != null);
  const fetchReplay = useMemo<Request<ReplayPlan> | null>(() => (
    replaySource && replayRequest?.client === client && replayRequest.manifestSha256 === manifestSha256
      && replayRequest.anchor === replayAnchor
      ? signal => client.prepareReplay(runId, signal, replayRequest.manifestSha256) : null
  ), [client, runId, replaySource, manifestSha256, replayRequest, replayAnchor]);
  const lineageSelection = useMemo<ReplayLineageSelection | undefined>(() => {
    if (pin || run?.availability !== 'sealed' || run.outcome !== 'completed' || run.exit_code == null
        || !run.manifest_sha256 || !run.replay_of || !run.replay_source_manifest_sha256) return undefined;
    return {
      runId, manifestSha256: run.manifest_sha256, exitCode: run.exit_code,
      sourceRunId: run.replay_of, sourceManifestSha256: run.replay_source_manifest_sha256,
    };
  }, [pin, run, runId]);
  const fetchLineage = useMemo<Request<ReplayLineage> | null>(() => (
    lineageSelection && lineageRequest?.client === client && lineageRequest.selection === lineageSelection
      ? signal => client.verifyReplay(lineageSelection, signal) : null
  ), [client, lineageSelection, lineageRequest]);

  const rawResult = useLoad(fetchRaw);
  const pageResult = useLoad(fetchPage);
  const replayResult = useLoad(fetchReplay);
  const lineageResult = useLoad(fetchLineage);
  const page = pageResult.phase === 'ready' ? pageResult.value : undefined;
  const packetCollectorSelected = reportCapture !== undefined || (page?.collectors.some(item => item.id === 'paired-enrollment')
    && page.collectors.some(item => item.id === 'host-pcap'));
  const startupSelected = reportCapture !== undefined || (page?.collectors.some(item => item.id === 'paired-enrollment')
    && page.collectors.some(item => item.id === 'paired-simulator-console'));
  const showStartup = Boolean(startup && startupSelected && manifestSha256);
  const showPackets = Boolean(!showStartup && packets && packetCollectorSelected && manifestSha256);
  const outcome = page?.outcome ?? run?.outcome;
  const cleanup = page?.cleanup ?? run?.cleanup;
  const evidence = page?.evidence_status ?? run?.evidence_status;
  const canReplay = replaySource && outcome === 'completed' && cleanup === 'verified' && evidence === 'complete'
    && (!pin || ('campaignMember' in pin ? page !== undefined : selectedId === focusEventId && rawResult.phase === 'ready'));
  const kinds = views[view].filter(kind => (kind !== SYSMON_FILE_WRITE && kind !== 'connection-inbound')
    || page?.collectors.some(isSysmon) || eventType === kind);
  const processRelations = view === 'Processes' && page ? observedProcesses(page.events, !eventType) : undefined;
  const term = fullTimeline ? '' : search.trim().toLowerCase();
  const rows = page?.events.filter(event => (view === 'Timeline' || kinds.includes(event.event_type as EventKind)) && (!term ||
    `${event.event_id} ${event.event_type} ${event.collector.id} ${JSON.stringify(event.payload)}`.toLowerCase().includes(term))) ?? [];
  const showAbsence = view === 'Filesystem' && Boolean(page?.observed_absence?.length);
  const next = page?.next_cursor;
  const inspected = rawResult.phase === 'ready' ? rawResult.value : undefined;
  const selectedEvent = pin || linkedEvent ? inspected?.observation
    : page?.events.find(event => event.event_id === selectedId) ?? (selection.client === client ? selection.event : undefined);
  const relatedEvent = selectedEvent ? payload(selectedEvent).request_event_id ?? payload(selectedEvent).attempt_event_id : undefined;
  const rawRef = inspected?.raw.raw_ref;
  const eventRef = selectedEvent?.raw_ref;
  const conflictingLocator = rawRef && eventRef && !sameLocator(rawRef, eventRef);
  function changeFilter() {
    setHistory([0]);
    if (view === 'Filesystem' || query) setSelection({ client, id: undefined });
  }

  function applySearch(text: string) {
    setHistory([0]);
    setSelection({ client, id: undefined });
    setQuery(text);
    setQueryDraft(text);
  }

  function focusFiles(focus?: FileFocus) {
    setSelection({ client, id: undefined });
    setView('Filesystem');
    setEventType('');
    setCollector('');
    setSearch('');
    setHistory([0]);
    setFileFocus(focus);
  }

  function selectObservation(event: Observation, button: HTMLButtonElement) {
    opener.current = button;
    setSelection({ client, id: event.event_id, event });
  }

  return <section className="panel run-workspace" aria-label="Run evidence">
    <header className="section-head run-heading">
      <div><h2 ref={heading} tabIndex={-1}>Run evidence</h2><p className="mono subtle">{runId}</p></div>
      {(worldSha256 || canReplay || lineageSelection) && <div className="toolbar">
        {worldSha256 && <button className="button" type="button" onClick={() => onOpenWorld({
          runId, worldSha256, source: 'primary',
        })}>Open recorded world</button>}
        {canReplay && manifestSha256 && <button className="button" type="button" disabled={replayResult.phase === 'loading'}
          onClick={() => setReplayRequest({ client, manifestSha256, anchor: replayAnchor })}>
          {replayResult.phase === 'loading' ? 'Preparing replay…' : 'Prepare replay'}
        </button>}
        {lineageSelection && <button className="button" type="button" disabled={lineageResult.phase === 'loading'}
          onClick={() => setLineageRequest({ client, selection: lineageSelection })}>
          {lineageResult.phase === 'loading' ? 'Verifying replay…' : 'Verify replay'}
        </button>}
      </div>}
    </header>
    {syntheticDemo && <p><strong>Synthetic demo</strong> · No VM ran.</p>}
    <OfflineWindowsNotice collector={page?.collectors[0] ?? selectedEvent?.collector} />
    {!canReadEvidence ? <p className="empty">The sealed manifest for this run is unavailable.</p> : <>
      <dl className="run-facts">
        {pin ? <>
          {'campaignMember' in pin && <div><dt>Campaign member</dt>
            <dd>Session {pin.campaignMember.session} · {pin.campaignMember.machine}</dd></div>}
          <div><dt>Report manifest SHA-256</dt><dd className="mono">{pin.manifestSha256}</dd></div>
          <div><dt>Evidence source</dt><dd>{pin.source === 'primary' ? 'Primary' : 'Candidate'}</dd></div>
        </> : <>
          <div><dt>World</dt><dd>{run?.world ?? 'Unavailable'}</dd></div>
          <div><dt>Fixture</dt><dd>{run?.fixture_id ?? 'Unavailable'}</dd></div>
        </>}
        {(page || !pin) && <>
          <div><dt>Outcome</dt><dd>{outcome ?? 'Unavailable'}</dd></div>
          <div><dt>{page ? 'Required coverage' : 'Declared required coverage'}</dt><dd>{evidence ?? 'Unavailable'}</dd></div>
          <div><dt>Cleanup</dt><dd>{cleanup ?? 'Unavailable'}</dd></div>
        </>}
        {run && <>
          {run.exit_code != null && <div><dt>Exit code</dt><dd className="mono">{run.exit_code}</dd></div>}
          {run.started_at && <div><dt>Started UTC</dt><dd className="mono">{run.started_at}</dd></div>}
          {run.ended_at && <div><dt>Ended UTC</dt><dd className="mono">{run.ended_at}</dd></div>}
          {run.replay_of && <div><dt>Replay source</dt><dd className="mono">{run.replay_of}</dd></div>}
          {run.replay_source_manifest_sha256 && <div><dt>Replay source manifest</dt><dd className="mono">{run.replay_source_manifest_sha256}</dd></div>}
        </>}
      </dl>
      {replayResult.phase === 'error' && <p className="error" role="alert">{replayResult.message}</p>}
      {replayResult.phase === 'ready' && <section className="run-replay" aria-labelledby="replay-plan-heading">
        <div>
          <h3 id="replay-plan-heading">Replay plan prepared</h3>
          <p className="subtle">Use the source manifest SHA-256 from the exported plan when running the replay.</p>
          {replayResult.value.schema_version === 2 && <ReplayEnvironments environments={replayResult.value.network_environments}
            plans={replayResult.value.network_plans} />}
        </div>
        <button className="button" type="button" onClick={() => downloadReplayJson(replayResult.value, runId, 'plan')}>Export plan</button>
        <details><summary>View plan JSON</summary><pre className="run-preview run-preview-text" tabIndex={0}>{JSON.stringify(replayResult.value, null, 2)}</pre></details>
      </section>}
      {lineageResult.phase === 'error' && <p className="error" role="alert">{lineageResult.message}</p>}
      {lineageResult.phase === 'ready' && <section className="run-replay" aria-labelledby="verified-replay-heading">
        <div>
          <h3 id="verified-replay-heading">Replay lineage verified</h3>
          <dl className="run-facts">
            <div><dt>Verified source</dt><dd className="mono">{lineageResult.value.source.experiment_id}</dd></div>
            <div><dt>Source exit code</dt><dd className="mono">{lineageResult.value.source.exit_code}</dd></div>
            <div><dt>Replay exit code</dt><dd className="mono">{lineageResult.value.replay.exit_code}</dd></div>
          </dl>
          {lineageResult.value.schema_version === 2 && <ReplayEnvironments environments={lineageResult.value.network_environments} />}
        </div>
        <button className="button" type="button" onClick={() => downloadReplayJson(lineageResult.value, runId, 'verification')}>
          Export verification
        </button>
      </section>}
      <nav className="run-tab-list" aria-label="Evidence views">
        {(Object.keys(views) as View[]).map(label => <button key={label} type="button" aria-pressed={!showStartup && !showPackets && view === label} onClick={() => {
          setStartup(false);
          setPackets(undefined);
          if (view !== label && (query || queryDraft)) applySearch('');
          if (label === 'Process tree' || view === 'Process tree' || label === 'Filesystem' || view === 'Filesystem') {
            setFileFocus(undefined);
            setSelection({ client, id: undefined });
            setCollector('');
            setEventType('');
            setSearch('');
            setHistory([0]);
          }
          setView(label);
          if (eventType && !(views[label] as readonly string[]).includes(eventType)) { setEventType(''); setHistory([0]); }
        }}>{label}</button>)}
        {packetCollectorSelected && manifestSha256 &&
          <button type="button" aria-pressed={showPackets} onClick={() => { setStartup(false); setPackets({}); }}>Packets</button>}
        {startupSelected && manifestSha256 &&
          <button type="button" aria-pressed={showStartup} onClick={() => setStartup(true)}>Startup</button>}
      </nav>
      {showStartup && manifestSha256 ? <PairedStartup client={client} source={source ?? 'primary'} runId={runId}
        manifest={manifestSha256} /> : showPackets && manifestSha256 ? <PacketWorkspace client={client} source={source ?? 'primary'} runId={runId}
        manifest={manifestSha256} anchor={packets?.anchor} report={reportCapture} /> : <>
      {view !== 'Process tree' && <div className="toolbar run-toolbar">
        <label className="field">Kind<select value={eventType} onChange={event => { setEventType(event.target.value as EventKind | ''); changeFilter(); }}>
          <option value="">All kinds</option>{kinds.map(kind => <option key={kind} value={kind}>{kindLabel(kind)}</option>)}
        </select></label>
        <label className="field">Collector<select value={collector} onChange={event => { setCollector(event.target.value); changeFilter(); }}>
          <option value="">All collectors</option>
          {collector && !page && <option value={collector}>{collector}</option>}
          {page?.collectors.map(source => <option key={source.id} value={source.id}>{source.id} · {source.version}</option>)}
        </select></label>
        {fullTimeline ? <form className="run-search run-search-form" role="search" onSubmit={event => {
          event.preventDefault();
          if (queryDraft.trim()) applySearch(queryDraft);
        }}>
          <label className="field">Search full timeline
            <input type="search" maxLength={256} value={queryDraft} autoComplete="off" onChange={event => {
              const value = event.target.value;
              if (query) applySearch('');
              setQueryDraft(value);
            }} />
          </label>
          <button type="submit" className="button" disabled={!queryDraft.trim() || query === queryDraft}>Search run</button>
          {queryDraft && <button className="button" type="button" onClick={() => applySearch('')}>Clear search</button>}
        </form> : <label className="field run-search">{view === 'Filesystem' ? 'Search loaded files' : 'Search this page'}
          <input type="search" value={search} maxLength={256} onChange={event => {
            setSearch(event.target.value);
            if (view === 'Filesystem') setSelection({ client, id: undefined });
          }} /></label>}
      </div>}
      <div className="run-body" data-inspecting={Boolean(selectedId)}>
        <div className="run-events">
          {pageResult.phase === 'loading' && <p className="empty" role="status">Verifying event evidence…</p>}
          {pageResult.phase === 'error' && <div className="run-request-error"><p className="error" role="alert">{pageResult.message}</p>
            <button className="button" type="button" onClick={() => setRetry(count => count + 1)}>Retry</button>
          </div>}
          {view === 'Filesystem' && manifestSha256 && !showAbsence && pageResult.phase !== 'error' &&
            <div hidden={!page}>
              <FileActivityView client={client} runId={runId} manifest={manifestSha256} source={source ?? 'primary'}
                selectedId={selectedId} onClear={() => setSelection({ client, id: undefined })} onSelect={selectObservation}
                focus={fileFocus} onFocus={focusFiles} kind={eventType} collector={collector} search={search} />
            </div>}
          {page && <>
            {(view === 'Process tree' || view === 'Filesystem') && !manifestSha256 &&
              <p role="alert" className="error">Select a run with a recorded manifest digest.</p>}
            {view === 'Process tree' && manifestSha256 &&
              <ProcessTreeView client={client} runId={runId} manifest={manifestSha256} source={source ?? 'primary'}
                selectedId={selectedId} onClear={() => setSelection({ client, id: undefined })}
                onSelect={selectObservation} />}
            {showAbsence && <FileAbsence page={page} />}
            {view !== 'Process tree' && view !== 'Filesystem' && <>
              {query && <p className="subtle" role="status">
                {page.matching_count ? `${page.matching_count} matching ${page.matching_count === 1 ? 'event' : 'events'}` : 'No matching events'}.
                {' '}Search covers recorded fields only.
                {page.coverage.length === 0 ? ' No coverage records for these filters.'
                  : page.coverage.some(scope => scope.status !== 'complete')
                    ? ' Coverage is incomplete for some selected scopes.' : ''}
              </p>}
              {(!query || rows.length > 0) &&
                <Timeline rows={rows} selectedId={selectedId} relations={processRelations} view={view} onSelect={selectObservation} />}
              <div className="run-pagination">
                <p className="subtle">{page.events.length > 0 ? `${after + 1}–${after + page.events.length} of ${page.matching_count} verified events` : '0 events on this page'}
                  {rows.length !== page.events.length && ` · ${rows.length} shown`}</p>
                <button className="button" type="button" disabled={history.length < 2} onClick={() => setHistory(previous => previous.slice(0, -1))}>Previous</button>
                <button className="button" type="button" disabled={next == null} onClick={() => { if (next != null) setHistory(previous => [...previous, next]); }}>Next</button>
              </div>
            </>}
            <Coverage page={page} view={view} />
          </>}
        </div>
        {selectedId && <section id="run-selected-evidence" ref={inspector} tabIndex={-1} className="inspector run-inspector" aria-label="Selected evidence">
          <header className="section-head"><div><h3>Selected evidence</h3><p className="mono subtle">{selectedId}</p></div>
            <button className="button" type="button" onClick={() => {
              setSelection({ client, id: undefined });
              (opener.current?.isConnected ? opener.current : heading.current)?.focus();
            }}>Close</button>
          </header>
          {selectedEvent ? <>
            <dl className="run-facts run-event-facts">
              <div><dt>Kind</dt><dd>{kindLabel(selectedEvent.event_type)}</dd></div>
              <div><dt>Collector</dt><dd className="mono">{selectedEvent.collector.id} · {selectedEvent.collector.version}</dd></div>
              <div><dt>{isSysmon(selectedEvent.collector) ? 'Event record ID' : 'Source sequence'}</dt>
                <dd className="mono">{safeInteger(selectedEvent.source_sequence)}</dd></div>
              <div><dt>Source clock</dt><dd className="mono">{clockLabel(selectedEvent.observed_at)}</dd></div>
            </dl>
            <details><summary>Normalized payload</summary><pre className="run-preview run-preview-text" tabIndex={0}>{visibleText(JSON.stringify(selectedEvent.payload, null, 2))}</pre></details>
            {typeof relatedEvent === 'string' && <button className="button" type="button" onClick={() => setSelection({ client, id: relatedEvent })}>Inspect related event</button>}
          </> : !pin && !linkedEvent && <p className="subtle">Normalized fields are available when this event is on the loaded page.</p>}
          {rawResult.phase === 'loading' && <p className="empty" role="status">Verifying raw bytes…</p>}
          {rawResult.phase === 'error' && <div className="run-request-error"><p className="error" role="alert">{rawResult.message}</p>
            <button className="button" type="button" onClick={() => setRawRetry(count => count + 1)}>Retry raw bytes</button>
          </div>}
          {conflictingLocator && <div className="run-request-error"><p className="error" role="alert">The verified raw locator differs from the loaded event.</p>
            <button className="button" type="button" onClick={() => {
              setSelection({ client, id: selectedId });
              setRetry(count => count + 1);
              setRawRetry(count => count + 1);
            }}>Recheck evidence</button>
          </div>}
          {inspected && !conflictingLocator && <RawPreview key={selectedId} raw={inspected.raw} />}
          {view !== 'Filesystem' && manifestSha256 && inspected && !conflictingLocator && selectedEvent
            && validFileEvent(selectedEvent, runId) &&
            <button type="button" className="button" onClick={() => focusFiles({ kind: 'path', event: selectedEvent })}>
              Open file history
            </button>}
          {packetCollectorSelected && manifestSha256 && inspected && !conflictingLocator && selectedEvent?.collector.id === 'host-pcap' &&
            <button type="button" className="button packet-anchor" onClick={() => setPackets({ anchor: selectedEvent.raw_ref })}>
              Show in capture
            </button>}
        </section>}
      </div>
      </>}
    </>}
  </section>;
}

export function RunWorkspace({ client, run, pin, onOpenWorld }: RunWorkspaceProps) {
  if (pin) {
    const focus = 'eventId' in pin ? 'event/' + pin.eventId : 'campaignMember' in pin ? 'member' : 'packets';
    return <RunSession key={`${pin.source}/${pin.runId}/${focus}/${pin.manifestSha256}`} client={client}
      runId={pin.runId} run={undefined} pin={pin} onOpenWorld={onOpenWorld} />;
  }
  if (!run) return <section className="panel run-workspace" aria-label="Run evidence"><p className="empty">Select a run to inspect its evidence.</p></section>;
  return <RunSession key={`${run.experiment_id}/${run.manifest_sha256}`} client={client} runId={run.experiment_id} run={run} onOpenWorld={onOpenWorld} />;
}
