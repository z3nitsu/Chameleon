// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  IsolationArtifactSelection, IsolationConsolePhase, IsolationInstance, IsolationStudyPacket,
  IsolationStudyPage, RawIsolationStudyArtifact, ResearchClient,
} from './api';
import { WorkloadLaunchProfile } from './WorkloadLaunchProfile';
import { WorkloadMemoryFacts } from './WorkloadMemoryFacts';
import { WorkloadNamespaceFacts } from './WorkloadNamespaceFacts';
import './dns-study-workspace.css';

function requestError(reason: unknown): string {
  return reason instanceof Error ? reason.message : 'The local isolation study request failed.';
}

const phases: { id: IsolationConsolePhase; label: string }[] = [
  { id: 'routes', label: 'Routes' }, { id: 'started', label: 'Started' }, { id: 'success', label: 'Success' },
];

interface Inspection {
  selection: IsolationArtifactSelection;
  raw?: RawIsolationStudyArtifact;
  error?: string;
}

function textPreview(data: string): string | undefined {
  try {
    const bytes = Uint8Array.from(atob(data), character => character.charCodeAt(0));
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

function ArtifactInspection({ inspection, reverify }: { inspection: Inspection; reverify: () => void }) {
  const { selection, raw, error } = inspection;
  const title = selection.kind === 'broker' ? 'Original broker record'
    : selection.kind === 'workload' ? 'Original workload counters'
    : selection.phase === 'startup-prefix' ? 'Original listener startup sample' : 'Original console receipt';
  const preview = raw ? textPreview(raw.data) : undefined;
  return (
    <section className="inspector dns-study-section" aria-labelledby="isolation-artifact-title">
      <h3 id="isolation-artifact-title">{title}</h3>
      {!raw && !error && <p className="status" role="status">Reading retained bytes…</p>}
      {error && <>
        <p className="error" role="alert">{error}</p>
        <div><button type="button" className="button" onClick={reverify}>Verify packet again</button></div>
      </>}
      {raw && <>
        <dl className="dns-study-facts">
          <dt>Source file</dt><dd className="mono">{raw.artifact}</dd>
          <dt>Byte offset</dt><dd className="mono">{raw.offset}</dd>
          <dt>Byte length</dt><dd className="mono">{raw.length}</dd>
          <dt>Slice SHA-256</dt><dd className="mono">{raw.sha256}</dd>
        </dl>
        <pre className="panel dns-study-bytes" aria-label="Original isolation bytes (base64)" tabIndex={0}>{raw.data}</pre>
        {preview !== undefined && <details>
          <summary>Read as UTF-8 text</summary>
          <pre className="panel dns-study-bytes" aria-label="Original isolation text" tabIndex={0}>{preview}</pre>
        </details>}
      </>}
    </section>
  );
}

function StudyDetail({ client, runId }: { client: ResearchClient; runId: string }) {
  const artifactRequest = useRef<AbortController | null>(null);
  const [packet, setPacket] = useState<IsolationStudyPacket>();
  const [instance, setInstance] = useState<IsolationInstance>('alpha');
  const [inspection, setInspection] = useState<Inspection>();
  const [attempt, setAttempt] = useState(0);
  const [error, setError] = useState('');

  useEffect(() => () => artifactRequest.current?.abort(), []);
  useEffect(() => {
    const controller = new AbortController();
    client.isolationStudyPacket(runId, controller.signal).then(
      value => { if (!controller.signal.aborted) setPacket(value); },
      reason => { if (!controller.signal.aborted) setError(requestError(reason)); },
    );
    return () => controller.abort();
  }, [client, runId, attempt]);

  function clearInspection() {
    artifactRequest.current?.abort();
    artifactRequest.current = null;
    setInspection(undefined);
  }

  function reverify() {
    clearInspection();
    setPacket(undefined);
    setError('');
    setAttempt(previous => previous + 1);
  }

  async function inspect(selection: IsolationArtifactSelection) {
    if (!packet) return;
    artifactRequest.current?.abort();
    const controller = new AbortController();
    artifactRequest.current = controller;
    setInspection({ selection });
    try {
      const raw = await client.inspectIsolationStudyArtifact(packet, selection, controller.signal);
      if (!controller.signal.aborted) setInspection({ selection, raw });
    } catch (reason) {
      if (controller.signal.aborted) return;
      if (selection.kind === 'workload') setError(requestError(reason));
      else setInspection({ selection, error: requestError(reason) });
    }
  }

  if (error) return <div className="dns-study-section">
    <p className="error" role="alert">{error}</p>
    <div><button type="button" className="button" onClick={reverify}>Retry packet</button></div>
  </div>;
  if (!packet) return <p className="status" role="status">Verifying retained packet…</p>;
  const controls = packet.controls.filter(control => control.instance_id === instance);
  const consoles = packet.consoles.filter(console => console.instance_id === instance);
  const selected = inspection?.selection;
  const workload = packet.workload_resources;

  return (
    <>
      <section className="dns-study-section" aria-labelledby="isolation-timing">
        <h2 id="isolation-timing">Recorded study timing</h2>
        <dl className="dns-study-facts">
          <dt>Manifest SHA-256</dt><dd className="mono">{packet.manifest_sha256}</dd>
          <dt>Host boot ID</dt><dd className="mono">{packet.boot_id}</dd>
          <dt>Broker window</dt><dd className="mono">{packet.window_start_ns}–{packet.window_end_ns} ns</dd>
          <dt>Listener readiness</dt><dd className="mono">{packet.listener_barrier_ns} ns</dd>
          <dt>Recorded clean exits</dt><dd className="mono">{packet.recorded_clean_exits.length}</dd>
        </dl>
      </section>

      <div className="toolbar">
        <label className="field dns-study-select" htmlFor="isolation-study-instance">
          Environment instance
          <select className="mono" id="isolation-study-instance" value={instance} onChange={event => {
            clearInspection();
            setInstance(event.target.value === 'beta' ? 'beta' : 'alpha');
          }}>
            <option value="alpha">alpha</option><option value="beta">beta</option>
          </select>
        </label>
      </div>
      <section className="dns-study-section" aria-labelledby="isolation-study-controls">
        <h2 id="isolation-study-controls">Isolation controls</h2>
        <div className="panel dns-study-table">
          <table className="data-table" aria-labelledby="isolation-study-controls">
            <thead><tr>
              <th scope="col">Control</th><th scope="col">Ingress</th><th scope="col">Egress</th>
              <th scope="col">Broker decision</th><th scope="col">Completion</th><th scope="col">Original evidence</th>
            </tr></thead>
            <tbody>{controls.map(control => (
              <tr key={control.case}>
                <th scope="row" className="mono">{control.case}</th><td>{control.ingress_machine}</td><td>{control.egress_machine ?? '—'}</td>
                <td>{control.egress_machine === null ? 'Denied' : 'Forwarded'}</td><td className="mono">{control.completed_ns} ns</td>
                <td><button type="button" className="button" aria-label={`Inspect broker record for ${control.case}`}
                  aria-pressed={selected?.kind === 'broker' && selected.case === control.case}
                  onClick={() => void inspect({ kind: 'broker', instance_id: instance, case: control.case })}>Broker</button></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </section>
      <section className="dns-study-section" aria-labelledby="isolation-study-consoles">
        <h2 id="isolation-study-consoles">Guest console receipts</h2>
        <dl className="dns-study-facts">
          <dt>Environment SHA-256</dt><dd className="mono">{consoles[0].topology_sha256}</dd>
        </dl>
        <div className="panel dns-study-table">
          <table className="data-table" aria-labelledby="isolation-study-consoles">
            <thead><tr><th scope="col">Role</th><th scope="col">Original console receipts</th></tr></thead>
            <tbody>{consoles.map(console => {
              const startup = packet.listener_startup?.find(sample => sample.instance_id === instance && sample.machine_id === console.role);
              return <tr key={console.role}>
                <th scope="row" className="mono">{console.role}</th>
                <td><div className="dns-study-actions">
                  {phases.map(phase => <button key={phase.id} type="button" className="button"
                    aria-label={`Inspect ${phase.id} receipt for ${console.role}`}
                    aria-pressed={selected?.kind === 'console' && selected.role === console.role && selected.phase === phase.id}
                    onClick={() => void inspect({ kind: 'console', instance_id: instance, role: console.role, phase: phase.id })}>
                    {phase.label}
                  </button>)}
                  {startup && <>
                    <button type="button" className="button" aria-label={`Inspect startup sample for ${console.role}`}
                      aria-pressed={selected?.kind === 'console' && selected.role === console.role && selected.phase === 'startup-prefix'}
                      onClick={() => void inspect({ kind: 'console', instance_id: instance, role: console.role, phase: 'startup-prefix' })}>
                      Startup sample
                    </button>
                    <span className="mono">{startup.monotonic_ns} ns</span>
                  </>}
                </div></td>
              </tr>;
            })}</tbody>
          </table>
        </div>
      </section>
      {workload && <section className="dns-study-section" aria-labelledby="isolation-study-workload">
        <h2 id="isolation-study-workload">Workload resources</h2>
        <dl className="dns-study-facts">
          <dt>Membership</dt><dd>Exact PID set · {workload.guest_count} guests</dd>
          <dt>CPU usage change</dt><dd className="mono">{workload.cpu_usage_delta_usec} µs</dd>
          <dt>Lifetime memory peak</dt><dd className="mono">{workload.lifetime_memory_peak_bytes} bytes</dd>
          <dt>Memory peak before study</dt><dd className="mono">{workload.memory_peak_before_bytes} bytes</dd>
          <WorkloadMemoryFacts memory={workload.memory_control} />
          <WorkloadNamespaceFacts namespaces={workload.observer_namespaces} />
          <dt>Observation window</dt><dd className="mono">{workload.window_start_ns}–{workload.window_end_ns} ns</dd>
        </dl>
        <WorkloadLaunchProfile profile={workload.launch_profile} members={packet.resume_ack_ns} />
        <div><button type="button" className="button" aria-pressed={selected?.kind === 'workload'}
          onClick={() => void inspect({ kind: 'workload' })}>Inspect workload counters</button></div>
      </section>}
      {inspection && <ArtifactInspection inspection={inspection} reverify={reverify} />}
    </>
  );
}

export function IsolationStudyWorkspace({ client }: { client: ResearchClient }) {
  const request = useRef<AbortController | null>(null);
  const [page, setPage] = useState<IsolationStudyPage>();
  const [selected, setSelected] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async (afterRunId?: string) => {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setError('');
    try {
      const next = await client.listIsolationStudies(afterRunId, controller.signal);
      if (!controller.signal.aborted) setPage(previous => afterRunId && next.configured
        ? { ...next, run_ids: [...new Set([...(previous?.run_ids ?? []), ...next.run_ids])] } : next);
    } catch (reason) {
      if (!controller.signal.aborted) setError(requestError(reason));
    } finally {
      if (request.current === controller) request.current = null;
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
    return () => {
      request.current?.abort();
      request.current = null;
    };
  }, [load]);

  return (
    <section className="dns-study-workspace" aria-labelledby="isolation-study-heading">
      <h1 id="isolation-study-heading">Isolation study packets</h1>
      {loading && <p className="status" role="status">Loading packets…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {error && !page && <div><button type="button" className="button" onClick={() => void load()}>Retry inventory</button></div>}
      {page?.configured === false && <p className="subtle">Isolation study storage is not configured.</p>}
      {page?.configured && <>
        {page.run_ids.length > 0 ? <div className="toolbar">
          <label className="field dns-study-select" htmlFor="isolation-study-run">
            Packet run ID
            <select className="mono" id="isolation-study-run" value={selected} onChange={event => setSelected(event.target.value)}>
              <option value="">Choose a packet</option>
              {page.run_ids.map(id => <option value={id} key={id}>{id}</option>)}
            </select>
          </label>
          {page.next_after_run_id && <button type="button" className="button" disabled={loading}
            onClick={() => void load(page.next_after_run_id ?? undefined)}>Load more packets</button>}
        </div> : <p className="subtle">No retained isolation study packets.</p>}
        {selected && page.run_ids.includes(selected) && <StudyDetail key={selected} client={client} runId={selected} />}
      </>}
    </section>
  );
}
