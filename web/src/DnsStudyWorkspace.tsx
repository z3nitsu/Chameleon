// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  DnsStudyArtifactKind, DnsStudyEnvironment, DnsStudyExchange, DnsStudyPacket, DnsStudyPage,
  RawDnsStudyArtifact, ResearchClient,
} from './api';
import './dns-study-workspace.css';

function requestError(reason: unknown): string {
  return reason instanceof Error ? reason.message : 'The local DNS study request failed.';
}

interface Inspection {
  exchange: DnsStudyExchange;
  kind: DnsStudyArtifactKind;
  raw?: RawDnsStudyArtifact;
  error?: string;
}

function StudyEnvironment({ client, packet, environment, reverify }: {
  client: ResearchClient;
  packet: DnsStudyPacket;
  environment: DnsStudyEnvironment;
  reverify: () => void;
}) {
  const request = useRef<AbortController | null>(null);
  const [inspection, setInspection] = useState<Inspection>();
  const locator = inspection?.exchange[inspection.kind];

  useEffect(() => () => request.current?.abort(), []);

  async function inspect(exchange: DnsStudyExchange, kind: DnsStudyArtifactKind) {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setInspection({ exchange, kind });
    try {
      const raw = await client.inspectDnsStudyArtifact(packet, environment.instance_id, exchange.machine_id, kind, controller.signal);
      if (!controller.signal.aborted) setInspection({ exchange, kind, raw });
    } catch (reason) {
      if (!controller.signal.aborted) setInspection({ exchange, kind, error: requestError(reason) });
    }
  }

  return (
    <section className="dns-study-section" aria-labelledby="dns-study-clients">
      <h2 id="dns-study-clients">Client exchanges</h2>
      <dl className="dns-study-facts">
        <dt>DNS service</dt><dd className="mono">{environment.dns_service_id}</dd>
        <dt>Environment SHA-256</dt><dd className="mono">{environment.environment_sha256}</dd>
        <dt>Broker file SHA-256</dt><dd className="mono">{environment.broker_sha256}</dd>
      </dl>
      <div className="panel dns-study-table">
        <table className="data-table" aria-labelledby="dns-study-clients">
          <thead><tr>
            <th scope="col">Machine</th><th scope="col">Segment</th><th scope="col">DNS frontend</th>
            <th scope="col">DNS response</th><th scope="col">Broker completion</th>
            <th scope="col">Original evidence</th>
          </tr></thead>
          <tbody>
            {environment.exchanges.map(exchange => (
              <tr key={exchange.machine_id}>
                <th scope="row" className="mono">{exchange.machine_id}</th>
                <td className="mono">{exchange.network_id}</td>
                <td className="mono">{exchange.frontend_address}</td>
                <td>{exchange.response === 'address' ? 'A record' : 'NXDOMAIN'}</td>
                <td className="mono">{exchange.completed_ns} ns</td>
                <td><div className="dns-study-actions">
                  {(['broker', 'console'] as const).map(kind => (
                    <button key={kind} type="button" className="button"
                      aria-label={`Inspect ${kind} for ${exchange.machine_id}`}
                      aria-pressed={inspection?.exchange.machine_id === exchange.machine_id && inspection.kind === kind}
                      onClick={() => void inspect(exchange, kind)}>{kind === 'broker' ? 'Broker' : 'Console'}</button>
                  ))}
                </div></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {inspection && locator && (
        <section className="inspector dns-study-section" aria-labelledby="dns-study-artifact">
          <h3 id="dns-study-artifact">{inspection.kind === 'broker' ? 'Original broker record' : 'Original console receipt'}</h3>
          <dl className="dns-study-facts">
            <dt>Environment</dt><dd className="mono">{environment.instance_id}</dd>
            <dt>Machine</dt><dd className="mono">{inspection.exchange.machine_id}</dd>
            <dt>Source file</dt><dd className="mono">{locator.artifact}</dd>
            <dt>Byte offset</dt><dd className="mono">{locator.offset}</dd>
            <dt>Byte length</dt><dd className="mono">{locator.length}</dd>
          </dl>
          {!inspection.raw && !inspection.error && <p className="status" role="status">Reading retained bytes…</p>}
          {inspection.error && (
            <>
              <p className="error" role="alert">{inspection.error}</p>
              <div><button type="button" className="button" onClick={reverify}>Verify packet again</button></div>
            </>
          )}
          {inspection.raw && <pre className="panel dns-study-bytes" aria-label="Original bytes (base64)" tabIndex={0}>
            {inspection.raw.data}
          </pre>}
        </section>
      )}
    </section>
  );
}

function StudyReport({ client, runId }: { client: ResearchClient; runId: string }) {
  const [packet, setPacket] = useState<DnsStudyPacket>();
  const [instance, setInstance] = useState('');
  const [attempt, setAttempt] = useState(0);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    client.dnsStudyPacket(runId, controller.signal).then(
      value => { if (!controller.signal.aborted) setPacket(value); },
      reason => { if (!controller.signal.aborted) setError(requestError(reason)); },
    );
    return () => controller.abort();
  }, [client, runId, attempt]);

  function reverify() {
    setPacket(undefined);
    setError('');
    setAttempt(previous => previous + 1);
  }

  if (error) return <div className="dns-study-section">
    <p className="error" role="alert">{error}</p>
    <div><button type="button" className="button" onClick={reverify}>Retry packet</button></div>
  </div>;
  if (!packet) return <p className="status" role="status">Verifying retained packet…</p>;
  const environment = packet.environments.find(item => item.instance_id === instance);
  return (
    <>
      <section className="dns-study-section" aria-labelledby="dns-study-timing">
        <h2 id="dns-study-timing">Recorded study timing</h2>
        <dl className="dns-study-facts">
          <dt>Manifest SHA-256</dt><dd className="mono">{packet.manifest_sha256}</dd>
          <dt>Host boot ID</dt><dd className="mono">{packet.boot_id}</dd>
          <dt>Broker window</dt><dd className="mono">{packet.window_start_ns}–{packet.window_end_ns} ns</dd>
          <dt>Recorded clean exits</dt><dd className="mono">{packet.recorded_clean_exits.length}</dd>
        </dl>
        <details>
          <summary>Resume acknowledgments</summary>
          <div className="panel dns-study-table dns-study-resumes">
            <table className="data-table" aria-label="Recorded resume acknowledgments">
              <thead><tr>
                <th scope="col">Environment</th><th scope="col">Machine</th><th scope="col">Domain UUID</th>
                <th scope="col">Host-monotonic time</th>
              </tr></thead>
              <tbody>{packet.resume_ack_ns.map(ack => (
                <tr key={ack.domain_uuid}>
                  <th scope="row" className="mono">{ack.instance_id}</th><td>{ack.machine_id}</td>
                  <td className="mono">{ack.domain_uuid}</td><td className="mono">{ack.monotonic_ns} ns</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </details>
      </section>
      <div className="toolbar">
        <label className="field dns-study-select" htmlFor="dns-study-instance">
          Environment instance
          <select className="mono" id="dns-study-instance" value={environment?.instance_id ?? ''}
            onChange={event => setInstance(event.target.value)}>
            <option value="">Choose an environment</option>
            {packet.environments.map(item => <option value={item.instance_id} key={item.instance_id}>{item.instance_id}</option>)}
          </select>
        </label>
      </div>
      {environment && <StudyEnvironment key={environment.instance_id} client={client} packet={packet}
        environment={environment} reverify={reverify} />}
    </>
  );
}

export function DnsStudyWorkspace({ client }: { client: ResearchClient }) {
  const request = useRef<AbortController | null>(null);
  const [page, setPage] = useState<DnsStudyPage>();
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
      const next = await client.listDnsStudies(afterRunId, controller.signal);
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
    <section className="dns-study-workspace" aria-labelledby="dns-study-heading">
      <h1 id="dns-study-heading">DNS study packets</h1>
      {loading && <p className="status" role="status">Loading packets…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {error && !page && <div><button type="button" className="button" onClick={() => void load()}>Retry inventory</button></div>}
      {page?.configured === false && <p className="subtle">DNS study storage is not configured.</p>}
      {page?.configured && (
        <>
          {page.run_ids.length > 0 ? (
            <div className="toolbar">
              <label className="field dns-study-select" htmlFor="dns-study-run">
                Packet run ID
                <select className="mono" id="dns-study-run" value={selected} onChange={event => setSelected(event.target.value)}>
                  <option value="">Choose a packet</option>
                  {page.run_ids.map(id => <option value={id} key={id}>{id}</option>)}
                </select>
              </label>
              {page.next_after_run_id && <button type="button" className="button" disabled={loading}
                onClick={() => void load(page.next_after_run_id ?? undefined)}>Load more packets</button>}
            </div>
          ) : <p className="subtle">No retained DNS study packets.</p>}
          {selected && page.run_ids.includes(selected) && <StudyReport key={selected} client={client} runId={selected} />}
        </>
      )}
    </section>
  );
}
