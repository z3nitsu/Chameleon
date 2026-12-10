// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useRef, useState } from 'react';
import type { RawUdpProbeExchange, ResearchClient, UdpProbeExchange, UdpProbePacket, UdpProbePage } from './api';
import './udp-probe-workspace.css';

function requestError(reason: unknown): string {
  return reason instanceof Error ? reason.message : 'The local packet request failed.';
}

interface Inspection {
  exchange: UdpProbeExchange;
  raw?: RawUdpProbeExchange;
  error?: string;
}

function PacketExchanges({ client, packet, reverify }: { client: ResearchClient; packet: UdpProbePacket; reverify: () => void }) {
  const request = useRef<AbortController | null>(null);
  const [inspection, setInspection] = useState<Inspection>();

  useEffect(() => () => request.current?.abort(), []);

  async function inspect(exchange: UdpProbeExchange) {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setInspection({ exchange });
    try {
      const raw = await client.inspectUdpProbeExchange(packet, exchange, controller.signal);
      if (!controller.signal.aborted) setInspection({ exchange, raw });
    } catch (reason) {
      if (!controller.signal.aborted) setInspection({ exchange, error: requestError(reason) });
    }
  }

  return (
    <>
      <dl className="udp-probe-facts">
        <dt>Environment instance</dt><dd className="mono">{packet.instance_id}</dd>
        <dt>Environment SHA-256</dt><dd className="mono">{packet.environment_sha256}</dd>
        <dt>Manifest SHA-256</dt><dd className="mono">{packet.manifest_sha256}</dd>
      </dl>
      <section className="udp-probe-exchanges" aria-labelledby="udp-probe-exchanges-heading">
        <header className="section-head">
          <h2 id="udp-probe-exchanges-heading">Broker exchanges ({packet.exchanges.length})</h2>
          <code>broker.jsonl</code>
        </header>
        <div className="panel udp-probe-table">
          <table className="data-table" aria-labelledby="udp-probe-exchanges-heading">
            <thead><tr>
              <th scope="col">Disposition</th><th scope="col">Byte offset</th><th scope="col">Byte length</th>
              <th scope="col"><span className="sr-only">Inspect</span></th>
            </tr></thead>
            <tbody>
              {packet.exchanges.map(exchange => (
                <tr key={exchange.outcome}>
                  <th scope="row" className="mono">{exchange.outcome}</th>
                  <td className="mono">{exchange.offset}</td><td className="mono">{exchange.length}</td>
                  <td><button type="button" className="button" aria-label={`Inspect ${exchange.outcome}`}
                    aria-pressed={inspection?.exchange.outcome === exchange.outcome}
                    onClick={() => void inspect(exchange)}>Inspect</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      {inspection && (
        <section className="inspector udp-probe-inspection" aria-labelledby="udp-probe-raw-heading">
          <h2 id="udp-probe-raw-heading">Raw broker exchange</h2>
          <p className="subtle"><code>{inspection.exchange.outcome}</code> · Offset {inspection.exchange.offset} · {inspection.exchange.length} bytes</p>
          {!inspection.raw && !inspection.error && <p className="status" role="status">Reading retained bytes…</p>}
          {inspection.error && (
            <>
              <p className="error" role="alert">{inspection.error}</p>
              <div><button type="button" className="button" onClick={reverify}>Verify packet again</button></div>
            </>
          )}
          {inspection.raw && (
            <>
              <dl className="udp-probe-facts">
                <dt>Ingress SHA-256</dt><dd className="mono">{inspection.exchange.ingress_sha256}</dd>
                <dt>Egress SHA-256</dt><dd className="mono">{inspection.exchange.egress_sha256 ?? 'No egress recorded'}</dd>
              </dl>
              <pre className="panel udp-probe-raw" aria-label="Broker JSONL bytes" tabIndex={0}>{inspection.raw.text}</pre>
            </>
          )}
        </section>
      )}
    </>
  );
}

function PacketDetail({ client, runId }: { client: ResearchClient; runId: string }) {
  const [packet, setPacket] = useState<UdpProbePacket>();
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    client.udpProbePacket(runId, controller.signal).then(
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

  if (packet) return <PacketExchanges client={client} packet={packet} reverify={reverify} />;
  if (!error) return <p className="status" role="status">Verifying retained packet…</p>;
  return (
    <section className="udp-probe-exchanges" aria-label="Packet unavailable">
      <p className="error" role="alert">{error}</p>
      <div><button type="button" className="button" onClick={reverify}>Retry packet</button></div>
    </section>
  );
}

export function UdpProbeWorkspace({ client }: { client: ResearchClient }) {
  const request = useRef<AbortController | null>(null);
  const [page, setPage] = useState<UdpProbePage>();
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
      const next = await client.listUdpProbes(afterRunId, controller.signal);
      if (controller.signal.aborted) return;
      setPage(previous => afterRunId && next.configured
        ? { ...next, run_ids: [...new Set([...(previous?.run_ids ?? []), ...next.run_ids])] }
        : next);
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
    <section className="udp-probe-workspace" aria-labelledby="udp-probe-heading">
      <h1 id="udp-probe-heading">UDP probe packets</h1>
      {loading && <p className="status" role="status">Loading packets…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {error && !page && <div><button type="button" className="button" onClick={() => void load()}>Retry inventory</button></div>}
      {page?.configured === false && <p className="subtle">UDP packet storage is not configured.</p>}
      {page?.configured && (
        <>
          <div className="toolbar">
            {page.run_ids.length > 0 && (
              <label className="field udp-probe-select" htmlFor="udp-probe-run-id">
                Packet run ID
                <select className="mono" id="udp-probe-run-id" value={selected} onChange={event => setSelected(event.target.value)}>
                  <option value="">Choose a packet</option>
                  {page.run_ids.map(id => <option value={id} key={id}>{id}</option>)}
                </select>
              </label>
            )}
            {page.next_after_run_id && (
              <button type="button" className="button" disabled={loading}
                onClick={() => void load(page.next_after_run_id ?? undefined)}>Load more packets</button>
            )}
          </div>
          {page.run_ids.length === 0 && <p className="subtle">No retained UDP packets.</p>}
          {selected && page.run_ids.includes(selected) && <PacketDetail key={selected} client={client} runId={selected} />}
        </>
      )}
    </section>
  );
}
