// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  RawUdpProbeExchange, ResearchClient, UdpProbeBatchPacket, UdpProbeEnvironment, UdpProbeExchange, UdpProbePacket, UdpProbePage,
} from './api';
import { BrokerIsolationStudy } from './BrokerIsolationStudy';
import { WorkloadLaunchProfile } from './WorkloadLaunchProfile';
import { WorkloadMemoryFacts } from './WorkloadMemoryFacts';
import { WorkloadNamespaceFacts } from './WorkloadNamespaceFacts';
import './udp-probe-workspace.css';

function requestError(reason: unknown): string {
  return reason instanceof Error ? reason.message : 'The local packet request failed.';
}

interface Inspection {
  exchange: UdpProbeExchange;
  raw?: RawUdpProbeExchange;
  error?: string;
}

function PacketExchanges({ client, packet, environment, recordedCleanExits, reverify }: {
  client: ResearchClient;
  packet: UdpProbePacket;
  environment: UdpProbeEnvironment;
  recordedCleanExits?: number;
  reverify: () => void;
}) {
  const request = useRef<AbortController | null>(null);
  const [inspection, setInspection] = useState<Inspection>();
  const instanceId = packet.scope === 'retained-native-udp-peer-probe-batch' ? environment.instance_id : undefined;
  const artifact = instanceId === undefined ? 'broker.jsonl' : `${instanceId}.broker.jsonl`;

  useEffect(() => () => request.current?.abort(), []);

  async function inspect(exchange: UdpProbeExchange) {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setInspection({ exchange });
    try {
      const raw = await client.inspectUdpProbeExchange(packet, exchange, controller.signal, instanceId);
      if (!controller.signal.aborted) setInspection({ exchange, raw });
    } catch (reason) {
      if (!controller.signal.aborted) setInspection({ exchange, error: requestError(reason) });
    }
  }

  return (
    <>
      <dl className="udp-probe-facts">
        <dt>Environment instance</dt><dd className="mono">{environment.instance_id}</dd>
        <dt>Environment SHA-256</dt><dd className="mono">{environment.environment_sha256}</dd>
        {environment.traffic_tag_sha256 && <><dt>Traffic tag SHA-256</dt><dd className="mono">{environment.traffic_tag_sha256}</dd></>}
        {instanceId === undefined && <><dt>Manifest SHA-256</dt><dd className="mono">{packet.manifest_sha256}</dd></>}
        {recordedCleanExits !== undefined && <><dt>Recorded clean exits</dt><dd className="mono">{recordedCleanExits}</dd></>}
      </dl>
      <section className="udp-probe-exchanges" aria-labelledby="udp-probe-exchanges-heading">
        <header className="section-head">
          <h2 id="udp-probe-exchanges-heading">Broker exchanges ({environment.exchanges.length})</h2>
          <code>{artifact}</code>
        </header>
        <div className="panel udp-probe-table">
          <table className="data-table" aria-labelledby="udp-probe-exchanges-heading">
            <thead><tr>
              <th scope="col">Disposition</th><th scope="col">Byte offset</th><th scope="col">Byte length</th>
              <th scope="col"><span className="sr-only">Inspect</span></th>
            </tr></thead>
            <tbody>
              {environment.exchanges.map(exchange => (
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
          <p className="subtle"><code>{artifact}</code> · <code>{inspection.exchange.outcome}</code> · Offset {inspection.exchange.offset} · {inspection.exchange.length} bytes</p>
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

function BatchPacketSummary({ packet }: { packet: UdpProbeBatchPacket }) {
  return (
    <section className="udp-probe-batch" aria-labelledby="udp-probe-batch-heading">
      <h2 id="udp-probe-batch-heading">Concurrent UDP probe batch</h2>
      <dl className="udp-probe-facts">
        <dt>Recorded host boot ID</dt><dd className="mono">{packet.boot_id}</dd>
        <dt>Manifest SHA-256</dt><dd className="mono">{packet.manifest_sha256}</dd>
        <dt>Broker window start</dt><dd className="mono">{packet.window_start_ns} ns</dd>
        <dt>Receiver barrier</dt><dd className="mono">{packet.receiver_barrier_ns} ns</dd>
        <dt>Broker window end</dt><dd className="mono">{packet.window_end_ns} ns</dd>
      </dl>
      <h3 id="udp-probe-resumes-heading">Resume acknowledgments</h3>
      <div className="panel udp-probe-table udp-probe-resumes">
        <table className="data-table" aria-labelledby="udp-probe-resumes-heading">
          <thead><tr>
            <th scope="col">Environment instance</th><th scope="col">Machine</th><th scope="col">Domain UUID</th>
            <th scope="col">Host-monotonic time</th>
          </tr></thead>
          <tbody>
            {packet.resume_ack_ns.map(ack => (
              <tr key={ack.domain_uuid}>
                <th scope="row" className="mono">{ack.instance_id}</th><td>{ack.machine_id}</td>
                <td className="mono">{ack.domain_uuid}</td><td className="mono">{ack.monotonic_ns} ns</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

type KernelRecord = { status: 'loading' } | { status: 'ready'; text: string } | { status: 'error'; message: string };

function WorkloadResources({ client, packet, reverify }: {
  client: ResearchClient;
  packet: UdpProbeBatchPacket;
  reverify: () => void;
}) {
  const request = useRef<AbortController | null>(null);
  const [record, setRecord] = useState<KernelRecord>();

  useEffect(() => () => request.current?.abort(), []);

  async function openRecord() {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setRecord({ status: 'loading' });
    try {
      const text = await client.inspectUdpProbeWorkload(packet, controller.signal);
      if (!controller.signal.aborted) setRecord({ status: 'ready', text });
    } catch (reason) {
      if (!controller.signal.aborted) setRecord({ status: 'error', message: requestError(reason) });
    } finally {
      if (request.current === controller) request.current = null;
    }
  }

  const workload = packet.workload_resources;
  if (!workload) return null;
  return (
    <section className="inspector udp-probe-inspection" aria-labelledby="udp-probe-workload-heading"
      aria-busy={record?.status === 'loading'}>
      <header className="section-head"><h2 id="udp-probe-workload-heading">Workload resources</h2></header>
      <p className="subtle">These totals come from the enrolled Linux cgroup v2 leaf.</p>
      <dl className="udp-probe-facts">
        <dt>Guest count</dt><dd className="mono">{workload.guest_count}</dd>
        <dt>Process membership</dt>
        <dd>{workload.membership_verification === 'exact-pid-set' ? 'Exact PIDs checked at each sample' : 'Recorded counts only'}</dd>
        <dt>CPU usage delta</dt><dd className="mono">{workload.cpu_usage_delta_usec} µs</dd>
        <dt>Lifetime memory peak before</dt><dd className="mono">{workload.memory_peak_before_bytes} bytes</dd>
        <dt>Lifetime memory peak after</dt><dd className="mono">{workload.lifetime_memory_peak_bytes} bytes</dd>
        <dt>Peak increased during observation</dt><dd>{workload.peak_increased_during_observation ? 'Yes' : 'No'}</dd>
        {record?.status !== 'error' && <>
          <WorkloadMemoryFacts memory={workload.memory_control} />
          <WorkloadNamespaceFacts namespaces={workload.observer_namespaces} />
        </>}
        <dt>Host-monotonic window</dt><dd className="mono">{workload.window_start_ns}–{workload.window_end_ns} ns</dd>
        <dt>Cgroup scope SHA-256</dt><dd className="mono">{workload.scope_sha256}</dd>
        <dt>Counter record SHA-256</dt><dd className="mono">{workload.artifact_sha256}</dd>
      </dl>
      {record?.status !== 'error' && <WorkloadLaunchProfile profile={workload.launch_profile} members={packet.resume_ack_ns} />}
      {!record && <div><button type="button" className="button" onClick={() => void openRecord()}>Open kernel counter record</button></div>}
      {record?.status === 'loading' && <p className="status" role="status">Verifying kernel counter record…</p>}
      {record?.status === 'error' && <>
        <p className="error" role="alert">{record.message}</p>
        <div><button type="button" className="button" onClick={reverify}>Verify packet again</button></div>
      </>}
      {record?.status === 'ready' && <pre className="panel udp-probe-raw" aria-label="Kernel counter record" tabIndex={0}>{record.text}</pre>}
    </section>
  );
}

function PacketDetail({ client, runId }: { client: ResearchClient; runId: string }) {
  const [packet, setPacket] = useState<UdpProbePacket>();
  const [instance, setInstance] = useState('');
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

  if (packet?.scope === 'retained-native-udp-peer-probe-batch') {
    const environment = packet.pairs.find(pair => pair.instance_id === instance);
    return (
      <>
        <BatchPacketSummary packet={packet} />
        <WorkloadResources key={packet.manifest_sha256} client={client} packet={packet} reverify={reverify} />
        <div className="toolbar">
          <label className="field udp-probe-select" htmlFor="udp-probe-instance">
            Environment instance
            <select className="mono" id="udp-probe-instance" value={environment?.instance_id ?? ''}
              onChange={event => setInstance(event.target.value)}>
              <option value="">Choose an environment</option>
              {packet.pairs.map(pair => <option value={pair.instance_id} key={pair.instance_id}>{pair.instance_id}</option>)}
            </select>
          </label>
        </div>
        {environment && (
          <PacketExchanges key={environment.instance_id} client={client} packet={packet} environment={environment}
            recordedCleanExits={environment.recorded_clean_exits.length} reverify={reverify} />
        )}
      </>
    );
  }
  if (packet) return <PacketExchanges client={client} packet={packet} environment={packet} reverify={reverify} />;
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
      <BrokerIsolationStudy client={client} />
    </section>
  );
}
