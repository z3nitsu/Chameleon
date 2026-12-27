// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { EnterpriseDemoMachineId, EnterpriseDemoReport, ResearchClient } from './api';
import './udp-probe-workspace.css';

const exchangeNames = ['DNS query', 'HTTP SYN / SYN-ACK', 'HTTP request', 'HTTP final ACK', 'Application server SYN'];
const workstationReplies = ['DNS reply', 'HTTP SYN-ACK', 'HTTP response'];

function Frame({ label, hex }: { label: string; hex: string }) {
  return <>
    <p>{label} <span className="subtle">· {hex.length / 2} bytes</span></p>
    <pre className="panel udp-probe-raw" tabIndex={0} aria-label={label}>{hex}</pre>
  </>;
}

export function EnterpriseDemoWorkspace({ client }: { client: ResearchClient }) {
  const request = useRef<AbortController | null>(null);
  const [packet, setPacket] = useState<File>();
  const [report, setReport] = useState<EnterpriseDemoReport>();
  const [instanceId, setInstanceId] = useState('');
  const [machineId, setMachineId] = useState<EnterpriseDemoMachineId>();
  const [exchangeIndex, setExchangeIndex] = useState<number>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const instance = report?.instances.find(item => item.instance_id === instanceId);
  const port = instance?.ports.find(item => item.machine_id === machineId);
  const exchange = exchangeIndex === undefined ? undefined : port?.exchanges[exchangeIndex];

  useEffect(() => () => request.current?.abort(), []);

  function choose(file?: File) {
    request.current?.abort();
    request.current = null;
    setPacket(file);
    setReport(undefined);
    setInstanceId('');
    setMachineId(undefined);
    setExchangeIndex(undefined);
    setError('');
    setBusy(false);
  }

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!packet || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setReport(undefined);
    setMachineId(undefined);
    setExchangeIndex(undefined);
    setError('');
    setBusy(true);
    try {
      const checked = await client.verifyEnterpriseDemo(packet, controller.signal);
      if (!controller.signal.aborted) {
        setReport(checked);
        setInstanceId(checked.instances[0].instance_id);
      }
    } catch (reason) {
      if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : 'The enterprise packet could not be verified.');
    } finally {
      if (request.current === controller) {
        request.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <section className="udp-probe-workspace" aria-labelledby="enterprise-heading" aria-busy={busy}>
      <header className="section-head"><h1 id="enterprise-heading">Enterprise demo</h1></header>
      <p className="subtle">Open a packet recorded by <code>chameleon network demo-enterprise</code> to inspect the responses and original frames.</p>
      <form className="toolbar" onSubmit={event => void verify(event)}>
        <label className="field" htmlFor="enterprise-packet">
          Enterprise packet
          <input id="enterprise-packet" type="file" accept=".json,application/json" onChange={event => choose(event.target.files?.[0])} />
        </label>
        <button type="submit" className="button" disabled={!packet || busy}>Verify enterprise packet</button>
      </form>
      {busy && <p className="status" role="status">Verifying enterprise packet…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {report && instance && (
        <>
          <dl className="udp-probe-facts">
            <dt>Packet SHA-256</dt><dd className="mono">{report.packet_sha256}</dd>
          </dl>
          <div className="toolbar">
            <label className="field" htmlFor="enterprise-instance">
              Environment instance
              <select id="enterprise-instance" value={instanceId} onChange={event => {
                setInstanceId(event.target.value);
                setMachineId(undefined);
                setExchangeIndex(undefined);
              }}>
                {report.instances.map(item => <option key={item.instance_id}>{item.instance_id}</option>)}
              </select>
            </label>
          </div>
          <div className="panel udp-probe-table">
            <table className="data-table" aria-label={`Verified outcomes for ${instance.instance_id}`}>
              <thead><tr>
                <th scope="col">Machine</th><th scope="col">DNS response</th><th scope="col">HTTP status</th>
                {report.version === 2 && <th scope="col">HTTP mode and port</th>}
                <th scope="col">Application server</th><th scope="col">Frames</th>
              </tr></thead>
              <tbody>{instance.ports.map(entry => {
                const workstation = instance.clients.find(item => item.machine_id === entry.machine_id);
                const peer = entry.exchanges[4];
                const outcome = peer === undefined ? 'SYN received' : peer.egress === null ? 'SYN denied' : 'SYN forwarded';
                return <tr key={entry.machine_id}>
                  <th scope="row" className="mono">{entry.machine_id}</th>
                  <td>{workstation ? workstation.dns_response === 'address' ? 'Address' : 'NXDOMAIN' : '—'}</td>
                  <td>{workstation?.http_status ?? '—'}</td>
                  {report.version === 2 && <td>{workstation
                    ? `${workstation.http_proxy ? 'Simulated proxy' : 'Direct'} · TCP ${workstation.http_port}`
                    : '—'}</td>}
                  <td>{outcome}</td>
                  <td><button type="button" className="button" aria-pressed={machineId === entry.machine_id}
                    aria-label={`Inspect ${entry.machine_id}`} onClick={() => {
                      setMachineId(entry.machine_id);
                      setExchangeIndex(undefined);
                    }}>Inspect</button></td>
                </tr>;
              })}</tbody>
            </table>
          </div>
          {port && <section className="udp-probe-exchanges" aria-labelledby="enterprise-port-heading">
            <h2 id="enterprise-port-heading">Frames for {port.machine_id}</h2>
            {port.exchanges.length > 0 && <div className="panel udp-probe-table">
              <table className="data-table" aria-label="Recorded broker exchanges">
                <thead><tr>
                  <th scope="col">Exchange</th><th scope="col">Broker completion (monotonic ns)</th><th scope="col">Egress</th>
                  <th scope="col">Frame</th>
                </tr></thead>
                <tbody>{port.exchanges.map((row, index) => <tr key={exchangeNames[index]}>
                  <th scope="row">{exchangeNames[index]}</th>
                  <td className="mono">{row.completed_ns}</td><td>{row.egress_machine ?? 'No output'}</td>
                  <td><button type="button" className="button" aria-label={`Inspect ${exchangeNames[index]}`}
                    aria-pressed={exchangeIndex === index} onClick={() => setExchangeIndex(index)}>Inspect</button></td>
                </tr>)}</tbody>
              </table>
            </div>}
            {exchange && <section className="inspector udp-probe-inspection" aria-label="Original exchange bytes">
              <h3>{exchangeIndex === undefined ? 'Exchange' : exchangeNames[exchangeIndex]}</h3>
              <Frame label="Original ingress frame" hex={exchange.ingress} />
              {exchange.egress === null ? <p>No egress written</p> : <Frame label="Original egress frame" hex={exchange.egress} />}
            </section>}
            <section className="udp-probe-exchanges" aria-labelledby="enterprise-received-heading">
              <h3 id="enterprise-received-heading">Independently received frames</h3>
              {port.received.map((hex, index) => {
                const label = port.machine_id === 'application-server' ? 'Received application server SYN' : workstationReplies[index];
                return <Frame key={label} label={label} hex={hex} />;
              })}
            </section>
          </section>}
        </>
      )}
    </section>
  );
}
