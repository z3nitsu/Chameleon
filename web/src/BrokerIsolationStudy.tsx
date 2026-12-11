// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { BrokerIsolationControl, BrokerIsolationReport, ResearchClient } from './api';

export function BrokerIsolationStudy({ client }: { client: ResearchClient }) {
  const request = useRef<AbortController | null>(null);
  const [packet, setPacket] = useState<File>();
  const [report, setReport] = useState<BrokerIsolationReport>();
  const [selected, setSelected] = useState<{ instance: string; control: BrokerIsolationControl }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => () => request.current?.abort(), []);

  function choose(file?: File) {
    request.current?.abort();
    request.current = null;
    setPacket(file);
    setReport(undefined);
    setSelected(undefined);
    setBusy(false);
    setError('');
  }

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!packet || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setReport(undefined);
    setSelected(undefined);
    setBusy(true);
    setError('');
    try {
      const checked = await client.verifyBrokerIsolation(packet, controller.signal);
      if (!controller.signal.aborted) setReport(checked);
    } catch (reason) {
      if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : 'The isolation packet could not be verified.');
    } finally {
      if (request.current === controller) {
        request.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <section className="udp-probe-exchanges" aria-labelledby="broker-isolation-heading" aria-busy={busy}>
      <h2 id="broker-isolation-heading">Local broker isolation study</h2>
      <p className="subtle">Verify a packet from <code>chameleon network demo-broker-isolation</code>. The study covers the broker and its private local streams.</p>
      <form className="toolbar" onSubmit={event => void verify(event)}>
        <label className="field" htmlFor="isolation-packet">
          Isolation packet
          <input id="isolation-packet" type="file" accept=".json,application/json" onChange={event => choose(event.target.files?.[0])} />
        </label>
        <button type="submit" className="button" disabled={!packet || busy}>Verify isolation packet</button>
      </form>
      {busy && <p className="status" role="status">Verifying isolation packet…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {report && (
        <>
          <dl className="udp-probe-facts">
            <dt>Packet SHA-256</dt><dd className="mono">{report.packet_sha256}</dd>
          </dl>
          {report.environments.map(environment => (
            <section key={environment.instance_id} className="udp-probe-exchanges">
              <header className="section-head"><h3>{environment.instance_id}</h3></header>
              <dl className="udp-probe-facts">
                <dt>Topology SHA-256</dt><dd className="mono">{environment.topology_sha256}</dd>
              </dl>
              <div className="panel udp-probe-table">
                <table className="data-table" aria-label={`Isolation controls in ${environment.instance_id}`}>
                  <thead><tr>
                    <th scope="col">Control</th><th scope="col">Ingress</th><th scope="col">Outcome</th>
                    <th scope="col"><span className="sr-only">Inspect</span></th>
                  </tr></thead>
                  <tbody>
                    {environment.controls.map(control => (
                      <tr key={control.case}>
                        <th scope="row" className="mono">{control.case}</th>
                        <td>{control.ingress_machine}</td>
                        <td>{control.egress_machine === null ? 'Denied' : `Forwarded to ${control.egress_machine}`}</td>
                        <td><button type="button" className="button" aria-label={`Inspect ${control.case} in ${environment.instance_id}`}
                          aria-pressed={selected?.control === control}
                          onClick={() => setSelected({ instance: environment.instance_id, control })}>Inspect</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ))}
          {selected && (
            <section className="inspector udp-probe-inspection" aria-labelledby="isolation-raw-heading">
              <h3 id="isolation-raw-heading">Raw isolation control</h3>
              <p className="subtle">Port <code>{selected.instance}/{selected.control.ingress_machine}</code>
                {' · '}<code>broker_jsonl</code> · Offset {selected.control.offset} · {selected.control.length} bytes</p>
              <pre className="panel udp-probe-raw" aria-label="Isolation broker JSONL bytes" tabIndex={0}>{selected.control.raw_row}</pre>
            </section>
          )}
        </>
      )}
    </section>
  );
}
