// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useId, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { ResearchClient, TopologyFlow, TopologyFlowInspection, TopologyValidation } from './api';
import './topology-flow-inspector.css';

type FlowScope = { client: ResearchClient; validation: TopologyValidation };

type InspectionState = FlowScope & (
  | { status: 'checking' }
  | { status: 'error'; message: string }
  | { status: 'checked'; value: TopologyFlowInspection }
);

function isIpv4(value: string): boolean {
  const octets = value.split('.');
  return octets.length === 4 && octets.every(octet => /^(0|[1-9][0-9]{0,2})$/.test(octet) && Number(octet) <= 255);
}

export function OutageWindow({ outage: { first, count } }: { outage: { first: number; count: number } }) {
  const range = count === 1 ? `request ${first}` : `requests ${first}–${first + count - 1}`;
  return <p className="subtle">HTTP 503 on {range}. HTTP 200 otherwise. Count accepted HTTP requests from 1.</p>;
}

function FlowDecision({ decision }: { decision: TopologyFlowInspection['decision'] }) {
  switch (decision.kind) {
    case 'denied':
      return <><strong>Denied by policy</strong><p>{decision.reason === 'detached-source'
        ? 'The source machine has no network attachment.'
        : 'No matching peer grant or simulated service.'}</p></>;
    case 'peer':
      return <><strong>Peer grant matches</strong><p>Destination <code>{decision.destination}</code> on <code>{decision.network_id}</code>.</p></>;
    case 'dns':
      return <><strong>Simulated DNS</strong><p><code>{decision.service}</code> returns {decision.response === 'nxdomain'
        ? 'NXDOMAIN' : <code>{decision.answer_address}</code>}.</p></>;
    case 'http':
    case 'http-proxy':
      return <>
        <strong>{decision.kind === 'http-proxy' ? 'Simulated HTTP proxy' : 'Simulated HTTP'}</strong>
        <p><code>{decision.service}</code> returns HTTP {decision.status_code}{decision.http_outage && ' by default'}
          {decision.kind === 'http-proxy' && ' without forwarding'}.</p>
        {decision.http_outage && <OutageWindow outage={decision.http_outage} />}
      </>;
  }
}

export function TopologyFlowInspector({ client, validation }: FlowScope) {
  const id = useId();
  const [machineId, setMachineId] = useState('');
  const [destination, setDestination] = useState('');
  const [protocol, setProtocol] = useState<TopologyFlow['protocol']>('udp');
  const [portText, setPortText] = useState('');
  const [state, setState] = useState<InspectionState>();
  const request = useRef<(FlowScope & { controller: AbortController }) | null>(null);
  const current = state?.client === client && state.validation === validation ? state : undefined;
  const { machines, services } = validation.environment;
  const source = machines.find(machine => machine.id === machineId)?.id ?? machines[0]?.id ?? '';
  const addresses = new Set([
    ...machines.flatMap(machine => machine.address === null ? [] : [machine.address]),
    ...services.flatMap(service => service.frontends.map(frontend => frontend.address)),
  ]);

  useEffect(() => () => {
    const pending = request.current;
    if (pending?.client === client && pending.validation === validation) {
      pending.controller.abort();
      request.current = null;
    }
  }, [client, validation]);

  function invalidate() {
    request.current?.controller.abort();
    request.current = null;
    setState(undefined);
  }

  async function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    invalidate();
    const scope = { client, validation };
    if (!source || !isIpv4(destination)) {
      setState({ ...scope, status: 'error', message: 'Select a source and enter a valid destination IPv4 address.' });
      return;
    }
    const port = Number(portText);
    if (!/^[0-9]{1,5}$/.test(portText) || port < 1 || port > 65535) {
      setState({ ...scope, status: 'error', message: 'Enter a destination port from 1 to 65535.' });
      return;
    }
    const controller = new AbortController();
    const pending = { ...scope, controller };
    request.current = pending;
    setState({ ...scope, status: 'checking' });
    try {
      const value = await client.inspectTopologyFlow(validation, { source, destination_address: destination, protocol, port }, controller.signal);
      if (request.current === pending && !controller.signal.aborted) setState({ ...scope, status: 'checked', value });
    } catch (reason) {
      if (request.current === pending && !controller.signal.aborted) {
        setState({ ...scope, status: 'error', message: reason instanceof Error ? reason.message : 'Could not check flow policy.' });
      }
    } finally {
      if (request.current === pending) request.current = null;
    }
  }

  return (
    <section className="topology-flow" aria-labelledby={`${id}-title`}>
      <h2 id={`${id}-title`}>Flow policy</h2>
      <p className="subtle topology-flow__scope">Checks a new flow against the validated topology. Live delivery requires a separate test.</p>
      <form onSubmit={event => void inspect(event)} noValidate>
        <div className="field">
          <label htmlFor={`${id}-source`}>Flow source</label>
          <select id={`${id}-source`} value={source} disabled={!source}
            onChange={event => { invalidate(); setMachineId(event.currentTarget.value); }}>
            {!source && <option value="">No machines</option>}
            {machines.map(machine => <option key={machine.id} value={machine.id}>
              {machine.id}{machine.network === null ? ' (detached)' : ''}
            </option>)}
          </select>
        </div>
        <label className="field">Destination IPv4
          <input type="text" inputMode="decimal" autoComplete="off" spellCheck={false} maxLength={15}
            list={`${id}-destinations`} value={destination} onChange={event => { invalidate(); setDestination(event.currentTarget.value); }} />
        </label>
        <datalist id={`${id}-destinations`}>
          {[...addresses].map(address => <option key={address} value={address} />)}
        </datalist>
        <div className="topology-flow__transport">
          <div className="field">
            <label htmlFor={`${id}-protocol`}>Flow protocol</label>
            <select id={`${id}-protocol`} value={protocol}
              onChange={event => { invalidate(); setProtocol(event.currentTarget.value === 'tcp' ? 'tcp' : 'udp'); }}>
              <option value="udp">UDP</option>
              <option value="tcp">TCP</option>
            </select>
          </div>
          <label className="field">Destination port
            <input type="number" min={1} max={65535} step={1} value={portText}
              onChange={event => { invalidate(); setPortText(event.currentTarget.value); }} />
          </label>
        </div>
        <button type="submit" className="button" disabled={!source || current?.status === 'checking'}>Check flow</button>
      </form>
      {current?.status === 'error' && <p className="error" role="alert">{current.message}</p>}
      <div className="topology-flow__announcement" role="status">
        {current?.status === 'checking' && <p className="status">Checking configured flow…</p>}
        {current?.status === 'checked' && <div className="topology-flow__result">
          <FlowDecision decision={current.value.decision} />
          {current.value.source.network_id !== null && <p className="subtle">
            Source <code>{current.value.source.address}</code> on <code>{current.value.source.network_id}</code>
          </p>}
          {current.value.shaping && <p className="subtle">
            Configured shaping {current.value.shaping.delay_ms} ms delay, {current.value.shaping.packet_loss_percent}% loss
            {current.value.shaping.loss_seed !== null && `, seed ${current.value.shaping.loss_seed}`}
            {current.value.shaping.rate_bps != null && `, bandwidth cap ${current.value.shaping.rate_bps} bps`}
          </p>}
        </div>}
      </div>
    </section>
  );
}
