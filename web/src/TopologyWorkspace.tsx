// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useRef, useState } from 'react';
import enterprise from '../../examples/enterprise-network.v1.json';
import { canScheduleOutage, hasHttpFrontend, MAX_TOPOLOGY_BYTES } from './api';
import { validHttpOutage } from './comparisonFindings';
import type { NetworkTopology, ResearchClient, TopologyValidation } from './api';
import { TopologyFlowInspector } from './TopologyFlowInspector';
import { TopologyPanels, validBandwidth } from './TopologyPanels';
import './topology-workspace.css';

const emptyTopology: NetworkTopology = {
  version: 1,
  name: 'local-lab',
  networks: [],
  machines: [{
    id: 'analysis', network: null, address: null, dns: null, http: null,
    world: {
      version: 1, name: 'blackout', network: { external_access: false, dns: { mode: 'disabled' }, http: { enabled: false } },
      experiment: { restore_snapshot: true, timeout_seconds: 60 },
    },
  }],
  services: [],
  allow: [],
};

const enterpriseTopology = {
  ...enterprise,
  machines: enterprise.machines.map(machine => ({
    ...machine, world: { ...machine.world, experiment: { timeout_seconds: 60, ...machine.world.experiment } },
  })),
} as NetworkTopology;

function TopologyOverview({ topology }: { topology: NetworkTopology }) {
  const detached = topology.machines.filter(machine => machine.network === null);
  return (
    <section className="topology-overview" aria-labelledby="topology-overview-title">
      <h2 id="topology-overview-title">Topology preview</h2>
      {topology.networks.map(segment => {
        const machines = topology.machines.filter(machine => machine.network === segment.id);
        const services = topology.services.flatMap(service => service.frontends.filter(frontend => frontend.network === segment.id)
          .map(frontend => ({ service, address: frontend.address })));
        return (
          <section key={segment.id} className="topology-segment">
            <div className="topology-segment__title">
              <h3>{segment.id}</h3><code>{segment.subnet}</code>
            </div>
            {machines.length + services.length === 0 && <p className="subtle">No attachments</p>}
            <ul>
              {machines.map(machine => <li key={`machine/${machine.id}`}>
                <span><strong>{machine.id}</strong><span className="subtle">{machine.world.name}</span></span>
                <code>{machine.address || 'Address pending'}</code>
              </li>)}
              {services.map(({ service, address }) => <li key={`service/${service.id}`}>
                <span><strong>{service.id}</strong><span className="subtle">{service.kind.toUpperCase()} frontend</span></span>
                <code>{address}</code>
              </li>)}
            </ul>
          </section>
        );
      })}
      {detached.length > 0 && (
        <section className="topology-segment">
          <div className="topology-segment__title"><h3>Detached machines</h3></div>
          <ul>{detached.map(machine => <li key={machine.id}>
            <strong>{machine.id}</strong><span className="subtle">{machine.world.name === 'blackout' ? 'No guest NIC' : 'Unassigned'}</span>
          </li>)}</ul>
        </section>
      )}
    </section>
  );
}

function downloadTopology(validation: TopologyValidation) {
  const url = URL.createObjectURL(validation.file);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${validation.environment.name}.v${validation.environment.version}.${validation.environment_sha256}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function readTopology(file: File): Promise<string> {
  if (file.size > MAX_TOPOLOGY_BYTES) throw new Error('Topology JSON exceeds 64 KiB.');
  const bytes = await file.arrayBuffer();
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error('The selected file must contain valid UTF-8 JSON.');
  }
}

export function TopologyWorkspace({ client }: { client: ResearchClient }) {
  const [draft, setDraft] = useState(emptyTopology);
  const [verified, setVerified] = useState<TopologyValidation>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [idEdits, setIdEdits] = useState<ReadonlySet<string>>(() => new Set());
  const [revision, setRevision] = useState(0);
  const request = useRef<AbortController | null>(null);

  useEffect(() => () => request.current?.abort(), [client]);

  const invalidate = useCallback(() => {
    request.current?.abort();
    request.current = null;
    setVerified(undefined);
    setBusy(false);
    setError('');
  }, []);

  const editId = useCallback((field: string, editing: boolean) => {
    if (editing) invalidate();
    setIdEdits(previous => {
      if (previous.has(field) === editing) return previous;
      const next = new Set(previous);
      if (editing) next.add(field);
      else next.delete(field);
      return next;
    });
  }, [invalidate]);

  function edit(next: NetworkTopology) {
    invalidate();
    // Select the lowest schema that represents all remaining machine settings.
    const proxies = next.machines.map(machine => machine.http_proxy === true && hasHttpFrontend(machine, next.services));
    const outages = next.machines.map(machine => machine.http_outage && canScheduleOutage(machine, next.services)
      ? machine.http_outage : null);
    const capped = next.machines.some(machine => machine.network !== null && machine.rate_bps != null);
    const version = outages.some(Boolean) ? 4 : proxies.includes(true) ? 3 : capped ? 2 : 1;
    const machines = next.machines.map(({ rate_bps, http_proxy, http_outage, ...machine }, index) => ({
      ...machine,
      ...(version >= 2 ? { rate_bps: machine.network === null ? null : rate_bps ?? null } : {}),
      ...(version >= 3 ? { http_proxy: proxies[index] } : {}),
      ...(version === 4 ? { http_outage: outages[index] } : {}),
    }));
    setDraft({ ...next, version, machines });
  }

  function replaceDraft(next: NetworkTopology) {
    setDraft(next);
    setIdEdits(new Set());
    setRevision(previous => previous + 1);
  }

  async function validate(input: string | File) {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setError('');
    try {
      const source = typeof input === 'string' ? input : await readTopology(input);
      if (controller.signal.aborted) return;
      const result = await client.validateTopology(source, controller.signal);
      if (controller.signal.aborted) return;
      if (typeof input !== 'string') replaceDraft(result.environment);
      setVerified(result);
    } catch (reason) {
      if (controller.signal.aborted) return;
      setError(reason instanceof Error ? reason.message : 'Could not validate topology.');
    } finally {
      if (request.current === controller) {
        request.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <section className="panel topology-workspace" aria-labelledby="topology-editor-title">
      <h1 id="topology-editor-title">Topology editor</h1>
      <div className="toolbar topology-workspace__toolbar">
        <button type="button" className="button" onClick={() => { invalidate(); replaceDraft(enterpriseTopology); }}>Load enterprise example</button>
        <label className="button topology-workspace__import">
          Import topology JSON
          <input type="file" accept=".json,application/json" onChange={event => {
            const file = event.currentTarget.files?.[0];
            event.currentTarget.value = '';
            if (file) void validate(file);
          }} />
        </label>
        <button type="button" className="button primary"
          disabled={busy || idEdits.size > 0 || draft.machines.some(machine => !validBandwidth(machine.rate_bps)
            || (machine.http_outage != null && !validHttpOutage(machine.http_outage)))}
          onClick={() => void validate(JSON.stringify(draft))}>Validate topology</button>
        <button type="button" className="button" disabled={!verified || busy}
          onClick={() => { if (verified) downloadTopology(verified); }}>Download topology JSON</button>
      </div>
      <div className="topology-validation">
        {busy && <p className="status" role="status">Checking topology…</p>}
        {idEdits.size > 0 && !busy && <p className="status" role="status">Finish editing the ID with Enter or Tab.</p>}
        {error && <p className="error" role="alert">{error}</p>}
        {verified && !busy && (
          <div>
            {!error && <p className="status" role="status">Topology validated.</p>}
            <p className="topology-digest"><label htmlFor="topology-digest">Topology SHA-256</label>
              <output id="topology-digest" className="mono" aria-live="off">{verified.environment_sha256}</output>
            </p>
          </div>
        )}
      </div>
      <label className="field topology-name">Topology name
        <input className="mono" type="text" value={draft.name} maxLength={64} spellCheck={false}
          onChange={event => edit({ ...draft, name: event.currentTarget.value })} />
      </label>
      <div className="topology-workspace__layout">
        <TopologyPanels key={revision} draft={draft} change={edit} editId={editId} />
        <div className="topology-workspace__preview">
          <TopologyOverview topology={draft} />
          {verified && !busy && (
            <TopologyFlowInspector key={verified.environment_sha256} client={client} validation={verified} />
          )}
        </div>
      </div>
    </section>
  );
}
