// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useId, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import blackout from '../../examples/blackout.v1.json';
import broken from '../../examples/broken-internet.v1.json';
import custom from '../../examples/custom.v1.json';
import ghost from '../../examples/ghost-internet.v1.json';
import slow from '../../examples/slow-internet.v1.json';
import type { NetworkTopology, TopologyMachine, TopologyRule, TopologyService, WorldConfig } from './api';
import { canScheduleOutage, hasHttpFrontend } from './api';
import { validHttpOutage } from './comparisonFindings';
import { OutageWindow } from './TopologyFlowInspector';

type WorldName = WorldConfig['name'];

const PRESETS: Record<WorldName, { label: string; world: WorldConfig }> = {
  blackout: { label: 'Blackout', world: blackout as WorldConfig },
  'ghost-internet': { label: 'Ghost Internet', world: ghost as WorldConfig },
  'broken-internet': { label: 'Broken Internet', world: broken as WorldConfig },
  'slow-internet': { label: 'Slow Internet', world: slow as WorldConfig },
  custom: { label: 'Custom', world: custom as WorldConfig },
};

const LIMITS = { segments: 32, machines: 128, services: 64, frontends: 32, allow: 512 };
const ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;

function setAt<T>(items: readonly T[], index: number, item: T): T[] {
  return items.map((current, position) => position === index ? item : current);
}

function removeAt<T>(items: readonly T[], index: number): T[] {
  return items.filter((_, position) => position !== index);
}

function nextId(prefix: string, items: readonly { id: string }[]): string {
  const used = new Set(items.map(item => item.id));
  let suffix = 1;
  while (used.has(`${prefix}-${suffix}`)) suffix += 1;
  return `${prefix}-${suffix}`;
}

function rename(value: string, previous: string, next: string): string;
function rename(value: string | null, previous: string, next: string): string | null;
function rename(value: string | null, previous: string, next: string): string | null {
  return value === previous ? next : value;
}

function Panel({ title, addLabel, add, addDisabled, children }: {
  title: string;
  addLabel: string;
  add: () => void;
  addDisabled?: boolean;
  children: ReactNode;
}) {
  const heading = useId();
  return (
    <section className="topology-panel" aria-labelledby={heading}>
      <div className="section-head">
        <h2 id={heading}>{title}</h2>
        <button type="button" className="button" disabled={addDisabled} onClick={add}>{addLabel}</button>
      </div>
      {children}
    </section>
  );
}

function TextField({ label, value, change, maxLength, disabled }: {
  label: string; value: string; change: (value: string) => void; maxLength: number; disabled?: boolean;
}) {
  return (
    <label className="field">
      {label}
      <input className="mono" value={value} maxLength={maxLength} disabled={disabled}
        spellCheck={false} onChange={event => change(event.currentTarget.value)} />
    </label>
  );
}

function IdField({ label, value, used, editId, change }: {
  label: string; value: string; used: readonly string[]; editId: (field: string, editing: boolean) => void;
  change: (next: string) => void;
}) {
  const description = useId();
  const [input, setInput] = useState(value);
  const [error, setError] = useState('');

  useEffect(() => () => editId(description, false), [description, editId]);

  function commit() {
    editId(description, false);
    if (input === value) return;
    if (!ID.test(input) || used.includes(input)) {
      setInput(value);
      setError(`${label} must be a unique lowercase ID. The previous ID was kept.`);
      return;
    }
    setError('');
    change(input);
  }

  return (
    <label className="field">
      {label}
      <input className="mono" value={input} maxLength={64} spellCheck={false} aria-describedby={error ? description : undefined}
        onChange={event => {
          const next = event.currentTarget.value;
          setInput(next);
          setError('');
          editId(description, next !== value);
        }} onBlur={commit}
        onKeyDown={event => {
          if (event.key === 'Enter') { event.preventDefault(); commit(); }
        }} />
      {error && <span className="subtle" id={description} role="status">{error}</span>}
    </label>
  );
}

function NumberField({ label, value, change, min, max }: {
  label: string; value: number; change: (next: number) => void; min: number; max: number;
}) {
  return (
    <label className="field">
      {label}
      <input type="number" inputMode="numeric" step={1} min={min} max={max} value={Number.isFinite(value) ? value : ''}
        onChange={event => change(event.currentTarget.valueAsNumber)} />
    </label>
  );
}

function ReferenceField({ label, selection, choices, choose, disabled, placeholder }: {
  label: string; selection: string | null; choices: readonly string[]; choose: (next: string) => void;
  disabled?: boolean; placeholder: string;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select id={id} value={selection ?? ''} onChange={event => choose(event.currentTarget.value)} disabled={disabled}>
        <option value="">{placeholder}</option>
        {selection && !choices.includes(selection) && <option value={selection}>{selection} (unavailable)</option>}
        {choices.map(choice => <option value={choice} key={choice}>{choice}</option>)}
      </select>
    </div>
  );
}

function Remove({ label, remove, blocked }: { label: string; remove: () => void; blocked?: string }) {
  return (
    <div className="topology-row">
      <button type="button" className="button" aria-label={label} disabled={Boolean(blocked)} onClick={remove}>Remove</button>
      {blocked && <span className="subtle">{blocked}</span>}
    </div>
  );
}

export function validBandwidth(rate: TopologyMachine['rate_bps']) {
  return rate == null || (Number.isSafeInteger(rate) && rate >= 8000 && rate <= 1_000_000_000);
}

function BandwidthField({ machine, update }: { machine: TopologyMachine; update: (next: TopologyMachine) => void }) {
  const hint = useId();
  const [text, setText] = useState(String(machine.rate_bps ?? ''));
  const invalid = !validBandwidth(machine.rate_bps);
  return (
    <label className="field">
      Bandwidth cap (bps)
      <input className="mono" type="text" inputMode="numeric" placeholder="Uncapped" value={text}
        aria-label="Bandwidth cap (bps)" aria-invalid={invalid || undefined} aria-describedby={invalid ? hint : undefined}
        onChange={event => {
          const next = event.currentTarget.value;
          setText(next);
          update({ ...machine, rate_bps: next === '' ? null : /^\d+$/.test(next) ? Number(next) : NaN });
        }} />
      {invalid && <span id={hint} className="subtle" role="status">Enter 8,000–1,000,000,000 whole bps or leave blank.</span>}
    </label>
  );
}

function MachineFields({ machine, networks, services, referenced, update }: {
  machine: TopologyMachine; networks: readonly string[]; services: readonly TopologyService[];
  referenced: boolean; update: (next: TopologyMachine) => void;
}) {
  const { world } = machine;
  const proxyHint = useId();
  const outage = machine.http_outage;
  const connected = world.name !== 'blackout';
  const shaping = world.name === 'custom' || world.name === 'slow-internet';
  const options = world.network;

  function changeNetwork(next: WorldConfig['network']) {
    update({ ...machine, world: { ...world, network: next },
      dns: next.dns.mode === 'disabled' ? null : machine.dns, http: next.http.enabled ? machine.http : null });
  }

  function preset(name: WorldName) {
    const selected = PRESETS[name].world;
    update({ ...machine, world: { ...selected, experiment: world.experiment },
      network: name === 'blackout' ? null : machine.network, address: name === 'blackout' ? null : machine.address,
      dns: selected.network.dns.mode === 'disabled' ? null : machine.dns,
      http: selected.network.http.enabled ? machine.http : null });
  }

  function changeLoss(loss: number) {
    const { loss_seed: seed, ...base } = options;
    changeNetwork({ ...base, packet_loss_percent: loss, ...(loss > 0 ? { loss_seed: seed ?? 1 } : {}) });
  }

  const choices = (kind: TopologyService['kind']) => services.filter(service =>
    service.kind === kind && service.frontends.some(frontend => frontend.network === machine.network),
  ).map(service => service.id);

  return (
    <>
      <label className="field">
        World preset
        <select aria-label="World preset" value={world.name} onChange={event => preset(event.currentTarget.value as WorldName)}>
          {(Object.keys(PRESETS) as WorldName[]).map(name => (
            <option key={name} value={name} disabled={name === 'blackout' && referenced}>{PRESETS[name].label}</option>
          ))}
        </select>
      </label>
      <ReferenceField label="Segment" selection={machine.network} choices={networks} disabled={!connected}
        placeholder={connected ? 'Choose a segment' : 'Disconnected'} choose={network => update({ ...machine, network: network || null })} />
      <TextField label="IPv4 address" value={machine.address ?? ''} maxLength={15} disabled={!connected}
        change={address => update({ ...machine, address: address || null })} />
      {connected && machine.network !== null && <BandwidthField machine={machine} update={update} />}
      {world.name === 'custom' && (
        <>
          <label className="field">DNS response
            <select aria-label="DNS response" value={options.dns.mode === 'disabled' ? 'disabled' : options.dns.response} onChange={event => {
              const response = event.currentTarget.value as 'disabled' | 'address' | 'nxdomain';
              changeNetwork({ ...options, dns: response === 'disabled' ? { mode: 'disabled' } : { mode: 'simulated', response } });
            }}>
              <option value="disabled">Disabled</option><option value="address">A record</option><option value="nxdomain">NXDOMAIN</option>
            </select>
          </label>
          <label className="field">HTTP response
            <select aria-label="HTTP response" value={options.http.enabled ? options.http.status_code : 'disabled'} onChange={event => {
              const status = event.currentTarget.value;
              changeNetwork({ ...options, http: status === 'disabled' ? { enabled: false } : { enabled: true, status_code: status === '503' ? 503 : 200 } });
            }}>
              <option value="disabled">Disabled</option><option value="200">200 OK</option><option value="503">503 Service Unavailable</option>
            </select>
          </label>
        </>
      )}
      <ReferenceField label="DNS service" selection={machine.dns} choices={choices('dns')}
        disabled={options.dns.mode === 'disabled'}
        placeholder={options.dns.mode === 'disabled' ? 'Disabled' : 'Choose a DNS service'} choose={dns => update({ ...machine, dns: dns || null })} />
      <ReferenceField label="HTTP service" selection={machine.http} choices={choices('http')}
        disabled={!options.http.enabled}
        placeholder={options.http.enabled ? 'Choose an HTTP service' : 'Disabled'} choose={http => update({ ...machine, http: http || null })} />
      {hasHttpFrontend(machine, services) && (
        <div className="field">
          <label>
            <input type="checkbox" checked={machine.http_proxy === true} aria-describedby={proxyHint}
              onChange={event => update({ ...machine, http_proxy: event.currentTarget.checked })} />
            {' '}Simulated HTTP proxy
          </label>
          <span className="subtle" id={proxyHint}>Replaces TCP 8080 with 3128 for this machine. No forwarding.</span>
        </div>
      )}
      {canScheduleOutage(machine, services) && <>
        <div className="field">
          <label>
            <input type="checkbox" checked={outage != null}
              onChange={event => update({ ...machine, http_outage: event.currentTarget.checked ? { first: 1, count: 1 } : null })} />
            {' '}Schedule HTTP outage
          </label>
          {outage && (validHttpOutage(outage) ? <OutageWindow outage={outage} /> :
            <span className="error" role="alert">Use whole numbers starting at 1. The last failed request must be 7 or earlier.</span>)}
        </div>
        {outage && <>
          <NumberField label="First failed request" min={1} max={7} value={outage.first}
            change={first => update({ ...machine, http_outage: { ...outage, first } })} />
          <NumberField label="Failed request count" min={1} max={7} value={outage.count}
            change={count => update({ ...machine, http_outage: { ...outage, count } })} />
        </>}
      </>}
      {shaping && (
        <>
          <NumberField label="Delay (ms)" value={options.latency_ms ?? 0} min={0} max={2000}
            change={latency_ms => changeNetwork({ ...options, latency_ms })} />
          <NumberField label="Packet loss (%)" value={options.packet_loss_percent ?? 0} min={0} max={100} change={changeLoss} />
          {(options.packet_loss_percent ?? 0) > 0 && <NumberField label="Loss seed" value={options.loss_seed ?? 1} min={1} max={4_294_967_295}
            change={loss_seed => changeNetwork({ ...options, loss_seed })} />}
        </>
      )}
      <NumberField label="Timeout (seconds)" value={world.experiment.timeout_seconds ?? 60} min={1} max={300}
        change={timeout_seconds => update({ ...machine, world: { ...world, experiment: { ...world.experiment, timeout_seconds } } })} />
    </>
  );
}

function RuleFields({ rule, machines, update }: { rule: TopologyRule; machines: readonly string[]; update: (next: TopologyRule) => void }) {
  return (
    <>
      <ReferenceField label="Source machine" selection={rule.source} choices={machines.filter(id => id !== rule.destination)}
        placeholder="Choose a source" choose={source => update({ ...rule, source })} />
      <ReferenceField label="Destination machine" selection={rule.destination} choices={machines.filter(id => id !== rule.source)}
        placeholder="Choose a destination" choose={destination => update({ ...rule, destination })} />
      <label className="field">Protocol
        <select aria-label="Protocol" value={rule.protocol} onChange={event => update({ ...rule, protocol: event.currentTarget.value as TopologyRule['protocol'] })}>
          <option value="tcp">TCP</option><option value="udp">UDP</option>
        </select>
      </label>
      <NumberField label="Port" value={rule.port} min={1} max={65_535} change={port => update({ ...rule, port })} />
    </>
  );
}

export function TopologyPanels({ draft, change, editId }: {
  draft: NetworkTopology; change: (next: NetworkTopology) => void; editId: (field: string, editing: boolean) => void;
}) {
  const [rowKeys, setRowKeys] = useState(() => ({
    networks: draft.networks.map((_, index) => `original-${index}`),
    machines: draft.machines.map((_, index) => `original-${index}`),
    services: draft.services.map((_, index) => `original-${index}`),
  }));
  const newRow = useRef(0);
  const networks = draft.networks.map(item => item.id);
  const machineIds = draft.machines.map(item => item.id);
  const serviceIds = draft.services.map(item => item.id);
  const connected = draft.machines.filter(machine => machine.world.name !== 'blackout').map(machine => machine.id);

  function insert(group: keyof typeof rowKeys, next: NetworkTopology) {
    const key = `added-${newRow.current++}`;
    setRowKeys(previous => ({ ...previous, [group]: [...previous[group], key] }));
    change(next);
  }

  function remove(group: keyof typeof rowKeys, index: number, next: NetworkTopology) {
    setRowKeys(previous => ({ ...previous, [group]: removeAt(previous[group], index) }));
    change(next);
  }

  return (
    <div className="topology-panels">
      <Panel title="Segments" addLabel="Add segment" addDisabled={networks.length >= LIMITS.segments}
        add={() => insert('networks', { ...draft, networks: [...draft.networks, { id: nextId('segment', draft.networks), subnet: '' }] })}>
        <div className="topology-items">
          {draft.networks.map((segment, index) => {
            const used = draft.machines.some(machine => machine.network === segment.id)
              || draft.services.some(service => service.frontends.some(frontend => frontend.network === segment.id));
            return (
              <fieldset className="topology-item" key={rowKeys.networks[index]}>
                <legend>{segment.id}</legend>
                <div className="topology-fields">
                  <IdField label="Segment ID" value={segment.id} used={networks} editId={editId} change={id => change({ ...draft,
                    networks: setAt(draft.networks, index, { ...segment, id }),
                    machines: draft.machines.map(machine => ({ ...machine, network: rename(machine.network, segment.id, id) })),
                    services: draft.services.map(service => ({ ...service, frontends: service.frontends.map(frontend => ({
                      ...frontend, network: rename(frontend.network, segment.id, id),
                    })) })),
                  })} />
                  <TextField label="IPv4 CIDR" value={segment.subnet} maxLength={18}
                    change={subnet => change({ ...draft, networks: setAt(draft.networks, index, { ...segment, subnet }) })} />
                </div>
                <Remove label={`Remove segment ${segment.id}`} blocked={used ? 'Remove its machine and service frontend references first.' : undefined}
                  remove={() => remove('networks', index, { ...draft, networks: removeAt(draft.networks, index) })} />
              </fieldset>
            );
          })}
          {!networks.length && <p className="empty">No segments.</p>}
        </div>
      </Panel>

      <Panel title="Machines" addLabel="Add machine" addDisabled={machineIds.length >= LIMITS.machines}
        add={() => insert('machines', { ...draft, machines: [...draft.machines, { id: nextId('machine', draft.machines),
          world: PRESETS.blackout.world, network: null, address: null, dns: null, http: null }] })}>
        <div className="topology-items">
          {draft.machines.map((machine, index) => {
            const used = draft.allow.some(rule => rule.source === machine.id || rule.destination === machine.id);
            return (
              <fieldset className="topology-item" key={rowKeys.machines[index]}>
                <legend>{machine.id}</legend>
                <div className="topology-fields">
                  <IdField label="Machine ID" value={machine.id} used={machineIds} editId={editId} change={id => change({ ...draft,
                    machines: setAt(draft.machines, index, { ...machine, id }),
                    allow: draft.allow.map(rule => ({ ...rule, source: rename(rule.source, machine.id, id),
                      destination: rename(rule.destination, machine.id, id) })),
                  })} />
                  <MachineFields machine={machine} networks={networks} services={draft.services} referenced={used}
                    update={next => change({ ...draft, machines: setAt(draft.machines, index, next) })} />
                </div>
                <Remove label={`Remove machine ${machine.id}`} blocked={used ? 'Remove its allow rules before deleting it or switching to Blackout.' : undefined}
                  remove={() => remove('machines', index, { ...draft, machines: removeAt(draft.machines, index) })} />
              </fieldset>
            );
          })}
          {!machineIds.length && <p className="empty">No machines.</p>}
        </div>
      </Panel>

      <Panel title="Services" addLabel="Add service" addDisabled={serviceIds.length >= LIMITS.services}
        add={() => insert('services', { ...draft, services: [...draft.services, { id: nextId('service', draft.services), kind: 'dns', frontends: [] }] })}>
        <div className="topology-items">
          {draft.services.map((service, index) => {
            const users = draft.machines.filter(machine => machine.dns === service.id || machine.http === service.id);
            const update = (next: TopologyService) => change({ ...draft, services: setAt(draft.services, index, next) });
            const free = networks.filter(id => !service.frontends.some(frontend => frontend.network === id));
            return (
              <fieldset className="topology-item" key={rowKeys.services[index]}>
                <legend>{service.id}</legend>
                <div className="topology-fields">
                  <IdField label="Service ID" value={service.id} used={serviceIds} editId={editId} change={id => change({ ...draft,
                    services: setAt(draft.services, index, { ...service, id }),
                    machines: draft.machines.map(machine => ({ ...machine, dns: rename(machine.dns, service.id, id),
                      http: rename(machine.http, service.id, id) })),
                  })} />
                  <label className="field">Service kind
                    <select aria-label="Service kind" value={service.kind} disabled={users.length > 0}
                      onChange={event => update({ ...service, kind: event.currentTarget.value as TopologyService['kind'] })}>
                      <option value="dns">DNS</option><option value="http">HTTP</option>
                    </select>
                  </label>
                </div>
                <div className="topology-items">
                  {service.frontends.map((frontend, position) => {
                    const used = users.some(machine => machine.network === frontend.network);
                    const edit = (fields: Partial<typeof frontend>) => update({
                      ...service, frontends: setAt(service.frontends, position, { ...frontend, ...fields }),
                    });
                    return (
                      <div className="topology-row" key={position}>
                        <ReferenceField label="Frontend segment" selection={frontend.network}
                          choices={networks.filter(id => id === frontend.network || free.includes(id))}
                          disabled={used} placeholder="Choose a segment" choose={network => edit({ network })} />
                        <TextField label="Frontend IPv4 address" value={frontend.address} maxLength={15} change={address => edit({ address })} />
                        <Remove label={`Remove frontend ${position + 1} from ${service.id}`} blocked={used ? 'A machine uses this frontend.' : undefined}
                          remove={() => update({ ...service, frontends: removeAt(service.frontends, position) })} />
                      </div>
                    );
                  })}
                </div>
                <div className="topology-row">
                  <button type="button" className="button" disabled={!free.length || service.frontends.length >= LIMITS.frontends}
                    onClick={() => update({ ...service, frontends: [...service.frontends, { network: free[0], address: '' }] })}>
                    Add frontend
                  </button>
                  <Remove label={`Remove service ${service.id}`} blocked={users.length ? 'Clear machine selections before removing or changing this service.' : undefined}
                    remove={() => remove('services', index, { ...draft, services: removeAt(draft.services, index) })} />
                </div>
              </fieldset>
            );
          })}
          {!serviceIds.length && <p className="empty">No services.</p>}
        </div>
      </Panel>

      <Panel title="Directional allow rules" addLabel="Add allow rule" addDisabled={draft.allow.length >= LIMITS.allow || connected.length < 2}
        add={() => change({ ...draft, allow: [...draft.allow, { source: '', destination: '', protocol: 'udp', port: 1 }] })}>
        <p className="subtle">Traffic between machines is denied unless a rule allows the source, destination, protocol and port.</p>
        {connected.length < 2 && <p className="subtle">Add two connected machines to create an allow rule.</p>}
        <div className="topology-items">
          {draft.allow.map((rule, index) => (
            <fieldset className="topology-item" key={index}>
              <legend>Allow rule {index + 1}</legend>
              <div className="topology-fields">
                <RuleFields rule={rule} machines={connected} update={next => change({ ...draft, allow: setAt(draft.allow, index, next) })} />
              </div>
              <Remove label={`Remove allow rule ${index + 1}`} remove={() => change({ ...draft, allow: removeAt(draft.allow, index) })} />
            </fieldset>
          ))}
          {!draft.allow.length && <p className="empty">No allow rules.</p>}
        </div>
      </Panel>
    </div>
  );
}
