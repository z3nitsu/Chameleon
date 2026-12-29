// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { CampaignPolicy, CampaignSchedule, ResearchClient, ResponsePolicy } from './api';
import { scheduleJson } from './api';
import './campaign-editor.css';

type Validation = Awaited<ReturnType<ResearchClient['validateCampaign']>>;
type Policy = CampaignPolicy | ResponsePolicy;
type Group<T extends Policy> = { machines: T[] };

const worlds = [
  { id: 'ghost-internet', name: 'Ghost Internet', description: 'Simulated DNS and healthy HTTP responses' },
  { id: 'broken-internet', name: 'Broken Internet', description: 'DNS returns NXDOMAIN and HTTP returns 503' },
  { id: 'blackout', name: 'Blackout', description: 'No simulated network services' },
];

function healthy(id: string): CampaignPolicy {
  return { id, delay_ms: 0, loss_percent: 0, seed: 1, broken: false };
}

function services(id: string): ResponsePolicy {
  return { id, delay_ms: 0, loss_percent: 0, seed: 1, dns_response: 'address', http_status: 200, https_status: 200 };
}

function role(index: number) {
  return index === 0 ? 'Baseline' : `Candidate ${index}`;
}

function download(schedule: CampaignSchedule) {
  const json = scheduleJson(schedule);
  const file = new Blob([json], { type: 'application/json' });
  const url = URL.createObjectURL(file);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'campaign-schedule.json';
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function WorldOrder({ order, change }: { order: string[]; change: (value: string[]) => void }) {
  const unused = worlds.find(world => !order.includes(world.id));
  return <>
    <p className="subtle">The first world sets the baseline. Selecting a world already in use swaps their positions.</p>
    {order.map((id, index) => (
      <div className="schedule-world" key={index}>
        <label className="field">{role(index)} world
          <select value={id} onChange={event => {
            const next = event.target.value;
            change(order.map(value => value === next ? id : value === id ? next : value));
          }}>
            {worlds.map(world => <option key={world.id} value={world.id}>{world.name}</option>)}
          </select>
        </label>
        <p className="subtle">{worlds.find(world => world.id === id)?.description}</p>
        {!unused && index > 0 && <button type="button" className="button" aria-label={`Remove ${role(index)} world`}
          onClick={() => change(order.filter(value => value !== id))}>Remove</button>}
      </div>
    ))}
    {unused && <button type="button" className="button" onClick={() => change([...order, unused.id])}>Add world</button>}
  </>;
}

function SharedGroups<T extends Policy>({ groups, change, create }: {
  groups: Group<T>[]; change: (value: Group<T>[]) => void; create: (id: string) => T;
}) {
  const roster = groups[0].machines;
  function addMachine() {
    let number = roster.length + 1;
    while (roster.some(machine => machine.id === `machine-${number}`)) number++;
    change(groups.map(group => ({ machines: [...group.machines, create(`machine-${number}`)] })));
  }

  return <>
    <p className="subtle">Edit machine IDs in the baseline for all groups. Give each group a distinct set of policies.
      Zero loss sets the seed to 1.</p>
    {groups.map(({ machines }, index) => (
      <section className="schedule-group" key={index} aria-label={role(index)}>
        <div className="section-head">
          <h3>{role(index)}</h3>
          {index > 0 && groups.length > 2 && <button className="button" type="button"
            aria-label={`Remove ${role(index)} group`} onClick={() => change(groups.filter((_, i) => i !== index))}>
            Remove group
          </button>}
        </div>
        {machines.map((machine, position) => {
          const prefix = `${role(index)} · ${machine.id || position + 1} · `;
          function update(patch: Partial<Policy>) {
            change(groups.map((group, i) => i !== index && patch.id === undefined ? group : {
              machines: group.machines.map((item, j) => j === position ? { ...item, ...patch } : item),
            }));
          }
          return <div className={'broken' in machine ? 'schedule-machine' : 'schedule-machine schedule-services'} key={position}>
            {index === 0 ? <label className="field">Machine ID
              <input required maxLength={32} pattern="[a-z][a-z0-9\-]{0,31}"
                title="Start with a lowercase letter. Use lowercase letters, digits or hyphens."
                aria-label={`Machine ${position + 1} ID`} value={machine.id}
                onChange={event => update({ id: event.target.value })} />
            </label> : <strong>{machine.id || `Machine ${position + 1}`}</strong>}
            <label className="field">Delay (ms)
              <input type="number" required min={0} max={250} aria-label={prefix + 'Delay (ms)'}
                value={Number.isNaN(machine.delay_ms) ? '' : machine.delay_ms}
                onChange={event => update({ delay_ms: event.target.valueAsNumber })} />
            </label>
            <label className="field">Loss (%)
              <input type="number" required min={0} max={100} aria-label={prefix + 'Loss (%)'}
                value={Number.isNaN(machine.loss_percent) ? '' : machine.loss_percent}
                onChange={event => {
                  const loss = event.target.valueAsNumber;
                  update({ loss_percent: loss, seed: loss === 0 ? 1 : machine.seed });
                }} />
            </label>
            <label className="field">Seed
              <input type="number" required min={1} max={4294967295} aria-label={prefix + 'Seed'}
                disabled={machine.loss_percent === 0} value={Number.isNaN(machine.seed) ? '' : machine.seed}
                onChange={event => update({ seed: event.target.valueAsNumber })} />
            </label>
            {'broken' in machine ? <label className="schedule-broken">
              <input type="checkbox" checked={machine.broken} aria-label={prefix + 'Broken'}
                onChange={event => update({ broken: event.target.checked })} /> Broken
            </label> : <>
              <label className="field">DNS
                <select aria-label={prefix + 'DNS'} value={machine.dns_response}
                  onChange={event => update({ dns_response: event.target.value === 'address' ? 'address' : 'nxdomain' })}>
                  <option value="address">Address</option>
                  <option value="nxdomain">NXDOMAIN</option>
                </select>
              </label>
              {(['http_status', 'https_status'] as const).map(key => {
                const label = key === 'http_status' ? 'HTTP' : 'HTTPS';
                return <label className="field" key={key}>{label}
                  <select aria-label={prefix + label} value={machine[key]}
                    onChange={event => update({ [key]: event.target.value === '200' ? 200 : 503 })}>
                    <option>200</option>
                    <option>503</option>
                  </select>
                </label>;
              })}
            </>}
            {index === 0 && roster.length > 1 && <button type="button" className="button"
              aria-label={`Remove machine ${machine.id} from all groups`}
              onClick={() => change(groups.map(group => ({ machines: group.machines.filter((_, j) => j !== position) })))}>
              Remove
            </button>}
          </div>;
        })}
        {index === 0 && roster.length < 16 && <button type="button" className="button" onClick={addMachine}>Add machine</button>}
      </section>
    ))}
    {groups.length < 8 && <button type="button" className="button"
      onClick={() => change([...groups, { machines: roster }])}>Add group</button>}
  </>;
}

export function CampaignEditor({ client }: { client: ResearchClient }) {
  const [shared, setShared] = useState(false);
  const [repeat, setRepeat] = useState(2);
  const [order, setOrder] = useState(['ghost-internet', 'broken-internet']);
  const [legacyGroups, setLegacyGroups] = useState<Group<CampaignPolicy>[]>([
    { machines: [healthy('alpha'), healthy('beta')] },
    { machines: [{ ...healthy('alpha'), delay_ms: 25 }, healthy('beta')] },
  ]);
  const [independent, setIndependent] = useState(false);
  const [serviceGroups, setServiceGroups] = useState<Group<ResponsePolicy>[]>([
    { machines: [services('alpha'), services('beta')] },
    { machines: [{ ...services('alpha'), dns_response: 'nxdomain' }, services('beta')] },
  ]);
  const groups = independent ? serviceGroups : legacyGroups;
  const [result, setResult] = useState<Validation>();
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  function invalidate() {
    request.current?.abort();
    setPending(false);
    setError('');
    setResult(undefined);
  }

  async function validate(event: FormEvent) {
    event.preventDefault();
    invalidate();
    if (shared) {
      const ids = groups[0].machines.map(machine => machine.id);
      if (new Set(ids).size !== ids.length) {
        setError('Use a unique ID for each machine in the baseline.');
        return;
      }
      const policies = groups.map(group => JSON.stringify(group.machines));
      const duplicate = policies.findIndex((policy, i) => policies.indexOf(policy) !== i);
      if (duplicate !== -1) {
        setError(`${role(duplicate)} matches ${role(policies.indexOf(policies[duplicate]))}. Change at least one machine policy.`);
        return;
      }
    }
    const schedule: CampaignSchedule = !shared
      ? { version: 1, kind: 'standalone', repeat, worlds: order }
      : independent ? { version: 2, kind: 'shared', repeat, groups: serviceGroups }
      : { version: 1, kind: 'shared', repeat, groups: legacyGroups };
    await check(schedule);
  }

  async function check(input: CampaignSchedule | File) {
    const controller = new AbortController();
    request.current = controller;
    setPending(true);
    try {
      const response = await client.validateCampaign(input, controller.signal);
      if (controller.signal.aborted) return;
      if (input instanceof File) {
        const { schedule } = response;
        setRepeat(schedule.repeat);
        setShared(schedule.kind === 'shared');
        if (schedule.kind === 'standalone') setOrder(schedule.worlds);
        else {
          setIndependent(schedule.version === 2);
          if (schedule.version === 2) setServiceGroups(schedule.groups);
          else setLegacyGroups(schedule.groups);
        }
      }
      setResult(response);
    } catch (reason) {
      if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : 'Schedule validation failed.');
    } finally {
      if (!controller.signal.aborted) setPending(false);
    }
  }

  const sessions = repeat * (shared ? groups.length : order.length);
  const guests = sessions * (shared ? groups[0].machines.length : 1);
  const plan = shared ? 'plan-shared --group "$private/group.json"' : 'plan --profile "$private/guest.json" --sha256 "$PIN"';
  return (
    <form className="campaign-editor" aria-label="Campaign schedule" onSubmit={validate}>
      <div className="panel schedule-fields">
        <label className="field">Import schedule JSON
          <input type="file" accept=".json,application/json" aria-describedby="schedule-import-note"
            onChange={event => {
              const file = event.target.files?.[0];
              event.target.value = '';
              if (!file) return;
              invalidate();
              void check(file);
            }} />
        </label>
        <p className="subtle" id="schedule-import-note">
          Choose a saved schedule up to 64 KiB. A valid file replaces this draft. Save edits first.
        </p>
        <div className="toolbar">
          <label className="field">Campaign type
            <select value={shared ? 'shared' : 'standalone'} onChange={event => {
              invalidate();
              setShared(event.target.value === 'shared');
            }}>
              <option value="standalone">Standalone</option>
              <option value="shared">Shared</option>
            </select>
          </label>
          <label className="field">Repetitions
            <select value={repeat} onChange={event => { invalidate(); setRepeat(Number(event.target.value)); }}>
              {[2, 3, 4, 5, 6, 7, 8].map(value => <option key={value}>{value}</option>)}
            </select>
          </label>
        </div>
        {shared ? <>
          <div>
            <label className="schedule-independent">
              <input type="checkbox" checked={independent} aria-describedby="schedule-services-note"
                onChange={event => { invalidate(); setIndependent(event.target.checked); }} />
              Independent services
            </label>
            <p className="subtle" id="schedule-services-note">
              Set DNS, HTTP and HTTPS separately in a v2 schedule. Requires v4 shared enrollment.
              Switching keeps each draft’s machine settings.
            </p>
          </div>
          {independent
            ? <SharedGroups groups={serviceGroups} create={services} change={value => { invalidate(); setServiceGroups(value); }} />
            : <SharedGroups groups={legacyGroups} create={healthy} change={value => { invalidate(); setLegacyGroups(value); }} />}
        </> : <WorldOrder order={order} change={value => { invalidate(); setOrder(value); }} />}
      </div>
      <aside className="panel schedule-review" aria-label="Schedule review">
        <h2>Schedule summary</h2>
        <p>{shared ? `${groups.length} groups` : `${order.length} worlds`} × {repeat} repetitions</p>
        <strong>{result?.session_count ?? sessions} sessions · {result?.guest_count ?? guests} guest runs</strong>
        <p className="subtle">Validation checks the schedule only. It cannot authorize or start a campaign.</p>
        <div className="toolbar">
          <button className="button primary" disabled={pending} type="submit">
            {pending ? 'Validating…' : 'Validate schedule'}
          </button>
          {pending && <button className="button" type="button" onClick={invalidate}>Cancel</button>}
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        <div role="status">{result && <>
          <strong>Schedule validated</strong>
          <p>Schedule SHA-256</p>
          <code>{result.schedule_sha256}</code>
        </>}</div>
        {result && <button className="button" type="button" onClick={() => download(result.schedule)}>Download JSON</button>}
        <h3>CLI preview</h3>
        <p className="subtle">Save the validated JSON with mode 0600 in your private directory before previewing the plan.</p>
        <code>python -m chameleon campaign {plan} --store "$private/objects" --schedule "$private/campaign-schedule.json"</code>
      </aside>
    </form>
  );
}
