// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { isDigest, type CampaignMember, type CampaignStatus, type CampaignSummary,
  type ComparisonReport, type ReportDocument, type ResearchClient } from './api';
import { ApplicationIntake } from './ApplicationIntake';
import { CampaignEditor } from './CampaignEditor';
import { ComparisonResults, type CampaignPosition } from './CompareWorkspace';
import { downloadReport } from './downloadReport';
import type { PinnedEvidenceSelection } from './RunWorkspace';
import './campaign-workspace.css';

type Props = {
  client: ResearchClient;
  active: boolean;
  onEvidence: (selection: PinnedEvidenceSelection) => void;
};
type Pair = CampaignSummary['comparisons'][number];
type Machine = CampaignSummary['groups'][number]['machines'][number];

const phases = {
  partial: 'Partial records', attention: 'Needs attention', published: 'Published · unverified', verified: 'Verified snapshot',
};

function groupName(number: number) {
  return number === 1 ? 'Baseline' : 'Candidate ' + (number - 1);
}

function worldName(name: string) {
  return name.split('-').map(word => word[0].toUpperCase() + word.slice(1)).join(' ');
}

function policyDetails(m: Machine) {
  if (m.http_outage) {
    const { first, count } = m.http_outage;
    return `HTTP 503 for ${count} from request ${first} · HTTP 200 from request ${first + count}`;
  }
  if (m.delay_ms === undefined) return '';
  const responses = m.dns_response
    ? `DNS ${m.dns_response === 'address' ? 'address' : 'NXDOMAIN'} · HTTP ${m.http_status} · HTTPS ${m.https_status} · `
    : '';
  return `${responses}${m.delay_ms} ms · ${m.loss_percent}% loss`
    + (m.loss_percent ? ' · seed ' + m.seed : '') + (m.broken ? ' · NXDOMAIN / 503' : '');
}

function RecordedMember({ member, session, onEvidence }: {
  member: CampaignMember; session: number; onEvidence?: Props['onEvidence'];
}) {
  const { run_id: runId, manifest_sha256: manifestSha256, observations: obs } = member;
  return <details className="campaign-member">
    <summary>
      <strong>{member.machine}</strong>
      <span>{member.outcome.replaceAll('-', ' ')} · {member.cleanup.replaceAll('-', ' ')}</span>
      {obs && <span>Requests {obs.requests} · TLS starts {obs.tls_starts ?? 'unrecorded'}</span>}
    </summary>
    {member.run_id && <p>Run <code>{member.run_id}</code></p>}
    {member.service_complete !== null && <p>Service record {member.service_complete ? 'complete' : 'incomplete'}</p>}
    {obs && <p>Responses · {obs.responses_written} written · {obs.responses_dropped} dropped</p>}
    {member.packet_queue && <p>Packets · {member.packet_queue.sent} sent · {member.packet_queue.dropped} dropped
      {' · '}{member.packet_queue.queued} queued</p>}
    {manifestSha256 && <p>Manifest SHA-256 <code>{manifestSha256}</code></p>}
    {onEvidence && runId && manifestSha256 && <button type="button" className="button"
      onClick={() => onEvidence({
        source: 'primary', runId, manifestSha256, campaignMember: { session, machine: member.machine },
        campaignReplayEligible: member.run_ok === true && member.outcome === 'completed'
          && member.cleanup === 'retired' && (member.service_complete === true || member.service_complete === null),
      })}>Open run evidence</button>}
  </details>;
}

function CheckpointDetails({ record }: { record: CampaignSummary }) {
  const { sessions, groups, repeat } = record;
  const next = groups[Math.floor(sessions.length / repeat)];
  const unconfirmed = sessions.flatMap(s => s.members.filter(m => m.cleanup === 'unconfirmed')
    .map(m => 'Session ' + s.number + ' · ' + m.machine));
  return <details className="campaign-recovery">
    <summary>Inspect an interrupted campaign</summary>
    {next ? <p>First missing checkpoint · Session {sessions.length + 1} · {groupName(next.number)}</p>
      : <p>All checkpoints are present. Evidence export or report publication may still be incomplete.</p>}
    {unconfirmed.length > 0 && <p className="error">Cleanup unconfirmed · {unconfirmed.join(', ')}</p>}
    <p>Confirm the controller has stopped. Preserve the output, evidence and run roots. On the Linux host, use
      the original directories and the reviewed plan digest to check the records.</p>
    <code>python -m chameleon campaign diagnose --output "$private/reports" --evidence "$private/evidence" --plan-sha256 "$PLAN"</code>
    <p>To include active journals, supply <code>--journal MACHINE ROOT</code> once for each machine.
      {record.kind === 'standalone' && ' Use application as the machine name.'} Diagnosis cannot confirm that a guest has exited.</p>
    {!next && record.phase === 'partial' && <>
      <h4>Missing reports</h4>
      <p>If diagnosis confirms complete evidence, use a new empty directory and the export digest saved
        at launch. The original campaign digest also works with <code>--campaign-sha256</code> in
        place of <code>--records-sha256</code>.</p>
      <code>python -m chameleon campaign rebuild --output "$private/reports" --evidence "$private/evidence" --destination "$private/rebuilt" --plan-sha256 "$PLAN" --records-sha256 "$RECORDS"</code>
      <p>Verify the rebuilt directory with <code>campaign {record.kind === 'shared' ? 'verify-shared' : 'verify'}</code> and the returned campaign digest. Reconstruction never runs guests.</p>
    </>}
  </details>;
}

function Progress({ record, onEvidence }: { record: CampaignSummary; onEvidence: Props['onEvidence'] }) {
  const { groups, repeat, sessions, phase } = record;
  const total = groups.length * repeat;
  const runs = sessions.flatMap(s => s.members);
  return <section className="panel campaign-progress">
    <div className="section-head">
      <div>
        <h2>{record.kind === 'shared' ? 'Shared services' : 'Standalone worlds'}</h2>
        <p className="subtle">{groups.length} groups × {repeat} repetitions
          {record.kind === 'shared' && ' · ' + record.layer + ' shaping'}</p>
      </div>
      <strong className={'campaign-phase ' + phase} role="status">{phases[phase]}</strong>
    </div>
    <div className="campaign-count">
      <strong>{sessions.length} of {total} sessions recorded</strong>
      <span>{runs.filter(m => m.cleanup === 'retired').length} of {total * groups[0].machines.length} guests retired</span>
    </div>
    <progress max={total} value={sessions.length} aria-label="Recorded sessions" />
    {phase === 'attention' && <p className="error">A guest or service record is incomplete. Check the controller and recovery records before continuing.</p>}
    {phase !== 'verified' && <p className="subtle">Checkpoints are provisional. They cannot establish that the controller is still running.</p>}
    {(phase === 'partial' || phase === 'attention') && <CheckpointDetails record={record} />}
    <details className="campaign-pins">
      <summary>Reviewed digests</summary>
      <p>Plan SHA-256 <code>{record.plan_sha256}</code></p>
      {record.kind === 'shared' && groups.map(g =>
        <p key={g.number}>{groupName(g.number)} · Group {g.number} SHA-256 <code>{g.plan_sha256}</code></p>)}
      {record.campaign_sha256 && <p>Campaign SHA-256 <code>{record.campaign_sha256}</code></p>}
    </details>
    {groups.map(group => (
      <section className="campaign-group" key={group.number} aria-label={groupName(group.number)}>
        <div>
          <h3>{groupName(group.number)}</h3>
          {group.machines.map(m => <div className="campaign-policy" key={m.machine}>
            <strong>{record.kind === 'shared' && m.machine + ' · '}{worldName(m.world)}</strong>
            {m.delay_ms !== undefined && <p>{policyDetails(m)}</p>}
          </div>)}
        </div>
        <div className="campaign-sessions">
          {Array.from({ length: repeat }, (_, i) => {
            const index = (group.number - 1) * repeat + i;
            const session = sessions[index];
            return <div className="campaign-session" key={i}>
              <div className="campaign-session-label">Session {index + 1}
                {session?.session && <details>
                  <summary><code>{session.session.slice(0, 8)}</code></summary>
                  <code>{session.session}</code>
                </details>}
              </div>
              {session ? session.members.map(m => <RecordedMember key={m.machine} member={m}
                session={session.number} onEvidence={phase === 'verified' ? onEvidence : undefined} />)
                : <span className="subtle">No checkpoint</span>}
            </div>;
          })}
        </div>
      </section>
    ))}
  </section>;
}

function ComparisonPicker({ record, reset, inspect }: {
  record: CampaignSummary;
  reset: () => void;
  inspect: (pair: Pair) => void;
}) {
  const roster = record.groups[0].machines;
  const [machine, setMachine] = useState(roster[0].machine);
  const [group, setGroup] = useState(2);
  const index = roster.findIndex(m => m.machine === machine);
  const selected = record.comparisons.find(p => p.machine === machine && p.candidate_group === group);
  return <>
    <p className="subtle">{record.comparisons.length} comparisons · Inspect a pair to recompute the report and check its digest.</p>
    <div className="toolbar campaign-picker">
      <label className="field">Machine
        <select value={machine} onChange={e => { reset(); setMachine(e.target.value); }}>
          {roster.map(m => <option key={m.machine} value={m.machine}>{m.machine}</option>)}
        </select>
      </label>
      <label className="field">Candidate condition
        <select value={group} onChange={e => { reset(); setGroup(Number(e.target.value)); }}>
          {record.groups.slice(1).map(g => <option key={g.number} value={g.number}>
            {groupName(g.number)} · {worldName(g.machines[index].world)}
          </option>)}
        </select>
      </label>
      <button type="button" className="button primary" disabled={!selected}
        onClick={() => selected && inspect(selected)}>Inspect comparison</button>
    </div>
    <div className="campaign-selection" aria-live="polite">
      <strong>{machine}</strong>
      {[1, group].map(number => {
        const m = record.groups[number - 1].machines[index];
        return <p key={number}>{groupName(number)} · {worldName(m.world)}
          {m.delay_ms !== undefined && ' · ' + policyDetails(m)}</p>;
      })}
    </div>
  </>;
}

function Comparisons({ client, record, onEvidence }: Pick<Props, 'client' | 'onEvidence'> & { record: CampaignSummary }) {
  const [pair, setPair] = useState<Pair | null>(null);
  const [verified, setVerified] = useState<{
    document: ReportDocument<ComparisonReport>;
    positions: ReadonlyMap<string, CampaignPosition>;
  }>();
  const document = verified?.document;
  const [error, setError] = useState('');
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  function reset() {
    request.current?.abort();
    setVerified(undefined);
    setPair(null);
    setError('');
  }

  async function inspect(selection: Pair) {
    reset();
    const controller = new AbortController();
    request.current = controller;
    setPair(selection);
    const cohort = (group: number) => record.sessions.filter(s => s.group === group)
      .map(s => ({ session: s, member: s.members.find(m => m.machine === selection.machine)! }));
    const baseline = cohort(selection.baseline_group);
    const candidate = cohort(selection.candidate_group);
    const ids = (rows: typeof baseline) => rows.map(({ member }) => member.run_id!);
    try {
      const result = await client.compare(ids(baseline), ids(candidate), controller.signal);
      const positions = new Map<string, CampaignPosition>();
      const network = result.report.application_network;
      const matches = (scheduled: typeof baseline, runs: ComparisonReport['baseline']['runs']) =>
        runs.length === record.repeat && scheduled.length === runs.length && scheduled.every(({ session, member }, index) => {
          const run = runs.find(row => row.experiment_id === member.run_id);
          if (!run || run.manifest_sha256 !== member.manifest_sha256 || positions.has(run.experiment_id)) return false;
          if (network) {
            const row = network.runs.find(row => row.experiment_id === run.experiment_id);
            if (record.kind !== 'shared' || network.machine !== member.machine || network.layer !== record.layer
              || !row || row.session !== session.session || row.group_sha256 !== record.groups[session.group - 1].plan_sha256) return false;
          }
          positions.set(run.experiment_id, { session: session.number, repetition: index + 1, machine: member.machine });
          return true;
        });
      if (result.sha256 !== selection.report_sha256 || !matches(baseline, result.report.baseline.runs)
        || !matches(candidate, result.report.candidate.runs)) {
        throw new Error('The recomputed report differs from the verified campaign.');
      }
      if (!controller.signal.aborted) setVerified({ document: result, positions });
    } catch (reason) {
      if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : 'Comparison failed.');
    }
  }

  function openEvidence(selection: PinnedEvidenceSelection) {
    if (!document) return;
    const { baseline, candidate } = document.report;
    const eligible = [...baseline.runs, ...candidate.runs].some(run =>
      run.experiment_id === selection.runId && run.manifest_sha256 === selection.manifestSha256
      && run.outcome === 'completed' && run.cleanup === 'verified'
      && run.evidence_status === 'complete' && Number.isInteger(run.exit_code));
    onEvidence({ ...selection, campaignReplayEligible: eligible });
  }

  return <div className="compare-workspace">
    <section className="panel campaign-comparisons">
      <h2>Cross-world comparisons</h2>
      {record.comparisons.length > 2 ? <ComparisonPicker record={record} reset={reset} inspect={inspect} /> : <>
        <p className="subtle">Select a candidate to recompute its comparison against the baseline and check the report digest.</p>
        <div className="toolbar">{record.comparisons.map(item =>
          <button type="button" key={item.candidate_group + '/' + item.machine} className="button"
            aria-pressed={item === pair} onClick={() => inspect(item)}>
            {groupName(item.candidate_group)} · {record.kind === 'shared' ? item.machine
              : worldName(record.groups[item.candidate_group - 1].machines[0].world)}
          </button>)}</div>
      </>}
      {error && <p role="alert" className="error">{error}</p>}
      {pair && !document && !error && <p role="status">Checking report and manifests…</p>}
      {document && <p>Verified report <code>{document.sha256}</code></p>}
    </section>
    {document && <ComparisonResults key={document.sha256} client={client} report={document.report}
      positions={verified.positions} candidateSource="primary" onEvidence={openEvidence} onExport={() => downloadReport(document, 'comparison')} />}
  </div>;
}

function Monitor({ active, client, onEvidence, design }: Props & { design: () => void }) {
  const [status, setStatus] = useState<CampaignStatus>();
  const [pin, setPin] = useState('');
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const [verifying, setVerifying] = useState(false);
  const check = useRef<AbortController | null>(null);
  const phase = status?.configured ? status.phase : undefined;
  const polling = active && !verifying && phase !== 'verified' && phase !== 'published';
  useEffect(() => () => check.current?.abort(), []);

  useEffect(() => {
    if (!polling) return;
    const controller = new AbortController();
    let timer: number | undefined;
    async function read() {
      try {
        const value = await client.campaignStatus(controller.signal);
        if (controller.signal.aborted) return;
        setStatus(value);
        setError('');
        if (!value.configured || value.phase === 'published') return;
      } catch (reason) {
        if (controller.signal.aborted) return;
        setStatus(undefined);
        setError(reason instanceof Error ? reason.message : 'Campaign status unavailable.');
      }
      timer = window.setTimeout(read, 4000);
    }
    read();
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [client, polling, attempt]);

  function refresh() {
    check.current?.abort();
    setStatus(undefined);
    setError('');
    setPin('');
    setVerifying(false);
    setAttempt(n => n + 1);
  }

  async function verify(event: FormEvent) {
    event.preventDefault();
    if (verifying || !status?.configured || status.phase !== 'published' || !isDigest(pin)) return;
    const controller = new AbortController();
    check.current = controller;
    setVerifying(true);
    setError('');
    try {
      const value = await client.verifyCampaign(pin, controller.signal);
      if (value.plan_sha256 !== status.plan_sha256) throw new Error('The reviewed plan has changed.');
      if (!controller.signal.aborted) setStatus(value);
    } catch (reason) {
      if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : 'Campaign verification failed.');
    } finally {
      if (!controller.signal.aborted) setVerifying(false);
    }
  }

  return <div className="campaign-monitor">
    <div className="section-head">
      <p className="subtle">{phase === 'verified' ? 'Refresh to discard this snapshot and check the current records.'
        : phase === 'published' ? 'The controller published a campaign index.' : status?.configured
          ? 'Checking for new session records every 4 seconds.' : 'Read-only campaign monitor'}</p>
      <button type="button" className="button" onClick={refresh}>Refresh records</button>
    </div>
    {error && <p role="alert" className="error">{error}</p>}
    {!status && !error && <p role="status">Reading campaign records…</p>}
    {status?.configured === false && <section className="panel campaign-start">
      <h2>Connect a campaign</h2>
      <p>Design a schedule here, then preview the plan in the CLI. To monitor a run, serve its dedicated evidence and
        report directories with the reviewed plan digest.</p>
      <code>python -m chameleon research serve "$private/evidence" --workspace --campaign-root "$private/reports" --campaign-plan-sha256 "$PLAN"</code>
      <button type="button" className="button primary" onClick={design}>Design a schedule</button>
    </section>}
    {status?.configured && (status.phase === 'waiting'
      ? <section className="panel campaign-start"><h2>Waiting for plan</h2><code>{status.plan_sha256}</code></section>
      : <>
        {status.phase === 'published' && <form className="panel campaign-verify" onSubmit={verify}>
          <label className="field">Campaign SHA-256
            <input value={pin} spellCheck={false} autoComplete="off" disabled={verifying}
              onChange={e => { setPin(e.target.value.trim()); setError(''); }} placeholder="64 lowercase hexadecimal characters" />
          </label>
          <button className="button primary" type="submit" disabled={verifying || !isDigest(pin)}>
            {verifying ? 'Verifying…' : 'Verify campaign'}</button>
          <p className="subtle">Use the digest you saved independently when the run finished. Verification checks every bundle and rebuilds the reports.</p>
        </form>}
        {status.phase === 'verified' && <Comparisons record={status} client={client} onEvidence={onEvidence} />}
        <Progress record={status} onEvidence={onEvidence} />
      </>)}
  </div>;
}

export function CampaignWorkspace({ client, active, onEvidence }: Props) {
  const [view, setView] = useState<'Monitor' | 'Intake' | 'Design'>('Monitor');
  return <div className="campaign-workspace">
    <div className="section-head">
      <div><h1>Campaigns</h1><p className="subtle">Plan repeated experiments and compare behavior across network conditions.</p></div>
      <div className="campaign-modes" role="group" aria-label="Campaign view">
        {(['Monitor', 'Intake', 'Design'] as const).map(name => (
          <button key={name} type="button" aria-pressed={view === name} onClick={() => setView(name)}>{name}</button>
        ))}
      </div>
    </div>
    {view === 'Intake' && <ApplicationIntake />}
    <div hidden={view !== 'Design'}><CampaignEditor client={client} /></div>
    <div hidden={view !== 'Monitor'}>
      <Monitor client={client} active={active && view === 'Monitor'} onEvidence={onEvidence} design={() => setView('Design')} />
    </div>
  </div>;
}
