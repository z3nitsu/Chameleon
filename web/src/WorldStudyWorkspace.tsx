// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useRef, useState, type FormEvent, type Ref } from 'react';
import {
  isDigest, type EvidenceSource, type FixtureReceiptKind, type RecordedInteger,
  type RecordedWorldSelection, type ReportDocument, type ResearchClient,
} from './api';
import { downloadReport } from './downloadReport';
import { useFixtureInspection } from './FixtureInspection';
import { FixtureNetworkCorroboration } from './FixtureNetworkCorroboration';
import type { PinnedEvidenceSelection } from './RunWorkspace';
import {
  networkForRun, RESULT_LABELS, reviewStudy, WORLD_LABELS, type StudyRun, type StudyWorld, type WorldStudy,
} from './worldStudy';
import { StudyResources } from './StudyResources';
import './world-study.css';

interface Props {
  client: ResearchClient;
  onEvidence: (selection: PinnedEvidenceSelection) => void;
  onOpenWorld: (selection: RecordedWorldSelection) => void;
}

type Selection = { world: StudyWorld; run: StudyRun };
type Verification = { status: 'loading' } | { status: 'failed'; message: string }
  | { status: 'ready'; result: ReportDocument<WorldStudy>; source: EvidenceSource };

const receiptNames: Record<FixtureReceiptKind, string> = { dns: 'DNS', http: 'HTTP', terminal: 'exit' };

function seconds(value: RecordedInteger) {
  const us = BigInt(value);
  return String(us / 1000000n) + '.' + String(us % 1000000n).padStart(6, '0') + ' s';
}

function ProtocolCounts({ world, kind }: { world: StudyWorld; kind: 'dns' | 'http' }) {
  const { counts, expected_code: code } = world.protocols[kind];
  const expected = code === null ? 'Unavailable' : (kind === 'dns' ? 'RCODE ' : 'HTTP ') + code;
  return <td>
    <div>{expected}</div>
    {(Object.keys(RESULT_LABELS) as (keyof typeof RESULT_LABELS)[]).map(status => counts[status] > 0 &&
      <div key={status} className={status === 'not-met' || status === 'recorded-timeout' ? 'study-warning' : 'subtle'}>
        {counts[status]} {RESULT_LABELS[status]}
      </div>)}
  </td>;
}

function OutcomeTable({ study, selected, choose }: {
  study: WorldStudy; selected: StudyWorld; choose: (selection: Selection) => void;
}) {
  const longest = study.worlds.map(world => world.runs.reduce((max, run) => {
    const duration = BigInt(run.timing.recorded_wall_duration_us);
    return duration > max ? duration : max;
  }, 0n));
  const scale = Math.max(1, ...longest.map(Number));
  return <div className="compare-table-scroll study-table" tabIndex={0}>
    <table className="data-table" aria-label="World outcomes">
      <thead><tr>
        <th scope="col">World</th><th scope="col">Runs</th><th scope="col">DNS target</th>
        <th scope="col">HTTP target</th><th scope="col">Longest run</th><th scope="col">Result</th>
      </tr></thead>
      <tbody>{study.worlds.map((world, index) => {
        const label = WORLD_LABELS[world.name];
        return <tr key={world.name} className={selected === world ? 'study-selected' : undefined}>
          <th scope="row">
            <button type="button" className="compare-evidence-link" aria-pressed={world === selected}
              aria-label={'View ' + label} onClick={() => choose({ world, run: world.runs[0] })}>{label}</button>
          </th>
          <td>{world.runs.length}</td>
          <ProtocolCounts kind="dns" world={world} />
          <ProtocolCounts kind="http" world={world} />
          <td className="study-duration">
            <span className="mono">{seconds(String(longest[index]))}</span>
            <svg aria-hidden="true" width="120" height="6" viewBox="0 0 120 6">
              <rect width={120 * Number(longest[index]) / scale} height="6" />
            </svg>
          </td>
          <td className={world.recorded_outcomes_met ? 'study-met' : 'study-warning'}>
            {world.recorded_outcomes_met ? 'Met' : 'Unmet'}
          </td>
        </tr>;
      })}</tbody>
    </table>
  </div>;
}

const intervalReasons: Record<string, string> = {
  'missing-role': 'No role record',
  'not-selected': 'Collector not selected',
  unavailable: 'Samples unavailable',
  'unbound-generation': 'Process identity unverified',
  'missing-interval': 'Insufficient samples',
};

function IntervalCheck({ study, inspect }: { study: WorldStudy; inspect: (selection: Selection) => void }) {
  if (!study.resource_intervals_required) return null;
  const runs = new Map(study.worlds.flatMap(world => world.runs.map((run, i) =>
    [run.experiment_id, { world, run, number: i + 1 }] as const)));
  return <section className="study-intervals" aria-label="QEMU interval check">
    <p className={study.ok ? 'study-met' : 'study-warning'}>
      {study.ok ? 'All study requirements met' : 'Study requirements unmet'}
    </p>
    <h3 className={study.resource_intervals_met ? 'study-met' : 'study-warning'}>
      {study.resource_intervals_met ? 'All required QEMU intervals measured' : 'QEMU interval requirement unmet'}
    </h3>
    <p className="subtle">Each analysis and simulator process needs two or more samples tied to the admitted process,
      a positive time span and a measured CPU delta. Blackout requires analysis only.</p>
    {!!study.resource_interval_issues?.length && <div className="study-issues">
      {study.resource_interval_issues.map(({ experiment_id: id, role, reason }) => {
        const { world, run, number } = runs.get(id)!;
        return <button className="button" type="button" key={id + role} onClick={() => inspect({ world, run })}>
          <strong>{WORLD_LABELS[world.name]} {number} / {role}</strong>
          <span>{intervalReasons[reason]}</span>
        </button>;
      })}
    </div>}
  </section>;
}

function StudyRunDetails({ client, onEvidence, onOpenWorld, source, world, run, measurements }: Props & Selection & {
  source: EvidenceSource; measurements: Ref<HTMLDetailsElement>;
}) {
  const { inspect, inspector } = useFixtureInspection(client, 'Study original bytes');
  const pin = { runId: run.experiment_id, manifestSha256: run.manifest_sha256, source };
  const target = { run: pin.runId, manifestSha256: pin.manifestSha256, source, context: WORLD_LABELS[world.name] };
  const exit = run.trace_exit;
  const resources = run.qemu_resources;
  const roles = Object.entries(resources.resources);
  const binding = resources.paired_generation_verification ?? resources.zero_nic_generation_verification;
  return <section className="study-run" aria-label="Selected study run">
    <div className="section-head">
      <div>
        <h3>{WORLD_LABELS[world.name]} · {run.matches ? 'Run matched' : 'Run did not match'}</h3>
        <p className="subtle">{source === 'primary' ? 'Primary' : 'Candidate'} evidence · <code>{pin.runId}</code></p>
      </div>
      <div className="toolbar">
        {exit && <button type="button" className="button" onClick={() => onEvidence({
          ...pin, eventId: exit.event_id, rawRef: exit.raw_ref,
        })}>Open exit event</button>}
        <button type="button" className="button" onClick={() => onOpenWorld({
          runId: pin.runId, worldSha256: world.world_sha256, source,
        })}>Open recorded world</button>
      </div>
    </div>
    {run.issues.map(issue => <p key={issue} className="study-warning">{issue.replaceAll('-', ' ')}</p>)}
    <p>Outcome {run.outcome} · Cleanup {run.cleanup} · Evidence {run.evidence_status} · Exit {run.recorded_exit_code ?? 'unknown'}
      {' '} (expected {run.expected_exit_code ?? 'unknown'})</p>
    <p>DNS {RESULT_LABELS[run.dns.status]} · HTTP {RESULT_LABELS[run.http.status]} · Recorded duration {seconds(run.timing.recorded_wall_duration_us)}</p>
    <div className="toolbar study-receipts">
      {(Object.keys(receiptNames) as FixtureReceiptKind[]).map(id => {
        const receipt = run.fixture_receipts[id];
        const label = receiptNames[id] + ' receipt';
        return receipt ? <button type="button" key={id} className="compare-evidence-link"
          onClick={() => inspect({ ...target, label, locator: receipt.raw_ref, reference: { kind: 'receipt', id } })}>
          Inspect {label}
        </button> : <span key={id} className="subtle">Missing {label}</span>;
      })}
    </div>
    <FixtureNetworkCorroboration report={networkForRun(run)}
      inspectEvent={(ref, label) => inspect({ ...target, label, locator: ref.raw_ref, reference: { kind: 'event', id: ref.event_id } })}
      inspectSynAck={locator => inspect({ ...target, label: 'TAP SYN-ACK', locator, reference: { kind: 'syn-ack', id: 'syn-ack' } })} />
    <details className="study-measurements" ref={measurements}>
      <summary>Timing, QEMU samples and evidence identity</summary>
      <p>Controller UTC window · <code>{run.timing.started_at}</code> to <code>{run.timing.ended_at}</code></p>
      {binding && <p>Process identity · {binding}</p>}
      {roles.length === 0 ? <p className="subtle">No QEMU samples selected for this run.</p> :
        <div className="compare-table-scroll">
          <table className="data-table" aria-label="Run resource measurements">
            <thead><tr><th>Role</th><th>Samples</th><th>Interval (ns)</th><th>CPU delta (ns)</th><th>Peak sampled RSS (bytes)</th><th>Record</th></tr></thead>
            <tbody>{roles.map(([role, row]) => {
              const peak = row.peak_rss_sample;
              return <tr key={role}>
                <th scope="row">{role}</th>
                <td>{row.sample_count || row.status.replaceAll('-', ' ')}</td>
                <td>{row.sample_interval_ns ?? 'Unavailable'}</td>
                <td>{row.cpu_counter_delta_ns ?? 'Unavailable'}</td><td>{row.peak_sampled_rss_bytes ?? 'Unavailable'}</td>
                <td>{peak && <button type="button" className="compare-evidence-link" onClick={() => inspect({
                  ...target, label: role + ' peak RSS', locator: peak.raw_ref, reference: { kind: 'event', id: peak.event_id },
                })}>Inspect {role} peak</button>}</td>
              </tr>;
            })}</tbody>
          </table>
        </div>}
      <p className="subtle">CPU deltas span each role’s own sample window. Samples can miss the lifetime memory peak.</p>
      <p>Retained bytes · {resources.retained_bytes.raw_artifacts} raw · {resources.retained_bytes.normalized_events} normalized</p>
      <p>Manifest SHA-256 · <code>{pin.manifestSha256}</code></p>
      <p>World SHA-256 · <code>{world.world_sha256}</code></p>
    </details>
    {inspector}
  </section>;
}

function StudyResults({ result, source, ...props }: Props & { result: ReportDocument<WorldStudy>; source: EvidenceSource }) {
  const study = result.report;
  const met = study.worlds.filter(item => item.recorded_outcomes_met).length;
  const initial = study.worlds.find(item => !item.recorded_outcomes_met) ?? study.worlds[0];
  const [selected, choose] = useState<Selection & { inspectIntervals?: boolean }>({ world: initial, run: initial.runs[0] });
  const { world, run } = selected;
  const measurements = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    if (!selected.inspectIntervals || !measurements.current) return;
    measurements.current.open = true;
    measurements.current.querySelector('summary')?.focus();
    measurements.current.scrollIntoView({ block: 'start' });
  }, [selected]);
  return <section className="study-results" aria-label="Verified study">
    <div className="section-head">
      <div>
        <h2 role="status">{met} of 5 worlds met their recorded expectations</h2>
        <p className="subtle">{study.timing_summary.run_count} verified runs · {study.fixture.id} · Controller wall time includes preparation</p>
      </div>
      <button type="button" className="button" onClick={() => downloadReport(result, 'world-study')}>Export study JSON</button>
    </div>
    <IntervalCheck study={study} inspect={item => choose({ ...item, inspectIntervals: true })} />
    <OutcomeTable study={study} selected={world} choose={choose} />
    <StudyResources study={study} source={source} onEvidence={props.onEvidence} />
    {world.issues.map(issue => <p key={issue} className="study-warning"><strong>{WORLD_LABELS[world.name]}</strong> · {issue}</p>)}
    {world.runs.length > 1 && <label className="field study-run-choice">
      {WORLD_LABELS[world.name]} run
      <select value={run.experiment_id} onChange={event => choose({ world, run: world.runs[event.target.selectedIndex] })}>
        {world.runs.map((item, index) => <option key={item.experiment_id} value={item.experiment_id}>
          {index + 1} · {item.experiment_id} · {seconds(item.timing.recorded_wall_duration_us)} · {item.matches ? 'Matched' : 'Unmet'}
        </option>)}
      </select>
    </label>}
    <StudyRunDetails measurements={measurements} key={run.experiment_id} {...props} world={world} run={run}
      source={world.name === 'blackout' ? 'primary' : source} />
    <details className="study-scope">
      <summary>Report identity and interpretation limits</summary>
      <p>Plan SHA-256 · <code>{study.plan_sha256}</code></p>
      <p>Report SHA-256 · <code>{result.sha256}</code></p>
      <p>Fixture SHA-256 · <code>{study.fixture.sha256}</code></p>
      <ul>{study.limitations.map(line => <li key={line}>{line}</li>)}</ul>
    </details>
  </section>;
}

export function WorldStudyWorkspace(props: Props) {
  const [file, setFile] = useState<File>();
  const [pin, setPin] = useState('');
  const [source, setSource] = useState<EvidenceSource>('primary');
  const [requireIntervals, setRequireIntervals] = useState(false);
  const [verification, setVerification] = useState<Verification>();
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), [props.client]);

  function clear() {
    pending.current?.abort();
    pending.current = null;
    setVerification(undefined);
  }

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    clear();
    if (!file || !isDigest(pin)) {
      setVerification({ status: 'failed', message: 'Choose a study plan and enter its 64-digit lowercase SHA-256.' });
      return;
    }
    const controller = new AbortController();
    pending.current = controller;
    setVerification({ status: 'loading' });
    try {
      const result = await reviewStudy(props.client, file, pin, source, controller.signal, requireIntervals);
      if (!controller.signal.aborted) setVerification({ status: 'ready', result, source });
    } catch (error) {
      if (!controller.signal.aborted) setVerification({
        status: 'failed', message: error instanceof Error ? error.message : 'Unable to verify the selected study.',
      });
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  }

  return <section className="compare-workspace world-study" aria-label="World study">
    <div>
      <h1>World study</h1>
      <p className="subtle">Compare recorded DNS and HTTP outcomes across five worlds using the same network fixture.</p>
    </div>
    <form className="study-form" onSubmit={verify}>
      <label className="field">Study plan
        <input type="file" accept=".json,application/json" onChange={event => {
          clear();
          setFile(event.target.files?.[0]);
          setPin('');
        }} />
      </label>
      <label className="field">Plan SHA-256
        <input type="text" className="mono" autoComplete="off" spellCheck={false} placeholder="Canonical digest"
          value={pin} onChange={event => { clear(); setPin(event.target.value.trim()); }} />
      </label>
      <label className="field">Connected runs
        <select value={source} onChange={event => { clear(); setSource(event.target.value === 'candidate' ? 'candidate' : 'primary'); }}>
          <option value="primary">Primary evidence root</option>
          <option value="candidate">Candidate evidence root</option>
        </select>
      </label>
      <button className="button primary" type="submit" disabled={verification?.status === 'loading'}>Verify study</button>
      <label className="study-requirement">
        <input type="checkbox" checked={requireIntervals} onChange={event => {
          clear();
          setRequireIntervals(event.target.checked);
        }} />
        Require QEMU intervals
      </label>
    </form>
    {!verification && <div className="study-help">
      <h2>Review a saved selection</h2>
      <p>Choose the version 1 JSON plan from <code>chameleon evidence prepare-world-repeatability</code> and enter the canonical digest you kept separately.</p>
      <p>Blackout uses the primary evidence root. Choose the candidate root if it holds the other four worlds.</p>
    </div>}
    {verification?.status === 'loading' && <p role="status">Verifying selected manifests and original evidence…</p>}
    {verification?.status === 'failed' && <p className="error" role="alert">{verification.message}</p>}
    {verification?.status === 'ready' && <StudyResults {...props} result={verification.result} source={verification.source} />}
  </section>;
}
