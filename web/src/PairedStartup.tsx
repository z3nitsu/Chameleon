// SPDX-License-Identifier: GPL-3.0-or-later
import { useMemo, useState } from 'react';
import type { EvidenceSource, RawReference, ResearchClient } from './api';
import { useLoad, visibleText } from './runEvidence';
import './paired-startup.css';

type Report = Awaited<ReturnType<ResearchClient['pairedStartup']>>;

const summaries = {
  unavailable: 'This run has no sealed simulator startup evidence.',
  'guest-only': 'Guest readiness frames were retained without a host admission record.',
  admitted: 'The startup index records host admission without qualification pins.',
  qualified: 'The startup index records three qualification pins. External reports and controller journals remain unchecked.',
};

function Qualification({ record }: { record: NonNullable<Report['qualification']> }) {
  const pins = [
    ['Initial link control', record.before_run_id, record.before_report_sha256],
    ['Paused qualification', record.paused_run_id, record.paused_report_sha256],
    ['Final link control', record.after_run_id, record.after_report_sha256],
  ];
  const gap = BigInt(record.link_started_ns) - BigInt(record.finished.observed_at_ns);
  return <>
    <ol className="startup-pins" role="list" aria-label="Recorded qualification sequence">
      {pins.map(([label, id, digest], index) => <li key={id}>
        <span className="startup-step" aria-hidden="true">{index + 1}</span>
        <strong>{label}</strong>
        <dl>
          <dt>Run ID</dt><dd>{id}</dd>
          <dt>Report SHA-256</dt><dd>{digest}</dd>
        </dl>
      </li>)}
    </ol>
    <p>Link inspection began <strong className="mono">{gap.toString()} ns</strong> after the final control finished.</p>
  </>;
}

function locator({ artifact_id, offset, length }: RawReference) {
  return `${visibleText(artifact_id)} · offset ${offset} · ${length} bytes`;
}

function StartupReport({ report }: { report: Report }) {
  const { admission, qualification, startup } = report;
  return <>
    <p>{summaries[report.status]}</p>
    {qualification && <Qualification record={qualification} />}
    <p className="subtle">These records cannot establish current containment or authorize a launch or replay.</p>
    <details>
      <summary>Evidence details</summary>
      <dl className="startup-facts">
        <dt>Evidence source</dt><dd>{report.source}</dd>
        <dt>Experiment ID</dt><dd>{report.experiment_id}</dd>
        <dt>Manifest SHA-256</dt><dd>{report.manifest_sha256}</dd>
        <dt>Deployment SHA-256</dt><dd>{report.deployment_sha256}</dd>
        <dt>World SHA-256</dt><dd>{report.world_sha256}</dd>
        {startup && <>
          <dt>Startup prefix</dt><dd>{startup.prefix_bytes} bytes</dd>
          <dt>Prefix SHA-256</dt><dd>{startup.prefix_sha256}</dd>
          <dt>Index SHA-256</dt><dd>{startup.index_sha256}</dd>
          <dt>Link frame</dt><dd>{locator(startup.link)}</dd>
          <dt>Service frame</dt><dd>{locator(startup.service)}</dd>
        </>}
        {admission && <>
          <dt>Host admission version</dt><dd>{admission.version}</dd>
          <dt>Before-start SHA-256</dt><dd>{admission.before_start_sha256}</dd>
          <dt>Readiness SHA-256</dt><dd>{admission.readiness_sha256}</dd>
          <dt>Provider SHA-256</dt><dd>{admission.provider_sha256}</dd>
          <dt>Host policy SHA-256</dt><dd>{admission.host_policy_sha256}</dd>
        </>}
        {qualification && <>
          <dt>Ruleset SHA-256</dt><dd>{qualification.ruleset_sha256}</dd>
          <dt>Host boot ID</dt><dd>{qualification.finished.clock.boot_id}</dd>
          <dt>Time namespace device</dt><dd>{qualification.finished.clock.time_namespace_device}</dd>
          <dt>Time namespace inode</dt><dd>{qualification.finished.clock.time_namespace_inode}</dd>
          <dt>Final control end (monotonic)</dt><dd>{qualification.finished.observed_at_ns} ns</dd>
          <dt>Link inspection start (monotonic)</dt><dd>{qualification.link_started_ns} ns</dd>
        </>}
      </dl>
    </details>
    {startup && <details>
      <summary>Original startup index (JSON)</summary>
      <pre className="run-preview run-preview-text" role="region" tabIndex={0} aria-label="Sealed startup index">
        {visibleText(startup.index_json)}
      </pre>
    </details>}
  </>;
}

export function PairedStartup({ client, runId, manifest, source }: {
  client: ResearchClient; runId: string; manifest: string; source: EvidenceSource;
}) {
  const [retry, setRetry] = useState(0);
  const request = useMemo(() => (signal: AbortSignal) => client.pairedStartup(runId, manifest, source, signal),
    [client, runId, manifest, source, retry]);
  const result = useLoad(request);
  return <section className="paired-startup" aria-label="Paired startup">
    <h3>Paired startup</h3>
    {result.phase === 'ready' ? <StartupReport report={result.value} />
      : result.phase === 'error' ? <div className="run-request-error">
        <p className="error" role="alert">{visibleText(result.message)}</p>
        <button className="button" type="button" onClick={() => setRetry(count => count + 1)}>Retry startup inspection</button>
      </div> : <p className="subtle" role="status">Inspecting sealed startup evidence…</p>}
  </section>;
}
