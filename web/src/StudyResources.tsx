// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from 'react';
import type { EvidenceSource } from './api';
import type { PinnedEvidenceSelection } from './RunWorkspace';
import { WORLD_LABELS, type StudyRole, type WorldStudy } from './worldStudy';

interface Props {
  study: WorldStudy;
  source: EvidenceSource;
  onEvidence: (selection: PinnedEvidenceSelection) => void;
}

const roleNames = { analysis: 'Analysis', simulator: 'Simulator' };

export function StudyResources({ study, source, onEvidence }: Props) {
  const [role, setRole] = useState<StudyRole>('analysis');
  const maximum = study.worlds.reduce((highest, world) => {
    const value = BigInt(world.resource_summary.roles[role]?.peak_sampled_rss_bytes ?? 0);
    return value > highest ? value : highest;
  }, 0n);

  return <details className="study-resources">
    <summary>Compare QEMU memory and retained evidence</summary>
    <div className="toolbar" role="group" aria-label="QEMU role">
      {(Object.keys(roleNames) as StudyRole[]).map(key =>
        <button type="button" className="button" key={key} aria-pressed={role === key}
          onClick={() => setRole(key)}>{roleNames[key]}</button>)}
    </div>
    <p className="subtle">Each bar shows the largest resident memory sample for this role. Open a run to inspect
      its original peak record. Sampling can miss the lifetime peak.</p>
    <div className="compare-table-scroll study-table" tabIndex={0}>
      <table className="data-table" aria-label={roleNames[role] + ' resource comparison'}>
        <thead><tr>
          <th scope="col">World</th><th scope="col">Sampled runs</th><th scope="col">Samples</th>
          <th scope="col">Runs with CPU delta</th><th scope="col">Peak RSS (bytes)</th>
          <th scope="col">Peak records</th><th scope="col">Retained bytes · all roles</th>
        </tr></thead>
        <tbody>{study.worlds.map(world => {
          const label = WORLD_LABELS[world.name];
          const { roles, retained_bytes: bytes, generation_verification_counts: bindings } = world.resource_summary;
          const row = roles[role];
          const peak = row?.peak_sampled_rss_bytes ?? null;
          const noRole = role === 'simulator' && world.name === 'blackout';
          const omitted = !row || row.status_counts['not-selected'] === world.runs.length;
          return <tr key={world.name}>
            <th scope="row">{label}</th>
            {omitted ? <td colSpan={5} className="subtle">{noRole ? 'No simulator' : 'Collection not selected'}</td> : <>
              <td>
                {row.status_counts.sampled} of {world.runs.length}
                {row.status_counts.unavailable > 0 && <div className="study-warning">{row.status_counts.unavailable} unavailable</div>}
              </td>
              <td>{row.sample_count}</td>
              <td>{row.interval_runs}</td>
              <td className="study-duration mono">{peak === null ? 'Unavailable' : <>
                {BigInt(peak).toLocaleString('en-US')}
                <svg aria-hidden="true" width="120" height="6" viewBox="0 0 120 6">
                  <rect width={maximum ? Number(BigInt(peak) * 12000n / maximum) / 100 : 0} height="6" />
                </svg>
              </>}</td>
              <td><div className="study-peaks">{world.runs.map((run, i) => {
                if (!row.peak_rss_runs.includes(run.experiment_id)) return null;
                const sample = run.qemu_resources.resources[role].peak_rss_sample!;
                return <button type="button" key={run.experiment_id} className="compare-evidence-link"
                  aria-label={`Open ${label} ${role} peak for run ${i + 1}`} title={run.experiment_id}
                  onClick={() => onEvidence({
                    runId: run.experiment_id, manifestSha256: run.manifest_sha256,
                    source: world.name === 'blackout' ? 'primary' : source,
                    eventId: sample.event_id, rawRef: sample.raw_ref,
                  })}>Run {i + 1}</button>;
              })}{peak === null && 'None'}</div>
              {bindings['legacy-unbound'] > 0 && <div className="study-warning">
                {bindings['legacy-unbound']} legacy unbound
              </div>}</td>
            </>}
            <td>{bytes.raw_artifacts.toLocaleString('en-US')} raw
              <div className="subtle">{bytes.normalized_events.toLocaleString('en-US')} normalized</div></td>
          </tr>;
        })}</tbody>
      </table>
    </div>
    <p className="subtle">CPU deltas need two samples in one run. Retained bytes include every run in the world,
      including unmet outcomes. They exclude filesystem overhead and recovery files.</p>
  </details>;
}
