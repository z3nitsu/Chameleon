// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useState } from 'react';
import type { ControllerObservation, ResearchClient } from './api';

type ConfiguredStatus = Extract<ControllerObservation, { configured: true }>;
type Sample =
  | { observation: ControllerObservation; receivedAt: string }
  | { error: string };

const STATUS_LABELS: Record<ConfiguredStatus['status'], string> = {
  'in-progress': 'In progress',
  pending: 'Pending',
  'recovery-required': 'Recovery required',
  'publication-pending': 'Publication pending',
  finished: 'Finished',
  'no-pending-run': 'No pending run',
};

const POLL_INTERVAL_MS = 5000;

export function ControllerWorkspace({ client }: { client: ResearchClient }) {
  const [sample, setSample] = useState<Sample>();
  const [reading, setReading] = useState(true);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const request = new AbortController();
    let timer: number | undefined;
    const schedule = () => {
      timer = window.setTimeout(() => void observe(), POLL_INTERVAL_MS);
    };

    async function observe() {
      if (document.hidden) {
        schedule();
        return;
      }
      setReading(true);
      try {
        const observation = await client.controllerStatus(request.signal);
        if (request.signal.aborted) return;
        setSample({ observation, receivedAt: new Date().toISOString() });
        if (observation.configured) schedule();
      } catch (reason) {
        if (request.signal.aborted) return;
        setSample({ error: reason instanceof Error ? reason.message : 'Controller status is unavailable.' });
        schedule();
      } finally {
        if (!request.signal.aborted) setReading(false);
      }
    }

    void observe();
    return () => {
      request.abort();
      window.clearTimeout(timer);
    };
  }, [client, revision]);

  const observation = sample && 'observation' in sample ? sample.observation : undefined;
  const receivedAt = sample && 'receivedAt' in sample ? sample.receivedAt : undefined;
  const error = sample && 'error' in sample ? sample.error : undefined;

  return (
    <section className="controller-workspace" aria-labelledby="controller-heading">
      <header className="section-head">
        <h1 id="controller-heading">Controller status</h1>
        {observation?.configured !== false && (
          <button type="button" className="button" disabled={reading} onClick={() => setRevision(value => value + 1)}>
            Refresh status
          </button>
        )}
      </header>
      {!sample && <p className="subtle" role="status">Reading the controller journal…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {observation?.configured === false && (
        <p className="subtle">Start the research service with <code>--controller-state</code> to view an enrolled journal.</p>
      )}
      {observation?.configured && (
        <>
          <h2 role="status">{STATUS_LABELS[observation.status]}</h2>
          <dl className="controller-details">
            {observation.record && (
              <>
                <dt>Experiment ID</dt><dd className="mono">{observation.record.run_id}</dd>
                <dt>Fixture</dt><dd>{observation.record.spec.fixture_id}</dd>
                <dt>Started</dt><dd><time dateTime={observation.record.start_utc}>{observation.record.start_utc}</time></dd>
              </>
            )}
            {observation.latest_event && (
              <>
                <dt>Latest recorded phase</dt><dd>{observation.latest_event.phase.replaceAll('-', ' ')}</dd>
                <dt>Phase recorded</dt><dd><time dateTime={observation.latest_event.timestamp_utc}>
                  {observation.latest_event.timestamp_utc}
                </time></dd>
                {observation.latest_event.error && <><dt>Diagnostic</dt><dd>{observation.latest_event.error}</dd></>}
              </>
            )}
            {observation.record && (
              <>
                <dt>Outcome</dt><dd>{observation.record.outcome?.replaceAll('-', ' ') ?? 'Pending'}</dd>
                <dt>Evidence</dt><dd>{observation.record.evidence}</dd>
                <dt>Cleanup</dt><dd>{observation.record.cleanup.replaceAll('-', ' ')}</dd>
              </>
            )}
            <dt>Lease observation</dt><dd>{observation.lease.replaceAll('-', ' ')}</dd>
            <dt>Workspace checked</dt><dd><time dateTime={receivedAt}>{receivedAt}</time></dd>
          </dl>
          <p className="subtle">Use the enrolled preflight to check VM state.</p>
        </>
      )}
    </section>
  );
}
