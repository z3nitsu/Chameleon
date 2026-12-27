// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useMemo, useState } from 'react';
import type { EvidenceSource, ResearchClient, ResearchEvent } from './api';
import { FILE_PAGE_SIZE, matchesFileEvent, type FileActivity, type FileActivityRecord } from './fileActivity';
import { matchesProcessEvent } from './processTree';
import { useLoad, visibleText } from './runEvidence';
import './file-activity.css';

export type FileFocus = { kind: 'path' | 'process'; event: ResearchEvent };

interface Props {
  client: ResearchClient;
  runId: string;
  manifest: string;
  source: EvidenceSource;
  kind: string;
  collector: string;
  search: string;
  selectedId?: string;
  focus?: FileFocus;
  onFocus: (focus?: FileFocus) => void;
  onSelect: (event: ResearchEvent, button: HTMLButtonElement) => void;
  onClear: () => void;
}

function spelling(value: unknown): string {
  // Escape literal backslashes too, so a control character and its escaped spelling stay distinct.
  return visibleText(JSON.stringify(value).slice(1, -1));
}

function inFocus({ event, process_start }: FileActivityRecord, focus?: FileFocus) {
  if (!focus) return true;
  const anchor = focus.event;
  if (focus.kind === 'process') return process_start?.event_id === anchor.event_id;
  return event.collector.id === anchor.collector.id && event.collector.version === anchor.collector.version
    && event.payload.path === anchor.payload.path;
}

function anchorState(activity: FileActivity, focus?: FileFocus) {
  if (!focus) return 'verified';
  const anchor = focus.event;
  for (const { event, process_start } of activity.records) {
    if (event.event_id === anchor.event_id) {
      return focus.kind === 'path' && matchesFileEvent(anchor, event) ? 'verified' : 'conflict';
    }
    if (process_start?.event_id === anchor.event_id) {
      return focus.kind === 'process' && matchesProcessEvent(anchor, process_start) ? 'verified' : 'conflict';
    }
    if (event.collector.id === anchor.collector.id && (event.collector.version !== anchor.collector.version
      || (focus.kind === 'path' && BigInt(event.source_sequence) >= BigInt(anchor.source_sequence)))) return 'conflict';
  }
  // Only a timeline or comparison can select a file outside the loaded prefix.
  return focus.kind === 'path' && activity.next_cursor !== null ? 'pending' : 'conflict';
}

function searchable({ event, process_start }: FileActivityRecord) {
  return [
    event.event_id, event.event_type, event.collector.id, event.collector.version, event.payload.pid, event.payload.path,
    process_start?.event_id, process_start?.payload.executable,
  ].join(' ').toLowerCase();
}

function unlinked(record: FileActivityRecord): string {
  if (record.attribution === 'unreported') return 'PID unreported';
  const reason = record.attribution === 'ambiguous' ? 'Overlapping starts' : 'Start unresolved';
  return `PID ${record.event.payload.pid} · ${reason}`;
}

export function FileActivityView({ client, runId, manifest, source, kind, collector, search, selectedId, focus,
  onFocus, onSelect, onClear }: Props) {
  const [request, setRequest] = useState<{ previous?: FileActivity }>({});
  const [offset, setOffset] = useState(0);
  const fetch = useMemo(() => (signal: AbortSignal) =>
    client.fileActivity(runId, manifest, source, request.previous, signal), [client, runId, manifest, source, request]);
  const result = useLoad(fetch);
  const activity = result.phase === 'ready' ? result.value : undefined;
  const term = search.trim().toLowerCase();
  const filtered = useMemo(() => activity?.records.filter(record =>
    (!kind || record.event.event_type === kind) && (!collector || record.event.collector.id === collector)
    && inFocus(record, focus) && (!term || searchable(record).includes(term))) ?? [], [activity, kind, collector, focus, term]);
  const first = Math.min(offset, Math.floor(Math.max(0, filtered.length - 1) / FILE_PAGE_SIZE) * FILE_PAGE_SIZE);
  const rows = filtered.slice(first, first + FILE_PAGE_SIZE);

  useEffect(() => setOffset(0), [kind, collector, term]);

  function load(previous?: FileActivity) {
    onClear();
    setRequest({ previous });
    setOffset(previous ? filtered.length - filtered.length % FILE_PAGE_SIZE : 0);
  }

  function filter(next?: FileFocus) {
    onFocus(next);
    setOffset(0);
  }

  function move(cursor: number) {
    onClear();
    setOffset(cursor);
  }

  const anchor = activity && anchorState(activity, focus);
  return <section className="file-activity" aria-label="File activity">
    {result.phase === 'loading' && <p role="status" className="empty">Verifying file activity…</p>}
    {(result.phase === 'error' || anchor === 'conflict') && <div className="run-request-error">
      <p role="alert" className="error">{result.phase === 'error' ? result.message : 'The selected observation differs from this file history.'}</p>
      <button type="button" className="button" onClick={() => load()}>Retry file activity</button>
    </div>}
    {activity && anchor !== 'conflict' && <>
      {focus && <div className="file-focus">
        <span>{focus.kind === 'path' ? 'Exact path' : 'Process start'} <bdi className="mono">{focus.kind === 'path'
          ? spelling(focus.event.payload.path) : `PID ${focus.event.payload.pid} · ${focus.event.event_id}`}</bdi>
          <span className="run-row-note subtle">{focus.event.collector.id} · {focus.event.collector.version}</span>
        </span>
        <button type="button" className="button" onClick={() => filter()}>Clear focus</button>
      </div>}
      <div className="file-summary">
        <p role="status">{activity.records.length} of {activity.matching_count} file operations loaded
          {filtered.length !== activity.records.length && ` · ${filtered.length} matching`}</p>
        {activity.next_cursor !== null && <button type="button" className="button" onClick={() => load(activity)}>Load more files</button>}
      </div>
      {anchor === 'pending' ? <p className="empty">Load more files to verify the selected observation.</p>
        : rows.length === 0 ? <p className="empty">{activity.matching_count === 0
        ? 'No file operations were recorded. Check collection coverage before interpreting this result.'
        : 'No matching operations in the loaded records.'}</p> : <>
        <p className="file-caption subtle">Select a process or path for original bytes. The same spelling can refer to different files.</p>
        <ol className="file-edges" aria-label="Process and path relationships" start={first + 1} key={first}>
          {rows.map(record => {
            const { event, process_start: start } = record;
            const selected = selectedId === event.event_id;
            const processSelected = selectedId !== undefined && start?.event_id === selectedId;
            const { basis, timestamp, clock_domain } = event.observed_at;
            return <li key={event.event_id} className="file-edge" data-linked={Boolean(start)}>
              <div className="file-node" data-selected={processSelected}>
                {start ? <>
                  <button type="button" className="run-event-link" aria-expanded={processSelected}
                    aria-label={`Inspect start PID ${start.payload.pid} for ${event.event_id}`}
                    aria-controls={processSelected ? 'run-selected-evidence' : undefined}
                    onClick={e => onSelect(start, e.currentTarget)}>
                    <bdi>{start.payload.executable === undefined ? 'Executable unobserved' : spelling(start.payload.executable)}</bdi>
                  </button>
                  <span className="run-row-note mono">PID {String(start.payload.pid)} · #{start.source_sequence}</span>
                  {focus?.kind !== 'process' && <button type="button" className="file-trace"
                    onClick={() => filter({ kind: 'process', event: start })}>Follow process</button>}
                </> : <span className="subtle">{unlinked(record)}</span>}
              </div>
              <span className="file-operation" data-kind={event.event_type}>{event.event_type.slice(5).replaceAll('-', ' ')}</span>
              <div className="file-node" data-selected={selected}>
                <button type="button" className="run-event-link mono" aria-expanded={selected}
                  aria-controls={selected ? 'run-selected-evidence' : undefined} onClick={e => onSelect(event, e.currentTarget)}>
                  <bdi>{spelling(event.payload.path)}</bdi>
                </button>
                <span className="run-row-note mono">{event.collector.id} · {event.collector.version} · #{event.source_sequence}</span>
                {focus?.kind !== 'path' && <button type="button" className="file-trace"
                  onClick={() => filter({ kind: 'path', event })}>Follow path</button>}
              </div>
              <div className="file-time mono subtle">{String(timestamp)}{basis === 'monotonic' && ' ns'} · {basis} · {clock_domain}</div>
            </li>;
          })}
        </ol>
        {filtered.length > FILE_PAGE_SIZE && <div className="run-pagination">
          <p className="subtle">{first + 1}–{first + rows.length} of {filtered.length} matching operations</p>
          <button className="button" type="button" disabled={!first} onClick={() => move(first - FILE_PAGE_SIZE)}>Previous files</button>
          <button className="button" type="button" disabled={first + rows.length >= filtered.length}
            onClick={() => move(first + FILE_PAGE_SIZE)}>Next files</button>
        </div>}
      </>}
    </>}
  </section>;
}
