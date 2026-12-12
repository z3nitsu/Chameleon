// SPDX-License-Identifier: GPL-3.0-or-later
import { useMemo, useState } from 'react';
import type { EvidenceSource, ResearchClient, ResearchEvent } from './api';
import type { ProcessNode, ProcessTree } from './processTree';
import { useLoad, visibleText } from './runEvidence';
import './process-tree.css';

interface Props {
  client: ResearchClient;
  runId: string;
  manifest: string;
  source: EvidenceSource;
  selectedId?: string;
  onSelect: (event: ResearchEvent, button: HTMLButtonElement) => void;
  onClear: () => void;
}

function identity(node: ProcessNode) {
  return node.start ?? node.exit!;
}

function parentLabel(node: ProcessNode) {
  const pid = node.start?.payload.parent_pid;
  switch (node.parent_status) {
    case 'linked': return `Parent PID ${pid}`;
    case 'reported-zero': return 'Reported parent PID 0';
    case 'unreported': return 'Parent unreported';
    case 'self': return 'Self-reference excluded';
    case 'unresolved': return `Reported parent PID ${pid} · No attributable parent start`;
    case 'ambiguous': return `Parent PID ${pid} · Ambiguous generation`;
    case 'no-start': return 'No linked start';
  }
}

function lifetimeLabel(node: ProcessNode) {
  switch (node.lifetime_status) {
    case 'no-start': return 'Unlinked exit';
    case 'ambiguous': return 'Overlapping starts';
    case 'no-exit': return 'Exit unobserved';
    case 'gap': return 'Sequence gap';
    case 'exited': {
      const { signal, exit_code } = node.exit!.payload;
      if (signal !== undefined) return `Signal ${signal}`;
      return exit_code === undefined ? 'Exit observed' : `Exit ${exit_code}`;
    }
  }
}

function visibleNodes(nodes: ProcessNode[], term: string, collapsed: Set<string>): ProcessNode[] {
  if (term) {
    // In reverse traversal each match marks its parent before we reach it.
    const keep = new Set<string>();
    for (let i = nodes.length - 1; i >= 0; i--) {
      const node = nodes[i];
      const { collector, event_id, payload } = identity(node);
      const text = [event_id, node.exit?.event_id, collector.id, payload.pid, payload.executable, lifetimeLabel(node)].join(' ');
      if (keep.has(event_id) || text.toLowerCase().includes(term)) {
        keep.add(event_id);
        if (node.parent_event_id) keep.add(node.parent_event_id);
      }
    }
    return nodes.filter(node => keep.has(identity(node).event_id));
  }
  let hiddenBelow = Infinity;
  return nodes.filter(node => {
    if (node.depth > hiddenBelow) return false;
    hiddenBelow = collapsed.has(identity(node).event_id) ? node.depth : Infinity;
    return true;
  });
}

const WINDOW = 128;

export function ProcessTreeView({ client, runId, manifest, source, selectedId, onSelect, onClear }: Props) {
  const [request, setRequest] = useState<{ earlier?: ProcessTree }>({});
  const [collapsed, setCollapsed] = useState(new Set<string>());
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const term = search.trim().toLowerCase();
  const fetch = useMemo(() => (signal: AbortSignal) =>
    client.processTree(runId, manifest, source, request.earlier, signal), [client, runId, manifest, source, request]);
  const result = useLoad(fetch);
  const tree = result.phase === 'ready' ? result.value : undefined;
  const rows = useMemo(() => tree ? visibleNodes(tree.nodes, term, collapsed) : [], [tree, term, collapsed]);
  const first = Math.min(offset, Math.max(0, Math.floor((rows.length - 1) / WINDOW) * WINDOW));

  function toggle(id: string) {
    onClear();
    setCollapsed(previous => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function load(earlier?: ProcessTree) {
    onClear();
    if (!earlier) {
      setCollapsed(new Set());
      setOffset(0);
    }
    setRequest({ earlier });
  }

  return <section className="process-tree" aria-label="Process tree">
    {result.phase === 'loading' && <p role="status" className="empty">Verifying process observations…</p>}
    {result.phase === 'error' && <div className="run-request-error">
      <p role="alert" className="error">{result.message}</p>
      <button className="button" type="button" onClick={() => load()}>Retry process tree</button>
    </div>}
    {tree && (tree.matching_count === 0
      ? <p className="empty">No process starts or exits were recorded. Check collection coverage before interpreting this result.</p>
      : <>
        <div className="toolbar run-toolbar">
          <label className="field run-search">Search processes
            <input type="search" maxLength={256} value={search} placeholder="PID, executable, event ID or collector"
              onChange={event => { onClear(); setSearch(event.target.value); setOffset(0); }} />
          </label>
          {collapsed.size > 0 && !term && <button type="button" className="button"
            onClick={() => { onClear(); setCollapsed(new Set()); setOffset(0); }}>Expand all</button>}
        </div>
        <p className="subtle process-summary" role="status">
          {tree.nodes.length} of {tree.matching_count} nodes loaded
          {term && ' · Search includes ancestors of matches in loaded nodes'}
          {!term && ' · Links follow uninterrupted observations from one collector'}
        </p>
        {rows.length === 0 ? <p className="empty">No matching processes in the loaded nodes.</p> :
          <ol className="process-list" aria-label="Observed process relationships" start={first + 1}>
            {rows.slice(first, first + WINDOW).map(node => {
              const { event_id: id, collector, payload } = identity(node);
              const pid = String(payload.pid);
              const open = Boolean(term) || !collapsed.has(id);
              const selected = !!selectedId && (selectedId === id || selectedId === node.exit?.event_id);
              const name = typeof payload.executable === 'string' ? visibleText(JSON.stringify(payload.executable).slice(1, -1))
                : node.start ? 'Executable unobserved' : 'Exit without a linked start';
              return <li key={id} className={`process-row process-level-${Math.min(node.depth, 6)}`} data-selected={selected}>
                <div className="process-identity">
                  {node.child_count > 0 ? <button className="process-toggle" type="button" aria-expanded={open} disabled={!!term}
                    aria-label={`${open ? 'Collapse' : 'Expand'} PID ${pid}`} onClick={() => toggle(id)}>
                    <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
                      <path d={open ? 'M3 6l5 5 5-5' : 'M6 3l5 5-5 5'} stroke="currentColor" fill="none" strokeWidth="1.5" />
                    </svg>
                  </button> : <span />}
                  <div className="process-name">
                    <strong className="mono"><bdi>{name}</bdi></strong>
                    <div className="process-details">
                      <span className="mono">PID {pid}</span>
                      <span>{parentLabel(node)}</span>
                      {node.depth > 6 && <span>Depth {node.depth}</span>}
                      {node.child_count > 0 && <span>{node.child_count} {node.child_count === 1 ? 'child' : 'children'}</span>}
                    </div>
                  </div>
                </div>
                <div className="process-outcome">
                  <span>{lifetimeLabel(node)}</span>
                  <span className="mono subtle">{collector.id} · {collector.version}</span>
                </div>
                <div className="process-actions">
                  {[node.start, node.exit].map(event => {
                    if (!event) return null;
                    const kind = event === node.start ? 'start' : 'exit';
                    return <button className="run-event-link" type="button" key={event.event_id}
                      aria-label={`Inspect ${kind} PID ${pid}`} aria-expanded={selectedId === event.event_id}
                      aria-description={`${collector.id} · Event ${event.event_id} · Sequence ${event.source_sequence}`}
                      aria-controls={selectedId === event.event_id ? 'run-selected-evidence' : undefined}
                      onClick={action => onSelect(event, action.currentTarget)}>
                      {kind === 'start' ? 'Start' : 'Exit'} <span className="mono">#{event.source_sequence}</span>
                    </button>;
                  })}
                </div>
              </li>;
            })}
          </ol>}
        {(rows.length > WINDOW || tree.next_cursor !== null) && <div className="run-pagination">
          {rows.length > WINDOW && <>
            <p className="subtle">{first + 1}–{Math.min(first + WINDOW, rows.length)} of {rows.length} visible nodes</p>
            <button type="button" className="button" disabled={!first} onClick={() => { onClear(); setOffset(first - WINDOW); }}>Previous nodes</button>
            <button type="button" className="button" disabled={first + WINDOW >= rows.length}
              onClick={() => { onClear(); setOffset(first + WINDOW); }}>Next nodes</button>
          </>}
          {tree.next_cursor !== null && <button type="button" className="button"
            onClick={() => load(tree)}>Load more processes</button>}
        </div>}
      </>)}
  </section>;
}
