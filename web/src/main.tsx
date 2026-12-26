// SPDX-License-Identifier: GPL-3.0-or-later

import { createRoot } from 'react-dom/client';
import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { ResearchClient, SYNTHETIC_COMPARISON_FIXTURE } from './api';
import type { RecordedWorldSelection, RunPage, RunSummary } from './api';
import { CompareWorkspace } from './CompareWorkspace';
import { CampaignWorkspace } from './CampaignWorkspace';
import { ControllerWorkspace } from './ControllerWorkspace';
import { DnsStudyWorkspace } from './DnsStudyWorkspace';
import { EnterpriseDemoWorkspace } from './EnterpriseDemoWorkspace';
import { IsolationStudyWorkspace } from './IsolationStudyWorkspace';
import { RunWorkspace, type PinnedEvidenceSelection } from './RunWorkspace';
import { TopologyWorkspace } from './TopologyWorkspace';
import { UdpProbeWorkspace } from './UdpProbeWorkspace';
import { WorldStudyWorkspace } from './WorldStudyWorkspace';
import { WorldWorkspace } from './WorldWorkspace';
import './styles.css';

type Screen = 'evidence' | 'compare' | 'campaigns' | 'world-study' | 'udp-probes' | 'dns-studies' | 'isolation-studies' | 'enterprise-demo' | 'worlds' | 'topology' | 'controller';

const screens: { id: Screen; label: string }[] = [
  { id: 'evidence', label: 'Evidence' },
  { id: 'compare', label: 'Compare' },
  { id: 'campaigns', label: 'Campaigns' },
  { id: 'world-study', label: 'World study' },
  { id: 'udp-probes', label: 'UDP probes' },
  { id: 'dns-studies', label: 'DNS studies' },
  { id: 'isolation-studies', label: 'Isolation studies' },
  { id: 'enterprise-demo', label: 'Enterprise demo' },
  { id: 'worlds', label: 'World editor' },
  { id: 'topology', label: 'Topology editor' },
  { id: 'controller', label: 'Controller' },
];

const timestampFormat = new Intl.DateTimeFormat('en', {
  timeZone: 'UTC', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
});

function utcKey(timestamp: string | null): string {
  const parts = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(?:Z|\+00:00)$/.exec(timestamp ?? '');
  return parts ? parts[1] + (parts[2] ?? '').padEnd(6, '0') : '';
}

function runOrder(a: RunSummary, b: RunSummary): number {
  return utcKey(b.started_at).localeCompare(utcKey(a.started_at)) || a.experiment_id.localeCompare(b.experiment_id);
}

function formatStart(timestamp: string | null): string {
  if (timestamp === null) return 'Time unavailable';
  const date = new Date(timestamp);
  return Number.isNaN(date.valueOf()) ? 'Time unavailable' : `${timestampFormat.format(date)} UTC`;
}

function worldLabel(world: string | null): string {
  if (world === null) return 'Unsealed run';
  return world.split('-').map(word => word.charAt(0).toUpperCase() + word.slice(1)).join(' ');
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'The local request failed.';
}

function Brand() {
  return <div className="brand"><span className="brand-mark" aria-hidden="true">Ch</span> Chameleon</div>;
}

interface Session {
  client: ResearchClient;
  inventory: RunPage;
}

function Connect({ onConnect }: { onConnect: (session: Session) => void }) {
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const request = useRef<AbortController | null>(null);

  useEffect(() => () => request.current?.abort(), []);

  async function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const credential = token.trim();
    if (request.current || !credential) return;
    const controller = new AbortController();
    request.current = controller;
    setError('');
    setBusy(true);
    const client = new ResearchClient(credential);
    try {
      const inventory = await client.listRuns(undefined, controller.signal);
      if (!controller.signal.aborted) onConnect({ client, inventory });
    } catch (reason) {
      if (!controller.signal.aborted) setError(errorMessage(reason));
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <div className="app-frame">
      <header className="app-bar"><Brand /></header>
      <main className="connection">
        <form className="connection-form" onSubmit={connect}>
          <h1>Connect to the workspace</h1>
          <p>Use the bearer token printed by the local Chameleon server.</p>
          <label className="field" htmlFor="session-token">
            Bearer token
            <input id="session-token" type="password" autoComplete="off" spellCheck={false}
              value={token} maxLength={160} required onChange={event => setToken(event.target.value)} />
          </label>
          {error && <p className="error" role="alert">{error}</p>}
          <button type="submit" className="button primary" disabled={busy || !token.trim()}>
            {busy ? 'Connecting…' : 'Connect'}
          </button>
        </form>
      </main>
    </div>
  );
}

function Workspace({ session, disconnect }: { session: Session; disconnect: () => void }) {
  const [runs, setRuns] = useState(session.inventory.runs);
  const [next, setNext] = useState(session.inventory.next_cursor);
  const [selected, setSelected] = useState(() => {
    const ranked = [...session.inventory.runs].sort(runOrder);
    return (ranked.find(run => run.availability === 'sealed') ?? ranked[0])?.experiment_id;
  });
  const [pinnedEvidence, setPinnedEvidence] = useState<PinnedEvidenceSelection>();
  const [evidenceRevision, setEvidenceRevision] = useState(0);
  const [screen, setScreen] = useState<Screen>('evidence');
  const [recordedWorld, setRecordedWorld] = useState<RecordedWorldSelection>();
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const request = useRef<AbortController | null>(null);
  const client = session.client;
  const filter = search.trim().toLowerCase();
  const listed = runs.filter(run =>
    [run.experiment_id, run.fixture_id, run.world, run.outcome].some(value => value?.toLowerCase().includes(filter)),
  ).sort(runOrder);
  const run = runs.find(entry => entry.experiment_id === selected);

  useEffect(() => () => request.current?.abort(), []);

  function browseRun(runId: string) {
    setSelected(runId);
    setPinnedEvidence(undefined);
    setScreen('evidence');
  }

  function showEvidence(selection: PinnedEvidenceSelection) {
    setPinnedEvidence(selection);
    setEvidenceRevision(revision => revision + 1);
    setScreen('evidence');
  }

  function showRecordedWorld(selection: RecordedWorldSelection) {
    setRecordedWorld(selection);
    setScreen('worlds');
  }

  async function loadMore() {
    if (request.current || !next) return;
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setError('');
    try {
      const page = await client.listRuns(next, controller.signal);
      if (controller.signal.aborted) return;
      setRuns(previous => [...new Map([...previous, ...page.runs].map(item => [item.experiment_id, item])).values()]);
      setNext(page.next_cursor);
    } catch (reason) {
      if (!controller.signal.aborted) setError(errorMessage(reason));
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  return (
    <div className="app-frame">
      <a className="skip-link" href="#workspace-main">Skip to workspace</a>
      <header className="app-bar">
        <Brand />
        <nav className="app-nav" aria-label="Workspace views">
          {screens.map(item => (
            <button type="button" key={item.id} onClick={() => setScreen(item.id)}
              aria-current={screen === item.id ? 'page' : undefined}>
              {item.label}
            </button>
          ))}
        </nav>
        <button type="button" className="button disconnect" onClick={disconnect}>Disconnect</button>
      </header>
      <div className="workspace-layout">
        <aside className="run-sidebar" aria-label="Experiment inventory">
          <div className="sidebar-heading"><h2>Experiments</h2><span>{runs.length}</span></div>
          <label className="sr-only" htmlFor="run-filter">Filter loaded experiments</label>
          <input id="run-filter" className="run-filter" type="search" placeholder="Filter loaded runs"
            value={search} onChange={event => setSearch(event.target.value)} />
          <ul className="run-list">
            {listed.map(item => (
              <li key={item.experiment_id}>
                <button type="button" className="run-row" onClick={() => browseRun(item.experiment_id)}
                  aria-current={!pinnedEvidence && item.experiment_id === selected && screen === 'evidence' ? 'true' : undefined}
                  aria-label={`${worldLabel(item.world)} run ${item.experiment_id}${item.fixture_id === SYNTHETIC_COMPARISON_FIXTURE ? ' · Synthetic demo' : ''}`}>
                  <span className="run-row-title"><strong>{worldLabel(item.world)}</strong>
                    <span className="mono run-id" title={item.experiment_id}>{item.experiment_id.slice(0, 8)}</span>
                  </span>
                  {item.fixture_id === SYNTHETIC_COMPARISON_FIXTURE && <strong className="run-row-meta">Synthetic demo</strong>}
                  <span className="run-row-meta"><span>{formatStart(item.started_at)}</span>
                    <span className={`run-outcome ${item.outcome === 'completed' ? 'complete' : ''}`}>
                      {item.outcome?.replaceAll('-', ' ') ?? 'Unavailable'}
                    </span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
          {!listed.length && <p className="empty">{search ? 'No loaded runs match.' : 'No experiment records yet.'}</p>}
          {error && <p className="error" role="alert">{error}</p>}
          {next && <button type="button" className="button load-runs" disabled={loading} onClick={loadMore}>
            {loading ? 'Loading…' : 'Load more runs'}
          </button>}
        </aside>
        <main className="workspace-main" id="workspace-main" tabIndex={-1}>
          <div hidden={screen !== 'evidence'}>
            <RunWorkspace key={`${selected ?? 'none'}/${evidenceRevision}`} client={client} run={run}
              pin={pinnedEvidence} onOpenWorld={showRecordedWorld} />
          </div>
          <div hidden={screen !== 'compare'}>
            <CompareWorkspace client={client} runs={runs} onEvidence={showEvidence} onOpenWorld={showRecordedWorld} />
          </div>
          <div hidden={screen !== 'campaigns'}>
            <CampaignWorkspace client={client} active={screen === 'campaigns'} onEvidence={showEvidence} />
          </div>
          <div hidden={screen !== 'world-study'}>
            <WorldStudyWorkspace client={client} onEvidence={showEvidence} onOpenWorld={showRecordedWorld} />
          </div>
          {screen === 'udp-probes' && <UdpProbeWorkspace client={client} />}
          {screen === 'dns-studies' && <DnsStudyWorkspace client={client} />}
          {screen === 'isolation-studies' && <IsolationStudyWorkspace client={client} />}
          {screen === 'enterprise-demo' && <EnterpriseDemoWorkspace client={client} />}
          <div hidden={screen !== 'worlds'}><WorldWorkspace client={client} recordedWorld={recordedWorld} /></div>
          <div hidden={screen !== 'topology'}><TopologyWorkspace client={client} /></div>
          {screen === 'controller' && <ControllerWorkspace client={client} />}
        </main>
      </div>
    </div>
  );
}

function App() {
  const [session, setSession] = useState<Session>();
  return session
    ? <Workspace session={session} disconnect={() => setSession(undefined)} />
    : <Connect onConnect={setSession} />;
}

const mount = document.getElementById('root');
if (mount) createRoot(mount).render(<App />);
