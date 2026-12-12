// SPDX-License-Identifier: GPL-3.0-or-later
import type { MemoryControl } from './workloadCounters';

export function WorkloadMemoryFacts({ memory }: { memory?: MemoryControl }) {
  if (!memory) return <>
    <dt>Leaf memory limit</dt><dd>Limit and local event counts unavailable in this record</dd>
  </>;
  const events = memory.events_delta;
  return <>
    <dt>Leaf memory limit</dt>
    <dd>
      <span className="mono">{memory.limit_bytes === null ? 'No leaf limit (max)' : `${memory.limit_bytes} bytes`}</span>
      <div className="subtle">Sampled at the leaf. Ancestor limits and changes between samples are unknown.</div>
    </dd>
    <dt>Local event changes</dt>
    <dd className="mono">
      low {events.low} · high {events.high} · max {events.max} · oom {events.oom} · oom_kill {events.oom_kill}
    </dd>
  </>;
}
