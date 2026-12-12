// SPDX-License-Identifier: GPL-3.0-or-later
import type { EvidenceSource, ResearchEvent } from './api';
import { sameLocator } from './runEvidence';

export interface ProcessNode {
  start: ResearchEvent | null;
  exit: ResearchEvent | null;
  parent_event_id: string | null;
  parent_status: 'linked' | 'reported-zero' | 'unreported' | 'unresolved' | 'self' | 'ambiguous' | 'no-start';
  lifetime_status: 'exited' | 'no-exit' | 'no-start' | 'ambiguous' | 'gap';
  depth: number;
  child_count: number;
}

export interface ProcessTree {
  experiment_id: string;
  manifest_sha256: string;
  source: EvidenceSource;
  matching_count: number;
  nodes: ProcessNode[];
  next_cursor: number | null;
}

export interface ProcessTreePage extends ProcessTree {
  scope: 'process-tree';
  schema_version: 1;
  start_index: number;
}

export const PROCESS_PAGE_SIZE = 64;
export const MAX_EVENTS = 25_000;
export const MAX_PID = 2 ** 31 - 1;

export function integer(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}

function counter(value: unknown, min: number) {
  return integer(value, min, Number.MAX_SAFE_INTEGER) || (typeof value === 'string' && /^[1-9][0-9]{15,18}$/.test(value)
    && BigInt(value) > BigInt(Number.MAX_SAFE_INTEGER) && BigInt(value) <= 9223372036854775807n);
}

function id(value: unknown) {
  return typeof value === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(value);
}

const utf8 = new TextEncoder();
const MAX_PATH_BYTES = 4096;

export function validPath(value: unknown): value is string {
  // TextEncoder would silently substitute U+FFFD for an unpaired surrogate.
  if (typeof value !== 'string' || !value.length || value.length > MAX_PATH_BYTES || /[\u0000\ud800-\udfff]/u.test(value)) {
    return false;
  }
  // Each valid UTF-16 code unit needs at most three UTF-8 bytes.
  return value.length * 3 <= MAX_PATH_BYTES || utf8.encode(value).length <= MAX_PATH_BYTES;
}

export function validEventEnvelope(event: ResearchEvent, runId: string): boolean {
  if (!event || event.schema_version !== 1 || event.experiment_id !== runId || !id(event.event_id)
    || !counter(event.source_sequence, 1) || !id(event.collector?.id)
    || typeof event.collector.version !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$/.test(event.collector.version)
    || !id(event.raw_ref?.artifact_id) || !integer(event.raw_ref.offset, 0, 64 * 1024 * 1024)
    || !integer(event.raw_ref.length, 1, 32768) || event.raw_ref.offset + event.raw_ref.length > 64 * 1024 * 1024
    || !id(event.observed_at?.clock_domain)
    || !event.payload || typeof event.payload !== 'object' || Array.isArray(event.payload)
    || Object.keys(event).length !== 9 || Object.keys(event.collector).length !== 2
    || Object.keys(event.raw_ref).length !== 3 || Object.keys(event.observed_at).length !== 3) return false;
  const { basis, timestamp } = event.observed_at;
  if (basis === 'monotonic') return counter(timestamp, 0);
  if (basis !== 'utc' || typeof timestamp !== 'string' || timestamp.startsWith('0000')
    || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(timestamp)) return false;
  const date = new Date(timestamp);
  return Number.isFinite(date.valueOf()) && date.toISOString().slice(0, 19) === timestamp.slice(0, 19);
}

export function validProcessEvent(event: ResearchEvent, kind: 'process-start' | 'process-exit', runId: string): boolean {
  if (!validEventEnvelope(event, runId) || event.event_type !== kind || !integer(event.payload.pid, 1, MAX_PID)) return false;
  const { executable, parent_pid, exit_code, signal } = event.payload;
  const allowed = kind === 'process-start' ? ['pid', 'executable', 'parent_pid'] : ['pid', 'exit_code', 'signal'];
  if (Object.keys(event.payload).some(key => !allowed.includes(key))) return false;
  return (executable === undefined || validPath(executable))
    && (parent_pid === undefined || integer(parent_pid, 0, MAX_PID))
    && (exit_code === undefined || (signal === undefined && integer(exit_code, 0, MAX_PID)))
    && (signal === undefined || integer(signal, 1, 255));
}

export function sameCollector(a: ResearchEvent, b: ResearchEvent) {
  return a.collector.id === b.collector.id && a.collector.version === b.collector.version;
}

export function sameObservation(expected: ResearchEvent, actual: ResearchEvent) {
  return expected.schema_version === actual.schema_version
    && expected.event_id === actual.event_id && expected.event_type === actual.event_type
    && expected.experiment_id === actual.experiment_id && expected.source_sequence === actual.source_sequence
    && sameCollector(expected, actual) && sameLocator(expected.raw_ref, actual.raw_ref)
    && expected.observed_at.basis === actual.observed_at.basis && expected.observed_at.clock_domain === actual.observed_at.clock_domain
    && expected.observed_at.timestamp === actual.observed_at.timestamp
    && Object.keys(expected.payload).length === Object.keys(actual.payload).length
    && Object.entries(expected.payload).every(([key, value]) => actual.payload[key] === value);
}

export function matchesProcessEvent(expected: ResearchEvent, actual: ResearchEvent) {
  const kind = expected.event_type;
  return (kind === 'process-start' || kind === 'process-exit') && validProcessEvent(actual, kind, expected.experiment_id)
    && sameObservation(expected, actual);
}

function validLifetime(node: ProcessNode, runId: string): boolean {
  const { start, exit, lifetime_status: status } = node;
  if (start !== null && !validProcessEvent(start, 'process-start', runId)) return false;
  if (exit !== null && !validProcessEvent(exit, 'process-exit', runId)) return false;
  if (!start) return !!exit && node.child_count === 0 && (status === 'no-start' || status === 'ambiguous');
  if (!exit) return status === 'no-exit' || status === 'ambiguous' || status === 'gap';
  return status === 'exited' && sameCollector(start, exit) && start.payload.pid === exit.payload.pid
    && BigInt(start.source_sequence) < BigInt(exit.source_sequence);
}

function validParent(node: ProcessNode, parent: ProcessNode | undefined): boolean {
  const { start, parent_status: status, parent_event_id: parentId } = node;
  if (parent) {
    const previous = parent.start;
    return !!start && !!previous && status === 'linked' && parentId === previous.event_id
      && start.payload.parent_pid === previous.payload.pid && start.payload.pid !== previous.payload.pid
      && sameCollector(previous, start) && BigInt(previous.source_sequence) < BigInt(start.source_sequence)
      && (!parent.exit || BigInt(parent.exit.source_sequence) > BigInt(start.source_sequence));
  }
  if (parentId !== null) return false;
  if (!start) return status === 'no-start';
  const { parent_pid, pid } = start.payload;
  if (parent_pid === undefined) return status === 'unreported';
  if (parent_pid === 0) return status === 'reported-zero';
  if (parent_pid === pid) return status === 'self';
  return status === 'unresolved' || status === 'ambiguous';
}

// Tree order can put a later sibling's start after a whole subtree. Check
// known PID reuse in source order without treating omitted non-process rows
// as gaps. Only the server has the full stream needed to establish gaps.
function consistentGenerations(nodes: ProcessNode[]): boolean {
  const observations = nodes.flatMap(node => [node.start, node.exit].flatMap(event =>
    event ? [{ node, event, sequence: BigInt(event.source_sequence) }] : []));
  observations.sort((a, b) => a.sequence < b.sequence ? -1 : a.sequence > b.sequence ? 1 : 0);
  const latest = new Map<string, ProcessNode>();
  for (const { node, event } of observations) {
    const source = `${event.collector.id}/${event.collector.version}/`;
    const key = source + event.payload.pid;
    const earlier = latest.get(key);
    if (node.start === event) {
      if (earlier?.exit || earlier?.lifetime_status === 'no-exit') return false;
      if (node.parent_event_id && latest.get(source + event.payload.parent_pid)?.start?.event_id !== node.parent_event_id) {
        return false;
      }
      latest.set(key, node);
    } else {
      if (node.start ? earlier !== node : earlier?.exit || earlier?.lifetime_status === 'no-exit') return false;
      latest.delete(key);
    }
  }
  return true;
}

// Pages form one pre-order traversal. Keep unfinished branches across a page
// boundary and reject a changed parent, an impossible depth or a lost child.
function validForest(nodes: ProcessNode[], runId: string, total: number): boolean {
  const path: { node: ProcessNode; remaining: number }[] = [];
  const events = new Set<string>();
  const sequences = new Set<string>();
  let pending = 0;
  for (const node of nodes) {
    while (path.at(-1)?.remaining === 0) path.pop();
    const parent = path.at(-1);
    if (!node || node.depth !== path.length || !integer(node.child_count, 0, total - 1)
      || !validLifetime(node, runId) || !validParent(node, parent?.node)) return false;
    for (const event of [node.start, node.exit]) {
      if (event === null) continue;
      const key = `${event.collector.id}/${event.collector.version}/${event.source_sequence}`;
      if (events.has(event.event_id) || sequences.has(key)) return false;
      events.add(event.event_id);
      sequences.add(key);
    }
    if (parent) { parent.remaining--; pending--; }
    if (node.child_count) {
      path.push({ node, remaining: node.child_count });
      pending += node.child_count;
    }
  }
  return pending <= total - nodes.length && events.size + total - nodes.length <= MAX_EVENTS && consistentGenerations(nodes);
}

export function appendProcessPage(
  previous: ProcessTree | undefined, page: ProcessTreePage, runId: string, manifest: string, source: EvidenceSource,
): ProcessTree | undefined {
  const after = previous?.nodes.length ?? 0;
  if (!page || page.schema_version !== 1 || page.scope !== 'process-tree'
    || page.experiment_id !== runId || page.manifest_sha256 !== manifest || page.source !== source
    || !integer(page.matching_count, after, MAX_EVENTS) || page.start_index !== after || !Array.isArray(page.nodes)
    || (previous && (previous.experiment_id !== runId || previous.manifest_sha256 !== manifest || previous.source !== source
      || previous.next_cursor !== after || previous.matching_count !== page.matching_count))) return undefined;
  const total = page.matching_count;
  const end = Math.min(after + PROCESS_PAGE_SIZE, total);
  if (page.nodes.length !== end - after || page.next_cursor !== (end < total ? end : null)) return undefined;
  const nodes = previous ? previous.nodes.concat(page.nodes) : page.nodes;
  if (!validForest(nodes, runId, total)) return undefined;
  return { experiment_id: runId, manifest_sha256: manifest, source, matching_count: total, next_cursor: page.next_cursor, nodes };
}
