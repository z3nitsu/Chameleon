// SPDX-License-Identifier: GPL-3.0-or-later
import type { RecordedInteger } from './api';

export const MAX_UINT64 = 18_446_744_073_709_551_615n;
export const MEMORY_EVENTS = ['low', 'high', 'max', 'oom', 'oom_kill'] as const;

export interface MemoryControl<T extends RecordedInteger = RecordedInteger> {
  limit_bytes: T | null;
  events_delta: Record<typeof MEMORY_EVENTS[number], T>;
}

export type ObserverNamespaces = Record<'pid' | 'time', { device: string; inode: string }>;

export interface WorkloadSample {
  schema_version: number;
  observer_namespaces?: ObserverNamespaces;
  raw: Record<string, string>;
}

export function isWorkloadCounter(value: unknown, maximum: bigint): value is RecordedInteger {
  return typeof value === 'number' ? Number.isSafeInteger(value) && value >= 0
    : typeof value === 'string' && /^(?:0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= maximum;
}

export function validMemoryControl(memory: MemoryControl, decimalStrings: boolean): boolean {
  const counter = (value: unknown) => (!decimalStrings || typeof value === 'string') && isWorkloadCounter(value, MAX_UINT64);
  return !!memory && Object.keys(memory).length === 2 && (memory.limit_bytes === null || counter(memory.limit_bytes))
    && !!memory.events_delta && Object.keys(memory.events_delta).length === MEMORY_EVENTS.length
    && MEMORY_EVENTS.every(key => counter(memory.events_delta[key]));
}

export function validObserverNamespaces(namespaces: ObserverNamespaces): boolean {
  const positive = (value: unknown) => typeof value === 'string' && value !== '0' && isWorkloadCounter(value, MAX_UINT64);
  const valid = (id: ObserverNamespaces['pid']) => !!id && Object.keys(id).length === 2
    && positive(id.device) && positive(id.inode);
  return !!namespaces && Object.keys(namespaces).length === 2 && valid(namespaces.pid) && valid(namespaces.time)
    && (namespaces.pid.device !== namespaces.time.device || namespaces.pid.inode !== namespaces.time.inode);
}

export function matchesObserverNamespaces(expected: ObserverNamespaces | undefined, sample: WorkloadSample): boolean {
  const actual = sample?.observer_namespaces;
  if (!expected) return actual === undefined;
  return !!actual && validObserverNamespaces(actual)
    && actual.pid.device === expected.pid.device && actual.pid.inode === expected.pid.inode
    && actual.time.device === expected.time.device && actual.time.inode === expected.time.inode;
}

function readLocalEvents(text: unknown): Map<string, bigint> | null {
  if (typeof text !== 'string' || text.length > 8192 || !text.endsWith('\n')) return null;
  const counters = new Map<string, bigint>();
  for (const line of text.slice(0, -1).split('\n')) {
    const fields = line.split(' ');
    const [key, token] = fields;
    if (fields.length !== 2 || !/^[a-z][a-z0-9_.-]{0,63}$/.test(key)
      || counters.has(key) || !isWorkloadCounter(token, MAX_UINT64)) return null;
    counters.set(key, BigInt(token));
  }
  return MEMORY_EVENTS.every(key => counters.has(key)) ? counters : null;
}

export function matchesMemorySamples(memory: MemoryControl, samples: [WorkloadSample, WorkloadSample, WorkloadSample]): boolean {
  const limit = `${memory.limit_bytes ?? 'max'}\n`;
  const readings: Map<string, bigint>[] = [];
  for (const sample of samples) {
    if (sample?.schema_version !== (sample?.observer_namespaces ? 4 : 3) || sample.raw?.['memory.max.before'] !== limit
      || sample.raw['memory.max.after'] !== limit) return false;
    const current = readLocalEvents(sample.raw['memory.events.local']);
    if (!current) return false;
    const previous = readings.at(-1);
    if (previous) {
      if (current.size !== previous.size) return false;
      for (const [key, value] of previous) {
        if ((current.get(key) ?? -1n) < value) return false;
      }
    }
    readings.push(current);
  }
  const [before, , retired] = readings;
  return MEMORY_EVENTS.every(key => retired.get(key)! - before.get(key)! === BigInt(memory.events_delta[key]));
}
