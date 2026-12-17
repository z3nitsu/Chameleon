// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from 'react';
import type { EventReference, RawReference, ResearchEvent } from './api';

export interface EvidenceAnchor extends EventReference {
  collector_id: string;
  event_type: string;
  collector_version?: string;
}

export function matchesAnchor(event: ResearchEvent, reference: EvidenceAnchor): boolean {
  const clock = reference.observed_at;
  return event.experiment_id === reference.experiment_id && event.event_id === reference.event_id
    && event.collector.id === reference.collector_id && event.event_type === reference.event_type
    && (reference.collector_version === undefined || event.collector.version === reference.collector_version)
    && sameLocator(event.raw_ref, reference.raw_ref) && event.observed_at.basis === clock.basis
    && event.observed_at.clock_domain === clock.clock_domain && event.observed_at.timestamp === clock.timestamp;
}

export function visibleText(value: string): string {
  return value.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu,
    character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

export type Request<T> = (signal: AbortSignal) => Promise<T>;
type Loaded<T> = { phase: 'ready'; value: T } | { phase: 'error'; message: string };

export function useLoad<T>(request: Request<T> | null): Loaded<T> | { phase: 'idle' | 'loading' } {
  const [result, setResult] = useState<{ request: Request<T>; value: Loaded<T> }>();
  useEffect(() => {
    if (!request) return;
    const controller = new AbortController();
    void (async () => {
      try {
        const value = await request(controller.signal);
        if (!controller.signal.aborted) setResult({ request, value: { phase: 'ready', value } });
      } catch (error) {
        if (!controller.signal.aborted) {
          const message = error instanceof Error ? error.message : 'The research service could not complete the request.';
          setResult({ request, value: { phase: 'error', message } });
        }
      }
    })();
    return () => controller.abort();
  }, [request]);
  if (!request) return { phase: 'idle' };
  return result?.request === request ? result.value : { phase: 'loading' };
}

export function sameLocator(left: RawReference, right: RawReference): boolean {
  return left.artifact_id === right.artifact_id && left.offset === right.offset && left.length === right.length;
}

export function hexDump(bytes: Uint8Array, offset: number): string {
  const lines: string[] = [];
  for (let index = 0; index < bytes.length; index += 16) {
    const hex = Array.from(bytes.subarray(index, index + 16), byte => byte.toString(16).padStart(2, '0')).join(' ');
    lines.push(`${(offset + index).toString(16).padStart(8, '0')}  ${hex}`);
  }
  return lines.join('\n');
}
