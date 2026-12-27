// SPDX-License-Identifier: GPL-3.0-or-later
import type { EvidenceSource, ResearchEvent } from './api';
import {
  integer, matchesProcessEvent, MAX_EVENTS, MAX_PID, sameCollector, sameObservation,
  validEventEnvelope, validPath, validProcessEvent,
} from './processTree';

export interface FileActivityRecord {
  event: ResearchEvent;
  process_start: ResearchEvent | null;
  attribution: 'linked' | 'unreported' | 'unresolved' | 'ambiguous';
}

export interface FileActivity {
  experiment_id: string;
  manifest_sha256: string;
  source: EvidenceSource;
  matching_count: number;
  records: FileActivityRecord[];
  next_cursor: number | null;
}

export interface FileActivityPage extends FileActivity {
  scope: 'file-activity';
  schema_version: 1;
  start_index: number;
}

export const FILE_PAGE_SIZE = 64;
export const SYSMON_FILE_WRITE = 'file-create-or-overwrite';

export function validFileEvent(event: ResearchEvent, runId: string): boolean {
  if (!validEventEnvelope(event, runId)) return false;
  const { event_type: kind, payload } = event;
  if (!validPath(payload.path) || Object.keys(payload).some(key => key !== 'path' && key !== 'pid')
    || (Object.hasOwn(payload, 'pid') && !integer(payload.pid, 1, MAX_PID))) return false;
  if (event.collector.id === 'windows-trace' && event.collector.version === '2') {
    return (kind === SYSMON_FILE_WRITE || kind === 'file-delete') && payload.pid !== undefined
      && Number.isSafeInteger(event.source_sequence) && event.event_id === `windows-${event.source_sequence}`
      && event.raw_ref.artifact_id === 'windows-trace' && event.raw_ref.offset + event.raw_ref.length <= 4 * 1024 * 1024
      && event.observed_at.basis === 'utc' && event.observed_at.clock_domain === 'windows-guest';
  }
  return kind === 'file-create' || kind === 'file-modify' || kind === 'file-delete';
}

export function matchesFileEvent(expected: ResearchEvent, actual: ResearchEvent): boolean {
  return !!expected && validFileEvent(expected, expected.experiment_id)
    && validFileEvent(actual, expected.experiment_id) && sameObservation(expected, actual);
}

interface Observation {
  event: ResearchEvent;
  file?: FileActivityRecord;
}

// Process starts can first appear on a later page than a higher-numbered
// operation from a different PID. Merge the visible records in source order
// before deciding whether an intervening exit, start or gap was possible.
function consistentHistory(observations: Observation[]): boolean {
  const ordered = observations.map(({ event, file }) => ({ event, file, sequence: BigInt(event.source_sequence) }));
  ordered.sort((a, b) => a.sequence < b.sequence ? -1 : a.sequence > b.sequence ? 1 : 0);
  const latest = new Map<number, {
    unseen: bigint;
    attribution: FileActivityRecord['attribution'];
    start: ResearchEvent | null;
  }>();
  for (const [index, { event, file, sequence }] of ordered.entries()) {
    if (index && sequence === ordered[index - 1].sequence) return false;
    const pid = event.payload.pid;
    if (typeof pid !== 'number') continue;
    // Subtract all visible events, including other PIDs and files without a PID.
    const unseen = sequence - BigInt(index + 1);
    const previous = latest.get(pid);
    const room = unseen - (previous?.unseen ?? 0n);
    if (!file) {
      if (previous && previous.attribution !== 'unresolved' && !room) return false;
      latest.set(pid, { unseen, attribution: 'linked', start: event });
      continue;
    }
    if (file.attribution === 'linked') {
      if (previous?.start !== file.process_start) return false;
    } else if (file.attribution !== (previous?.attribution ?? 'unresolved')) {
      // With no observed active process, ambiguity needs two overlapping starts.
      const needsTwo = file.attribution === 'ambiguous' && !previous?.start;
      if (room < (needsTwo ? 2n : 1n)) return false;
    }
    latest.set(pid, { unseen, attribution: file.attribution, start: file.process_start });
  }
  return true;
}

function validateRecords(records: FileActivityRecord[], runId: string, total: number): boolean {
  const eventIds = new Set<string>();
  const sources = new Map<string, Observation[]>();
  const artifacts = new Map<string, string>();
  const latestFile = new Map<string, bigint>();
  const starts = new Map<string, ResearchEvent>();

  function register(event: ResearchEvent, file?: FileActivityRecord) {
    const { id, version } = event.collector;
    const artifact = event.raw_ref.artifact_id;
    const observations = sources.get(id);
    if (eventIds.has(event.event_id) || (observations && observations[0].event.collector.version !== version)
      || (artifacts.has(artifact) && artifacts.get(artifact) !== id)) return false;
    eventIds.add(event.event_id);
    artifacts.set(artifact, id);
    if (observations) observations.push({ event, file });
    else sources.set(id, [{ event, file }]);
    return true;
  }

  for (const [index, record] of records.entries()) {
    if (!record || Object.keys(record).length !== 3 || !validFileEvent(record.event, runId)) return false;
    const { event, process_start: start, attribution } = record;
    const source = event.collector.id;
    const sequence = BigInt(event.source_sequence);
    if (sequence <= (latestFile.get(source) ?? 0n)) return false;
    latestFile.set(source, sequence);
    const pid = event.payload.pid;
    if (pid === undefined) {
      if (attribution !== 'unreported' || start !== null) return false;
    } else if (attribution === 'linked') {
      if (!start) return false;
      const known = starts.get(start.event_id);
      if (known) {
        if (known !== start && !matchesProcessEvent(known, start)) return false;
        if (known !== start) records[index] = { ...record, process_start: known };
      } else {
        if (!validProcessEvent(start, 'process-start', runId) || !register(start)) return false;
        starts.set(start.event_id, start);
      }
      if (!sameCollector(event, start) || start.payload.pid !== pid
        || BigInt(start.source_sequence) >= sequence) return false;
    } else if (start !== null || (attribution !== 'unresolved' && attribution !== 'ambiguous')) {
      return false;
    }
    if (!register(event, records[index])) return false;
  }
  return starts.size + total <= MAX_EVENTS && Array.from(sources.values()).every(consistentHistory);
}

export function appendFilePage(
  previous: FileActivity | undefined, page: FileActivityPage, runId: string, manifest: string, source: EvidenceSource,
): FileActivity | undefined {
  if (typeof runId !== 'string' || !/^[0-9a-f]{32}$/.test(runId)
    || typeof manifest !== 'string' || !/^[0-9a-f]{64}$/.test(manifest)
    || (source !== 'primary' && source !== 'candidate') || (previous && !Array.isArray(previous.records))) return undefined;
  const after = previous?.records.length ?? 0;
  if (!page || page.schema_version !== 1 || page.scope !== 'file-activity' || Object.keys(page).length !== 9
    || page.experiment_id !== runId || page.manifest_sha256 !== manifest || page.source !== source
    || !integer(page.matching_count, after, MAX_EVENTS) || page.start_index !== after || !Array.isArray(page.records)
    || (previous && (previous.experiment_id !== runId || previous.manifest_sha256 !== manifest || previous.source !== source
      || !after || after % FILE_PAGE_SIZE !== 0 || after >= page.matching_count
      || previous.next_cursor !== after || previous.matching_count !== page.matching_count))) return undefined;
  const total = page.matching_count;
  const end = Math.min(after + FILE_PAGE_SIZE, total);
  if (page.records.length !== end - after || page.next_cursor !== (end < total ? end : null)) return undefined;
  const records = previous ? previous.records.concat(page.records) : page.records.slice();
  if (!validateRecords(records, runId, total)) return undefined;
  return {
    experiment_id: runId, manifest_sha256: manifest, source, matching_count: total, next_cursor: page.next_cursor, records,
  };
}
