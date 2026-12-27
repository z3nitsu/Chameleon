// SPDX-License-Identifier: GPL-3.0-or-later
import type { CampaignMember, CampaignSummary } from './api';

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function sameCounters(value: unknown, expected: unknown): boolean {
  if (expected === undefined) return value === undefined;
  return object(value) && object(expected) && Object.keys(expected).length === Object.keys(value).length
    && Object.entries(expected).every(([key, count]) => Object.hasOwn(value, key) && value[key] === count);
}

function matchesMember(row: unknown, member: CampaignMember): boolean {
  return object(row) && row.run_id === member.run_id && row.manifest_sha256 === member.manifest_sha256
    && row.cleanup === member.cleanup && row.outcome === member.outcome && row.run_ok === member.run_ok;
}

// Compare positions before joining any ID-sorted findings to the schedule.
// Only the index carries the order of two repetitions of the same condition.
export function matchesCampaignIndex(summary: CampaignSummary, index: unknown): boolean {
  if (!object(index) || index.schema_version !== 1 || index.plan_sha256 !== summary.plan_sha256) return false;
  const { groups, sessions, comparisons, kind, layer } = summary;
  const shared = kind === 'shared';
  if (shared ? index.kind !== 'shared' || !['packet', 'response'].includes(layer)
    : kind !== 'standalone' || index.kind !== undefined || layer !== 'standalone') return false;

  const rows = shared ? index.sessions : index.runs;
  if (!Array.isArray(rows) || rows.length !== sessions.length) return false;
  for (const [i, session] of sessions.entries()) {
    const row: unknown = rows[i];
    const group = groups[session.group - 1];
    if (!object(row) || row.plan_sha256 !== group.plan_sha256) return false;
    if (shared) {
      const members = row.machines;
      if (row.session !== session.session || !object(members)
        || Object.keys(members).length !== session.members.length) return false;
      for (const member of session.members) {
        const entry = members[member.machine];
        if (!Object.hasOwn(members, member.machine) || !object(entry) || !matchesMember(entry, member)
          || entry.service_complete !== member.service_complete || !sameCounters(entry.observations, member.observations)
          || !sameCounters(entry.packet_queue, member.packet_queue)) return false;
      }
    } else if (session.session !== null || session.members.length !== 1 || session.members[0].machine !== 'application'
      || session.members[0].service_complete !== null || session.members[0].observations !== undefined
      || session.members[0].packet_queue !== undefined || row.world !== group.machines[0].world
      || !matchesMember(row, session.members[0])) return false;
  }

  const pairs = index.comparisons;
  if (!Array.isArray(pairs) || pairs.length !== comparisons.length) return false;
  return comparisons.every((pair, i) => {
    const row: unknown = pairs[i];
    if (!object(row) || row.report_sha256 !== pair.report_sha256) return false;
    return shared
      ? row.machine === pair.machine && row.baseline_group === pair.baseline_group && row.candidate_group === pair.candidate_group
      : row.baseline === groups[0].machines[0].world && row.candidate === groups[pair.candidate_group - 1].machines[0].world;
  });
}
