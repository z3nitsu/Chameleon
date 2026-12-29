// SPDX-License-Identifier: GPL-3.0-or-later
import type { ResearchEvent } from './api';

type Collector = ResearchEvent['collector'];

export function isSysmon(collector: Collector): boolean {
  return collector.id === 'windows-trace' && collector.version === '2';
}

export function OfflineWindowsNotice({ collector }: { collector?: Collector }) {
  if (collector?.id !== 'windows-trace') return null;
  return <p>
    <strong>Offline Windows evidence</strong> · {isSysmon(collector)
      ? 'Sysmon XML for one selected process. Registry views and value names come from the import context. Comparisons exclude value data.'
      : 'Imported JSON Lines trace.'}
    {' '}Execution, containment and cleanup are unverified. Missing records cannot establish absence.
  </p>;
}
