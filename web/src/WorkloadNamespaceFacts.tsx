// SPDX-License-Identifier: GPL-3.0-or-later
import type { ObserverNamespaces } from './workloadCounters';

export function WorkloadNamespaceFacts({ namespaces }: { namespaces?: ObserverNamespaces }) {
  return <>
    <dt>Observer namespaces</dt>
    <dd>{namespaces ? <>
      <div className="mono">PID · device {namespaces.pid.device} · inode {namespaces.pid.inode}</div>
      <div className="mono">Time · device {namespaces.time.device} · inode {namespaces.time.inode}</div>
      <div className="subtle">Compare both device and inode pairs across runs from the same host boot.</div>
    </> : 'This record lacks PID and time namespace IDs for comparison.'}</dd>
  </>;
}
