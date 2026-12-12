// SPDX-License-Identifier: GPL-3.0-or-later

import { Fragment, useId, useState } from 'react';
import type { NativeWorkloadProfile } from './api';
import './workload-launch-profile.css';

interface LaunchMember {
  instance_id: string;
  machine_id: string;
  domain_uuid: string;
}

export function WorkloadLaunchProfile({ profile, members }: {
  profile: NativeWorkloadProfile | undefined;
  members: LaunchMember[];
}) {
  const selector = useId();
  const [selected, setSelected] = useState('');
  if (!profile) return <p className="subtle">
    This measurement has no launch profile. Guest settings and software digests are unavailable here.
  </p>;

  const domain = members.find(member => member.domain_uuid === selected)?.domain_uuid ?? members[0].domain_uuid;
  const guest = profile.guests[domain];
  return (
    <details className="panel workload-launch">
      <summary>Recorded launch profile</summary>
      <div className="workload-launch-content">
        <p className="subtle">Guests from all environments appear in resume order.</p>
        <label className="field" htmlFor={selector}>
          Guest
          <select className="mono" id={selector} value={domain} onChange={event => setSelected(event.target.value)}>
            {members.map(member => <option key={member.domain_uuid} value={member.domain_uuid}>
              {member.instance_id} / {member.machine_id}
            </option>)}
          </select>
        </label>
        <dl>
          <dt>Domain UUID</dt><dd>{domain}</dd>
          <dt>vCPUs</dt><dd>{guest.vcpus}</dd>
          <dt>Configured memory</dt><dd>{guest.memory_mib} MiB</dd>
          <dt>PCI slot</dt><dd>{guest.pci_slot}</dd>
          <dt>Kernel SHA-256</dt><dd>{guest.kernel_sha256}</dd>
          <dt>Initrd SHA-256</dt><dd>{guest.initrd_sha256}</dd>
          <dt>Kernel command line SHA-256</dt><dd>{guest.kernel_cmdline_sha256}</dd>
        </dl>
        <h3>Emulator and launch limits</h3>
        <dl>
          <dt>QEMU version</dt><dd>{profile.qemu_version.join('.')}</dd>
          <dt>QEMU executable SHA-256</dt><dd>{profile.executable_sha256}</dd>
          <dt>Total vCPU limit</dt><dd>{profile.max_vcpus}</dd>
          <dt>Total memory limit</dt><dd>{profile.max_memory_mib} MiB</dd>
          <dt>Serial limit per guest</dt><dd>{profile.serial_limit_bytes} bytes</dd>
        </dl>
        <h3>Firmware SHA-256</h3>
        <dl>
          {Object.entries(profile.firmware).map(([name, digest]) => <Fragment key={name}>
            <dt className="mono">{name}</dt><dd>{digest}</dd>
          </Fragment>)}
        </dl>
      </div>
    </details>
  );
}
