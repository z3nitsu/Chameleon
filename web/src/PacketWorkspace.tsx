// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { EvidenceSource, FixtureNetworkCorroborationReport, RawReference, ResearchClient } from './api';
import type { PacketCapture, PacketRecord } from './pairedPackets';
import { hexDump, sameLocator, useLoad, type Request } from './runEvidence';
import './packet-workspace.css';

interface Props {
  client: ResearchClient;
  runId: string;
  manifest: string;
  source: EvidenceSource;
  anchor?: RawReference;
  report?: FixtureNetworkCorroborationReport;
}

function matchesReport(capture: PacketCapture, report: FixtureNetworkCorroborationReport): boolean {
  const { health, pairs } = report.dns.independent;
  if (!health || capture.packet_records !== health.packet_records || capture.kernel_packets !== health.kernel_packets
    || capture.kernel_drops !== health.kernel_drops || capture.limit !== health.capture_limit
    || capture.experiment_id !== report.experiment_id || capture.manifest_sha256 !== report.manifest_sha256) return false;

  function matches(ref: { raw_ref: RawReference; timestamp_ns?: string } | null, reply: boolean, flags?: number) {
    if (!ref) return true;
    const packet = capture.records.find(row => sameLocator(row.raw_ref, ref.raw_ref));
    return packet !== undefined && packet.direction === (reply ? 'simulator-to-analysis' : 'analysis-to-simulator')
      && (flags === undefined ? packet.protocol === 'udp' : packet.protocol === 'tcp' && packet.tcp_flags === flags)
      && (ref.timestamp_ns === undefined || ref.timestamp_ns === packet.timestamp_ns);
  }
  const dns = report.dns.tap_observation;
  const tcp = report.tcp_tap;
  return pairs.every(pair => matches(pair.request, false) && matches(pair.response, true))
    && matches(dns.request, false) && matches(dns.response, true)
    && (!tcp || (capture.protocol_scope.includes('tcp-http-control')
      && matches(tcp.syn, false, 2) && matches(tcp.syn_ack, true, 18) && matches(tcp.ack, false, 16)));
}

function packetLabel(packet: PacketRecord): string {
  if (packet.protocol === 'udp') return 'UDP DNS';
  switch (packet.tcp_flags) {
    case 0x02: return 'TCP SYN';
    case 0x12: return 'TCP SYN/ACK';
    case 0x10: return 'TCP ACK';
    case 0x14: return 'TCP RST/ACK';
    default: return 'TCP';
  }
}

function fromFirst(stamp: string, first: string): string {
  const delta = BigInt(stamp) - BigInt(first);
  const absolute = delta < 0n ? -delta : delta;
  return `${delta < 0n ? '−' : ''}${absolute / 1_000_000n}.${String(absolute % 1_000_000n).padStart(6, '0')}`;
}

function locator(ref: RawReference): string {
  return `${ref.artifact_id} · bytes ${ref.offset}–${ref.offset + ref.length - 1}`;
}

function PacketDetail({ client, capture, row, onClose }: {
  client: ResearchClient; capture: PacketCapture; row: PacketRecord; onClose: () => void;
}) {
  const panel = useRef<HTMLElement>(null);
  const [retry, setRetry] = useState(0);
  const request = useMemo<Request<Uint8Array>>(() =>
    signal => client.inspectPairedPacket(capture, row.record, signal), [client, capture, row, retry]);
  const result = useLoad(request);
  useEffect(() => {
    panel.current?.focus({ preventScroll: true });
    panel.current?.scrollIntoView({ block: 'nearest' });
  }, [row]);
  const kernel = row.kernel;
  return <section className="run-inspector packet-detail" aria-label="Selected packet" tabIndex={-1} ref={panel}>
    <header className="section-head">
      <div><h3>Packet {row.record} · {packetLabel(row)}</h3>
        <p className="mono">{row.source.address}:{row.source.port} → {row.destination.address}:{row.destination.port}</p>
      </div>
      <button className="button" type="button" onClick={onClose} aria-label="Close packet">Close</button>
    </header>
    {result.phase === 'loading' && <p role="status" className="empty">Verifying packet bytes…</p>}
    {result.phase === 'error' && <div className="run-request-error">
      <p role="alert" className="error">{result.message}</p>
      <button className="button" type="button" onClick={() => setRetry(previous => previous + 1)}>Retry packet</button>
    </div>}
    {result.phase === 'ready' && <>
      <dl className="run-facts">
        <div><dt>Host realtime (ns)</dt><dd className="mono">{row.timestamp_ns}</dd></div>
        <div><dt>Frame length</dt><dd>{result.value.length - 16} bytes</dd></div>
        {row.protocol === 'udp' && <div><dt>UDP checksum</dt><dd>{row.udp_checksum_form} · 0x{row.udp_checksum_hex}</dd></div>}
        <div><dt>Kernel checksum</dt><dd>{kernel?.checksum_status ?? 'Unavailable'}</dd></div>
        {kernel && <div><dt>Kernel status</dt><dd className="mono">0x{kernel.status.toString(16).padStart(8, '0')}</dd></div>}
      </dl>
      <h4>PCAP record · 16-byte header and frame</h4>
      <p className="mono subtle">{locator(row.raw_ref)}</p>
      <pre tabIndex={0} className="run-preview" aria-label="Packet hex dump">{hexDump(result.value, row.raw_ref.offset)}</pre>
      <dl className="run-facts packet-origins">
        <div><dt>Frame SHA-256</dt><dd className="mono">{row.frame_sha256}</dd></div>
        {kernel && <div><dt>Kernel auxiliary record</dt><dd className="mono">{kernel.raw_hex}</dd>
          <dd className="mono subtle">{locator(kernel.raw_ref)}</dd></div>}
      </dl>
    </>}
  </section>;
}

function CaptureTable({ client, capture, anchor }: { client: ResearchClient; capture: PacketCapture; anchor?: RawReference }) {
  const initial = anchor && capture.records.find(packet => sameLocator(packet.raw_ref, anchor));
  const [selection, setSelection] = useState({ row: initial, revision: 0 });
  const [filter, setFilter] = useState('all');
  const activeButton = useRef<HTMLButtonElement>(null);
  const selected = selection.row;
  const packets = capture.records.filter(row => filter === 'all' || row.protocol === filter);
  const first = capture.records[0]?.timestamp_ns;
  const interrupted = capture.scope === 'retained-paired-packet-prefix';
  const unretained = interrupted ? null : capture.kernel_packets - capture.kernel_drops - capture.packet_records;
  function select(row?: PacketRecord) {
    setSelection(previous => ({ row, revision: previous.revision + 1 }));
  }
  useLayoutEffect(() => {
    if (anchor) activeButton.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }, [anchor]);
  if (anchor && !initial) return <p role="alert" className="error">The event locator has no matching record in this capture.</p>;
  return <>
    {interrupted && <p role="status" className="packet-note">
      <strong>Interrupted capture</strong> · Only the last verified packet prefix is available.
      These records are excluded from comparisons and have no coverage window.
    </p>}
    <div className="run-toolbar packet-toolbar">
      <label className="field">Filter packets
        <select value={filter} onChange={event => { setFilter(event.target.value); select(); }}>
          <option value="all">All protocols</option>
          <option value="udp">UDP DNS</option>
          {capture.protocol_scope.includes('tcp-http-control') && <option value="tcp">TCP controls</option>}
        </select>
      </label>
      <p>{packets.length} of {capture.packet_records} records · {interrupted
        ? <span>Socket drops unavailable</span> : `${capture.kernel_drops} socket drops`}
        {unretained !== null && unretained > 0 && ` · ${unretained} additional packets outside the capture`}
        {capture.limit && ` · ${capture.limit === 'capture-limit' ? 'Byte' : 'Record'} limit reached`}
        {!interrupted && <span className="subtle"> · Completeness unknown</span>}
      </p>
    </div>
    <div className="run-body packet-body" data-inspecting={Boolean(selected)}>
      <div className="run-events">
        {packets.length ? <div className="run-table-scroll">
          <table className="data-table packet-table" aria-label="Paired TAP packets">
            <thead><tr><th>Record</th><th>From first (ms)</th><th>Analysis ⇄ Simulator<span className="sr-only"> ports</span></th>
              <th>Protocol</th><th>UDP form</th><th>Kernel</th></tr></thead>
            <tbody>{packets.map(row => {
              const outbound = row.direction === 'analysis-to-simulator';
              const active = row.record === selected?.record;
              return <tr key={row.record} data-selected={active}>
                <td><button type="button" ref={active ? activeButton : null}
                  aria-label={`Inspect packet ${row.record}`} aria-pressed={active} className="run-event-link"
                  onClick={() => select(row)}>#{row.record}</button></td>
                <td className="mono">{fromFirst(row.timestamp_ns, first)}</td>
                <td><span className="packet-flow mono" aria-hidden="true">
                  <span>{outbound ? row.source.port : row.destination.port}</span>
                  <strong>{outbound ? '→' : '←'}</strong>
                  <span>{outbound ? row.destination.port : row.source.port}</span>
                </span><span className="sr-only">{outbound ? 'Analysis to simulator' : 'Simulator to analysis'},
                  port {row.source.port} to port {row.destination.port}</span></td>
                <td>{packetLabel(row)}</td><td>{row.udp_checksum_form ?? '—'}</td><td>{row.kernel?.checksum_status ?? 'Unavailable'}</td>
              </tr>;
            })}</tbody>
          </table>
        </div> : <p className="empty">{capture.packet_records === 0
          ? 'The capture retained no packet records. Traffic outside the observed window is unknown.'
          : 'No retained records match this protocol.'}</p>}
        <p className="subtle packet-note">Times are relative to the first retained packet on the host realtime clock.
          {capture.kernel_metadata_retained ? ' Kernel flags and UDP checksum form describe the packet at capture time. Delivery is unverified.'
            : ' This capture predates kernel metadata retention.'}</p>
        <details className="run-coverage">
          <summary>Capture provenance</summary>
          <dl className="run-facts packet-origins">
            <div><dt>Evidence source</dt><dd>{capture.source} · analysis TAP</dd></div>
            <div><dt>Manifest SHA-256</dt><dd className="mono">{capture.manifest_sha256}</dd></div>
            <div><dt>PCAP SHA-256</dt><dd className="mono">{capture.pcap_sha256}</dd></div>
            <div><dt>Kernel packet count</dt><dd>{capture.kernel_packets ?? 'Unavailable'}</dd></div>
          </dl>
        </details>
      </div>
      {selected && <PacketDetail key={selection.revision} client={client} capture={capture} row={selected}
        onClose={() => { activeButton.current?.focus(); select(); }} />}
    </div>
  </>;
}

export function PacketWorkspace({ client, source, runId, manifest, anchor, report }: Props) {
  const [retry, setRetry] = useState(0);
  const request = useMemo<Request<PacketCapture>>(() => async signal => {
    const capture = await client.pairedPackets(runId, manifest, source, signal);
    if (report && !matchesReport(capture, report)) {
      throw new Error('The packet sequence differs from the comparison evidence.');
    }
    return capture;
  }, [client, source, runId, manifest, report, retry]);
  const result = useLoad(request);
  if (result.phase === 'error') return <div className="run-request-error">
    <p role="alert" className="error">{result.message} A verified paired capture with a recorded TAP scope is required.</p>
    <button className="button" type="button" onClick={() => setRetry(previous => previous + 1)}>Retry capture</button>
  </div>;
  if (result.phase !== 'ready') return <p role="status" className="empty">Verifying the paired capture…</p>;
  return <CaptureTable key={anchor?.offset ?? 'all'} client={client} capture={result.value} anchor={anchor} />;
}
