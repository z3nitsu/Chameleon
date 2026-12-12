// SPDX-License-Identifier: GPL-3.0-or-later
import type { EvidenceSource, RawReference } from './api';

interface Endpoint { address: string; port: number }
interface PacketKernel {
  status: number;
  checksum_status: 'not-ready' | 'valid' | 'unreported';
  raw_ref: RawReference;
  raw_hex: string;
}
export interface PacketRecord {
  record: number;
  timestamp_ns: string;
  raw_ref: RawReference;
  frame_sha256: string;
  direction: 'analysis-to-simulator' | 'simulator-to-analysis';
  source: Endpoint;
  destination: Endpoint;
  protocol: 'udp' | 'tcp';
  udp_checksum_form: 'full' | 'partial' | 'omitted' | 'unverified' | null;
  udp_checksum_hex?: string;
  tcp_flags?: number;
  kernel: PacketKernel | null;
}

type CaptureReceipt = {
  scope: 'retained-paired-packets';
  capture_completeness: 'unknown';
  kernel_packets: number;
  kernel_drops: number;
} | {
  scope: 'retained-paired-packet-prefix';
  capture_completeness: 'incomplete';
  kernel_packets: null;
  kernel_drops: null;
};

export type PacketCapture<RecordType extends PacketRecord = PacketRecord> = CaptureReceipt & {
  schema_version: 1;
  source: EvidenceSource;
  experiment_id: string;
  manifest_sha256: string;
  pcap_sha256: string;
  clock: 'host-realtime';
  protocol_scope: string[];
  packet_records: number;
  limit: 'capture-limit' | 'record-limit' | null;
  kernel_metadata_retained: boolean;
  records: RecordType[];
};

export type SelectedPacket = PacketCapture<PacketRecord & { raw_base64: string }>;
const maxRecords = 512;
const maxPcap = 256 * 1024;
const headerBytes = 16;
const auxHexWidth = 40;
const maxReceipt = 2048 + maxRecords * auxHexWidth;

function integer(value: number, end: number): boolean {
  return Number.isInteger(value) && value >= 0 && value <= end;
}

function endpoint(value: Endpoint): boolean {
  if (typeof value?.address !== 'string' || value.address.length > 15 || !integer(value.port, 65535) || !value.port) return false;
  const parts = value.address.split('.');
  return parts.length === 4 && parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function kernelMatches(kernel: PacketKernel, artifact: string, offset: number, length: number): boolean {
  if (typeof kernel?.raw_hex !== 'string' || !/^[0-9a-f]{40}$/.test(kernel.raw_hex)
    || kernel.raw_ref?.artifact_id !== artifact || kernel.raw_ref.length !== auxHexWidth
    || kernel.raw_ref.offset !== offset || !integer(offset, maxReceipt - auxHexWidth)) return false;
  const data = new DataView(Uint8Array.from(kernel.raw_hex.match(/../g)!, pair => parseInt(pair, 16)).buffer);
  const status = data.getUint32(0, true);
  // Linux x86-64 tpacket_auxdata. The status word is independent of the checksum stored in the frame.
  const pending = status & (1 << 3);
  const valid = status & (1 << 7);
  const vlan = status & ((1 << 4) | (1 << 6));
  return status === kernel.status && (status & 1) === 1 && !vlan && !(pending && valid)
    && kernel.checksum_status === (pending ? 'not-ready' : valid ? 'valid' : 'unreported')
    && data.getUint32(4, true) === length && data.getUint32(8, true) === length
    && data.getUint16(12, true) === 0 && data.getUint16(14, true) < length && data.getUint32(16, true) === 0;
}

export function validCapture(capture: PacketCapture, runId: string, manifest: string, source: EvidenceSource): boolean {
  if (capture?.schema_version !== 1
    || capture.source !== source || capture.experiment_id !== runId || capture.manifest_sha256 !== manifest
    || typeof capture.pcap_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(capture.pcap_sha256)
    || capture.clock !== 'host-realtime'
    || typeof capture.kernel_metadata_retained !== 'boolean' || !integer(capture.packet_records, maxRecords)
    || !Array.isArray(capture.records) || capture.records.length !== capture.packet_records
    || !Array.isArray(capture.protocol_scope) || capture.protocol_scope[0] !== 'udp-dns') return false;
  const combined = capture.protocol_scope.length === 2 && capture.protocol_scope[1] === 'tcp-http-control';
  if (!combined && capture.protocol_scope.length !== 1) return false;
  const prefix = capture.scope === 'retained-paired-packet-prefix';
  if (prefix) {
    if (capture.capture_completeness !== 'incomplete' || !capture.packet_records || !capture.kernel_metadata_retained
      || capture.kernel_packets !== null || capture.kernel_drops !== null) return false;
  } else {
    if (capture.scope !== 'retained-paired-packets' || capture.capture_completeness !== 'unknown'
      || !integer(capture.kernel_packets, 0xffffffff) || !integer(capture.kernel_drops, 0xffffffff)) return false;
    const received = capture.kernel_packets - capture.kernel_drops;
    if (received < capture.packet_records || (capture.limit !== null && received === capture.packet_records)) return false;
  }
  const artifact = prefix ? 'paired-packet-prefix-pcap' : combined ? 'paired-transport-pcap' : 'paired-dns-pcap';
  const metadata = prefix ? 'paired-packet-prefix-metadata' : combined ? 'paired-transport-metadata' : 'paired-dns-capture-metadata';
  let offset = 24;
  const start = capture.records[0]?.kernel?.raw_ref?.offset;
  for (const [index, row] of capture.records.entries()) {
    if (row?.record !== index + 1 || 'raw_base64' in row || row.raw_ref?.artifact_id !== artifact
      || row.raw_ref.offset !== offset || !integer(row.raw_ref.length, headerBytes + 576) || row.raw_ref.length < headerBytes + 54
      || typeof row.frame_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(row.frame_sha256)
      || typeof row.timestamp_ns !== 'string' || !/^(0|[1-9]\d{0,18})$/.test(row.timestamp_ns)
      || BigInt(row.timestamp_ns) >= 4_294_967_296_000_000_000n
      || !endpoint(row.source) || !endpoint(row.destination)
      || (row.direction !== 'analysis-to-simulator' && row.direction !== 'simulator-to-analysis')) return false;
    if (row.protocol === 'udp') {
      if (typeof row.udp_checksum_hex !== 'string' || !/^[0-9a-f]{4}$/.test(row.udp_checksum_hex)
        || !['full', 'partial', 'omitted', 'unverified'].includes(row.udp_checksum_form ?? '') || row.tcp_flags !== undefined) return false;
    } else if (!combined || row.protocol !== 'tcp' || ![2, 16, 18, 20].includes(row.tcp_flags ?? -1)
      || row.udp_checksum_form !== null || row.udp_checksum_hex !== undefined) return false;
    if (capture.kernel_metadata_retained) {
      if (!row.kernel || start === undefined || start < 1 || start > 2048
        || !kernelMatches(row.kernel, metadata, start + auxHexWidth * index, row.raw_ref.length - headerBytes)) return false;
    } else if (row.kernel !== null) return false;
    offset += row.raw_ref.length;
  }
  if (offset > maxPcap) return false;
  if (capture.limit === null) return true;
  return capture.limit === 'record-limit' ? capture.packet_records === maxRecords
    : capture.limit === 'capture-limit' && capture.packet_records < maxRecords && offset + headerBytes + 576 > maxPcap;
}

// Compare the service's JSON by value, independent of field order. Only the selected
// record gains a byte field. Every other field must agree with the pinned overview.
export function matchesSelection(capture: PacketCapture, number: number, response: SelectedPacket): boolean {
  if (!Array.isArray(response?.records) || response.records.length !== 1 || !response.records[0]) return false;
  const { records: expected, ...summary } = capture;
  const { records: actual, ...reply } = response;
  const { raw_base64: _bytes, ...row } = actual[0];
  return sameFields(summary, reply) && sameFields(expected[number - 1], row);
}

function sameFields(expected: unknown, actual: unknown, depth = 0): boolean {
  if (expected === actual) return true;
  if (depth > 3 || !expected || !actual || typeof expected !== 'object' || typeof actual !== 'object'
    || Array.isArray(expected) !== Array.isArray(actual)) return false;
  return Object.keys(expected).length === Object.keys(actual).length && Object.entries(expected).every(([key, value]) =>
    Object.hasOwn(actual, key) && sameFields(value, (actual as Record<string, unknown>)[key], depth + 1));
}

export function matchesRecordBytes(row: PacketRecord, bytes: Uint8Array<ArrayBuffer>): boolean {
  // The managed PCAP has little-endian nanosecond record headers and fixed IPv4 headers.
  if (bytes.length !== row.raw_ref.length || bytes.length < headerBytes + 54) return false;
  const data = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  const nanos = data.getUint32(4, true);
  const timestamp = BigInt(data.getUint32(0, true)) * 1_000_000_000n + BigInt(nanos);
  const frame = bytes.subarray(headerBytes);
  return nanos < 1_000_000_000 && timestamp.toString() === row.timestamp_ns
    && data.getUint32(8, true) === frame.length && data.getUint32(12, true) === frame.length
    && frame.slice(26, 30).join('.') === row.source.address && frame.slice(30, 34).join('.') === row.destination.address
    && data.getUint16(headerBytes + 34) === row.source.port && data.getUint16(headerBytes + 36) === row.destination.port
    && (row.protocol === 'tcp' ? frame[23] === 6 && frame[47] === row.tcp_flags
      : frame[23] === 17 && data.getUint16(headerBytes + 40).toString(16).padStart(4, '0') === row.udp_checksum_hex);
}
