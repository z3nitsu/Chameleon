// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';

const bundle = await build({
  absWorkingDir: import.meta.dirname, entryPoints: ['../src/comparisonFindings.ts'],
  bundle: true, write: false, format: 'esm',
});
const { presenceChange, validComparisonFindings, validOutageWorld, validRegistryFinding } = await import(
  'data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].contents).toString('base64')
);

test('registry findings preserve views and reject unexpected value data', () => {
  const key = { key_path: 'HKEY_USERS\\S-1-5-18\\Example', view: '64-bit' };
  const named = { ...key, value_name: 'Flag', process: { lineage: ['Example.exe'] } };
  assert.ok(validRegistryFinding('registry-key-create', key));
  assert.ok(validRegistryFinding('registry-value-delete', { ...key, value_name: '' }));
  assert.ok(validRegistryFinding('registry-value-set', named));
  assert.equal(validRegistryFinding('registry-key-delete', named), false);
  assert.equal(validRegistryFinding('registry-value-set', key), false);
  for (const invalid of [
    { key_path: 'HKU\\Example' }, { key_path: 'HKEY_USERS\\\\Example' }, { view: 'unknown' },
    { value_name: null }, { value_name: '\0' }, { value_name: 'é'.repeat(2049) },
    { value_data: 'unexpected' }, { pid: 4 }, { process: { lineage: [] } },
    { process: { ...named.process, value_data: 'unexpected' } },
  ]) assert.equal(validRegistryFinding('registry-value-set', { ...named, ...invalid }), false);
});

test('presence bounds cover exactly the extremes of every assignment to indeterminate runs', () => {
  const cohorts = [];
  for (let total = 1; total <= 8; total++) {
    for (let seen = 0; seen <= total; seen++) {
      for (let unknown = 0; unknown <= total - seen; unknown++) {
        cohorts.push({ total_runs: total, observed_runs: seen, indeterminate_runs: unknown });
      }
    }
  }
  for (const baseline of cohorts) {
    for (const candidate of cohorts) {
      const changes = [];
      for (let i = 0; i <= baseline.indeterminate_runs; i++) {
        for (let j = 0; j <= candidate.indeterminate_runs; j++) {
          changes.push((candidate.observed_runs + j) * baseline.total_runs
            - (baseline.observed_runs + i) * candidate.total_runs);
        }
      }
      assert.deepEqual(presenceChange({ baseline, candidate }), {
        lower: Math.min(...changes), upper: Math.max(...changes), denominator: baseline.total_runs * candidate.total_runs,
      });
    }
  }
});

const digest = 'a'.repeat(64);
const collector_id = 'application-trace';
function cohort(experiment_id) {
  return {
    world: { name: 'blackout' }, world_sha256: digest,
    runs: [{
      experiment_id, manifest_sha256: digest, started_at: '2026-01-01T00:00:00Z',
      ended_at: '2026-01-01T00:00:01Z', recorded_wall_duration_us: 1000000,
      outcome: 'completed', evidence_status: 'complete', cleanup: 'verified', exit_code: 0,
      limitations: [], omitted_limitations: 0, shortened_limitations: 0, process_resource_samples_not_aggregated: 0,
    }],
  };
}

function reference(experiment_id, event_id) {
  return {
    experiment_id, event_id, observed_at: { basis: 'monotonic', clock_domain: 'guest', timestamp: 10 },
    raw_ref: { artifact_id: 'application-console', offset: 80, length: 25 },
  };
}

function report(version) {
  const baseline = cohort('1'.repeat(32)), candidate = cohort('2'.repeat(32));
  return {
    comparison_identity: { fixture: { id: 'application-guest', sha256: digest }, collectors: [{ id: collector_id, version }] },
    ...(['3', '4', '5'].includes(version) ? { application_responses: [] } : {}),
    baseline, candidate, limitations: [], findings: [], omitted_findings: 0, scopes: [], omitted_scopes: 0,
    omitted_resource_measurements: 0,
    resource_measurements: [...baseline.runs, ...candidate.runs].flatMap(({ experiment_id }) =>
      ['cpu_time_ns', 'memory_bytes'].map(metric => ({
        experiment_id, collector_id, scope: 'process', metric, observed_samples: 1,
        minimum_observed: 42, maximum_observed: 42,
        minimum_reference: reference(experiment_id, 'application-3'),
        maximum_reference: reference(experiment_id, 'application-3'),
      }))),
  };
}

const sysmonWrite = 'file-create-or-overwrite';
const sysmonInbound = 'connection-inbound';

function windowsReport(version = '1', operation = version === '2' ? 'registry-key-delete' : 'registry-value-set',
  observedIn = [0]) {
  const input = report('1');
  const collector_id = 'windows-trace';
  input.comparison_identity = {
    fixture: { id: 'windows-observations', sha256: digest }, collectors: [{ id: collector_id, version }],
    required_coverage: [],
  };
  input.resource_measurements = [];
  const runs = [...input.baseline.runs, ...input.candidate.runs];
  for (const run of runs) Object.assign(run, {
    outcome: 'unverified', cleanup: 'unverified', exit_code: null, evidence_status: 'partial',
  });
  const time = timestamp => ({ basis: 'utc', clock_domain: 'windows-guest', timestamp });
  const types = [
    'connection-attempt', 'connection-outcome', 'file-create', 'file-delete', 'file-modify', 'process-exit',
    'process-start', 'registry-key-create', 'registry-key-delete', 'registry-value-delete', 'registry-value-set',
  ];
  if (operation === sysmonWrite || operation === sysmonInbound) types.push(operation);
  input.scopes = types.map(event_type => ({
    collector_id, event_type, matched_controller_window_us: null,
    runs: runs.map(({ experiment_id }, i) => {
      const seen = event_type === 'process-start' || (event_type === operation && observedIn.includes(i));
      const status = seen ? 'partial' : (event_type === sysmonWrite || event_type === sysmonInbound) ? 'missing' : 'unavailable';
      return {
        experiment_id, normalization_limitations: [], unmatchable_event_count: 0, unmatchable_examples: [],
        omitted_unmatchable_references: 0, distinct_keys_with_unknown_optional_fields: 0,
        absence_blocked_by: 'coverage-' + status, coverage: status === 'missing' ? null : {
          collector_id, event_type, status, artifact_id: seen ? collector_id : null,
          window_start: seen ? time('2024-02-09T00:00:00Z') : null,
          window_end: seen ? time('2024-02-09T00:00:00.000001Z') : null,
        },
      };
    }),
  }));
  const process = { anchor: version === '2' ? 'selected-sysmon-process' : 'observed-parent-pid-zero', lineage: ['Example.exe'] };
  const detail = operation.startsWith('registry-')
    ? { key_path: 'HKEY_USERS\\Example', view: 'shared', ...(operation.startsWith('registry-value-') ? { value_name: '' } : {}) }
    : operation.startsWith('file-') ? { path: 'C:\\Example.txt' }
    : operation === sysmonInbound ? { protocol: 'tcp', source_ip: '192.0.2.2', source_port: 65535,
      destination_ip: '192.0.2.1', destination_port: 0 }
    : operation === 'connection-attempt' ? { protocol: 'tcp', destination_ip: '192.0.2.1', destination_port: 443 }
    : operation === 'connection-outcome' ? { outcome: 'failed' } : {};
  for (const [sequence, kind] of [[1, 'process-start'], [2, operation]]) {
    const scope = input.scopes.find(row => row.event_type === kind);
    const [baseline, candidate] = scope.runs.map(({ experiment_id, absence_blocked_by, coverage }) => {
      const seen = coverage?.status === 'partial';
      return {
        total_runs: 1, observed_runs: Number(seen), indeterminate_runs: Number(!seen), observed_absence_runs: 0,
        complete_count_runs: 0, complete_observed_runs: 0, observed_count_variability: null,
        runs: [{
          experiment_id, status: seen ? 'observed' : 'indeterminate', observed_count: seen ? 1 : null,
          count_complete: false, coverage_artifact_id: null, comparison_limited_by: absence_blocked_by,
          omitted_references: 0, references: seen ? [{
            experiment_id, event_id: 'windows-' + sequence, observed_at: { ...coverage.window_start },
            raw_ref: { artifact_id: collector_id, offset: (sequence - 1) * 240, length: 240 },
          }] : [],
        }],
      };
    });
    input.findings.push({
      collector_id, event_type: scope.event_type, baseline, candidate, matched_controller_window_us: null,
      classification: baseline.observed_runs && candidate.observed_runs ? 'observed-in-both' : 'indeterminate',
      normalized: sequence === 1 ? { process } : { process, ...detail },
    });
  }
  return input;
}

test('offline Windows comparisons require the single trace profile and no execution or replay claims', () => {
  assert.ok(validComparisonFindings(windowsReport()));
  const v2 = { ...windowsReport(), schema_version: 2, broker_measurements: [], omitted_broker_measurements: 0 };
  assert.ok(validComparisonFindings(v2));
  v2.broker_measurements.push({});
  assert.equal(validComparisonFindings(v2), false);
  for (const change of [
    (_, id) => { id.fixture.id = 'other'; }, (_, id) => { id.collectors[0].id = 'other'; },
    (_, id) => { id.collectors[0].version = '3'; }, (_, id) => id.collectors.push({ id: 'other', version: '1' }),
    (_, id) => { delete id.required_coverage; }, (_, id) => id.required_coverage.push({ collector_id: 'windows-trace' }),
    input => { input.replay_of = '3'.repeat(32); }, (_, id) => { id.replay_of = '3'.repeat(32); },
    (_, id, run) => { run.replay_of = '3'.repeat(32); }, (_, id, run) => { run.replay_source_manifest_sha256 = digest; },
    (_, id, run) => { run.outcome = 'failed'; }, (_, id, run) => { run.cleanup = 'verified'; },
    (_, id, run) => { run.exit_code = 0; }, (_, id, run) => { run.evidence_status = 'complete'; },
    (_, id, run) => Object.assign(run, { outcome: 'completed', cleanup: 'verified', evidence_status: 'complete', exit_code: 0 }),
    (_, id, run) => { run.process_resource_samples_not_aggregated++; },
    input => { input.omitted_resource_measurements++; }, input => { input.omitted_broker_measurements = 1; },
    input => { input.application_responses = []; }, input => { input.scopes[0].event_type = 'fixture-exit'; },
  ]) {
    const input = windowsReport();
    change(input, input.comparison_identity, input.candidate.runs[0]);
    assert.equal(validComparisonFindings(input), false, change.toString());
  }
  const legacy = report('2');
  legacy.comparison_identity.collectors.push({ id: 'windows-trace', version: '1' });
  assert.equal(validComparisonFindings(legacy), false);
});

test('Windows trace v2 accepts only Sysmon observations, including when scopes are omitted', () => {
  for (const kind of ['process-exit', 'connection-attempt', 'registry-key-create', 'registry-key-delete',
    'registry-value-set', 'registry-value-delete', 'file-delete']) {
    const input = windowsReport('2', kind);
    assert.equal(input.scopes.length, 11);
    assert.ok(validComparisonFindings(input), kind);
    const scopeOnly = structuredClone(input);
    scopeOnly.findings.pop();
    scopeOnly.omitted_findings++;
    assert.ok(validComparisonFindings(scopeOnly), kind);
    input.scopes = [];
    input.omitted_scopes = 11;
    assert.ok(validComparisonFindings(input), kind);
    input.comparison_identity.collectors.push({ id: 'windows-trace', version: '1' });
    assert.equal(validComparisonFindings(input), false);
  }
  for (const kind of ['connection-outcome', 'file-create', 'file-modify']) {
    const input = windowsReport('1', kind);
    assert.ok(validComparisonFindings(input), kind);
    input.comparison_identity.collectors[0].version = '2';
    const scopeOnly = structuredClone(input);
    scopeOnly.findings.pop();
    scopeOnly.omitted_findings++;
    assert.equal(validComparisonFindings(scopeOnly), false, kind);
    input.scopes = [];
    input.omitted_scopes = 11;
    assert.equal(validComparisonFindings(input), false, kind);
  }
  const input = windowsReport('2');
  const absent = windowsReport('2');
  const starts = absent.scopes.find(scope => scope.event_type === 'process-start');
  starts.runs[0].coverage.status = 'unavailable';
  assert.equal(validComparisonFindings(absent), false);
  input.scopes.find(scope => scope.event_type === 'file-modify').runs[0].distinct_keys_with_unknown_optional_fields = 1;
  assert.equal(validComparisonFindings(input), false);
});

test('Sysmon ID 11 is an optional twelfth scope with no absence claim on either side', () => {
  for (const observed of [[0], [1], [0, 1]]) {
    const input = windowsReport('2', sysmonWrite, observed);
    assert.equal(input.scopes.length, 12);
    assert.ok(validComparisonFindings(input));
    input.scopes = [];
    input.omitted_scopes = 12;
    assert.ok(validComparisonFindings(input));
    input.omitted_scopes = 11;
    assert.equal(validComparisonFindings(input), false);
  }
  const truncated = windowsReport('2', sysmonWrite);
  truncated.findings.pop();
  truncated.omitted_findings++;
  assert.ok(validComparisonFindings(truncated));
  truncated.omitted_findings = 0;
  assert.equal(validComparisonFindings(truncated), false);
});

test('Sysmon inbound observations require both endpoints, selected process and partial evidence', () => {
  const input = windowsReport('2', sysmonInbound, [1]);
  assert.ok(validComparisonFindings(input));
  const finding = input.findings.at(-1);
  const fields = finding.normalized;
  for (const patch of [
    { protocol: 'icmp' }, { source_ip: 'name.test' }, { destination_ip: 'fe80::1%eth0' },
    { source_ip: '2001:db8::1' }, { destination_ip: '::ffff:192.0.2.1' },
    { source_port: -1 }, { destination_port: 65536 }, { outcome: 'completed' }, { pid: 42 }, { process: null },
    ...Object.keys(fields).map(key => ({ [key]: undefined })),
  ]) {
    finding.normalized = { ...fields, ...patch };
    assert.equal(validComparisonFindings(input), false, Object.keys(patch).join(','));
  }
  finding.normalized = { ...fields, protocol: 'udp', source_ip: '2001:db8::A', destination_ip: '2001:db8::b' };
  assert.ok(validComparisonFindings(input));
  input.scopes = [];
  input.omitted_scopes = 12;
  assert.ok(validComparisonFindings(input));
  input.omitted_scopes = 11;
  assert.equal(validComparisonFindings(input), false);
});

test('optional Sysmon observations each require their own supporting evidence', () => {
  const input = windowsReport('2', sysmonInbound);
  const write = windowsReport('2', sysmonWrite);
  write.findings.at(-1).baseline.runs[0].references[0].event_id = 'windows-3';
  input.scopes.push(write.scopes.at(-1));
  assert.equal(validComparisonFindings(input), false);
  input.findings.push(write.findings.at(-1));
  assert.ok(validComparisonFindings(input));
  input.scopes = [];
  input.omitted_scopes = 13;
  assert.ok(validComparisonFindings(input));
  input.omitted_scopes = 12;
  assert.equal(validComparisonFindings(input), false);
});

for (const operation of [sysmonWrite, sysmonInbound]) test(`Sysmon ${operation} rejects spoofed scope, collector and observation claims`, () => {
  assert.equal(validComparisonFindings(windowsReport('1', operation)), false);
  for (const change of [
    input => { input.scopes.shift(); },
    input => { input.omitted_scopes++; },
    (_, rows) => { rows[0].coverage = null; },
    (_, rows) => { rows[0].coverage.status = 'complete'; },
    (_, rows) => { rows[1].normalization_limitations.push('unexpected'); },
    (_, rows) => { rows[1].distinct_keys_with_unknown_optional_fields = 1; },
    (_, rows) => { rows[1].coverage = structuredClone(rows[0].coverage); },
    (_, rows) => { rows[0].coverage.event_type = 'file-create'; },
    (_, rows, finding) => {
      rows[1].coverage = { ...rows[0].coverage, status: 'unavailable', artifact_id: null,
        window_start: null, window_end: null };
      finding.candidate.runs[0].comparison_limited_by = rows[1].absence_blocked_by = 'coverage-unavailable';
    },
    (_, rows, finding) => {
      rows.reverse();
      [rows[0].experiment_id, rows[1].experiment_id] = [rows[1].experiment_id, rows[0].experiment_id];
      finding.baseline.runs[0].comparison_limited_by = 'coverage-missing';
      finding.candidate.runs[0].comparison_limited_by = 'coverage-partial';
    },
    (_, rows, finding) => { finding.classification = 'baseline-only'; },
    (_, rows, finding) => { finding.normalized[operation === sysmonWrite ? 'path' : 'source_ip'] = ''; },
  ]) {
    const input = windowsReport('2', operation);
    change(input, input.scopes.at(-1).runs, input.findings.at(-1));
    assert.equal(validComparisonFindings(input), false, change.toString());
  }
});

test('Sysmon EventRecordIDs must be positive safe integers in findings and unmatchable examples', () => {
  const input = windowsReport('2');
  const ref = input.findings[1].baseline.runs[0].references[0];
  function checkIds() {
    ref.event_id = 'windows-9007199254740991';
    assert.ok(validComparisonFindings(input));
    for (const id of ['0', '01', '-1', '1.5', '9007199254740992', '9223372036854775807']) {
      ref.event_id = 'windows-' + id;
      assert.equal(validComparisonFindings(input), false, id);
    }
  }
  checkIds();
  const finding = input.findings.pop();
  Object.assign(input.scopes.find(scope => scope.event_type === finding.event_type).runs[0], {
    unmatchable_event_count: 1, unmatchable_examples: [ref], normalization_limitations: ['Unresolved process'],
  });
  checkIds();
  input.comparison_identity.collectors[0].version = '1';
  assert.ok(validComparisonFindings(input), 'v1 retains its signed 64-bit sequence range');
});

test('Windows findings retain partial observations and never infer absence, even with truncated scopes', () => {
  for (const change of [
    row => { row.classification = 'baseline-only'; }, row => { row.matched_controller_window_us = { start_offset: 0, duration: 1 }; },
    row => { row.candidate.observed_absence_runs++; }, row => { row.baseline.complete_observed_runs++; },
    row => { row.baseline.complete_count_runs++; }, row => { row.baseline.runs[0].count_complete = true; },
    row => { row.candidate.runs[0].observed_count = 0; }, row => { row.baseline.runs[0].comparison_limited_by = 'coverage-missing'; },
    (_, ref) => { ref.event_id = 'windows-0'; }, (_, ref) => { ref.event_id = 'windows-9223372036854775808'; },
    (_, ref) => { ref.observed_at.clock_domain = 'controller'; }, (_, ref) => { ref.raw_ref.artifact_id = 'other'; },
    (_, ref) => { ref.raw_ref.offset = 4 * 1024 * 1024; },
  ]) {
    const input = windowsReport();
    input.scopes.pop();
    input.omitted_scopes++;
    assert.ok(validComparisonFindings(input));
    const row = input.findings[1];
    change(row, row.baseline.runs[0].references[0]);
    assert.equal(validComparisonFindings(input), false, change.toString());
  }
  for (const change of [
    coverage => { coverage.status = 'complete'; }, coverage => { coverage.artifact_id = 'other'; },
    coverage => { coverage.window_start.clock_domain = coverage.window_end.clock_domain = 'controller'; },
  ]) {
    const input = windowsReport();
    change(input.scopes[6].runs[0].coverage);
    assert.equal(validComparisonFindings(input), false, change.toString());
  }
});

function networkReport(layer = 'packet') {
  const input = report(layer === 'packet' ? '5' : '4');
  input.baseline.world = { name: 'ghost-internet', network: {} };
  input.candidate.world = { name: 'slow-internet', network: { latency_ms: 250, packet_loss_percent: 50, loss_seed: 42 } };
  input.application_network = {
    version: 1, layer, environment: 'test-lab', machine: 'guest-1',
    runs: [input.baseline, input.candidate].map(({ runs, world }, i) => ({
      experiment_id: runs[0].experiment_id, session: (i ? 'a' : 'b').repeat(32), group_sha256: digest,
      delay_ms: world.network.latency_ms ?? 0, loss_percent: world.network.packet_loss_percent ?? 0,
      seed: world.network.loss_seed ?? 1, requests: 8, written: 8, dropped: 0, tls_starts: i ? 8 : null,
      packet_queue: layer === 'packet' ? { sent: 0xffff_ffff, dropped: 0, queued: 128 } : null,
    })),
  };
  function writes({ runs }) {
    const { experiment_id } = runs[0];
    const example = reference(experiment_id, 'application-7');
    example.observed_at.clock_domain = 'simulator';
    example.raw_ref.artifact_id = 'application-retired';
    return [{ code: 200, runs: [{ experiment_id, observations: 8, example }] }];
  }
  input.application_responses = [{
    event_type: 'http-response', request: { method: 'GET', host: 'fixture.test:443', target: '/fixture' },
    baseline: writes(input.baseline), candidate: writes(input.candidate), observed_codes_differ: false,
  }];
  return input;
}

test('application network binds the shaping layer, run order, session and world policy', () => {
  assert.ok(validComparisonFindings(networkReport()));
  const response = networkReport('response');
  Object.assign(response.application_network.runs[1], { written: 5, dropped: 3 });
  assert.equal(validComparisonFindings(response), false);
  response.application_responses[0].candidate[0].runs[0].observations = 5;
  assert.ok(validComparisonFindings(response));
  response.application_network.runs[0].packet_queue = { sent: 0, dropped: 0, queued: 0 };
  assert.equal(validComparisonFindings(response), false);
  for (const change of [
    (_, n) => { n.version++; }, (_, n) => { n.layer = 'response'; },
    input => { input.comparison_identity.collectors[0].version = '3'; },
    (_, n) => { n.environment = 'bad/name'; }, (_, n) => { n.machine = '1'; },
    (_, n) => n.runs.reverse(), (_, n) => n.runs.pop(),
    (_, n, r) => { r.session = n.runs[0].session; }, (_, n, r) => { r.session = digest; },
    (_, n, r) => { r.group_sha256 = 'A'.repeat(64); },
    (_, n, r) => { r.delay_ms--; }, (_, n, r) => { r.loss_percent++; },
    (_, n, r) => { r.seed++; }, input => { delete input.candidate.world.network.loss_seed; },
    (_, n) => { n.runs[0].seed++; }, (_, n, r) => { r.tls_starts = 9; },
    (_, n, r) => { r.requests--; }, (_, n, r) => { r.requests++; r.written++; },
    (_, n, r) => { r.written--; r.dropped++; }, (_, n, r) => { r.packet_queue = null; },
    (_, n, r) => { r.packet_queue.sent++; }, (_, n, r) => { r.packet_queue.dropped = -1; },
    (_, n, r) => { r.packet_queue.queued++; },
    (_, n, r) => { r.packet_queue.sent = 0; }, (_, n, r) => { r.tls_starts--; },
  ]) {
    const input = networkReport();
    change(input, input.application_network, input.application_network.runs[1]);
    assert.equal(validComparisonFindings(input), false, change.toString());
  }
});

function serviceReport() {
  const input = networkReport('response');
  input.comparison_identity.timeout_seconds = 3;
  const [secure] = input.application_responses;
  const plain = structuredClone(secure), dns = structuredClone(secure);
  plain.request.host = 'fixture.test';
  dns.event_type = 'dns-response';
  dns.request = { name: 'fixture.test', query_type: 1 };
  input.application_responses.push(plain, dns);
  for (const [i, side] of ['baseline', 'candidate'].entries()) {
    const session = input.application_network.runs[i];
    input[side].world = {
      version: 3, name: 'custom', experiment: { restore_snapshot: true, timeout_seconds: 3 },
      network: {
        external_access: false, latency_ms: session.delay_ms, packet_loss_percent: session.loss_percent,
        ...(i ? { loss_seed: session.seed } : {}),
        dns: { mode: 'simulated', response: i ? 'nxdomain' : 'address' },
        http: { enabled: true, status_code: i ? 503 : 200 },
        https: { enabled: true, status_code: i ? 200 : 503 },
      },
    };
    Object.assign(session, { requests: 3 + i, written: 3, dropped: i, tls_starts: 1 });
    for (const [row, code] of [[secure, i ? 200 : 503], [plain, i ? 503 : 200], [dns, i ? 3 : 0]]) {
      row.observed_codes_differ = true;
      row[side][0].code = code;
      const run = row[side][0].runs[0];
      run.observations = 1;
      run.example.event_id = 'response-' + code;
    }
  }
  return input;
}

test('recorded services bind DNS, HTTP and HTTPS independently to each response session', () => {
  assert.ok(validComparisonFindings(serviceReport()));
  for (const change of [
    input => { delete input.application_network; },
    input => { input.comparison_identity.collectors[0].version = '5'; },
    input => { input.comparison_identity.timeout_seconds = 4; },
    input => { input.application_network.runs[1].tls_starts = null; },
    input => { Object.assign(input.application_network.runs[0], { requests: 4, dropped: 1 }); },
    (input, network) => { network.packet_loss_percent = input.application_network.runs[1].loss_percent = 100; },
    input => { input.baseline.world.network.loss_seed = 1; },
    (_, network) => { delete network.loss_seed; },
    (_, network) => { network.dns.response = 'address'; },
    (_, network) => { network.http.status_code = 200; },
    (_, network) => { network.https.status_code = 503; },
    (_, network) => { network.https.enabled = false; },
    (_, network) => { network.http.outage = { first: 1, count: 1 }; },
    (_, network) => { network.external_access = true; },
    (_, network) => { delete network.https; },
  ]) {
    const input = serviceReport();
    change(input, input.candidate.world.network);
    assert.equal(validComparisonFindings(input), false, change.toString());
  }
  const quiet = serviceReport();
  quiet.application_responses = [];
  quiet.candidate.world.network.packet_loss_percent = 100;
  Object.assign(quiet.application_network.runs[0], { requests: 0, written: 0, tls_starts: 0 });
  Object.assign(quiet.application_network.runs[1], { loss_percent: 100, written: 0, dropped: 4 });
  assert.ok(validComparisonFindings(quiet));
});

function outageReport(first = 2, count = 2, observations = [[2, 2]]) {
  const input = networkReport('response');
  input.comparison_identity.timeout_seconds = 3;
  input.candidate.world = {
    version: 2, name: 'custom', experiment: { timeout_seconds: 3, restore_snapshot: true },
    network: {
      external_access: false, latency_ms: 0, packet_loss_percent: 0,
      dns: { mode: 'simulated', response: 'address' },
      http: { enabled: true, status_code: 200, outage: { first, count } },
    },
  };
  const plain = input.application_responses[0];
  plain.request.host = 'fixture.test';
  plain.candidate = [];
  const network = input.application_network.runs;
  network.length = 1;
  for (const [i, [ok, failed]] of observations.entries()) {
    const experiment_id = String(i + 2).repeat(32);
    if (i) input.candidate.runs.push({ ...input.candidate.runs[0], experiment_id });
    network.push({
      ...network[0], experiment_id, session: String(i + 2).repeat(32),
      requests: ok + failed, written: ok + failed, tls_starts: 0,
    });
    for (const [code, n] of [[200, ok], [503, failed]]) {
      if (!n) continue;
      const example = structuredClone(plain.baseline[0].runs[0].example);
      Object.assign(example, { experiment_id, event_id: 'response-' + code });
      let result = plain.candidate.find(row => row.code === code);
      if (!result) {
        result = { code, runs: [] };
        plain.candidate.push(result);
      }
      result.runs.push({ experiment_id, observations: n, example });
    }
  }
  plain.candidate.sort((a, b) => a.code - b.code);
  plain.observed_codes_differ = !plain.candidate.length ? null : plain.candidate.some(row => row.code !== 200);
  return input;
}

test('outage counts use each run independently and compare the full sets of observed codes', () => {
  for (const [first, count, runs] of [
    [1, 7, [[0, 7], [1, 7]]], [7, 1, [[6, 0], [6, 1], [7, 1]]],
    [2, 2, [[0, 0]]], [2, 2, [[1, 0], [1, 1], [1, 2], [2, 2]]],
  ]) assert.ok(validComparisonFindings(outageReport(first, count, runs)));
  for (const runs of [[[2, 0]], [[0, 1]], [[1, 3]], [[3, 1]], [[2, 2], [3, 1]]]) {
    assert.equal(validComparisonFindings(outageReport(2, 2, runs)), false);
  }
  for (const change of [
    row => { row.observed_codes_differ = false; }, row => row.candidate.reverse(),
    row => { row.candidate[0].code = 503; }, row => { row.candidate[1].code = 504; },
    row => { row.candidate[1].runs[0].example = row.candidate[0].runs[0].example; },
  ]) {
    const input = outageReport();
    change(input.application_responses[0]);
    assert.equal(validComparisonFindings(input), false, change.toString());
  }
  const split = outageReport(2, 2, [[1, 0]]);
  const duplicate = structuredClone(split.application_responses[0]);
  duplicate.baseline = [];
  duplicate.observed_codes_differ = null;
  duplicate.candidate[0].runs[0].example.event_id = 'another-response';
  split.application_responses.push(duplicate);
  Object.assign(split.application_network.runs[1], { requests: 2, written: 2 });
  assert.equal(validComparisonFindings(split), false);

  const both = outageReport();
  both.baseline.world = structuredClone(both.candidate.world);
  const row = both.application_responses[0];
  row.baseline = structuredClone(row.candidate);
  for (const { runs } of row.baseline) {
    runs[0].experiment_id = runs[0].example.experiment_id = both.baseline.runs[0].experiment_id;
  }
  Object.assign(both.application_network.runs[0], { requests: 4, written: 4, tls_starts: 0 });
  row.observed_codes_differ = false;
  assert.ok(validComparisonFindings(both));
  row.observed_codes_differ = true;
  assert.equal(validComparisonFindings(both), false);
});

test('DNS and HTTPS remain healthy and do not advance an HTTP outage', () => {
  const input = outageReport(2, 2, [[1, 0]]);
  for (const [request, code] of [
    [{ name: 'fixture.test', query_type: 1 }, 0],
    [{ host: 'fixture.test:443', method: 'GET', target: '/fixture' }, 200],
  ]) {
    const row = structuredClone(input.application_responses[0]);
    Object.assign(row, { request, baseline: [], observed_codes_differ: null });
    if (!code) row.event_type = 'dns-response';
    row.candidate[0].code = code;
    row.candidate[0].runs[0].example.event_id = 'healthy-' + code;
    input.application_responses.push(row);
  }
  Object.assign(input.application_network.runs[1], { requests: 3, written: 3, tls_starts: 1 });
  assert.ok(validComparisonFindings(input));
  for (const [index, code] of [[1, 3], [2, 503]]) {
    const invalid = structuredClone(input);
    invalid.application_responses[index].candidate[0].code = code;
    assert.equal(validComparisonFindings(invalid), false);
  }
});

test('recorded outages require a complete version two world', () => {
  const { world } = outageReport().candidate;
  assert.ok(validOutageWorld(world));
  for (const value of [
    null, [], {}, { ...world, version: 1 }, { ...world, version: '2' }, { ...world, experiment: null },
    { ...world, network: null }, { ...world, network: { ...world.network, dns: null } },
    { ...world, network: { ...world.network, http: null } },
  ]) assert.equal(validOutageWorld(value), false);
});

test('even a quiet outage requires the exact version two shared response policy', () => {
  for (const change of [
    world => { world.version = 1; }, world => { delete world.version; }, world => { world.version = 3; },
    world => { world.name = 'broken-internet'; }, world => { world.extra = true; },
    world => { world.experiment.timeout_seconds = 4; }, world => { world.experiment.restore_snapshot = false; },
    (_, network) => { network.external_access = true; }, (_, network) => { network.dns.response = 'nxdomain'; },
    (_, network) => { network.loss_seed = 1; }, (_, network) => { network.dns.extra = true; },
    (_, network) => { network.http.status_code = 503; }, (_, network) => { network.http.enabled = false; },
    (_, network) => { delete network.http.outage; }, (_, network) => { network.http.outage = null; },
    (_, network, outage) => { outage.first = 0; }, (_, network, outage) => { outage.count = 0; },
    (_, network, outage) => { outage.first = 2.5; }, (_, network, outage) => { outage.count = true; },
    (_, network, outage) => { outage.count = 7; }, (_, network, outage) => { outage.extra = 1; },
    (_, network, outage, input) => { network.latency_ms = input.application_network.runs[1].delay_ms = 1; },
    (_, network, outage, input) => { network.packet_loss_percent = input.application_network.runs[1].loss_percent = 1; },
    (_, network, outage, input) => { input.comparison_identity.timeout_seconds = 10; },
    (_, network, outage, input) => { Object.assign(input.application_network.runs[1], { requests: 1, dropped: 1 }); },
    (_, network, outage, input) => { delete input.application_network; },
    (_, network, outage, input) => {
      input.comparison_identity.collectors[0].version = '5';
      input.application_network.layer = 'packet';
      for (const row of input.application_network.runs) row.packet_queue = { sent: 0, queued: 0, dropped: 0 };
    },
  ]) {
    const input = outageReport(2, 2, [[0, 0]]);
    input.application_responses = [];
    Object.assign(input.application_network.runs[0], { requests: 0, written: 0 });
    assert.ok(validComparisonFindings(input));
    const world = input.candidate.world;
    change(world, world.network, world.network.http.outage, input);
    assert.equal(validComparisonFindings(input), false, change.toString());
  }
});

test('process extrema require the supervised trace and one consistent terminal sample', () => {
  for (const version of ['2', '3', '4', '5']) assert.ok(validComparisonFindings(report(version)));
  for (const change of [
    identity => { identity.fixture.id = 'other'; },
    identity => { identity.collectors[0].version = '6'; },
    (identity, row) => { identity.collectors.push({ id: 'other', version: '2' }); row.collector_id = 'other'; },
    (_, row) => { row.scope = 'thread'; },
    (_, row) => { row.metric = 'read_bytes'; },
    (_, row) => { row.observed_samples = 2; },
    (_, row) => { row.maximum_observed++; },
    (_, row) => { row.maximum_reference.event_id = 'application-4'; },
    (_, row) => { row.maximum_reference.raw_ref.offset++; },
  ]) {
    const input = report('3');
    change(input.comparison_identity, input.resource_measurements[0]);
    assert.equal(validComparisonFindings(input), false, change.toString());
  }
});

test('DNS and HTTP observations may share console bytes but must have distinct event IDs', () => {
  const input = report('3');
  input.scopes = ['dns-query', 'http-request'].map((event_type, index) => ({
    collector_id, event_type, matched_controller_window_us: null,
    runs: [...input.baseline.runs, ...input.candidate.runs].map(({ experiment_id }) => ({
      experiment_id, coverage: null, absence_blocked_by: 'coverage-missing', normalization_limitations: [],
      distinct_keys_with_unknown_optional_fields: 0, unmatchable_event_count: 1, omitted_unmatchable_references: 0,
      unmatchable_examples: [reference(experiment_id, `application-${index + 1}`)],
    })),
  }));
  assert.ok(validComparisonFindings(input));
  input.scopes[1].runs[0].unmatchable_examples[0].event_id = 'application-1';
  assert.equal(validComparisonFindings(input), false);
});

test('application response codes require a supported world and evidence from the selected run', () => {
  const input = report('3');
  input.baseline.world.name = 'ghost-internet';
  input.candidate.world.name = 'broken-internet';
  const observed = (code, cohort) => {
    const { experiment_id } = cohort.runs[0];
    return [{ code, runs: [{ experiment_id, observations: 1, example: reference(experiment_id, 'application-2') }] }];
  };
  const row = {
    event_type: 'http-response', request: { method: 'GET', host: 'fixture.test', target: '/' },
    baseline: observed(200, input.baseline), candidate: observed(503, input.candidate), observed_codes_differ: true,
  };
  input.application_responses = [row];
  assert.ok(validComparisonFindings(input));
  row.candidate = observed(503, input.baseline);
  assert.equal(validComparisonFindings(input), false);
  row.candidate = observed(200, input.candidate);
  assert.equal(validComparisonFindings(input), false);
  input.candidate.world.name = 'blackout';
  row.candidate = [];
  assert.equal(validComparisonFindings(input), false);
  row.observed_codes_differ = null;
  assert.ok(validComparisonFindings(input));
});

test('shared HTTPS evidence must reference a simulator observation', () => {
  const input = report('4');
  input.baseline.world.name = 'slow-internet';
  input.candidate.world.name = 'custom';
  const observed = (code, cohort) => {
    const { experiment_id } = cohort.runs[0];
    const example = reference(experiment_id, 'application-7');
    example.observed_at.clock_domain = 'simulator';
    example.raw_ref.artifact_id = 'application-retired';
    return [{ code, runs: [{ experiment_id, observations: 1, example }] }];
  };
  const row = {
    event_type: 'http-response', request: { method: 'GET', host: 'fixture.test:443', target: '/fixture' },
    baseline: observed(200, input.baseline), candidate: observed(503, input.candidate), observed_codes_differ: true,
  };
  input.application_responses = [row];
  assert.ok(validComparisonFindings(input));
  row.request.host = 'other.test:443';
  assert.equal(validComparisonFindings(input), false);
  row.request.host = 'api.fixture.test:443';
  assert.equal(validComparisonFindings(input), false);
  row.request.target = '/health';
  assert.ok(validComparisonFindings(input));
  row.candidate[0].runs[0].example.raw_ref.artifact_id = 'application-console';
  assert.equal(validComparisonFindings(input), false);
});
