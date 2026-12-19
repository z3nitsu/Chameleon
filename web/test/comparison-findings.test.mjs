// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';

const bundle = await build({
  absWorkingDir: import.meta.dirname, entryPoints: ['../src/comparisonFindings.ts'],
  bundle: true, write: false, format: 'esm',
});
const { validComparisonFindings } = await import(
  'data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].contents).toString('base64')
);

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
