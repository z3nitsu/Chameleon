// SPDX-License-Identifier: GPL-3.0-or-later

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

const studyPath = '/api/v1/studies/worlds/verify';
const button = (scope, name) => scope.getByRole('button', { name, exact: true });
const region = (scope, name) => scope.getByRole('region', { name, exact: true });
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

export async function checkWorldStudy(page, session, { python, pythonOptions, primaryRoot, candidateRoot }) {
  // Seed after the inventory checks so these runs cannot change earlier page boundaries.
  const seeded = spawnSync(python, ['-B', 'tests/workspace_world_study.py', primaryRoot, candidateRoot], {
    ...pythonOptions, encoding: 'utf8', timeout: 30000,
  });
  assert.equal(seeded.status, 0, seeded.error?.message ?? seeded.stderr);
  const seed = JSON.parse(seeded.stdout);
  const studyRoute = url => url.origin === session.origin && url.pathname === studyPath;
  const openStudy = button(page.getByRole('navigation', { name: 'Workspace views' }), 'World study');
  const study = region(page, 'World study');
  const planFile = study.getByLabel('Study plan', { exact: true });
  const pin = study.getByLabel('Plan SHA-256', { exact: true });
  const source = study.getByRole('combobox', { name: 'Connected runs', exact: true });
  const result = region(study, 'Verified study');
  const selected = region(result, 'Selected study run');
  const preview = region(study, 'Study original bytes');
  const outcomes = result.getByRole('table', { name: 'World outcomes', exact: true });
  const exportButton = button(study, 'Export study JSON');

  async function submit(plan, fingerprint, status) {
    const buffer = Buffer.from(`${JSON.stringify(plan)}\n`);
    await planFile.setInputFiles({ name: 'study.json', mimeType: 'application/json', buffer });
    await pin.fill(fingerprint);
    const pending = page.waitForResponse(response => studyRoute(new URL(response.url())));
    await button(study, 'Verify study').click();
    const response = await pending;
    assert.equal(response.status(), status);
    const request = response.request();
    assert.equal(request.method(), 'POST');
    assert.ok(await request.headerValue('authorization') === `Bearer ${session.bearer_token}`);
    assert.deepEqual(request.postDataBuffer(), buffer);
    const params = new URL(request.url()).searchParams;
    assert.equal(params.get('plan_sha256'), fingerprint);
    assert.equal(params.get('connected_source') ?? 'primary', await source.inputValue());
    return response;
  }

  async function rejected(message) {
    await study.getByRole('alert').filter({ hasText: message }).waitFor();
    assert.equal(await result.count(), 0);
    assert.equal(await preview.count(), 0);
    assert.equal(await exportButton.count(), 0);
  }

  async function verify(prefix, count) {
    const response = await submit(seed[prefix + 'plan'], seed[prefix + 'plan_sha256'], 200);
    await study.getByRole('status').filter({ hasText: `${count} of 5 worlds met their recorded expectations` }).waitFor();
    const rows = outcomes.getByRole('row');
    for (const world of ['Blackout', 'Ghost Internet', 'Broken Internet', 'Slow Internet', 'Custom']) {
      await rows.filter({ has: button(page, `View ${world}`) }).waitFor();
    }
    const pending = page.waitForEvent('download');
    await exportButton.click();
    const download = await pending;
    const bytes = await readFile(await download.path());
    assert.deepEqual(bytes, Buffer.concat([await response.body(), Buffer.from('\n')]));
    assert.equal(digest(bytes), seed[prefix + 'report_sha256']);
    assert.equal(download.suggestedFilename(), `chameleon-world-study.${digest(bytes)}.json`);
    const report = JSON.parse(bytes);
    assert.equal(report.ok, count === 5);
    assert.equal(report.plan_sha256, seed[prefix + 'plan_sha256']);
    return Object.fromEntries(report.worlds.map(world => [world.name, world]));
  }

  const runRoute = (run, path) => url => url.origin === session.origin
    && url.pathname === `/api/v1/runs/${run.experiment_id}/${path}`;
  async function fetchRun(run, path, root = 'candidate') {
    const matches = runRoute(run, path);
    const response = await page.waitForResponse(response => matches(new URL(response.url())));
    assert.equal(response.status(), 200);
    assert.equal(response.request().method(), 'GET');
    assert.ok(await response.request().headerValue('authorization') === `Bearer ${session.bearer_token}`);
    const params = new URL(response.url()).searchParams;
    assert.equal(params.get('source'), root);
    if (path !== 'world') assert.equal(params.get('manifest_sha256'), run.manifest_sha256);
    return response.json();
  }

  async function inspect(run, label, reference, receipt, root = 'candidate') {
    const id = receipt ?? reference.event_id;
    const pending = fetchRun(run, `${receipt ? 'fixture-receipts' : 'events'}/${id}/raw`, root);
    await button(selected, label).click();
    const raw = await pending;
    assert.equal(raw.experiment_id, run.experiment_id);
    assert.equal(raw.event_id, id);
    assert.deepEqual(raw.raw_ref, reference.raw_ref);
    const { artifact_id: artifact, offset, length } = reference.raw_ref;
    const directory = root === 'primary' ? primaryRoot : candidateRoot;
    const retained = await readFile(join(directory, run.experiment_id, `artifact-${artifact}.raw`));
    const bytes = retained.subarray(offset, offset + length);
    assert.deepEqual(Buffer.from(raw.data, 'base64'), bytes);
    await preview.getByText(`${artifact} · offset ${offset} · ${length} bytes`, { exact: true }).waitFor();
    await preview.getByLabel(/^Raw byte display/).selectOption('hex');
    const hex = (await preview.locator('pre').innerText()).replace(/^[0-9a-f]+  /gm, '').replace(/\s/g, '');
    assert.equal(hex, bytes.toString('hex'));
  }

  await page.setViewportSize({ width: 1400, height: 950 });
  await openStudy.click();
  assert.equal(await source.inputValue(), 'primary');
  await submit(seed.plan, seed.plan_sha256, 404);
  await rejected('Experiment was not found');
  await source.selectOption('candidate');
  const worlds = await verify('', 5);
  const slow = worlds['slow-internet'];
  const [run] = slow.runs;
  const [first, blackout] = worlds.blackout.runs;
  await selected.filter({ hasText: first.experiment_id }).waitFor();
  await result.getByLabel(/^Blackout run/).selectOption(blackout.experiment_id);
  await selected.filter({ hasText: blackout.experiment_id }).waitFor();
  await inspect(blackout, 'Inspect exit receipt', blackout.fixture_receipts.terminal, 'terminal', 'primary');
  await button(outcomes, 'View Slow Internet').click();
  await selected.filter({ hasText: run.experiment_id }).waitFor();
  assert.equal(await preview.count(), 0);
  assert.equal(run.manifest_sha256, seed.plan.worlds['slow-internet'].runs[0].manifest_sha256);
  await inspect(run, 'Inspect DNS receipt', run.fixture_receipts.dns, 'dns');
  await inspect(run, 'Inspect HTTP receipt', run.fixture_receipts.http, 'http');
  await inspect(run, 'Inspect exit receipt', run.fixture_receipts.terminal, 'terminal');
  await selected.getByRole('table', { name: 'Independent network observations' }).waitFor();
  await inspect(run, 'Inspect TAP response', run.dns.independent.pairs[0].response);
  await inspect(run, 'Inspect simulator access row', run.http.independent.pairs[0].response);
  await selected.locator('summary').filter({ hasText: 'Timing, QEMU samples and evidence identity' }).click();
  await selected.getByText('Process identity · admission-bound', { exact: true }).waitFor();
  await inspect(run, 'Inspect simulator peak', run.qemu_resources.resources.simulator.peak_rss_sample);

  const anchor = fetchRun(run, 'event-window');
  const original = fetchRun(run, `events/${run.trace_exit.event_id}/raw`);
  await button(selected, 'Open exit event').click();
  assert.equal((await anchor).anchor_event_id, run.trace_exit.event_id);
  assert.deepEqual((await original).raw_ref, run.trace_exit.raw_ref);
  await region(page, 'Selected evidence').locator('pre.run-preview').filter({ hasText: '+++ exited with 0 +++' }).waitFor();
  await openStudy.click();
  const recorded = fetchRun(run, 'world');
  await button(selected, 'Open recorded world').click();
  assert.equal((await recorded).world_sha256, slow.world_sha256);
  const editor = region(page, 'World configuration');
  await editor.getByText('Recorded world from candidate evidence', { exact: true }).waitFor();
  await editor.getByText(run.experiment_id, { exact: true }).waitFor();
  await openStudy.click();

  // A source change must retire the pending byte preview along with the verified report.
  const matches = runRoute(run, 'fixture-receipts/dns/raw');
  const release = Promise.withResolvers();
  await page.route(matches, async route => {
    await release.promise;
    await route.continue();
  }, { times: 1 });
  try {
    const pending = page.waitForRequest(request => matches(new URL(request.url())));
    await button(selected, 'Inspect DNS receipt').click();
    await pending;
    await preview.getByText('Loading original bytes…', { exact: true }).waitFor();
    await source.selectOption('primary');
    await result.waitFor({ state: 'detached' });
    assert.equal(await preview.count(), 0);
  } finally {
    release.resolve();
  }
  await source.selectOption('candidate');
  await submit(seed.unmet_plan, seed.plan_sha256, 409);
  await rejected('World study plan does not match its pinned digest');

  // Even a self-consistent replacement throughout the response conflicts with the uploaded plan.
  await page.route(studyRoute, async route => {
    const response = await route.fetch({ maxRedirects: 0 });
    const body = (await response.text()).replaceAll(run.manifest_sha256, '0'.repeat(64));
    await route.fulfill({ response, body });
  }, { times: 1 });
  await submit(seed.plan, seed.plan_sha256, 200);
  await rejected('The returned world study does not match the pinned selection');

  // A credible run identifier alone cannot establish the result, timing or sample coverage.
  for (const mutate of [
    row => { row.cleanup = 'failed'; },
    row => { row.trace_exit = null; },
    row => { row.timing.recorded_wall_duration_us += 1; },
    row => { row.qemu_resources.resources.analysis.sample_count = 0; },
    row => { row.dns.independent.pairs[0].answers = []; },
  ]) {
    await page.route(studyRoute, async route => {
      const response = await route.fetch({ maxRedirects: 0 });
      const json = await response.json();
      mutate(json.worlds.find(world => world.name === 'ghost-internet').runs[0]);
      await route.fulfill({ response, json });
    }, { times: 1 });
    await submit(seed.plan, seed.plan_sha256, 200);
    await rejected('The returned world study does not match the pinned selection');
  }

  const partial = await verify('partial_', 3);
  const [ghost] = partial['ghost-internet'].runs;
  await selected.filter({ hasText: ghost.experiment_id }).waitFor();
  await selected.getByText(/DNS unmet · HTTP corroborated/).waitFor();
  await selected.getByRole('row').filter({ hasText: 'DNS' }).getByRole('cell', { name: 'Corroborated', exact: true }).waitFor();
  await inspect(ghost, 'Inspect TAP response', ghost.dns.independent.pairs[0].response);
  await button(outcomes, 'View Slow Internet').click();
  await selected.getByText(/Outcome interrupted · Cleanup verified · Evidence partial/).waitFor();
  await selected.getByText('required coverage incomplete', { exact: true }).waitFor();

  const unmet = await verify('unmet_', 4);
  const [timeout] = unmet['slow-internet'].runs;
  assert.equal(timeout.matches, true);
  assert.equal(timeout.dns.status, 'recorded-timeout');
  await selected.filter({ hasText: timeout.experiment_id }).waitFor();
  await selected.getByRole('heading', { name: 'Slow Internet · Run matched' }).waitFor();
  await selected.getByText(/DNS timed out · HTTP corroborated/).waitFor();
  await outcomes.getByRole('row').filter({ hasText: 'Slow Internet' }).getByRole('cell', { name: 'Unmet' }).waitFor();
  await result.filter({ hasText: 'DNS needs at least one corroborated reply in this world' }).waitFor();
  await inspect(timeout, 'Inspect DNS receipt', timeout.fixture_receipts.dns, 'dns');
  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    'World study results and original bytes overflowed the mobile viewport.');
}
