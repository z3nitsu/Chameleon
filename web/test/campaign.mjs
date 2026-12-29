// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { checkApplicationIntake } from './application-intake.mjs';
import { testCampaignEditor } from './campaign-editor.mjs';

export async function checkCampaign(options) {
  await checkWorkspace(options, 'standalone');
  await checkWorkspace(options, 'shared');
  await checkWorkspace(options, 'roster');
}

async function checkPicker(page, button, comparisons) {
  await page.setViewportSize({ width: 360, height: 850 });
  const pane = page.locator('.campaign-comparisons');
  const machine = pane.getByRole('combobox', { name: 'Machine', exact: true });
  const condition = pane.getByRole('combobox', { name: 'Candidate condition', exact: true });
  const inspect = button('Inspect comparison');
  assert.equal(await pane.getByRole('button').count(), 1);
  assert.equal(await machine.locator('option').count(), 4);
  assert.equal(await condition.locator('option').count(), 2);
  assert.equal(comparisons.length, 8);
  for (const pair of comparisons) {
    const group = String(pair.candidate_group);
    if (await condition.inputValue() !== group) {
      await condition.selectOption(group);
      assert.equal(await pane.locator('code').count(), 0);
      assert.equal(await button('Export report JSON').count(), 0);
    }
    await machine.selectOption(pair.machine);
    assert.equal(await pane.locator('code').count(), 0);
    assert.equal(await button('Export report JSON').count(), 0);
    await inspect.click();
    await pane.getByText(pair.report_sha256, { exact: true }).waitFor();
    const network = page.getByRole('region', { name: 'Application network', exact: true });
    await network.getByText(pair.machine, { exact: true }).waitFor();
    assert.equal(await network.locator('tbody tr').count(), 4);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
}

async function checkCampaignBinding(page, button, text, pin, shared) {
  const digest = page.getByLabel('Campaign SHA-256', { exact: true });
  const rejection = text('Campaign order or evidence differs from the pinned index.');
  for (const change of shared ? ['sessions', 'counter'] : ['manifest', 'members', 'whitespace']) {
    await page.route('**/api/v1/campaign/verify', async route => {
      const response = await route.fetch();
      const record = await response.json();
      assert.equal(createHash('sha256').update(record.index_json).digest('hex'), pin);
      const [first, second] = record.sessions;
      assert.equal(first.group, second.group);
      if (change === 'sessions') {
        assert.notEqual(first.session, second.session);
        [first.session, second.session] = [second.session, first.session];
      } else if (change === 'members') {
        [first.members, second.members] = [second.members, first.members];
      } else if (change === 'counter') {
        first.members[0].observations.responses_written++;
      } else if (change === 'manifest') {
        const [a, b] = [first.members[0], second.members[0]];
        assert.notEqual(a.manifest_sha256, b.manifest_sha256);
        [a.manifest_sha256, b.manifest_sha256] = [b.manifest_sha256, a.manifest_sha256];
      } else {
        record.index_json += ' ';
      }
      await route.fulfill({ response, json: record });
    }, { times: 1 });
    await digest.fill('');
    await rejection.waitFor({ state: 'hidden' });
    await digest.fill(pin);
    await button('Verify campaign').click();
    await rejection.waitFor();
    await text('Published · unverified').waitFor();
    assert.equal(await text('Verified snapshot').count(), 0, change);
    assert.equal(await page.locator('.campaign-monitor .campaign-comparisons, .campaign-monitor .compare-observations').count(), 0, change);
    assert.equal(await button('Export report JSON').count(), 0, change);
    assert.equal(await page.getByRole('region', { name: 'Selected evidence' }).count(), 0, change);
  }
}

async function checkShared(page, button, text, output, pin, kind) {
  await text('Published · unverified').waitFor();
  assert.equal(await text('Requests 1 · TLS starts 1').count(), 0);
  // Closed member details must not conceal an action on an unverified run.
  const openRun = page.locator('.campaign-member button').filter({ hasText: 'Open run evidence' });
  assert.equal(await openRun.count(), 0);
  if (kind === 'shared') await checkCampaignBinding(page, button, text, pin, true);
  await page.getByLabel('Campaign SHA-256', { exact: true }).fill(pin);
  await button('Verify campaign').click();
  await text('Verified snapshot').waitFor();
  const members = kind === 'roster' ? 24 : 8;
  if (kind === 'roster') {
    await page.getByText(/DNS NXDOMAIN · HTTP 200 · HTTPS 200/).first().waitFor();
    await page.getByText(/DNS address · HTTP 200 · HTTPS 503/).first().waitFor();
  }
  assert.equal(await page.locator('.campaign-member').count(), members);
  assert.equal(await text('Requests 1 · TLS starts 1').count(), members);
  const { comparisons, sessions } = JSON.parse(await readFile(join(output, 'campaign.json'), 'utf8'));
  assert.equal(await openRun.count(), members);
  const selected = sessions[2].machines.beta;
  const member = page.locator('.campaign-session').nth(2).locator('.campaign-member')
    .filter({ has: page.getByText('beta', { exact: true }) });
  await member.locator('summary').press('Enter');
  await page.keyboard.press('Tab');
  await member.getByText(selected.run_id, { exact: true }).waitFor();
  await member.getByText(selected.manifest_sha256, { exact: true }).waitFor();
  const evidence = page.getByRole('region', { name: 'Run evidence', exact: true });
  const eventPath = `/api/v1/runs/${selected.run_id}/events`;
  const open = member.getByRole('button', { name: 'Open run evidence', exact: true });
  assert.ok(await open.evaluate(button => button === document.activeElement));
  const heading = evidence.getByRole('heading', { name: 'Run evidence', exact: true });
  if (kind === 'shared') {
    await page.route(url => url.pathname === eventPath, async route => {
      const wrong = new URL(route.request().url());
      wrong.searchParams.set('manifest_sha256', sessions[0].machines.beta.manifest_sha256);
      const response = await route.fetch({ url: wrong.href });
      await route.fulfill({ response });
    }, { times: 1 });
    const [stale] = await Promise.all([
      page.waitForResponse(reply => new URL(reply.url()).pathname === eventPath),
      page.keyboard.press('Enter'),
    ]);
    assert.equal(stale.status(), 409);
    await evidence.getByRole('alert').waitFor();
    assert.ok(await heading.evaluate(element => element === document.activeElement));
    assert.equal(await button('Prepare replay').count(), 0);
  }
  const [events] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname === eventPath
      && response.request().method() === 'GET'),
    kind === 'shared' ? button('Retry').press('Enter') : page.keyboard.press('Enter'),
  ]);
  assert.equal(events.status(), 200);
  const query = new URL(events.url()).searchParams;
  assert.equal(query.get('source'), 'primary');
  assert.equal(query.get('manifest_sha256'), selected.manifest_sha256);
  assert.equal((await events.json()).experiment_id, selected.run_id);
  await evidence.getByText(selected.run_id, { exact: true }).waitFor();
  await evidence.getByText(selected.manifest_sha256, { exact: true }).waitFor();
  await evidence.getByText('Session 3 · beta', { exact: true }).waitFor();
  await evidence.getByText('Required coverage', { exact: true }).waitFor();
  if (kind === 'roster') {
    assert.ok(await heading.evaluate(element => element === document.activeElement));
    await page.keyboard.press('Tab');
    assert.ok(await button('Prepare replay').evaluate(element => element === document.activeElement));
  }
  const [plan] = await Promise.all([
    page.waitForResponse(reply => new URL(reply.url()).pathname === '/api/v1/replay/prepare'),
    evidence.getByRole('button', { name: 'Prepare replay', exact: true }).click(),
  ]);
  assert.equal(plan.status(), 200);
  assert.deepEqual(plan.request().postDataJSON(), {
    run_id: selected.run_id, manifest_sha256: selected.manifest_sha256,
  });
  const prepared = await plan.json();
  assert.equal(prepared.scope, 'preparation-only');
  assert.equal(prepared.source_experiment_id, selected.run_id);
  assert.equal(prepared.source_manifest_sha256, selected.manifest_sha256);
  await evidence.getByText('Replay plan prepared', { exact: true }).waitFor();
  await button('Campaigns').click();
  await text('Verified snapshot').waitFor();
  if (await member.getAttribute('open') !== null) await member.locator('summary').click();
  await text('Reviewed digests').click();
  await text(sessions[0].plan_sha256).waitFor();
  await text('Reviewed digests').click();
  const first = page.locator('.campaign-session-label details').first();
  await first.locator('summary').click();
  await first.getByText(sessions[0].session, { exact: true }).waitFor();
  await first.locator('summary').click();
  if (kind === 'roster') return checkPicker(page, button, comparisons);
  assert.equal(comparisons.length, 2);
  for (const pair of comparisons) {
    await button('Candidate 1 · ' + pair.machine).click();
    await text(pair.report_sha256).waitFor();
    const network = page.getByRole('region', { name: 'Application network', exact: true });
    await network.getByText(/Packet shaping/).waitFor();
    await network.getByText(pair.machine, { exact: true }).waitFor();
    assert.equal(await network.locator('tbody tr').count(), 4);
    if (pair.machine === 'alpha') assert.equal(await network.getByText(/25 ms delay/).count(), 2);
    if (pair.machine === 'beta') await text('Different observed codes').first().waitFor();
  }
  await page.setViewportSize({ width: 360, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
}

async function checkWorkspace({ browser, temporary, python, pythonOptions, cliProgram, cliPrefix, serverOptions }, kind) {
  const evidence = join(temporary, kind + '-evidence');
  const output = join(temporary, kind + '-reports');
  const pending = join(temporary, kind + '-pending');
  for (const dir of [evidence, output, pending]) await mkdir(dir, { mode: 0o700 });
  const fixture = spawnSync(python, ['-B', '-c', `
from pathlib import Path
import sys
sys.path.insert(0, 'tests')
from test_campaign_research import standalone_fixture, shared_fixture
build = standalone_fixture if sys.argv[3] == 'standalone' else shared_fixture
options = dict(machines=("alpha", "beta", "delta", "gamma"), group_count=3, independent=True) if sys.argv[3] == 'roster' else {}
if sys.argv[3] == 'standalone':
    options['reverse_ids'] = True
print(*build(Path(sys.argv[1]), Path(sys.argv[2]), **options))
`, evidence, kind === 'standalone' ? pending : output, kind], { ...pythonOptions, encoding: 'utf8', timeout: 15000 });
  assert.equal(fixture.status, 0, fixture.error?.message ?? fixture.stderr);
  const [plan, pin] = fixture.stdout.trim().split(' ');
  const promote = name => rename(join(pending, name), join(output, name));
  const context = await browser.newContext({ viewport: { width: 1280, height: 850 }, acceptDownloads: true });
  const server = spawn(cliProgram, [...cliPrefix, 'research', 'serve', evidence, '--workspace',
    '--campaign-root', output, '--campaign-plan-sha256', plan], { ...serverOptions, stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    const lines = createInterface({ input: server.stdout });
    const session = JSON.parse(await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Campaign workspace did not start.')), 10000);
      lines.once('line', line => { clearTimeout(timer); resolve(line); });
      server.once('exit', status => { clearTimeout(timer); reject(new Error('Campaign workspace exited ' + status)); });
      server.once('error', reject);
    }));
    assert.match(session.origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
    await context.route('**/*', route => new URL(route.request().url()).origin === session.origin
      ? route.continue() : route.abort());
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.setDefaultTimeout(10000);
    await page.goto(session.workspace);
    const button = name => page.getByRole('button', { name, exact: true });
    const text = name => page.getByText(name, { exact: true });
    await page.getByLabel('Bearer token', { exact: true }).fill(session.bearer_token);
    await button('Connect').click();
    await button('Campaigns').click();
    if (kind !== 'standalone') {
      await checkShared(page, button, text, output, pin, kind);
      assert.deepEqual(errors, []);
      return;
    }
    const report = 'comparison-broken-internet.json';
    const expected = createHash('sha256').update(await readFile(join(pending, report))).digest('hex');
    await text('Waiting for plan').waitFor();
    await checkApplicationIntake(page, { temporary, python, pythonOptions, cliProgram, cliPrefix, serverOptions });
    await button('Design').click();
    await testCampaignEditor(page);
    await button('Monitor').click();
    await promote('plan.json');
    await promote('attempt-01.json');
    await text('1 of 4 sessions recorded').waitFor();
    await text('Inspect an interrupted campaign').click();
    await text('First missing checkpoint · Session 2 · Baseline').waitFor();
    await page.locator('.campaign-recovery code').filter({ hasText: 'campaign diagnose' }).waitFor();
    assert.equal(await button('Verify campaign').count(), 0);
    const rebuild = page.locator('.campaign-recovery code').filter({ hasText: 'campaign rebuild' });
    assert.equal(await rebuild.count(), 0);
    for (const name of ['attempt-02.json', 'attempt-03.json', 'attempt-04.json']) await promote(name);
    await text('4 of 4 sessions recorded').waitFor();
    await rebuild.waitFor();
    assert.match(await rebuild.innerText(), /--destination .*--plan-sha256 .*--records-sha256/);
    assert.equal(await button('Verify campaign').count(), 0);
    for (const name of [report, 'comparison-broken-internet.html', 'campaign.json']) await promote(name);
    await text('Published · unverified').waitFor();
    assert.equal(await rebuild.count(), 0);
    assert.equal(await text('Inspect an interrupted campaign').count(), 0);
    const digest = page.getByLabel('Campaign SHA-256', { exact: true });
    const verify = button('Verify campaign');
    await digest.fill(plan);
    await verify.click();
    await page.locator('.campaign-monitor [role=alert]').waitFor();
    assert.equal(await text('Cross-world comparisons').count(), 0);
    await checkCampaignBinding(page, button, text, pin, false);
    await digest.fill(pin);
    await verify.click();
    await text('Verified snapshot').waitFor();
    const select = button('Candidate 1 · Broken Internet');
    const mismatch = async route => {
      const response = await route.fetch();
      await route.fulfill({ response, body: Buffer.concat([await response.body(), Buffer.from(' ')]) });
    };
    await page.route('**/api/v1/compare', mismatch);
    await select.click();
    await text('The recomputed report differs from the verified campaign.').waitFor();
    assert.equal(await text('Findings').count(), 0);
    await page.unroute('**/api/v1/compare', mismatch);
    await select.click();
    await text(expected).waitFor();
    await text('Guest service responses').waitFor();
    await text('GET fixture.test/').waitFor();
    const [download] = await Promise.all([page.waitForEvent('download'), button('Export report JSON').click()]);
    const exported = await readFile(await download.path());
    assert.equal(createHash('sha256').update(exported).digest('hex'), expected);
    const { findings } = JSON.parse(exported);
    const findingIndex = findings.findIndex(item => item.event_type === 'dns-query');
    assert.ok(findingIndex >= 0);
    const finding = findings[findingIndex];
    const runs = JSON.parse(await readFile(join(output, 'campaign.json'), 'utf8')).runs;
    const monitor = page.locator('.campaign-monitor');
    await monitor.locator('.compare-finding-list button').nth(findingIndex).click();
    const observations = monitor.locator('.compare-finding-detail .compare-observations > li');
    const sessionLabel = index => `Session ${index + 1} · Repetition ${index % 2 + 1} · application`;
    assert.equal(await observations.count(), 4);
    for (const [index, member] of runs.entries()) {
      const cohort = index < 2 ? finding.baseline : finding.candidate;
      const expectedRow = cohort.runs.find(row => row.experiment_id === member.run_id);
      assert.ok(expectedRow);
      assert.notEqual(cohort.runs[index % 2].experiment_id, member.run_id);
      const row = observations.nth(index);
      await row.getByText(sessionLabel(index), { exact: true }).waitFor();
      await row.getByText(member.run_id, { exact: true }).waitFor();
      const status = expectedRow.status.replaceAll('-', ' ');
      const count = expectedRow.observed_count === null ? 'count unknown'
        : `${expectedRow.observed_count} recorded${expectedRow.count_complete ? '' : ' · incomplete count'}`;
      await row.getByText(`${status} · ${count}`, { exact: true }).waitFor();
    }
    // Session 3 is the second run in the report's candidate cohort.
    const run = runs[2];
    const reference = finding.candidate.runs.find(row => row.experiment_id === run.run_id).references[0];
    if (process.env.CHAMELEON_CAMPAIGN_SCREENSHOT) {
      await page.screenshot({ path: process.env.CHAMELEON_CAMPAIGN_SCREENSHOT });
    }
    await page.setViewportSize({ width: 360, height: 850 });
    await page.locator('.campaign-member summary').first().click();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const { artifact_id: artifact, offset, length } = reference.raw_ref;
    assert.equal(artifact, 'application-console');
    const original = await readFile(join(evidence, run.run_id, 'artifact-application-console.raw'));
    const span = original.subarray(offset, offset + length);
    assert.ok(length > 0 && span.length === length);
    const inspector = page.getByRole('region', { name: 'Selected evidence' });
    async function inspectSessionThree(trigger) {
      const raw = page.waitForResponse(response => /\/events\/[^/]+\/raw$/.test(new URL(response.url()).pathname));
      await trigger.click();
      const response = await raw;
      assert.equal(response.status(), 200);
      const url = new URL(response.url());
      assert.equal(url.pathname, `/api/v1/runs/${reference.experiment_id}/events/${reference.event_id}/raw`);
      assert.equal(url.searchParams.get('manifest_sha256'), run.manifest_sha256);
      assert.equal(url.searchParams.get('source'), 'primary');
      assert.ok((await response.request().headerValue('authorization')) === `Bearer ${session.bearer_token}`,
        'The campaign observation request did not carry the workspace credential.');
      const observation = await response.json();
      assert.equal(observation.experiment_id, reference.experiment_id);
      assert.equal(observation.event_id, reference.event_id);
      assert.deepEqual(observation.raw_ref, reference.raw_ref);
      assert.equal(observation.encoding, 'base64');
      assert.deepEqual(Buffer.from(observation.data, 'base64'), span);
      await inspector.getByRole('button', { name: 'UTF-8', exact: true }).click();
      assert.equal(await inspector.locator('pre.run-preview-text:visible').textContent(), span.toString('utf8'));
    }
    await inspectSessionThree(observations.nth(2).locator('button[title]').first());

    const replayPath = '/api/v1/replay/prepare';
    const prepareReplay = async () => {
      const pending = page.waitForResponse(reply => new URL(reply.url()).pathname === replayPath
        && reply.request().method() === 'POST');
      await button('Prepare replay').click();
      const reply = await pending;
      assert.equal(reply.status(), 200);
      assert.deepEqual(reply.request().postDataJSON(), { run_id: run.run_id, manifest_sha256: run.manifest_sha256 });
    };
    const other = runs.find(item => item.manifest_sha256 !== run.manifest_sha256);
    await page.route(url => url.pathname === replayPath, async route => {
      const reply = await route.fetch();
      const altered = await reply.json();
      altered.source_manifest_sha256 = other.manifest_sha256;
      await route.fulfill({ response: reply, json: altered });
    }, { times: 1 });
    await prepareReplay();
    await page.getByRole('alert').filter({ hasText: 'The replay plan does not match the selected source evidence.' }).waitFor();
    assert.equal(await button('Export plan').count(), 0);
    await prepareReplay();
    const [planDownload] = await Promise.all([page.waitForEvent('download'), button('Export plan').click()]);
    const replay = JSON.parse(await readFile(await planDownload.path(), 'utf8'));
    assert.equal(replay.scope, 'preparation-only');
    assert.equal(replay.source_experiment_id, run.run_id);
    assert.equal(replay.source_manifest_sha256, run.manifest_sha256);
    await inspector.getByRole('button', { name: 'Close', exact: true }).click();
    assert.equal(await button('Prepare replay').count(), 0);
    assert.equal(await button('Export plan').count(), 0);

    await button('Campaigns').click();
    await text(expected).waitFor();
    await monitor.getByRole('button', { name: 'Evidence graph', exact: true }).click();
    const graph = monitor.getByRole('region', { name: 'Finding evidence graph' });
    for (const [role, start] of [['Baseline', 0], ['Candidate', 2]]) {
      const branch = graph.getByRole('region', { name: `${role} evidence` });
      const choices = branch.getByRole('group', { name: `${role} runs` }).getByRole('button');
      await choices.first().waitFor();
      assert.equal(await choices.count(), 2);
      for (const index of [0, 1]) {
        const choice = choices.nth(index);
        assert.equal(await choice.getAttribute('title'), runs[start + index].run_id);
        assert.ok((await choice.getAttribute('aria-label')).startsWith(`${role} run ${index + 1} · `));
        await choice.getByText(`${role[0]}${index + 1}`, { exact: true }).waitFor();
      }
      // Verify the initial selection before switching away and back.
      for (const [step, index] of [0, 1, 0].entries()) {
        if (step) await choices.nth(index).click();
        assert.equal(await choices.nth(index).getAttribute('aria-pressed'), 'true');
        assert.equal(await choices.nth(1 - index).getAttribute('aria-pressed'), 'false');
        const member = runs[start + index];
        const event = finding[role.toLowerCase()].runs.find(row => row.experiment_id === member.run_id).references[0];
        await branch.getByText(sessionLabel(start + index), { exact: true }).waitFor();
        await branch.getByText(member.run_id, { exact: true }).waitFor();
        await branch.getByText(event.event_id, { exact: true }).waitFor();
        const manifest = branch.getByText('Manifest SHA-256', { exact: true });
        await manifest.click();
        await branch.getByText(member.manifest_sha256, { exact: true }).waitFor();
        await manifest.click();
      }
    }
    await inspectSessionThree(graph.getByRole('button', { name: `Inspect candidate bytes for ${reference.event_id}`, exact: true }));
    await inspector.getByRole('button', { name: 'Close', exact: true }).click();
    await button('Campaigns').click();
    await button('Refresh records').click();
    await text('Published · unverified').waitFor();
    assert.equal(await text(expected).count(), 0);
    await writeFile(join(output, report), '{}');
    await digest.fill(pin);
    await verify.click();
    await page.locator('.campaign-monitor [role=alert]').waitFor();
    assert.equal(await text('Verified snapshot').count(), 0);
    assert.deepEqual(errors, []);
  } finally {
    await context.close();
    if (server.exitCode === null && server.signalCode === null) {
      const closed = new Promise(resolve => server.once('close', resolve));
      server.kill();
      await closed;
    }
  }
}
