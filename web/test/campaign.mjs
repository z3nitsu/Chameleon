// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { testCampaignEditor } from './campaign-editor.mjs';

export async function checkCampaign(options) {
  await checkWorkspace(options, 'standalone');
  await checkWorkspace(options, 'shared');
}

async function checkShared(page, button, text, output, pin) {
  await text('Published · unverified').waitFor();
  assert.equal(await text('Requests 1 · TLS starts 1').count(), 0);
  await page.getByLabel('Campaign SHA-256', { exact: true }).fill(pin);
  await button('Verify campaign').click();
  await text('Verified snapshot').waitFor();
  assert.equal(await page.locator('.campaign-member').count(), 8);
  assert.equal(await text('Requests 1 · TLS starts 1').count(), 8);
  const comparisons = JSON.parse(await readFile(join(output, 'campaign.json'), 'utf8')).comparisons;
  assert.equal(comparisons.length, 2);
  for (const pair of comparisons) {
    await button('Candidate 1 · ' + pair.machine).click();
    await text(pair.report_sha256).waitFor();
    const network = page.getByRole('region', { name: 'Application network', exact: true });
    await network.getByText(/Packet shaping/).waitFor();
    await network.getByText(pair.machine, { exact: true }).waitFor();
    assert.equal(await network.locator('tbody tr').count(), 4);
    if (pair.machine === 'alpha') assert.equal(await network.getByText(/25 ms delay/).count(), 2);
    if (pair.machine === 'beta') await text('Different').first().waitFor();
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
build = shared_fixture if sys.argv[3] == 'shared' else standalone_fixture
print(*build(Path(sys.argv[1]), Path(sys.argv[2])))
`, evidence, kind === 'shared' ? output : pending, kind], { ...pythonOptions, encoding: 'utf8', timeout: 15000 });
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
    if (kind === 'shared') {
      await checkShared(page, button, text, output, pin);
      assert.deepEqual(errors, []);
      return;
    }
    const report = 'comparison-broken-internet.json';
    const expected = createHash('sha256').update(await readFile(join(pending, report))).digest('hex');
    await text('Waiting for plan').waitFor();
    await button('Design').click();
    await testCampaignEditor(page);
    await button('Monitor').click();
    await promote('plan.json');
    await promote('attempt-01.json');
    await text('1 of 4 sessions recorded').waitFor();
    assert.equal(await button('Verify campaign').count(), 0);
    for (const name of ['attempt-02.json', 'attempt-03.json', 'attempt-04.json', report,
      'comparison-broken-internet.html', 'campaign.json']) await promote(name);
    await text('Published · unverified').waitFor();
    const digest = page.getByLabel('Campaign SHA-256', { exact: true });
    const verify = button('Verify campaign');
    await digest.fill(plan);
    await verify.click();
    await page.locator('.campaign-monitor [role=alert]').waitFor();
    assert.equal(await text('Cross-world comparisons').count(), 0);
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
    assert.equal(createHash('sha256').update(await readFile(await download.path())).digest('hex'), expected);
    if (process.env.CHAMELEON_CAMPAIGN_SCREENSHOT) {
      await page.screenshot({ path: process.env.CHAMELEON_CAMPAIGN_SCREENSHOT });
    }
    await page.setViewportSize({ width: 360, height: 850 });
    await page.locator('.campaign-member summary').first().click();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const raw = page.waitForResponse(response => /\/events\/[^/]+\/raw$/.test(new URL(response.url()).pathname));
    await page.locator('.campaign-monitor .compare-finding-detail button[title]').first().click();
    const response = await raw;
    assert.equal(response.status(), 200);
    const url = new URL(response.url());
    const runs = JSON.parse(await readFile(join(output, 'campaign.json'), 'utf8')).runs;
    const run = runs.find(item => item.run_id === url.pathname.split('/')[4]);
    assert.equal(url.searchParams.get('manifest_sha256'), run.manifest_sha256);
    assert.equal(url.searchParams.get('source'), 'primary');
    await button('Campaigns').click();
    await text(expected).waitFor();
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
