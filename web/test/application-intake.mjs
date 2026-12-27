// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function checkApplicationIntake(page, { temporary, python, pythonOptions, cliProgram, cliPrefix, serverOptions }) {
  const fixture = spawnSync(python, ['-B', '-c', `
import sys
sys.path.insert(0, 'tests')
from test_blackout_probe_build import synthetic_elf
sys.stdout.buffer.write(synthetic_elf())
`], { ...pythonOptions, timeout: 10000 });
  assert.equal(fixture.status, 0, 'Could not generate the inert application fixture.');
  const source = join(await mkdtemp(join(temporary, 'intake-')), 'fixture.bin');
  await writeFile(source, fixture.stdout, { flag: 'wx', mode: 0o600 });
  const pin = createHash('sha256').update(fixture.stdout).digest('hex');
  const inspected = spawnSync(cliProgram, [...cliPrefix, 'application', 'inspect', source],
    { ...serverOptions, timeout: 10000 });
  assert.equal(inspected.status, 0, 'CLI inspection failed for the inert fixture.');
  let receipt;
  try {
    receipt = JSON.parse(inspected.stdout);
  } catch {
    assert.fail('CLI inspection did not return JSON.');
  }
  assert.ok(receipt.ok && receipt.execution_allowed === false && receipt.application_sha256 === pin
    && receipt.size_bytes === fixture.stdout.length, 'Unexpected inspection receipt.');

  const workspace = page.locator('.campaign-workspace');
  const button = name => workspace.getByRole('button', { name, exact: true });
  const file = workspace.getByLabel('Inspection receipt JSON', { exact: true });
  const trusted = workspace.getByLabel('Trusted application SHA-256', { exact: true });
  const matched = workspace.getByText('Receipt digest matches', { exact: true });
  const alert = workspace.getByRole('alert');
  const viewport = page.viewportSize();
  const choose = buffer => file.setInputFiles({ name: 'receipt.json', mimeType: 'application/json', buffer });
  const pinnedCommands = async () => {
    const commands = await workspace.locator('code:visible, pre:visible').allTextContents();
    return commands.filter(command => command.includes('--sha256') && command.includes(pin));
  };
  async function noResult() {
    assert.equal(await matched.count(), 0);
    assert.equal((await pinnedCommands()).length, 0, 'A stale pinned command remained visible.');
  }
  async function validReceipt() {
    await choose(inspected.stdout);
    await trusted.fill(pin);
    await button('Check receipt').click();
    await matched.waitFor();
    assert.ok((await pinnedCommands()).length > 0, 'Missing the pinned application command.');
  }

  // An existing monitor poll may finish while switching views. Intake itself is local.
  let sent = false;
  const track = request => {
    const url = new URL(request.url());
    if (request.method() !== 'GET' || url.pathname !== '/api/v1/campaign/status' || url.search) sent = true;
  };
  await button('Intake').click();
  page.on('request', track);
  try {
    await page.setViewportSize({ width: 360, height: 850 });
    await validReceipt();
    const lines = await pinnedCommands();
    assert.equal(lines.length, 2);
    assert.ok(lines[0].includes('application import "$application"') && lines[1].includes('application verify')
      && lines.every(line => line.endsWith('--store "$private/objects" --sha256 ' + pin)));
    if (process.platform === 'linux') {
      const store = await mkdtemp(join(temporary, 'objects-'));
      for (const args of [['import', source], ['verify']]) {
        const result = spawnSync(cliProgram, [...cliPrefix, 'application', ...args, '--store', store, '--sha256', pin],
          { ...serverOptions, timeout: 10000 });
        assert.equal(result.status, 0, 'Private application store operation failed.');
        assert.ok(result.stdout.equals(inspected.stdout), 'Store metadata changed after inspection.');
      }
    }
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      'Application intake overflowed the mobile viewport.');
    await trusted.fill('0'.repeat(64));
    await noResult();
    await button('Check receipt').click();
    await alert.waitFor();
    await noResult();

    const canonical = JSON.stringify(receipt);
    for (const bytes of [
      Buffer.from([0xff, ...Buffer.from(canonical)]),
      Buffer.from(canonical.slice(0, -1)),
      Buffer.from(JSON.stringify({ ...receipt, execution_allowed: true })),
      Buffer.from(JSON.stringify({ ...receipt, has_interpreter: true, size_bytes: 120 })),
      Buffer.from(JSON.stringify({ ...receipt, size_bytes: 16 * 1024 * 1024 + 1 })),
      Buffer.from(JSON.stringify({ ...receipt, schema_version: 2 })),
      Buffer.from('{"ok":true,' + canonical.slice(1)),
      Buffer.from(JSON.stringify({ ...receipt, unexpected: true })),
      Buffer.from(canonical.padEnd(4097, ' ')),
    ]) {
      await validReceipt();
      await choose(bytes);
      await noResult();
      if (!(await alert.isVisible())) {
        if (!(await trusted.inputValue())) await trusted.fill(pin);
        await button('Check receipt').click();
      }
      await alert.waitFor();
      await noResult();
    }
    await validReceipt();
    await button('Clear receipt').click();
    await noResult();
    assert.ok(!(await trusted.inputValue()) && !(await file.inputValue()), 'Receipt inputs were not cleared.');
    // Complete a slow read after the operator has cleared the selection.
    await choose(inspected.stdout);
    await trusted.fill(pin);
    await file.evaluate(async input => {
      const selected = input.files[0];
      const bytes = await selected.arrayBuffer();
      selected.arrayBuffer = () => new Promise(resolve => { window.resumeReceipt = () => resolve(bytes); });
    });
    await button('Check receipt').click();
    await button('Checking…').waitFor();
    await button('Clear receipt').click();
    await page.evaluate(async () => {
      window.resumeReceipt();
      delete window.resumeReceipt;
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    });
    await noResult();
    assert.equal(sent, false, 'Receipt handling triggered a request.');
  } finally {
    page.off('request', track);
    await page.setViewportSize(viewport);
  }
}
