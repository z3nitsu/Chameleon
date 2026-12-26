// SPDX-License-Identifier: GPL-3.0-or-later

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';

export async function testCampaignEditor(page) {
  const editor = page.getByRole('form', { name: 'Campaign schedule' });
  const button = name => editor.getByRole('button', { name, exact: true });
  const field = name => /^(Campaign type|Repetitions)$| world$/.test(name)
    ? editor.getByRole('combobox', { name, exact: true }) : editor.getByLabel(name, { exact: true });
  const download = button('Download JSON');
  const validate = button('Validate schedule');
  const cli = editor.locator('code').filter({ hasText: 'python -m chameleon' });
  const viewport = page.viewportSize();

  async function checkExport(draft, normalized, sessions, guests) {
    const [response] = await Promise.all([
      page.waitForResponse(reply => new URL(reply.url()).pathname === '/api/v1/campaign/validate'
        && reply.request().method() === 'POST'),
      validate.click(),
    ]);
    assert.equal(response.status(), 200);
    assert.deepEqual(response.request().postDataJSON(), draft);
    const result = await response.json();
    assert.deepEqual(result.schedule, normalized);
    assert.equal(result.execution_allowed, false);
    assert.equal(result.session_count, sessions);
    assert.equal(result.guest_count, guests);
    await editor.getByRole('status').filter({ hasText: result.schedule_sha256 }).waitFor();
    await editor.getByText(`${sessions} sessions · ${guests} guest runs`, { exact: true }).waitFor();
    const [file] = await Promise.all([page.waitForEvent('download'), download.click()]);
    assert.equal(file.suggestedFilename(), 'campaign-schedule.json');
    const bytes = await readFile(await file.path());
    assert.equal(createHash('sha256').update(bytes).digest('hex'), result.schedule_sha256);
    assert.deepEqual(JSON.parse(bytes), normalized);
  }

  async function checkDraft() {
    assert.equal(await download.count(), 0);
    assert.equal(await editor.getByRole('status', { includeHidden: true }).textContent(), '');
  }

  await checkDraft();
  assert.equal(await field('Campaign type').inputValue(), 'standalone');
  await button('Add world').click();
  await field('Baseline world').selectOption('blackout');
  assert.equal(await field('Candidate 2 world').inputValue(), 'ghost-internet');
  await field('Repetitions').selectOption('3');
  const standalone = {
    version: 1, kind: 'standalone', repeat: 3,
    worlds: ['blackout', 'broken-internet', 'ghost-internet'],
  };
  assert.equal(await cli.textContent(), 'python -m chameleon campaign plan --profile "$private/guest.json" '
    + '--sha256 "$PIN" --store "$private/objects" --schedule "$private/campaign-schedule.json"');
  await checkExport(standalone, standalone, 9, 9);
  await button('Remove Candidate 2 world').click();
  await checkDraft();

  try {
    await page.setViewportSize({ width: 360, height: 800 });
    await field('Campaign type').selectOption('shared');
    assert.equal(await cli.textContent(), 'python -m chameleon campaign plan-shared --group "$private/group.json" '
      + '--store "$private/objects" --schedule "$private/campaign-schedule.json"');
    await button('Add machine').click();
    await field('Machine 3 ID').fill('gamma');
    await field('Candidate 1 · gamma · Broken').check();
    await button('Remove machine gamma from all groups').click();
    assert.equal(await field('Candidate 1 · gamma · Broken').count(), 0);
    await field('Machine 1 ID').fill('zeta');
    await field('Candidate 1 · zeta · Delay (ms)').fill('10');
    await field('Candidate 1 · beta · Broken').check();
    const loss = field('Candidate 1 · beta · Loss (%)');
    const seed = field('Candidate 1 · beta · Seed');
    assert.ok(await seed.isDisabled());
    await loss.fill('50');
    await seed.fill('37');
    await loss.fill('0');
    assert.ok(await seed.isDisabled());
    assert.equal(await seed.inputValue(), '1');
    await loss.fill('100');
    await seed.fill('239');
    await button('Add group').click();
    await validate.click();
    await editor.getByRole('alert').filter({ hasText: 'Candidate 2 matches Baseline' }).waitFor();
    await checkDraft();
    await button('Remove Candidate 2 group').click();
    const zeta = { id: 'zeta', delay_ms: 0, loss_percent: 0, seed: 1, broken: false };
    const beta = { ...zeta, id: 'beta' };
    const slow = { ...zeta, delay_ms: 10 };
    const broken = { ...beta, loss_percent: 100, seed: 239, broken: true };
    const shared = {
      version: 1, kind: 'shared', repeat: 3,
      groups: [{ machines: [zeta, beta] }, { machines: [slow, broken] }],
    };
    await checkExport(shared, {
      ...shared, groups: [{ machines: [beta, zeta] }, { machines: [broken, slow] }],
    }, 6, 12);
    assert.ok(await editor.evaluate(form => form.scrollWidth <= form.clientWidth
      && form.getBoundingClientRect().right <= window.innerWidth), 'Mobile campaign editor overflows');
    await loss.fill('0');
    await checkDraft();
  } finally {
    await page.setViewportSize(viewport);
  }
}
