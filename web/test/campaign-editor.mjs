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
  const importFile = buffer => field('Import schedule JSON').setInputFiles({
    name: 'campaign-schedule.json', mimeType: 'application/json', buffer,
  });
  const validationResponse = () => page.waitForResponse(reply => new URL(reply.url()).pathname === '/api/v1/campaign/validate'
    && reply.request().method() === 'POST');
  const cli = editor.locator('code').filter({ hasText: 'python -m chameleon' });
  const viewport = page.viewportSize();

  async function checkExport(draft, normalized, sessions, guests) {
    const [response] = await Promise.all([validationResponse(), validate.click()]);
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
    return bytes;
  }

  async function checkImport(bytes) {
    const [response] = await Promise.all([validationResponse(), importFile(bytes)]);
    assert.equal(response.status(), 200);
    assert.deepEqual(response.request().postDataBuffer(), bytes);
    const result = await response.json();
    assert.equal(result.execution_allowed, false);
    assert.deepEqual(result.schedule, JSON.parse(bytes));
    const digest = createHash('sha256').update(bytes).digest('hex');
    assert.equal(result.schedule_sha256, digest);
    await editor.getByRole('status').filter({ hasText: digest }).waitFor();
    const [file] = await Promise.all([page.waitForEvent('download'), download.click()]);
    assert.deepEqual(await readFile(await file.path()), bytes);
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
  const standaloneBytes = await checkExport(standalone, standalone, 9, 9);
  await button('Remove Candidate 2 world').click();
  await checkDraft();

  const posts = [];
  const trackPost = request => {
    if (request.method() === 'POST') posts.push(new URL(request.url()).pathname);
  };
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
    const sharedBytes = await checkExport(shared, {
      ...shared, groups: [{ machines: [beta, zeta] }, { machines: [broken, slow] }],
    }, 6, 12);
    assert.ok(await editor.evaluate(form => form.scrollWidth <= form.clientWidth
      && form.getBoundingClientRect().right <= window.innerWidth), 'Mobile campaign editor overflows');
    await loss.fill('0');
    await checkDraft();

    page.on('request', trackPost);
    const alert = editor.getByRole('alert');
    async function rejectedImport(bytes, delay) {
      // Each fresh edit clears the previous alert and must survive the failed import.
      const edited = field('Candidate 1 · zeta · Delay (ms)');
      await edited.fill(delay);
      await alert.waitFor({ state: 'hidden' });
      await importFile(bytes);
      await alert.waitFor();
      assert.equal(await field('Campaign type').inputValue(), 'shared');
      assert.equal(await edited.inputValue(), delay);
      assert.equal(await loss.inputValue(), '0');
      await checkDraft();
    }

    const duplicate = Buffer.concat([Buffer.from('{"repeat":2,'), standaloneBytes.subarray(1)]);
    const [rejected] = await Promise.all([validationResponse(), rejectedImport(duplicate, '11')]);
    assert.equal(rejected.status(), 400);
    assert.deepEqual(rejected.request().postDataBuffer(), duplicate);
    await rejectedImport(Buffer.concat([standaloneBytes, Buffer.alloc(65537 - standaloneBytes.length, 32)]), '12');
    await rejectedImport(Buffer.concat([standaloneBytes, Buffer.from([0xff])]), '13');
    await page.route('**/api/v1/campaign/validate', async route => {
      const response = await route.fetch();
      const result = await response.json();
      assert.equal(result.schedule_sha256, createHash('sha256').update(standaloneBytes).digest('hex'));
      await route.fulfill({ response, json: { ...result, schedule_sha256: '0'.repeat(64) } });
    }, { times: 1 });
    await rejectedImport(standaloneBytes, '14');

    // Editing while the service validates a file cancels the request.
    const cancelled = page.waitForEvent('requestfailed', {
      predicate: request => new URL(request.url()).pathname === '/api/v1/campaign/validate',
    });
    await page.route('**/api/v1/campaign/validate', async route => {
      const response = await route.fetch();
      await field('Repetitions').selectOption('2');
      await cancelled;
      await route.fulfill({ response });
    }, { times: 1 });
    await importFile(standaloneBytes);
    await cancelled;
    assert.equal(await field('Campaign type').inputValue(), 'shared');
    assert.equal(await field('Repetitions').inputValue(), '2');
    await checkDraft();
    // Exercise a browser that supports only two arguments to the JSON reviver.
    const nativeParse = await page.evaluateHandle(() => JSON.parse);
    try {
      await page.evaluate(parse => {
        JSON.parse = (text, reviver) => parse(text, reviver && function (key, value) {
          return reviver.call(this, key, value);
        });
      }, nativeParse);
      await checkImport(standaloneBytes);
      await checkExport(standalone, standalone, 9, 9);
    } finally {
      await page.evaluate(parse => { JSON.parse = parse; }, nativeParse);
      await nativeParse.dispose();
    }
    assert.equal(await field('Campaign type').inputValue(), 'standalone');
    assert.equal(await field('Repetitions').inputValue(), '3');
    assert.equal(await field('Baseline world').inputValue(), 'blackout');
    assert.equal(await field('Candidate 1 world').inputValue(), 'broken-internet');
    assert.equal(await field('Candidate 2 world').inputValue(), 'ghost-internet');
    await checkImport(sharedBytes);
    assert.equal(await field('Campaign type').inputValue(), 'shared');
    assert.equal(await field('Machine 1 ID').inputValue(), 'beta');
    assert.equal(await field('Machine 2 ID').inputValue(), 'zeta');
    assert.equal(await field('Candidate 1 · zeta · Delay (ms)').inputValue(), '10');
    assert.ok(await field('Candidate 1 · beta · Broken').isChecked());
    assert.equal(await loss.inputValue(), '100');
    assert.equal(await seed.inputValue(), '239');
    const independent = field('Independent services');
    assert.equal(await independent.isChecked(), false);
    await independent.check();
    await checkDraft();
    assert.equal(await field('Candidate 1 · alpha · DNS').inputValue(), 'nxdomain');
    assert.equal(await field('Candidate 1 · beta · Broken').count(), 0);
    await button('Add machine').click();
    assert.equal(await field('Candidate 1 · machine-3 · DNS').inputValue(), 'address');
    await button('Remove machine machine-3 from all groups').click();
    await field('Candidate 1 · alpha · HTTP').selectOption('503');
    await field('Candidate 1 · beta · HTTPS').selectOption('503');
    await loss.fill('25');
    await seed.fill('42');
    const serviceAlpha = {
      id: 'alpha', delay_ms: 0, loss_percent: 0, seed: 1, dns_response: 'address', http_status: 200, https_status: 200,
    };
    const serviceBeta = { ...serviceAlpha, id: 'beta' };
    const services = {
      version: 2, kind: 'shared', repeat: 3,
      groups: [{ machines: [serviceAlpha, serviceBeta] }, { machines: [
        { ...serviceAlpha, dns_response: 'nxdomain', http_status: 503 },
        { ...serviceBeta, https_status: 503, loss_percent: 25, seed: 42 },
      ] }],
    };
    const serviceBytes = await checkExport(services, services, 6, 12);
    await field('Candidate 1 · alpha · HTTP').selectOption('200');
    await checkDraft();
    await independent.uncheck();
    assert.ok(await field('Candidate 1 · beta · Broken').isChecked());
    assert.equal(await seed.inputValue(), '239');
    await checkImport(serviceBytes);
    assert.ok(await independent.isChecked());
    assert.equal(await field('Candidate 1 · alpha · HTTP').inputValue(), '503');
    assert.equal(await field('Candidate 1 · alpha · HTTPS').inputValue(), '200');
    assert.equal(await field('Candidate 1 · beta · HTTPS').inputValue(), '503');
    assert.equal(await seed.inputValue(), '42');
    assert.ok(await editor.evaluate(form => form.scrollWidth <= form.clientWidth
      && document.documentElement.scrollWidth <= window.innerWidth), 'Service schedule overflows on mobile');
    await checkImport(sharedBytes);
    assert.equal(await independent.isChecked(), false);
    assert.deepEqual([...new Set(posts)], ['/api/v1/campaign/validate']);
    assert.ok(await editor.evaluate(form => form.scrollWidth <= form.clientWidth
      && document.documentElement.scrollWidth <= window.innerWidth), 'Imported schedule overflows on mobile');
  } finally {
    page.off('request', trackPost);
    await page.setViewportSize(viewport);
  }
}
