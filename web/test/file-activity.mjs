// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function checkFileActivity(page, session, root, run) {
  const manifest = createHash('sha256').update(await readFile(join(root, run, 'manifest.json'))).digest('hex');
  const log = await readFile(join(root, run, 'artifact-source-log.raw'));
  const evidence = page.getByRole('region', { name: 'Run evidence', exact: true });
  const inspector = evidence.getByRole('region', { name: 'Selected evidence', exact: true });
  const activity = evidence.getByRole('region', { name: 'File activity', exact: true });
  const views = evidence.getByRole('navigation', { name: 'Evidence views' });
  const action = name => activity.getByRole('button', { name, exact: true });
  const endpoint = path => url => url.origin === session.origin && url.pathname === `/api/v1/runs/${run}/${path}`;
  const pending = path => page.waitForResponse(response => endpoint(path)(new URL(response.url())));
  const rows = activity.getByRole('listitem');
  const search = evidence.getByRole('searchbox', { name: 'Search loaded files' });
  const error = activity.getByRole('alert').filter({ hasText: 'File activity does not match the selected evidence.' });
  const more = action('Load more files');
  const retry = action('Retry file activity');

  async function change(path, edit) {
    await page.route(endpoint(path), async route => {
      const response = await route.fetch({ maxRedirects: 0 });
      const body = await response.json();
      edit(body);
      await route.fulfill({ response, json: body });
    }, { times: 1 });
  }

  async function load(button, after) {
    const ready = pending('file-activity');
    await button.click();
    const response = await ready;
    assert.equal(response.status(), 200);
    assert.ok(await response.request().headerValue('authorization') === `Bearer ${session.bearer_token}`);
    assert.deepEqual(Object.fromEntries(new URL(response.url()).searchParams), {
      manifest_sha256: manifest, source: 'primary', after: String(after), limit: '64',
    });
    const result = await response.json();
    assert.equal(result.matching_count, 68);
    assert.equal(result.start_index, after);
    await activity.getByRole('status').filter({ hasText: `${after + result.records.length} of 68 file operations loaded` }).waitFor();
    return result.records;
  }

  async function inspect(event, button) {
    const context = pending('event-window');
    const raw = pending(`events/${event.event_id}/raw`);
    await button.click();
    const [window, bytes] = await Promise.all([context, raw]);
    for (const response of [window, bytes]) {
      assert.equal(response.status(), 200);
      assert.equal(new URL(response.url()).searchParams.get('manifest_sha256'), manifest);
    }
    assert.deepEqual((await window.json()).events, [event]);
    const result = await bytes.json();
    assert.deepEqual(result.raw_ref, event.raw_ref);
    const { offset, length } = event.raw_ref;
    const original = log.subarray(offset, offset + length);
    assert.deepEqual(Buffer.from(result.data, 'base64'), original);
    assert.deepEqual(JSON.parse(original.toString()), event.payload);
    await inspector.locator('pre.run-preview:visible').filter({ hasText: original.toString().trim() }).waitFor();
  }

  await page.getByRole('button', { name: `Blackout run ${run}`, exact: true }).click();
  await evidence.getByRole('table', { name: 'Timeline observations' }).waitFor();
  const open = views.getByRole('button', { name: 'Filesystem', exact: true });
  const kind = evidence.getByRole('combobox', { name: /^Kind/ });
  const timeline = evidence.getByRole('table', { name: 'Timeline observations' });
  const target = timeline.getByRole('button', { name: '/fixture/target.txt', exact: true });
  const history = inspector.getByRole('button', { name: 'Open file history' });

  await kind.selectOption('file-create');
  await target.click();
  await change('file-activity', body => { body.records[0].event.event_id = 'replaced'; });
  await history.click();
  await activity.getByRole('alert').filter({ hasText: 'The selected observation differs' }).waitFor();
  assert.equal(await rows.count(), 0);

  await views.getByRole('button', { name: 'Timeline', exact: true }).click();
  await kind.selectOption('file-delete');
  await target.click();
  await history.click();
  await activity.getByText('Load more files to verify the selected observation.').waitFor();
  assert.equal(await rows.count(), 0);
  await load(more, 64);
  assert.equal(await rows.count(), 3);

  await views.getByRole('button', { name: 'Timeline', exact: true }).click();
  await change('file-activity', body => { body.manifest_sha256 = '0'.repeat(64); });
  await open.click();
  await error.waitFor();
  assert.equal(await rows.count(), 0);
  for (const alter of [
    body => { body.records[0].process_start.payload.pid++; },
    body => { body.records[0].event.payload.path = 'x'.repeat(4097); },
    body => { body.records[0].event.raw_ref.length = 0; },
    body => { body.records[1].event.event_id = body.records[0].event.event_id; },
    body => { body.source = 'candidate'; },
  ]) {
    await change('file-activity', alter);
    const response = pending('file-activity');
    await retry.click();
    await response;
    await error.waitFor();
    assert.equal(await rows.count(), 0);
  }

  // A different file at the page boundary cannot be an intervening exit.
  await change('file-activity', body => {
    const last = body.records.at(-1);
    delete last.event.payload.pid;
    last.attribution = 'unreported';
    last.process_start = null;
  });
  await load(retry, 0);
  await change('file-activity', body => {
    for (const record of body.records.slice(0, 2)) {
      record.attribution = 'unresolved';
      record.process_start = null;
    }
  });
  await more.click();
  await error.waitFor();
  assert.equal(await rows.count(), 0);

  const first = await load(retry, 0);
  assert.equal(first[0].event.source_sequence, 130);
  assert.equal(first[0].process_start.event_id, 'process-start-300');
  const path = action('/fixture/target.txt');
  await inspect(first[0].event, path);
  await inspect(first[0].process_start, action('Inspect start PID 300 for file-create-130'));
  await change('file-activity', body => { body.records[0].process_start.raw_ref.offset++; });
  await more.click();
  await error.waitFor();
  assert.equal(await rows.count(), 0);
  assert.equal(await inspector.count(), 0);

  await load(retry, 0);
  await rows.first().getByRole('button', { name: 'Follow path' }).click();
  assert.equal(await rows.count(), 1);
  const last = await load(more, 64);
  assert.equal(await rows.count(), 3);
  assert.equal(await action('/fixture//target.txt').count(), 0);
  await kind.selectOption('file-delete');
  await activity.getByRole('status').filter({ hasText: '68 of 68 file operations loaded · 1 matching' }).waitFor();
  assert.equal(await rows.count(), 1);
  await kind.selectOption('');
  await activity.getByRole('status').filter({ hasText: '68 of 68 file operations loaded · 3 matching' }).waitFor();
  await inspect(last[1].event, path.last());
  await rows.first().getByRole('button', { name: 'Follow process' }).click();
  await activity.getByRole('status').filter({ hasText: '66 matching' }).waitFor();
  await action('Next files').click();
  assert.equal(await rows.count(), 2);
  await action('Clear focus').click();
  await action('Next files').click();
  await activity.getByText('PID 364 · Start unresolved').waitFor();
  await activity.getByText('PID unreported').waitFor();
  assert.equal(await activity.locator('mark').count(), 0);
  await search.fill('escaped');
  const escaped = activity.getByRole('button', { name: /<mark>escaped<\/mark>/ });
  await escaped.waitFor();
  assert.equal(await rows.count(), 1);
  assert.ok((await escaped.innerText()).includes('\\u202e'));
  const viewport = page.viewportSize();
  try {
    await page.setViewportSize({ width: 390, height: 850 });
    assert.ok(await activity.evaluate(element => element.scrollWidth <= element.clientWidth + 1));
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
  } finally {
    await page.setViewportSize(viewport);
  }

  await search.fill('/fixture//');
  await change('event-window', body => { body.events[0].payload.path = '/other'; });
  await action('/fixture//target.txt').click();
  await inspector.getByRole('alert').filter({ hasText: 'The file observation does not match its recorded event.' }).waitFor();
  assert.equal(await inspector.locator('pre.run-preview').count(), 0);
  await change(`events/${last[2].event.event_id}/raw`, body => { body.raw_ref.offset++; });
  await inspector.getByRole('button', { name: 'Retry raw bytes' }).click();
  await inspector.getByRole('alert').filter({ hasText: 'The service returned a different raw evidence reference.' }).waitFor();
  assert.equal(await inspector.locator('pre.run-preview').count(), 0);
  await inspector.getByRole('button', { name: 'Close', exact: true }).click();
  await inspect(last[2].event, action('/fixture//target.txt'));
}
