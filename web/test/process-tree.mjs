// SPDX-License-Identifier: GPL-3.0-or-later

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function checkProcessTree(page, session, root, treeId) {
  const gapId = 'b'.repeat(32);
  const evidence = page.getByRole('region', { name: 'Run evidence', exact: true });
  const views = evidence.getByRole('navigation', { name: 'Evidence views' });
  const open = views.getByRole('button', { name: 'Process tree', exact: true });
  const tree = evidence.getByRole('region', { name: 'Process tree', exact: true });
  const inspector = evidence.getByRole('region', { name: 'Selected evidence', exact: true });
  const search = tree.getByRole('searchbox', { name: 'Search processes' });
  const button = name => tree.getByRole('button', { name, exact: true });
  const start = pid => button(`Inspect start PID ${pid}`);
  const row = pid => tree.getByRole('listitem').filter({ has: page.getByRole('button', { name: `Inspect start PID ${pid}`, exact: true }) });
  const more = button('Load more processes');
  const endpoint = (run, path) => url => url.origin === session.origin && url.pathname === `/api/v1/runs/${run}/${path}`;
  const pending = matches => page.waitForResponse(response => matches(new URL(response.url())));

  async function readPage(run, trigger, after = 0) {
    const manifest = createHash('sha256').update(await readFile(join(root, run, 'manifest.json'))).digest('hex');
    const ready = pending(endpoint(run, 'process-tree'));
    await trigger.click();
    const response = await ready;
    assert.equal(response.status(), 200);
    assert.ok(await response.request().headerValue('authorization') === `Bearer ${session.bearer_token}`);
    assert.deepEqual(Object.fromEntries(new URL(response.url()).searchParams), {
      manifest_sha256: manifest, source: 'primary', after: String(after), limit: '64',
    });
    const result = await response.json();
    assert.equal(result.experiment_id, run);
    assert.equal(result.manifest_sha256, manifest);
    assert.equal(result.start_index, after);
    await tree.getByRole('status').filter({ hasText: `${after + result.nodes.length} of ${result.matching_count} nodes loaded` }).waitFor();
    assert.equal(await inspector.count(), 0);
    return result;
  }

  async function inspect(result, event) {
    const run = result.experiment_id;
    const window = pending(endpoint(run, 'event-window'));
    const bytes = pending(endpoint(run, `events/${event.event_id}/raw`));
    const action = event.event_type === 'process-start' ? 'start' : 'exit';
    await button(`Inspect ${action} PID ${event.payload.pid}`).click();
    const context = await window;
    const parameters = new URL(context.url()).searchParams;
    assert.equal(context.status(), 200);
    assert.equal(parameters.get('manifest_sha256'), result.manifest_sha256);
    assert.equal(parameters.get('anchor_event_id'), event.event_id);
    assert.equal(parameters.get('limit'), '1');
    assert.deepEqual((await context.json()).events, [event]);
    const response = await bytes;
    assert.equal(response.status(), 200);
    assert.equal(new URL(response.url()).searchParams.get('manifest_sha256'), result.manifest_sha256);
    const raw = await response.json();
    assert.equal(raw.event_id, event.event_id);
    assert.deepEqual(raw.raw_ref, event.raw_ref);
    const { artifact_id: artifact, offset, length } = event.raw_ref;
    assert.equal(artifact, run === gapId ? 'scoped-log' : 'source-log');
    const log = await readFile(join(root, run, `artifact-${artifact}.raw`));
    const expected = log.subarray(offset, offset + length);
    assert.deepEqual(JSON.parse(expected.toString('utf8')), event.payload);
    assert.deepEqual(Buffer.from(raw.data, 'base64'), expected);
    const preview = inspector.locator('pre.run-preview:visible').filter({ hasText: expected.toString('utf8').trim() });
    assert.equal(await preview.textContent(), expected.toString('utf8'));
  }

  async function alterOnce(matches, change) {
    await page.route(matches, async route => {
      const response = await route.fetch({ maxRedirects: 0 });
      const body = await response.json();
      change(body);
      await route.fulfill({ response, json: body });
    }, { times: 1 });
  }

  // A later top-level start reuses PID 20 before the purported child.
  // Pre-order alone cannot detect this conflict in source sequence order.
  await alterOnce(endpoint(gapId, 'process-tree'), body => {
    body.nodes[1].start.source_sequence = 9;
    const newer = body.nodes[2];
    newer.start.payload.pid = 20;
    newer.start.payload.parent_pid = 0;
    newer.parent_status = 'reported-zero';
  });
  await open.click();
  const mismatch = tree.getByRole('alert').filter({ hasText: 'The process tree does not match the selected evidence.' });
  await mismatch.waitFor();
  assert.equal(await tree.getByRole('listitem').count(), 0);
  const gap = await readPage(gapId, button('Retry process tree'));
  assert.equal(gap.matching_count, 3);
  assert.equal(gap.next_cursor, null);
  await row(20).getByText('Sequence gap', { exact: true }).waitFor();
  await row(21).getByText('Parent PID 20', { exact: true }).waitFor();
  await row(22).getByText('Reported parent PID 20 · No attributable parent start', { exact: true }).waitFor();
  await inspect(gap, gap.nodes[1].start);
  await button('Collapse PID 20').click();
  await start(21).waitFor({ state: 'detached' });
  assert.equal(await inspector.count(), 0);
  assert.equal(await start(22).count(), 1);
  await search.fill('/fixture/child');
  await start(21).waitFor();
  assert.equal(await start(20).count(), 1);
  assert.equal(await start(22).count(), 0);
  await search.clear();
  await button('Expand PID 20').click();
  await inspect(gap, gap.nodes[1].start);
  await search.fill('/fixture/later');
  await start(21).waitFor({ state: 'detached' });
  assert.equal(await inspector.count(), 0);
  await search.clear();

  // A changed observation must fail before reading bytes from its locator.
  await alterOnce(endpoint(gapId, 'event-window'), body => { body.events[0].payload.pid = 999; });
  const rawReads = [];
  const recordRead = request => {
    if (endpoint(gapId, 'events/later-process/raw')(new URL(request.url()))) rawReads.push(request.url());
  };
  page.on('request', recordRead);
  try {
    await start(22).click();
    await inspector.getByRole('alert').filter({ hasText: 'The process observation does not match its recorded event.' }).waitFor();
    assert.deepEqual(rawReads, []);
    assert.equal(await inspector.locator('pre.run-preview').count(), 0);
  } finally {
    page.off('request', recordRead);
  }

  // Even a matching event window cannot authorize different artifact bytes.
  await alterOnce(endpoint(gapId, 'events/later-process/raw'), body => { body.raw_ref.offset++; });
  await inspector.getByRole('button', { name: 'Retry raw bytes' }).click();
  await inspector.getByRole('alert').filter({ hasText: 'The service returned a different raw evidence reference.' }).waitFor();
  assert.equal(await inspector.locator('pre.run-preview').count(), 0);
  await inspector.getByRole('button', { name: 'Close', exact: true }).click();
  await inspect(gap, gap.nodes[2].start);

  await page.getByRole('button', { name: `Blackout run ${treeId}`, exact: true }).click();
  await evidence.getByRole('table', { name: 'Timeline observations' }).waitFor();
  assert.equal(await inspector.count(), 0);
  await alterOnce(endpoint(treeId, 'process-tree'), body => {
    body.nodes[1].exit.source_sequence = 650;
    body.nodes[2].start.payload.pid = 301;
    body.nodes[2].exit.payload.pid = 301;
  });
  await open.click();
  await mismatch.waitFor();
  assert.equal(await tree.getByRole('listitem').count(), 0);
  const first = await readPage(treeId, button('Retry process tree'));
  assert.equal(first.next_cursor, 64);
  assert.equal(first.matching_count, 65);
  assert.equal(await start(364).count(), 0);
  await inspect(first, first.nodes[0].start);

  // Reject a different parent on the continuation and clear the earlier selection.
  await alterOnce(endpoint(treeId, 'process-tree'), body => { body.nodes[0].parent_event_id = 'process-start-301'; });
  await more.click();
  await tree.getByRole('alert').filter({ hasText: 'The process tree does not match the selected evidence.' }).waitFor();
  assert.equal(await tree.getByRole('listitem').count(), 0);
  assert.equal(await inspector.count(), 0);
  await readPage(treeId, button('Retry process tree'));
  const last = await readPage(treeId, more, 64);
  assert.equal(last.next_cursor, null);
  assert.equal(last.nodes[0].parent_event_id, first.nodes[0].start.event_id);
  assert.equal(await more.count(), 0);
  await search.fill('process-exit-364');
  await start(301).waitFor({ state: 'detached' });
  assert.equal(await tree.getByRole('listitem').count(), 2);
  await start(300).waitFor();
  await row(364).getByText('Parent PID 300', { exact: true }).waitFor();
  await row(364).getByText('Exit 7', { exact: true }).waitFor();
  await row(364).getByText('<mark>long-name</mark>').waitFor();
  assert.equal(await tree.locator('mark').count(), 0);
  const viewport = page.viewportSize();
  try {
    await page.setViewportSize({ width: 390, height: 850 });
    assert.ok(await tree.evaluate(element => element.scrollWidth <= element.clientWidth + 1));
    await inspect(last, last.nodes[0].start);
    await inspect(last, last.nodes[0].exit);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
  } finally {
    await page.setViewportSize(viewport);
  }
  await views.getByRole('button', { name: 'Processes', exact: true }).click();
  await evidence.getByRole('table', { name: 'Processes observations' }).waitFor();
  assert.equal(await inspector.count(), 0);

  // A stale manifest must never be presented as an empty observation set.
  const emptyId = 'a'.repeat(32);
  const empty = tree.getByText('No process starts or exits were recorded.', { exact: false });
  await page.getByRole('button', { name: `Blackout run ${emptyId}`, exact: true }).click();
  await evidence.getByRole('table', { name: 'Timeline observations' }).waitFor();
  await alterOnce(endpoint(emptyId, 'process-tree'), body => { body.manifest_sha256 = last.manifest_sha256; });
  await open.click();
  await tree.getByRole('alert').filter({ hasText: 'The process tree does not match the selected evidence.' }).waitFor();
  assert.equal(await empty.count(), 0);
  await button('Retry process tree').click();
  await empty.waitFor();
  assert.match(await empty.innerText(), /Check collection coverage/);
  assert.equal(await tree.getByRole('listitem').count(), 0);
  assert.equal(await inspector.count(), 0);
}
