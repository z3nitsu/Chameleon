// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function checkEventSearch(page, session, primaryRoot) {
  const runId = 'b'.repeat(32);
  const eventId = 'late-candidate-anchor';
  const root = join(primaryRoot, runId);
  const digest = createHash('sha256').update(await readFile(join(root, 'manifest.json'))).digest('hex');
  const path = `/api/v1/runs/${runId}/events`;
  const isSearch = url => url.origin === session.origin && url.pathname === `${path}/search`;
  const workspace = page.getByRole('region', { name: 'Run evidence', exact: true });
  const input = workspace.getByLabel('Search full timeline', { exact: true });
  const button = name => workspace.getByRole('button', { name, exact: true });
  const timeline = workspace.getByRole('table', { name: 'Timeline observations', exact: true });
  const rows = timeline.locator('.run-event-link');
  const anchor = timeline.getByRole('button', { name: 'finding-focus', exact: true });
  const viewport = page.viewportSize();

  async function search(text) {
    await input.fill(text);
    const [response] = await Promise.all([
      page.waitForResponse(reply => isSearch(new URL(reply.url()))),
      button('Search run').click(),
    ]);
    assert.equal(response.status(), 200);
    const request = response.request();
    assert.equal(request.method(), 'POST');
    assert.equal(request.url(), `${session.origin}${path}/search`);
    assert.ok(await request.headerValue('authorization') === `Bearer ${session.bearer_token}`);
    const body = request.postDataJSON();
    assert.equal(body.source, 'primary');
    assert.equal(body.manifest_sha256, digest);
    assert.equal(body.text, text);
    return response.json();
  }

  async function defaultPage() {
    await timeline.getByRole('button', { name: 'collect', exact: true }).waitFor();
    assert.equal(await rows.count(), 32);
    assert.equal(await anchor.count(), 0);
    assert.equal(await input.inputValue(), '');
    for (const name of ['Kind', 'Collector']) {
      assert.equal(await workspace.getByRole('combobox', { name, exact: true }).inputValue(), '');
    }
  }

  await defaultPage();
  const padded = await search('timeline-padding');
  assert.ok(padded.matching_count > 64);
  assert.equal(padded.next_cursor, 32);
  const [next] = await Promise.all([
    page.waitForResponse(reply => isSearch(new URL(reply.url()))),
    button('Next').click(),
  ]);
  assert.equal(next.request().postDataJSON().after, 32);
  assert.equal(next.request().postDataJSON().text, 'timeline-padding');
  const result = await search(eventId);
  assert.equal(result.source, 'primary');
  assert.equal(result.manifest_sha256, digest);
  assert.equal(result.matching_count, 1);
  assert.deepEqual(result.events.map(event => event.event_id), [eventId]);
  const [event] = result.events;
  assert.equal(event.source_sequence, 76);
  await anchor.waitFor();
  assert.equal(await rows.count(), 1);
  const [raw] = await Promise.all([
    page.waitForResponse(reply => new URL(reply.url()).pathname === `${path}/${eventId}/raw`),
    anchor.press('Enter'),
  ]);
  assert.equal(raw.status(), 200);
  assert.equal(new URL(raw.url()).searchParams.get('manifest_sha256'), digest);
  const observation = await raw.json();
  assert.equal(observation.event_id, eventId);
  assert.deepEqual(observation.raw_ref, event.raw_ref);
  const { artifact_id, offset, length } = event.raw_ref;
  assert.equal(artifact_id, 'timeline-anchor-log');
  const bytes = await readFile(join(root, 'artifact-timeline-anchor-log.raw'));
  const span = bytes.subarray(offset, offset + length);
  assert.equal(span.toString('utf8'), `${eventId} original timeline bytes\n`);
  assert.deepEqual(Buffer.from(observation.data, 'base64'), span);
  const inspector = workspace.getByRole('region', { name: 'Selected evidence' });
  assert.ok(await inspector.evaluate(element => element === document.activeElement));
  await inspector.getByRole('button', { name: 'UTF-8', exact: true }).click();
  assert.equal(await inspector.locator('pre.run-preview-text:visible').textContent(), span.toString('utf8'));
  await inspector.getByRole('button', { name: 'Close', exact: true }).press('Enter');
  assert.ok(await anchor.evaluate(element => element === document.activeElement));
  await button('Clear search').click();
  await defaultPage();

  await page.route(isSearch, async route => {
    const response = await route.fetch();
    const original = await response.json();
    await route.fulfill({ response, json: { ...original, manifest_sha256: '0'.repeat(64) } });
  }, { times: 1 });
  await search(eventId);
  await workspace.getByRole('alert').filter({ hasText: 'Search results do not match' }).waitFor();
  assert.equal(await anchor.count(), 0);

  try {
    await page.setViewportSize({ width: 360, height: 850 });
    const empty = await search('no-such-event.[75]+');
    assert.equal(empty.matching_count, 0);
    assert.ok(empty.coverage.some(scope => scope.status === 'partial'));
    assert.deepEqual(empty.events, []);
    await workspace.getByText(/No matching events/).first().waitFor();
    await workspace.getByRole('status').filter({ hasText: 'Coverage is incomplete' }).waitFor();
    assert.equal(await rows.count(), 0);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      'Full timeline search overflowed the mobile viewport.');
    await button('Clear search').click();
  } finally {
    await page.setViewportSize(viewport);
  }
  await defaultPage();
}
