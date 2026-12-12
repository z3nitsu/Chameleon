// SPDX-License-Identifier: GPL-3.0-or-later

import assert from 'node:assert/strict';

export async function checkQuietCoverage(page, session, { complete, partial }) {
  const evidence = page.getByRole('region', { name: 'Run evidence', exact: true });
  const absence = evidence.getByRole('region', { name: 'Observed file absence', exact: true });
  const views = evidence.getByRole('navigation', { name: 'Evidence views' });
  const kind = evidence.getByRole('combobox', { name: /^Kind/ });
  const events = (url, run) => url.origin === session.origin && url.pathname === `/api/v1/runs/${run.id}/events`;

  async function openFilesystem(run) {
    const pending = page.waitForResponse(response => events(new URL(response.url()), run));
    await page.getByRole('button', { name: `Blackout run ${run.id}`, exact: true }).click();
    const response = await pending;
    assert.equal(response.status(), 200);
    assert.equal(new URL(response.url()).searchParams.get('manifest_sha256'), run.manifest);
    await evidence.getByRole('table', { name: 'Timeline observations' }).waitFor();
    assert.equal(await absence.count(), 0);
    await views.getByRole('button', { name: 'Filesystem' }).click();
    return response.json();
  }

  const trace = await openFilesystem(complete);
  assert.deepEqual(trace.observed_absence, trace.coverage.filter(row => row.event_type.startsWith('file-')));
  const message = await absence.innerText();
  const search = evidence.getByRole('searchbox', { name: 'Search loaded files' });
  await search.fill('missing text');
  assert.equal(await absence.innerText(), message);
  await search.fill('');
  assert.equal(await evidence.getByRole('button', { name: 'Next', exact: true }).count(), 0);
  for (const operation of ['file creation', 'file modification', 'file deletion']) {
    assert.ok(message.toLowerCase().includes(operation));
  }
  for (const source of ['guest-strace', 'smoke-trace', '2026-12-08T15:00:00.000001', '2026-12-08T15:00:00.000007']) {
    assert.ok(message.includes(source));
  }

  await kind.selectOption('file-modify');
  await absence.filter({ hasText: /file modification/i, hasNotText: /file creation|file deletion/i }).waitFor();
  await views.getByRole('button', { name: 'Processes' }).click();
  await evidence.getByRole('table', { name: 'Processes observations' }).waitFor();
  assert.equal(await absence.count(), 0);
  await views.getByRole('button', { name: 'Filesystem' }).click();
  await absence.filter({ hasText: /file creation/i }).waitFor();

  // The altered end time still follows the start, but differs from the sealed coverage.
  await page.route(url => events(url, complete) && url.searchParams.get('event_type') === 'file-delete', async route => {
    const response = await route.fetch({ maxRedirects: 0 });
    const body = await response.json();
    assert.deepEqual(body.observed_absence.map(row => row.event_type), ['file-delete']);
    body.observed_absence[0].window_end.timestamp = '2026-12-08T15:00:00.000008+00:00';
    await route.fulfill({ response, json: body });
  }, { times: 1 });
  await kind.selectOption('file-delete');
  await evidence.getByRole('alert').filter({
    hasText: 'The reported file absence does not match the verified collection coverage.',
  }).waitFor();
  assert.equal(await absence.count(), 0);

  const conflicting = await openFilesystem(partial);
  assert.equal(conflicting.evidence_status, 'partial');
  assert.deepEqual(conflicting.observed_absence, []);
  await search.fill('missing text');
  await evidence.locator('summary').filter({ hasText: 'Collection coverage' }).click();
  const rows = evidence.getByRole('table', { name: 'Collection coverage' }).getByRole('row');
  assert.equal(await rows.filter({ hasText: 'unavailable' }).count(), 3);
  assert.equal(await absence.count(), 0);

  // Matching rows cannot override the incomplete evidence status.
  await page.route(url => events(url, partial) && url.searchParams.get('event_type') === 'file-create', async route => {
    const response = await route.fetch({ maxRedirects: 0 });
    const body = await response.json();
    const claims = trace.observed_absence.filter(row => row.event_type === 'file-create');
    await route.fulfill({ response, json: { ...body, coverage: claims, observed_absence: claims } });
  }, { times: 1 });
  await kind.selectOption('file-create');
  await evidence.getByRole('alert').filter({
    hasText: 'The reported file absence does not match the verified collection coverage.',
  }).waitFor();
  assert.equal(await absence.count(), 0);
}
