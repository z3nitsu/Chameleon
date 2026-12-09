// SPDX-License-Identifier: GPL-3.0-or-later

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const repository = fileURLToPath(new URL('../../', import.meta.url));
const python = process.env.CHAMELEON_PYTHON ?? (process.platform === 'win32' ? 'python' : 'python3');
const pythonOptions = { cwd: repository, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' }, windowsHide: true };
const tempRoot = await realpath(tmpdir());
const temporary = await mkdtemp(join(tempRoot, 'chameleon-browser-'));
const candidateRoot = join(temporary, 'candidate');
const evidenceSeed = `
from pathlib import Path
import io
import json
import sys
sys.path.insert(0, 'tests')
from chameleon.evidence import EvidenceWriter
from chameleon.worlds import load_world
from test_evidence import coverage, metadata, observed, seal
from test_fixture_profile_report import FixtureProfileReportTests

root = Path(sys.argv[1])
for identifier, world_name, phase in (('a' * 32, 'blackout', 'execute'), ('b' * 32, 'ghost-internet', 'collect')):
    world = load_world(Path('examples') / (world_name + '.v1.json'))
    fields = metadata()
    fields.update(experiment_id=identifier, world=world.settings(), world_sha256=world.sha256)
    writer = EvidenceWriter(root, fields)
    writer.add_artifact('source-log', 'test-source', io.BytesIO(b'start\\n<>\\xff\\x00xx\\r\\nfinish\\n'))
    event = observed()
    event.update(experiment_id=identifier, payload={'phase': phase})
    writer.add_event(event)
    event.update(event_id='tail-event', source_sequence=2, payload={'phase': 'report'},
                 observed_at={**event['observed_at'], 'timestamp': '2026-12-08T15:00:00.9Z'})
    writer.add_event(event)
    event.update(event_id='resource-event', source_sequence=3, event_type='resource-sample',
                 payload={'scope': 'guest', 'memory_bytes': 9223372036854775807},
                 observed_at={'basis': 'monotonic', 'clock_domain': 'test-resource', 'timestamp': 9007199254740993})
    writer.add_event(event)
    scopes = [coverage()]
    if world_name == 'ghost-internet':
        observations = [
            (4, 'parent-process', 'process-start', {'pid': 20, 'executable': '/fixture/parent'}),
            (5, 'child-process', 'process-start', {'pid': 21, 'executable': '/fixture/child', 'parent_pid': 20}),
            (6, 'created-file', 'file-create', {'path': '/fixture/result.txt', 'pid': 21}),
            (8, 'later-process', 'process-start', {'pid': 22, 'executable': '/fixture/later', 'parent_pid': 20}),
            (9, 'simulator-request', 'http-request', {'method': 'GET', 'target': '/health', 'host': 'fixture.test'}),
            (10, 'simulator-response', 'http-response', {'status_code': 200, 'request_event_id': 'simulator-request'}),
        ]
        lines = [json.dumps(payload, sort_keys=True).encode('utf-8') + b'\\n' for _, _, _, payload in observations]
        writer.add_artifact('scoped-log', 'test-source', io.BytesIO(b''.join(lines)))
        offset = 0
        for (sequence, name, event_type, payload), line in zip(observations, lines, strict=True):
            writer.add_event({**observed(), 'experiment_id': identifier, 'source_sequence': sequence,
                              'event_id': name, 'event_type': event_type, 'payload': payload,
                              'raw_ref': {'artifact_id': 'scoped-log', 'offset': offset, 'length': len(line)}})
            offset += len(line)
        scopes.extend({**coverage('partial', kind), 'artifact_id': 'scoped-log'}
                      for kind in ('process-start', 'file-create', 'http-request', 'http-response'))
    seal(writer, scopes)

builder = FixtureProfileReportTests()
builder.root = root
builder.next_run = int('c' * 32, 16)
builder.bundle(fixture_exit=1)
builder.root = Path(sys.argv[2])
builder.root.mkdir(mode=0o700)
builder.next_run = int('d' * 32, 16)
builder.bundle(world='broken-internet', fixture_exit=0, paired=True)
`;

let server;
let browser;
try {
  const seeded = spawnSync(python, ['-B', '-c', evidenceSeed, temporary, candidateRoot], { ...pythonOptions, encoding: 'utf8', timeout: 10000 });
  assert.equal(seeded.status, 0, seeded.error?.message ?? seeded.stderr);
  server = spawn(python, ['-B', '-m', 'chameleon', 'research', 'serve', temporary, '--candidate-root', candidateRoot, '--workspace'], {
    ...pythonOptions, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.setEncoding('utf8');
  server.stderr.on('data', chunk => { stderr = (stderr + chunk).slice(-4096); });
  const lines = createInterface({ input: server.stdout });
  const line = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Workspace did not announce readiness.')), 10000);
    lines.once('line', value => { clearTimeout(timer); resolve(value); });
    server.once('exit', status => { clearTimeout(timer); reject(new Error(`Workspace exited ${status}: ${stderr}`)); });
    server.once('error', error => { clearTimeout(timer); reject(error); });
  });
  const session = JSON.parse(line);
  assert.match(session.origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
  assert.equal(session.workspace, `${session.origin}/workspace`);
  browser = await chromium.launch({
    ...(process.env.CHAMELEON_CHROMIUM
      ? { executablePath: process.env.CHAMELEON_CHROMIUM }
      : { channel: 'chrome' }),
    headless: true,
    args: ['--disable-background-networking', '--disable-component-update'],
  });
  const context = await browser.newContext({ viewport: { width: 1400, height: 950 }, acceptDownloads: true });
  await context.route('**/*', route => new URL(route.request().url()).origin === session.origin
    ? route.continue() : route.abort());
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => {
    if (message.type() === 'error' && /Content Security Policy/i.test(message.text())) errors.push(message.text());
  });
  const entry = await page.goto(session.workspace);
  assert.equal(entry.status(), 200);
  assert.match(entry.headers()['content-security-policy'], /connect-src 'self'/);
  const denied = await page.evaluate(async () => (await fetch('/api/v1/runs')).status);
  assert.equal(denied, 401);
  await page.getByLabel('Bearer token', { exact: true }).fill('invalid-smoke-test-token');
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await page.getByRole('alert').filter({ hasText: 'valid bearer credential' }).waitFor();
  await page.getByLabel('Bearer token', { exact: true }).fill(session.bearer_token);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();

  await page.getByRole('button', { name: `Blackout run ${'a'.repeat(32)}`, exact: true }).click();
  await page.getByRole('heading', { name: 'Run evidence' }).waitFor();
  await page.locator('.run-event-link').first().click();
  const inspector = page.getByRole('region', { name: 'Selected evidence' });
  await inspector.getByRole('heading', { name: 'Selected evidence' }).waitFor();
  await inspector.getByText('source-log', { exact: true }).waitFor();
  const expectedBytes = /3c 3e ff 00 78 78 0d 0a/i;
  const dump = await inspector.locator('pre').filter({ hasText: expectedBytes }).innerText();
  assert.match(dump, expectedBytes);
  if (process.env.CHAMELEON_SCREENSHOT) {
    await page.screenshot({ path: process.env.CHAMELEON_SCREENSHOT, fullPage: true });
  }
  await page.getByRole('button', { name: 'Prepare replay', exact: true }).click();
  await page.getByRole('heading', { name: 'Replay plan prepared' }).waitFor();

  await page.getByRole('button', { name: /^Ghost Internet run / }).click();
  const views = page.getByRole('navigation', { name: 'Evidence views' });
  await views.getByRole('button', { name: 'Processes' }).click();
  const processes = page.getByRole('table', { name: 'Processes observations' });
  await processes.getByRole('row').filter({ hasText: '/fixture/child · PID 21' })
    .getByText('Parent PID 20 · Matching start on this page', { exact: true }).waitFor();
  await processes.getByRole('row').filter({ hasText: '/fixture/later · PID 22' })
    .getByText('Reported parent PID 20 · Link unobserved on this page', { exact: true }).waitFor();
  await views.getByRole('button', { name: 'Filesystem' }).click();
  await page.getByRole('button', { name: '/fixture/result.txt', exact: true }).click();
  await inspector.locator('pre.run-preview').filter({ hasText: '{"path": "/fixture/result.txt", "pid": 21}' }).waitFor();
  await views.getByRole('button', { name: 'Network' }).click();
  await page.getByRole('button', { name: 'HTTP 200', exact: true }).click();
  await inspector.locator('pre.run-preview').filter({ hasText: '{"request_event_id": "simulator-request", "status_code": 200}' }).waitFor();
  await inspector.getByRole('button', { name: 'Inspect related event' }).click();
  await inspector.locator('pre.run-preview').filter({ hasText: '{"host": "fixture.test", "method": "GET", "target": "/health"}' }).waitFor();

  const nav = page.getByRole('navigation', { name: 'Workspace views' });
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  const comparison = page.locator('.compare-workspace');
  const baseline = comparison.getByRole('group', { name: /^Baseline/ });
  const candidate = comparison.getByRole('group', { name: /^Candidate/ });
  await baseline.getByRole('checkbox', { name: /aaaaaaaa/ }).check();
  await candidate.getByRole('checkbox', { name: /bbbbbbbb/ }).check();
  await comparison.getByRole('button', { name: 'Compare', exact: true }).click();
  await comparison.getByRole('heading', { name: 'Findings' }).waitFor();
  await comparison.getByRole('heading', { name: 'Recorded wall duration' }).waitFor();
  await comparison.getByRole('heading', { name: 'Run timelines' }).waitFor();
  await comparison.getByRole('table', { name: 'Exact timeline observations' }).waitFor();
  await comparison.getByRole('heading', { name: 'Resource measurements' }).waitFor();
  await comparison.getByRole('button', { name: '9223372036854775807', exact: true }).first().waitFor();
  const firstEventReference = comparison.getByRole('button', { name: 'first-event', exact: true }).first();
  await firstEventReference.click();
  await inspector.getByText('source-log', { exact: true }).waitFor();
  await inspector.getByRole('button', { name: 'Close', exact: true }).click();
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  await comparison.getByRole('heading', { name: 'Findings' }).waitFor();
  await firstEventReference.click();
  await inspector.getByText('source-log', { exact: true }).waitFor();

  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  await comparison.getByLabel('Comparison mode', { exact: true }).selectOption('fixture-profiles');
  await baseline.getByRole('checkbox', { name: /cccccccc/ }).check();
  await candidate.getByRole('checkbox', { name: /dddddddd/ }).check();
  await comparison.getByRole('button', { name: 'Compare', exact: true }).click();
  await comparison.getByRole('heading', { name: 'Fixture profile results' }).waitFor();
  assert.match(await comparison.getByRole('row').filter({ hasText: /cccccccc/ }).innerText(), /unavailable/i);
  const candidateReceipt = comparison.getByRole('row').filter({ hasText: /dddddddd/ });
  await candidateReceipt.getByText(/HTTP 503/).waitFor();
  const profileRaw = page.waitForResponse(response => (
    new URL(response.url()).pathname.endsWith(`/runs/${'d'.repeat(32)}/fixture-receipts/http/raw`) &&
    new URL(response.url()).searchParams.get('source') === 'candidate'
  ));
  await candidateReceipt.getByRole('button', { name: 'Inspect HTTP receipt', exact: true }).click();
  assert.equal((await profileRaw).status(), 200);
  await comparison.locator('pre').filter({ hasText: /"status_code"\s*:\s*503/ }).waitFor();

  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  await page.setViewportSize({ width: 1400, height: 950 });

  await nav.getByRole('button', { name: 'World editor' }).click();
  await page.getByRole('heading', { name: 'World configuration' }).waitFor();
  await page.getByLabel('Preset', { exact: true }).selectOption('slow-internet');
  await page.getByLabel('Timeout (seconds)').fill('90');
  await page.getByRole('button', { name: 'Validate configuration' }).click();
  await page.getByText('Validated SHA-256', { exact: true }).waitFor();
  const downloadPending = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export JSON' }).click();
  const download = await downloadPending;
  const exported = (await readFile(await download.path(), 'utf8')).trimEnd();
  const hash = createHash('sha256').update(exported).digest('hex');
  assert.ok(download.suggestedFilename().includes(hash));
  assert.equal(JSON.parse(exported).experiment.timeout_seconds, 90);
  assert.equal(JSON.parse(exported).network.external_access, false);
  const invalid = JSON.parse(exported);
  invalid.network.external_access = true;
  await page.locator('input[type=file]').setInputFiles({
    name: 'invalid-world.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(invalid)),
  });
  await page.getByRole('alert').filter({ hasText: /external.access/i }).waitFor();
  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await page.getByRole('heading', { name: 'Connect to the workspace' }).waitFor();
  assert.deepEqual(errors, []);
  console.log('Browser checks passed for authentication, scoped evidence and process lineage, comparison across evidence roots, replay preparation, and world export.');
} finally {
  await browser?.close();
  if (server && server.exitCode === null && server.signalCode === null) {
    const closed = new Promise(resolve => server.once('close', resolve));
    server.kill();
    await closed;
  }
  const resolved = await realpath(temporary);
  if (dirname(resolved) === tempRoot && basename(resolved).startsWith('chameleon-browser-')) {
    await rm(resolved, { recursive: true, force: true });
  }
}
