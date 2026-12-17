// SPDX-License-Identifier: GPL-3.0-or-later

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export async function checkReportPackets(page, session, { report, run, source, directory }, number) {
  const panel = page.getByRole('region', { name: 'Network corroboration', exact: true });
  const evidence = page.getByRole('region', { name: 'Run evidence', exact: true });
  const table = evidence.getByRole('table', { name: 'Paired TAP packets' });
  const path = `/api/v1/runs/${run.experiment_id}/paired-packets`;
  const route = url => url.origin === session.origin && url.pathname === path;
  const compare = page.getByRole('navigation', { name: 'Workspace views' }).getByRole('button', { name: 'Compare', exact: true });
  const open = panel.getByRole('button', { name: 'Open packet sequence' });
  const check = async (button, record) => {
    const requested = page.waitForResponse(response => route(new URL(response.url())));
    await button.click();
    const response = await requested;
    const params = new URL(response.url()).searchParams;
    assert.equal(response.status(), 200);
    assert.equal(params.get('source'), source);
    assert.equal(params.get('manifest_sha256'), run.manifest_sha256);
    assert.equal(params.get('record'), record === undefined ? null : String(record));
    return response.json();
  };
  // Each altered overview is internally well-formed but conflicts with the pinned comparison.
  await page.route(route, async intercepted => {
    const response = await intercepted.fetch({ maxRedirects: 0 });
    const capture = await response.json();
    if (source === 'primary') capture.records[number - 1].timestamp_ns = '1800000001000000075';
    else capture.kernel_packets += 1;
    await intercepted.fulfill({ response, json: capture });
  }, { times: 1 });
  await check(open);
  await evidence.getByRole('alert').filter({ hasText: 'differs from the comparison evidence' }).waitFor();
  assert.equal(await table.count(), 0);
  const overview = await check(evidence.getByRole('button', { name: 'Retry capture', exact: true }));
  assert.equal(overview.packet_records, report.dns.independent.health.packet_records);
  await evidence.getByText(run.manifest_sha256, { exact: true }).first().waitFor();
  await evidence.getByText(source === 'primary' ? 'Primary' : 'Candidate', { exact: true }).waitFor();
  const detail = await check(table.getByRole('button', { name: `Inspect packet ${number}`, exact: true }), number);
  const reference = report.tcp_tap?.syn_ack ?? report.dns.tap_observation.response;
  const { artifact_id: artifact, offset, length } = reference.raw_ref;
  const original = await readFile(join(directory, run.experiment_id, `artifact-${artifact}.raw`));
  assert.deepEqual(detail.records[0].raw_ref, reference.raw_ref);
  assert.deepEqual(Buffer.from(detail.records[0].raw_base64, 'base64'), original.subarray(offset, offset + length));
  const selected = evidence.getByRole('region', { name: 'Selected packet' });
  await selected.getByText(reference.timestamp_ns, { exact: true }).waitFor();
  if (source === 'candidate') await selected.getByText('Unavailable', { exact: true }).waitFor();
  await compare.click();
  await open.waitFor();
}

async function checkStartup(page, session, views, seed, directory, manifest, qualified) {
  const matches = url => url.origin === session.origin && url.pathname === `/api/v1/runs/${seed.id}/paired-startup`;
  const panel = page.getByRole('region', { name: 'Paired startup', exact: true });
  const pins = panel.getByRole('list', { name: 'Recorded qualification sequence' });
  const original = await readFile(join(directory, 'artifact-paired-simulator-startup-index.raw'), 'utf8');
  let button = views.getByRole('button', { name: 'Startup', exact: true });
  if (qualified) {
    // Change a control pin and rehash the index without updating readiness.
    await page.route(matches, async route => {
      const report = await (await route.fetch()).json();
      const pin = JSON.parse(report.index_json).host_admission.before_start.qualification.after_report_sha256;
      report.index_json = report.index_json.replace(pin, '9'.repeat(64));
      report.index_sha256 = sha256(report.index_json);
      await route.fulfill({ json: report });
    }, { times: 1 });
    await button.click();
    await panel.getByRole('alert').waitFor();
    assert.equal(await pins.count(), 0);
    button = panel.getByRole('button', { name: 'Retry startup inspection' });
  }
  const pending = page.waitForResponse(response => matches(new URL(response.url())));
  await button.click();
  const response = await pending;
  assert.equal(response.status(), 200);
  assert.equal(response.request().method(), 'GET');
  assert.ok(await response.request().headerValue('authorization') === `Bearer ${session.bearer_token}`);
  const params = new URL(response.url()).searchParams;
  assert.equal(params.size, 2);
  assert.equal(params.get('manifest_sha256'), manifest);
  assert.equal(params.get('source'), 'primary');
  const report = await response.json();
  assert.equal(report.status, qualified ? 'qualified' : 'admitted');
  assert.equal(report.index_json, original);
  assert.equal(report.index_sha256, sha256(original));
  for (const key of ['journals_verified', 'reports_verified', 'live_containment_verified']) assert.equal(report[key], false);
  await panel.getByText('Evidence details', { exact: true }).click();
  if (qualified) {
    assert.equal(await pins.getByRole('listitem').count(), 3);
    for (const digit of ['1', '2', '3']) await pins.getByText(digit.repeat(64), { exact: true }).waitFor();
    await panel.getByText('79 ns', { exact: true }).waitFor();
    await panel.getByText(String(2n ** 63n + 17n), { exact: true }).waitFor();
  } else {
    assert.equal(await pins.count(), 0);
  }
  await panel.getByText('Original startup index (JSON)', { exact: true }).click();
  assert.equal(await panel.getByLabel('Sealed startup index').textContent(), original);
}

export async function checkPairedPackets(page, session, root, seed, { interrupted = false } = {}) {
  const directory = join(root, seed.id);
  const manifest = sha256(await readFile(join(directory, 'manifest.json')));
  const stem = interrupted ? 'paired-packet-prefix' : 'paired-transport';
  const pcap = await readFile(join(directory, `artifact-${stem}-pcap.raw`));
  const metadata = await readFile(join(directory, `artifact-${stem}-metadata.raw`));
  const matchesPackets = url => url.origin === session.origin && url.pathname === `/api/v1/runs/${seed.id}/paired-packets`;
  const overviewRoute = url => matchesPackets(url) && !url.searchParams.has('record');

  async function request(button, record) {
    const pending = page.waitForResponse(response => matchesPackets(new URL(response.url())));
    await button.click();
    const response = await pending;
    assert.equal(response.status(), 200);
    assert.equal(response.request().method(), 'GET');
    assert.ok(await response.request().headerValue('authorization') === `Bearer ${session.bearer_token}`);
    const params = new URL(response.url()).searchParams;
    assert.ok(!response.url().includes(session.bearer_token));
    assert.equal(params.size, record === undefined ? 2 : 3);
    assert.equal(params.get('manifest_sha256'), manifest);
    assert.equal(params.get('source'), 'primary');
    assert.equal(params.get('record'), record === undefined ? null : String(record));
    const report = await response.json();
    assert.equal(report.experiment_id, seed.id);
    assert.equal(report.source, 'primary');
    assert.equal(report.manifest_sha256, manifest);
    assert.equal(report.pcap_sha256, sha256(pcap));
    return report;
  }

  await page.getByRole('button', { name: new RegExp(` run ${seed.id}$`) }).click();
  const evidence = page.getByRole('region', { name: 'Run evidence', exact: true });
  const views = evidence.getByRole('navigation', { name: 'Evidence views' });
  const packets = views.getByRole('button', { name: 'Packets', exact: true });
  await checkStartup(page, session, views, seed, directory, manifest, !interrupted);
  const overview = await request(packets);
  assert.equal(overview.kernel_metadata_retained, true);
  assert.ok(overview.records.every(row => !('raw_base64' in row)));
  const table = evidence.getByRole('table', { name: 'Paired TAP packets' });
  const inspect = number => table.getByRole('button', { name: `Inspect packet ${number}`, exact: true });
  const selected = evidence.getByRole('region', { name: 'Selected packet', exact: true });
  const preview = selected.locator('pre');
  async function verifyPacket(number, frameHex) {
    const detail = await request(inspect(number), number);
    const row = overview.records[number - 1];
    const { artifact_id: artifact, offset, length } = row.raw_ref;
    assert.equal(artifact, `${stem}-pcap`);
    const bytes = pcap.subarray(offset, offset + length);
    assert.equal(bytes.subarray(16).toString('hex'), frameHex);
    assert.equal(row.frame_sha256, sha256(bytes.subarray(16)));
    assert.deepEqual(detail, { ...overview, records: [{ ...row, raw_base64: bytes.toString('base64') }] });
    const ref = row.kernel.raw_ref;
    assert.equal(ref.artifact_id, `${stem}-metadata`);
    assert.equal(ref.length, 40);
    assert.equal(metadata.subarray(ref.offset, ref.offset + ref.length).toString('ascii'), row.kernel.raw_hex);
    await preview.waitFor();
    const lines = (await preview.textContent()).trimEnd().split('\n');
    assert.equal(lines.length, Math.ceil(length / 16));
    for (const [index, line] of lines.entries()) {
      const start = index * 16;
      const hex = bytes.subarray(start, start + 16).toString('hex').match(/../g).join(' ');
      assert.equal(line, `${(offset + start).toString(16).padStart(8, '0')}  ${hex}`);
    }
    assert.equal(await evidence.getByRole('alert').count(), 0);
  }

  if (interrupted) {
    assert.equal(overview.scope, 'retained-paired-packet-prefix');
    assert.equal(overview.capture_completeness, 'incomplete');
    assert.equal(overview.kernel_packets, null);
    assert.equal(overview.kernel_drops, null);
    assert.equal(overview.packet_records, 2);
    await inspect(2).waitFor();
    assert.equal(await table.getByRole('row').count(), 3);
    const text = await evidence.innerText();
    assert.match(text, /Interrupted capture/);
    assert.match(text, /Socket drops unavailable/);
    assert.doesNotMatch(text, /0 socket drops/i);
    await verifyPacket(2, seed.response);
    await selected.getByText(overview.records[1].kernel.raw_hex, { exact: true }).waitFor();

    // An interrupted receiver has no final counters, including a zero-drop observation.
    for (const counter of ['kernel_packets', 'kernel_drops']) {
      await views.getByRole('button', { name: 'Network', exact: true }).click();
      await page.route(overviewRoute, async route => {
        const response = await route.fetch({ maxRedirects: 0 });
        const report = await response.json();
        await route.fulfill({ response, json: { ...report, [counter]: 0 } });
      }, { times: 1 });
      assert.equal((await request(packets))[counter], 0);
      await evidence.getByRole('alert').waitFor();
      assert.equal(await table.count(), 0);
      assert.equal(await preview.count(), 0);
    }
    assert.deepEqual(await request(evidence.getByRole('button', { name: 'Retry capture', exact: true })), overview);
    await inspect(1).waitFor();
    return;
  }

  assert.equal(overview.scope, 'retained-paired-packets');
  assert.equal(overview.packet_records, 5);
  assert.deepEqual(overview.records.map(row => [row.record, row.protocol, row.kernel.status]), [
    [1, 'udp', 9], [2, 'udp', 129], [3, 'tcp', 1], [4, 'tcp', 9], [5, 'tcp', 129],
  ]);
  const filter = evidence.getByRole('combobox', { name: 'Filter packets' });
  for (const [protocol, numbers] of [['all', [1, 2, 3, 4, 5]], ['udp', [1, 2]], ['tcp', [3, 4, 5]]]) {
    if (protocol === 'all') assert.equal(await filter.inputValue(), 'all');
    else await filter.selectOption(protocol);
    for (const number of numbers) await inspect(number).waitFor();
    assert.equal(await table.getByRole('row').count(), numbers.length + 1);
  }

  await verifyPacket(4, seed.tcp.syn_ack);
  const synAck = overview.records[3];
  assert.equal(synAck.tcp_flags, 0x12);
  assert.equal(synAck.timestamp_ns, '1800000001000000074');
  assert.equal(synAck.kernel.checksum_status, 'not-ready');
  assert.equal(Buffer.from(synAck.kernel.raw_hex, 'hex').readUInt32LE(), 9);
  await selected.getByText(synAck.timestamp_ns, { exact: true }).waitFor();
  await selected.getByText('not-ready', { exact: true }).waitFor();
  await table.getByText('50.000074', { exact: true }).waitFor();
  assert.ok(await table.evaluate(element => element.parentElement.scrollWidth <= element.parentElement.clientWidth),
    'The selected packet obscured a table column at desktop width.');
  assert.ok(page.url() === session.workspace);
  const visible = await page.locator('body').innerText();
  assert.ok(![session.bearer_token, session.origin, root].some(value => visible.includes(value)));
  if (process.env.CHAMELEON_PACKET_SCREENSHOT) {
    await page.screenshot({ path: process.env.CHAMELEON_PACKET_SCREENSHOT, fullPage: true });
  }

  // A failed selection must remove the previous record's preview and permit a fresh read.
  async function rejectDetail(number, alter) {
    const matches = url => matchesPackets(url) && url.searchParams.get('record') === String(number);
    await page.route(matches, async route => {
      const response = await route.fetch({ maxRedirects: 0 });
      const report = await response.json();
      alter(report.records[0]);
      await route.fulfill({ response, json: report });
    });
    try {
      await request(inspect(number), number);
      await evidence.getByRole('alert').waitFor();
      assert.equal(await preview.count(), 0);
    } finally {
      await page.unroute(matches);
    }
  }
  await rejectDetail(5, row => {
    const bytes = Buffer.from(row.raw_base64, 'base64');
    bytes[bytes.length - 1] ^= 1;
    row.raw_base64 = bytes.toString('base64');
  });
  await verifyPacket(5, seed.tcp.ack);
  await rejectDetail(4, row => { row.raw_ref.offset += 1; });
  await verifyPacket(4, seed.tcp.syn_ack);
  await selected.getByRole('button', { name: 'Close packet', exact: true }).click();
  await selected.waitFor({ state: 'hidden' });
  assert.ok(await inspect(4).evaluate(button => document.activeElement === button));

  await views.getByRole('button', { name: 'Network', exact: true }).click();
  await evidence.getByRole('table', { name: 'Network observations' })
    .getByRole('row').filter({ hasText: 'dns response' }).getByRole('button').click();
  await evidence.getByRole('button', { name: 'Show in capture', exact: true }).click();
  await selected.getByRole('heading', { name: 'Packet 2 · UDP DNS', exact: true }).waitFor();
  await preview.waitFor();
  const reply = overview.records[1];
  assert.ok((await preview.textContent()).startsWith(reply.raw_ref.offset.toString(16).padStart(8, '0')));
  await selected.getByText(reply.kernel.raw_hex, { exact: true }).waitFor();
  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    'The packet inspector overflowed the mobile viewport.');
  await page.setViewportSize({ width: 1400, height: 950 });

  for (const alter of [
    report => { report.source = 'candidate'; },
    report => { report.manifest_sha256 = '0'.repeat(64); },
    report => { report.records[3].timestamp_ns = Number(report.records[3].timestamp_ns); },
    report => { report.records[3].kernel.checksum_status = 'valid'; },
    report => { report.records[3].kernel.raw_ref.offset -= 40; },
  ]) {
    await views.getByRole('button', { name: 'Network', exact: true }).click();
    await page.route(overviewRoute, async route => {
      const response = await route.fetch({ maxRedirects: 0 });
      const report = await response.json();
      alter(report);
      await route.fulfill({ response, json: report });
    });
    try {
      await views.getByRole('button', { name: 'Packets', exact: true }).click();
      await evidence.getByRole('alert').waitFor();
      assert.equal(await table.count(), 0);
      assert.equal(await preview.count(), 0);
    } finally {
      await page.unroute(overviewRoute);
    }
  }
  await evidence.getByRole('button', { name: 'Retry capture', exact: true }).click();
  await inspect(1).waitFor();
}
