// SPDX-License-Identifier: GPL-3.0-or-later

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

export async function checkOfflineReport(browser, html, receipt, demo) {
  assert.equal(receipt.ok, true);
  assert.equal(receipt.kind, 'strict');
  assert.equal(receipt.report_sha256, demo.report_sha256);
  assert.equal(html.length, receipt.html_bytes);
  assert.equal(createHash('sha256').update(html).digest('hex'), receipt.html_sha256);

  const context = await browser.newContext({ offline: true });
  try {
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    let requests = 0;
    page.on('request', () => { requests++; });
    await page.setContent(html.toString('utf8'));
    assert.equal(await page.locator('script,img,iframe,svg,form,link').count(), 0);
    assert.ok(await page.locator('aside').getByText(demo.notice, { exact: true }).isVisible());
    assert.notEqual(await page.locator('header').evaluate(el => getComputedStyle(el).backgroundColor), 'rgba(0, 0, 0, 0)');
    const details = page.locator('details').first();
    const summary = details.locator('summary');
    assert.ok(await summary.isVisible());
    await summary.press('Enter');
    assert.equal(await details.evaluate(el => el.open), true);
    assert.ok((await details.innerText()).includes('event_id'));
    for (const width of [360, 768, 1280]) {
      await page.setViewportSize({ width, height: 800 });
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(overflow <= 0, `Offline report exceeds the ${width}px viewport.`);
    }
    assert.equal(requests, 0, 'An offline report tried to fetch a resource.');
  } finally {
    await context.close();
  }
}
