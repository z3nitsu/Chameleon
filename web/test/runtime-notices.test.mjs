// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { checkBundleInputs, runtimeNotice } from '../runtimeNotices.mjs';

const read = path => readFile(new URL('../' + path, import.meta.url), 'utf8');

test('locked production packages carry the complete shared MIT notice', async () => {
  const notice = await runtimeNotice(read);
  assert.equal(notice, (await read('licenses/react-MIT.txt')).trimEnd());
  for (const name of ['react', 'react-dom', 'scheduler']) {
    await assert.rejects(runtimeNotice(path =>
      path === `./node_modules/${name}/LICENSE` ? notice.replace(/^Copyright.*$/m, '') : read(path)));
  }
});

test('a changed runtime roster, version or license requires review', async () => {
  const original = JSON.parse(await read('package-lock.json'));
  for (const change of [
    pkgs => { delete pkgs['node_modules/scheduler']; },
    pkgs => { pkgs['node_modules/extra'] = { license: 'MIT' }; },
    pkgs => { pkgs['node_modules/react'].version = '0.0.0'; },
    pkgs => { pkgs['node_modules/react-dom'].license = 'unknown'; },
  ]) {
    const altered = structuredClone(original);
    change(altered.packages);
    await assert.rejects(runtimeNotice(path => path === './package-lock.json' ? JSON.stringify(altered) : read(path)));
  }
});

test('bundle inputs cannot introduce a build tool or a nested dependency', () => {
  checkBundleInputs({ 'src/main.tsx': {}, 'node_modules/react/index.js': {}, '../examples/blackout.v1.json': {} });
  for (const path of ['node_modules/esbuild/index.js', 'node_modules/react/node_modules/other/a.js',
    'src/node_modules/pkg/index.js', '../examples/other.js', 'src/../pkg/index.js', '../external/index.js']) {
    assert.throws(() => checkBundleInputs({ [path]: {} }));
  }
});
