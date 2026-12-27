// SPDX-License-Identifier: GPL-3.0-or-later
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { build } from 'esbuild';
import { checkBundleInputs, runtimeNotice } from './runtimeNotices.mjs';

const notice = await runtimeNotice(path => readFile(new URL(path, import.meta.url), 'utf8'));
const result = await build({
  entryPoints: ['src/main.tsx'],
  outfile: 'dist/workspace.js',
  bundle: true,
  metafile: true,
  write: false,
  minify: true,
  format: 'iife',
  jsx: 'automatic',
  target: 'es2022',
  define: { 'process.env.NODE_ENV': '"production"' },
  legalComments: 'inline',
  footer: { js: `/*\n${notice.replaceAll('*/', '* /')}\n*/` },
});
checkBundleInputs(result.metafile.inputs);
await mkdir('dist', { recursive: true });
for (const file of result.outputFiles) await writeFile(file.path, file.contents);
await copyFile('index.html', 'dist/workspace.html');
