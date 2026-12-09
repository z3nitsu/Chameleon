// SPDX-License-Identifier: GPL-3.0-or-later
import { copyFile, readFile } from 'node:fs/promises';
import { build } from 'esbuild';

const runtimePackages = ['react', 'react-dom', 'scheduler'];
const licenses = await Promise.all(runtimePackages.map(async (name) => {
  const license = await readFile(new URL(`./node_modules/${name}/LICENSE`, import.meta.url), 'utf8');
  return license.trimEnd();
}));
const notices = [...new Set(licenses)].map((license) => (
  `/*\n${license.replaceAll('*/', '* /')}\n*/`
));

await build({
  entryPoints: ['src/main.tsx'],
  outfile: 'dist/workspace.js',
  bundle: true,
  minify: true,
  format: 'iife',
  jsx: 'automatic',
  target: 'es2022',
  define: { 'process.env.NODE_ENV': '"production"' },
  legalComments: 'inline',
  footer: { js: notices.join('\n') },
});
await copyFile('index.html', 'dist/workspace.html');
