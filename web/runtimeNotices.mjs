// SPDX-License-Identifier: GPL-3.0-or-later
const reviewed = new Set(['react', 'react-dom', 'scheduler']);

function license(text) {
  return text.replaceAll('\r\n', '\n').replace(/\n$/, '');
}

export async function runtimeNotice(read) {
  const lock = JSON.parse(await read('./package-lock.json'));
  const runtime = new Map(Object.entries(lock.packages).filter(([path, pkg]) => path && pkg.dev !== true));
  if (runtime.size !== reviewed.size) throw new Error('Unexpected locked runtime inventory.');
  const notice = license(await read('./licenses/react-MIT.txt'));
  for (const name of reviewed) {
    const path = `node_modules/${name}`;
    const pkg = runtime.get(path);
    const installed = JSON.parse(await read(`./${path}/package.json`));
    if (pkg?.license !== 'MIT' || installed.license !== 'MIT' || installed.name !== name
        || !pkg.version || installed.version !== pkg.version || (pkg.name !== undefined && pkg.name !== name)
        || license(await read(`./${path}/LICENSE`)) !== notice) {
      throw new Error(`Review the runtime dependency and license for ${name}.`);
    }
  }
  return notice;
}

// A build-only dependency can become a runtime input through a browser import.
export function checkBundleInputs(inputs) {
  for (const path of Object.keys(inputs)) {
    if (/^\.\.\/examples\/[a-z0-9-]+\.v[1-9]\d*\.json$/.test(path)) continue;
    const [root, ...parts] = path.split('/');
    const known = root === 'src' || (root === 'node_modules' && reviewed.has(parts[0]));
    if (known && parts.every(part => part && !['.', '..', 'node_modules'].includes(part))) continue;
    throw new Error('Review unexpected browser bundle input before distribution.');
  }
}
