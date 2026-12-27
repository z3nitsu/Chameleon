// SPDX-License-Identifier: GPL-3.0-or-later
import { useRef, useState, type FormEvent } from 'react';
import { isDigest } from './api';

async function readReceipt(file: File) {
  if (!file.size || file.size > 4096) throw new Error();
  const text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
  const { application_sha256, architecture, elf_type, execution_allowed, has_interpreter,
    ok, schema_version, size_bytes } = JSON.parse(text);
  // ELF64 needs the file header and one program header per required segment.
  const minimumSize = 64 + 56 * (has_interpreter ? 2 : 1);
  if (!isDigest(application_sha256) || architecture !== 'x86_64'
    || (elf_type !== 'ET_EXEC' && elf_type !== 'ET_DYN') || execution_allowed !== false
    || typeof has_interpreter !== 'boolean' || ok !== true || schema_version !== 1
    || !Number.isSafeInteger(size_bytes) || size_bytes < minimumSize || size_bytes > 16 * 1024 * 1024) throw new Error();

  // Match exactly the CLI's sorted fields. Parsing alone would discard duplicate keys.
  const receipt = { application_sha256, architecture, elf_type, execution_allowed, has_interpreter,
    ok, schema_version, size_bytes };
  if (text.replace(/[ \t\r\n]/g, '') !== JSON.stringify(receipt)) throw new Error();
  return receipt;
}

export function ApplicationIntake() {
  const file = useRef<HTMLInputElement>(null);
  const revision = useRef(0);
  const [pin, setPin] = useState('');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const [match, setMatch] = useState<Awaited<ReturnType<typeof readReceipt>>>();

  function invalidate() {
    revision.current++;
    setMatch(undefined);
    setError('');
    setPending(false);
  }

  async function check(event: FormEvent) {
    event.preventDefault();
    invalidate();
    const current = revision.current;
    const input = file.current?.files?.[0];
    if (!input || !isDigest(pin)) {
      setError('Choose a receipt and enter the 64 lowercase hexadecimal characters from your trusted build record.');
      return;
    }
    setPending(true);
    try {
      const result = await readReceipt(input);
      if (current !== revision.current) return;
      if (result.application_sha256 !== pin) {
        setError('The receipt differs from the trusted digest. Stop and check the source and build record.');
      } else {
        setMatch(result);
      }
    } catch {
      if (current === revision.current) setError('Choose the original UTF-8 JSON from application inspect, up to 4 KiB.');
    } finally {
      if (current === revision.current) setPending(false);
    }
  }

  return <div className="campaign-intake">
    <section className="panel">
      <h2>Inspect a Linux application</h2>
      <p>Use a reviewed, harmless x86-64 ELF file up to 16 MiB. In a private directory, replace
        <code> ./example </code>with the path to the file. Use a Linux shell and a new receipt filename.</p>
      <code>application='./example'<br />
        (umask 077 &amp;&amp; set -C &amp;&amp; python -m chameleon application inspect "$application" &gt; inspection.json)</code>
      <form aria-label="Application intake" onSubmit={check}>
        <label className="field">Inspection receipt JSON
          <input type="file" ref={file} accept=".json,application/json" onChange={invalidate}
            aria-describedby="intake-local" />
        </label>
        <p className="subtle" id="intake-local">Choose only the JSON receipt. This check runs in the browser.
          It sends no files or digests to the service.</p>
        <label className="field">Trusted application SHA-256
          <input type="text" value={pin} spellCheck={false} autoComplete="off"
            aria-describedby="intake-pin" onChange={event => { invalidate(); setPin(event.target.value.trim()); }} />
        </label>
        <p className="subtle" id="intake-pin">Use a digest from an independent build record. A receipt cannot establish provenance.</p>
        <div className="toolbar">
          <button className="button primary" disabled={pending} type="submit">{pending ? 'Checking…' : 'Check receipt'}</button>
          <button className="button" type="button" onClick={() => {
            invalidate();
            if (file.current) file.current.value = '';
            setPin('');
          }}>Clear receipt</button>
        </div>
        {error && <p role="alert" className="error">{error}</p>}
      </form>
    </section>
    <section className="panel">
      <h2>Import and verify on Linux</h2>
      <div role="status">{match && <>
        <strong>Receipt digest matches</strong>
        <p>{match.architecture} · {match.elf_type} · {match.size_bytes} bytes</p>
        <p>{match.has_interpreter ? 'Interpreter requested. Review the loader and library digests separately.'
          : 'No interpreter segment reported.'}</p>
      </>}</div>
      {!match ? <p className="subtle">Check the inspection receipt to prepare commands for the private application store.</p> : <>
        <p>Keep the same source path and set <code>$private</code> to your private Linux directory. Use a dedicated, owner-only
          <code> objects </code>directory with mode 0700. Import once, then verify the stored bytes.</p>
        <code>python -m chameleon application import "$application" --store "$private/objects" --sha256 {match.application_sha256}</code>
        <code>python -m chameleon application verify --store "$private/objects" --sha256 {match.application_sha256}</code>
        <p>Check the verification output against the trusted digest. Select <strong>Design</strong> to plan the schedule.
          Each guest profile and campaign plan needs separate review.</p>
      </>}
      <p className="subtle">The browser cannot confirm storage or authorize execution. Only the CLI can start a campaign.</p>
    </section>
  </div>;
}
