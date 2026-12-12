// SPDX-License-Identifier: GPL-3.0-or-later
import { useCallback, useEffect, useRef, useState } from "react";
import type { EvidenceSource, FixtureReceiptKind, RawInspection, RawReference, ResearchClient } from "./api";
import { hexDump, sameLocator, visibleText } from "./runEvidence";

export interface FixtureInspectionTarget {
  run: string;
  manifestSha256: string;
  source: EvidenceSource;
  context: string;
  locator: RawReference;
  label: string;
  reference: { kind: "receipt"; id: FixtureReceiptKind } | { kind: "event"; id: string } | { kind: "syn-ack"; id: "syn-ack" };
  networkCheck?: true;
}

type PreviewState = { client: ResearchClient; target: FixtureInspectionTarget } & (
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; text: string | null; bytes: Uint8Array }
);

function preview(raw: RawInspection, target: FixtureInspectionTarget): { text: string | null; bytes: Uint8Array } {
  const expected = target.locator;
  if (raw.experiment_id !== target.run || raw.event_id !== target.reference.id || raw.encoding !== "base64"
    || !raw.raw_ref || !sameLocator(raw.raw_ref, expected) || typeof raw.data !== "string" || raw.data.length > 43_692) {
    throw new Error("The returned bytes do not match the selected evidence locator.");
  }
  const binary = atob(raw.data);
  if (binary.length !== expected.length || binary.length > 32_768) throw new Error("The raw byte span has an unexpected length.");
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  let text: string | null = null;
  try {
    text = visibleText(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    // The original bytes remain readable in hex when UTF-8 decoding fails.
  }
  return { text, bytes };
}

export function useFixtureInspection(client: ResearchClient, regionLabel = "Fixture original bytes") {
  const [selection, setSelection] = useState<PreviewState | null>(null);
  const [format, setFormat] = useState<"text" | "hex">("text");
  const pending = useRef<AbortController | null>(null);
  const panel = useRef<HTMLElement>(null);
  const raw = selection?.client === client ? selection : null;

  const clear = useCallback(() => {
    pending.current?.abort();
    pending.current = null;
    setSelection(null);
  }, []);

  useEffect(() => () => pending.current?.abort(), [client]);
  const currentTarget = raw?.target;
  useEffect(() => {
    if (currentTarget) panel.current?.focus();
  }, [currentTarget]);

  async function inspect(target: FixtureInspectionTarget) {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setFormat("text");
    setSelection({ status: "loading", client, target });
    try {
      const reference = target.reference;
      let result: RawInspection;
      if (reference.kind === "receipt") {
        result = await client.inspectFixtureReceipt(target.run, reference.id, target.source, controller.signal, target.manifestSha256);
      } else if (reference.kind === "syn-ack") {
        result = await client.inspectTcpSynAck(target.run, target.manifestSha256, target.source, controller.signal);
      } else {
        result = await client.inspect(target.run, reference.id, controller.signal, target.source, target.manifestSha256);
      }
      const bytes = preview(result, target);
      if (!controller.signal.aborted) setSelection({ status: "ready", client, target, ...bytes });
    } catch (error) {
      if (!controller.signal.aborted) setSelection({
        status: "error", client, target, message: error instanceof Error ? error.message : "Original bytes are unavailable.",
      });
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  }

  const showingText = raw?.status === "ready" && raw.text !== null && format === "text";
  const inspector = raw && <section className="inspector compare-profile-inspector" aria-label={regionLabel} tabIndex={-1}
    ref={panel} aria-busy={raw.status === "loading"}>
    <h4>Original bytes</h4>
    <p>{raw.target.context} · {raw.target.label} · <code className="mono">{raw.target.run}</code></p>
    <p className="subtle mono">{raw.target.locator.artifact_id} · offset {raw.target.locator.offset} · {raw.target.locator.length} bytes</p>
    {raw.status === "loading" && <p role="status">Loading original bytes…</p>}
    {raw.status === "error" && <p className="error" role="alert">{raw.message}</p>}
    {raw.status === "ready" && <>
      <label className="field compare-mode">
        Raw byte display
        <select value={showingText ? "text" : "hex"} onChange={(event) => setFormat(event.target.value === "hex" ? "hex" : "text")}>
          <option value="text" disabled={raw.text === null}>UTF-8</option><option value="hex">Hex</option>
        </select>
      </label>
      <pre className="compare-normalized" tabIndex={0}>{showingText ? raw.text : hexDump(raw.bytes, raw.target.locator.offset)}</pre>
    </>}
  </section>;

  return { inspect, clear, inspector, networkCheck: currentTarget?.networkCheck };
}
