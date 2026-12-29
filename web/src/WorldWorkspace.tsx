// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useId, useLayoutEffect, useRef, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import blackout from "../../examples/blackout.v1.json";
import broken from "../../examples/broken-internet.v1.json";
import custom from "../../examples/custom.v1.json";
import ghost from "../../examples/ghost-internet.v1.json";
import slow from "../../examples/slow-internet.v1.json";
import { canonicalConfigJson } from "./api";
import type { RecordedWorld, RecordedWorldSelection, ResearchClient, WorldConfig, WorldValidation } from "./api";
import "./world-workspace.css";

type WorldName = WorldConfig["name"];
type DnsChoice = "disabled" | "address" | "nxdomain";
type HttpChoice = "disabled" | "200" | "503";

type Draft = {
  name: WorldName;
  dns: DnsChoice;
  http: HttpChoice;
  latency: string;
  loss: string;
  seed: string;
  timeout: string;
};

type NumericField = "latency" | "loss" | "seed" | "timeout";
type WorldResult = WorldValidation | RecordedWorld;

type Activity =
  | { state: "idle" }
  | { state: "checking"; message: string; client: ResearchClient }
  | { state: "error"; message: string; field: NumericField | null; client: ResearchClient }
  | { state: "valid"; result: WorldResult; client: ResearchClient; recorded?: RecordedWorldSelection };

const MAX_IMPORT_BYTES = 16 * 1024;

const PRESETS: Record<WorldName, { label: string; world: WorldConfig }> = {
  blackout: { label: "Blackout", world: blackout as WorldConfig },
  "ghost-internet": { label: "Ghost Internet", world: ghost as WorldConfig },
  "broken-internet": { label: "Broken Internet", world: broken as WorldConfig },
  "slow-internet": { label: "Slow Internet", world: slow as WorldConfig },
  custom: { label: "Custom", world: custom as WorldConfig },
};

const NUMERIC_FIELDS = {
  latency: { label: "Delay (ms)", minimum: 0, maximum: 2000, range: "0–2,000 ms" },
  loss: { label: "Packet loss (%)", minimum: 0, maximum: 100, range: "0–100%" },
  seed: { label: "Loss seed", minimum: 1, maximum: 4_294_967_295, range: "1–4,294,967,295" },
  timeout: { label: "Timeout (seconds)", minimum: 1, maximum: 300, range: "1–300 seconds" },
} satisfies Record<NumericField, { label: string; minimum: number; maximum: number; range: string }>;

class DraftError extends Error {
  constructor(readonly field: NumericField, message: string) {
    super(message);
  }
}

function draftFromWorld(world: WorldConfig): Draft {
  const { dns, http, latency_ms, packet_loss_percent, loss_seed } = world.network;
  return {
    name: world.name,
    dns: dns.mode === "simulated" ? dns.response : "disabled",
    http: http.enabled ? (http.status_code === 503 ? "503" : "200") : "disabled",
    latency: String(latency_ms ?? 0),
    loss: String(packet_loss_percent ?? 0),
    seed: String(loss_seed ?? 1),
    timeout: String(world.experiment.timeout_seconds ?? 60),
  };
}

function readNumber(draft: Draft, field: NumericField): number {
  const { label, minimum, maximum } = NUMERIC_FIELDS[field];
  const value = Number(draft[field]);
  if (!/^\d+$/.test(draft[field]) || !Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new DraftError(field, `${label} must be a whole number from ${minimum} to ${maximum}.`);
  }
  return value;
}

function worldFromDraft(draft: Draft): WorldConfig {
  const connected = draft.name !== "blackout";
  const loss = connected ? readNumber(draft, "loss") : 0;
  return {
    name: draft.name,
    version: 1,
    network: {
      external_access: false,
      dns: draft.dns === "disabled" ? { mode: "disabled" } : { mode: "simulated", response: draft.dns },
      http: draft.http === "disabled" ? { enabled: false } : { enabled: true, status_code: draft.http === "503" ? 503 : 200 },
      ...(connected ? { latency_ms: readNumber(draft, "latency"), packet_loss_percent: loss } : {}),
      ...(loss > 0 ? { loss_seed: readNumber(draft, "seed") } : {}),
    },
    experiment: { restore_snapshot: true, timeout_seconds: readNumber(draft, "timeout") },
  };
}

async function readWorldFile(file: File): Promise<unknown> {
  if (file.size === 0 || file.size > MAX_IMPORT_BYTES) {
    throw new Error("Choose a world JSON file of 16 KiB or less.");
  }
  let source: string;
  let world: unknown;
  try {
    source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer());
    world = JSON.parse(source);
  } catch {
    throw new Error("The selected file must contain valid UTF-8 JSON.");
  }
  if (world === null || typeof world !== "object" || !Object.hasOwn(world, "version") ||
      (world as { version: unknown }).version !== 1) {
    throw new Error("Import requires a version 1 world configuration.");
  }

  // Version 1 uses unique property names and integer numbers. Check the source
  // for repeated keys and numeric spellings that JSON.parse treats identically.
  const keys = new Set<string>();
  for (const token of source.matchAll(/"(?:[^"\\]|\\.)*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/g)) {
    const literal = token[0];
    if (!literal.startsWith('"')) {
      if (!/^-?\d+$/.test(literal) || !Number.isSafeInteger(Number(literal))) {
        throw new Error("World JSON numbers must be whole numbers in the supported range.");
      }
    } else if (/^\s*:/.test(source.slice(token.index + literal.length))) {
      const key: string = JSON.parse(literal);
      if (keys.has(key)) throw new Error("The selected file contains a repeated JSON property.");
      keys.add(key);
    }
  }
  return world;
}

function downloadWorld(result: WorldResult): void {
  const source = canonicalConfigJson(result.world);
  const url = URL.createObjectURL(new Blob([source], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `${result.world.name}.v${result.world.version}.${result.world_sha256}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function NumberInput({
  field, value, change, invalid, disabled = false,
}: {
  field: NumericField;
  value: string;
  change: (value: string) => void;
  invalid: boolean;
  disabled?: boolean;
}) {
  const description = useId();
  const { label, range } = NUMERIC_FIELDS[field];
  return (
    <label className="field world-workspace__numeric">
      <span>{label}</span>
      <input type="text" inputMode="numeric" maxLength={10} value={value} disabled={disabled}
        aria-invalid={invalid || undefined} aria-describedby={description}
        onChange={(event) => change(event.currentTarget.value)} />
      <span className="subtle" id={description}>
        {field === "seed" && disabled ? "Applies to nonzero loss" : range}
      </span>
    </label>
  );
}

function TopologyPreview({ draft }: { draft: Draft }) {
  const title = useId();
  const connected = draft.name !== "blackout";
  const dns = draft.dns === "address" ? "A record to 192.0.2.2" : draft.dns === "nxdomain" ? "NXDOMAIN" : "Disabled";
  const http = draft.http === "200" ? "200 OK" : draft.http === "503" ? "503 Service Unavailable" : "Disabled";
  return (
    <section className="world-workspace__topology" aria-labelledby={title}>
      <h3 id={title}>Topology preview</h3>
      <div className="world-workspace__segment">
        <div className="world-workspace__diagram">
          <div className="world-workspace__node">
            <strong>Analysis guest</strong>
            <span className="mono">{connected ? "192.0.2.1" : "Loopback only"}</span>
          </div>
          <div className={`world-workspace__connector${connected ? " is-connected" : ""}`}>
            <span>{connected ? "Private link" : "No guest NIC"}</span>
          </div>
          <div className={`world-workspace__node${connected ? "" : " is-absent"}`}>
            <strong>Simulator</strong>
            <span className="mono">{connected ? "192.0.2.2" : "Absent"}</span>
          </div>
        </div>
        <div className="world-workspace__boundary">
          <span>Internet access</span><strong>Blocked in configuration</strong>
        </div>
      </div>
      <dl className="world-workspace__services">
        <div><dt>DNS <code>fixture.test</code></dt><dd>{dns}</dd></div>
        <div><dt>HTTP <code>:8080</code></dt><dd>{http}</dd></div>
        <div>
          <dt>Simulator egress</dt>
          <dd>{connected ? `${draft.latency || "—"} ms delay · ${draft.loss || "—"}% loss` : "No shaping"}</dd>
        </div>
      </dl>
      <p className="subtle world-workspace__note">Live isolation requires separate qualification.</p>
    </section>
  );
}

export function WorldWorkspace({ client, recordedWorld }: {
  client: ResearchClient;
  recordedWorld?: RecordedWorldSelection;
}) {
  const title = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const [draft, setDraft] = useState(() => draftFromWorld(PRESETS.blackout.world));
  const [activity, setActivity] = useState<Activity>({ state: "idle" });
  const pending = useRef<AbortController | null>(null);

  useLayoutEffect(() => () => {
    pending.current?.abort();
    pending.current = null;
  }, [client]);

  function update(change: (current: Draft) => Draft) {
    pending.current?.abort();
    pending.current = null;
    setDraft(change);
    setActivity({ state: "idle" });
  }

  const load = useCallback(async (
    getResult: (signal: AbortSignal) => Promise<WorldResult>, message: string, recorded?: RecordedWorldSelection,
  ) => {
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    setActivity({ state: "checking", message, client });
    try {
      const result = await getResult(request.signal);
      if (request.signal.aborted || pending.current !== request) return;
      if (result.world.version === 1) {
        setDraft(draftFromWorld(result.world));
      } else if (!recorded || (result.world.version !== 2 && result.world.version !== 3)) {
        throw new Error("The editor requires a version 1 world configuration.");
      }
      setActivity({ state: "valid", result, client, recorded });
    } catch (error) {
      if (request.signal.aborted || pending.current !== request) return;
      setActivity({
        state: "error",
        message: error instanceof Error ? error.message : "World validation failed.",
        field: error instanceof DraftError ? error.field : null,
        client,
      });
    } finally {
      if (pending.current === request) pending.current = null;
    }
  }, [client]);

  useLayoutEffect(() => {
    if (!recordedWorld) return;
    heading.current?.focus();
    void load(async (signal) => {
      const { runId, source, worldSha256 } = recordedWorld;
      const result = await client.recordedWorld(runId, source, signal);
      const mismatch = "The recorded world does not match the selected run.";
      if (result.experiment_id !== runId || result.world_sha256 !== worldSha256) throw new Error(mismatch);
      const bytes = new TextEncoder().encode(canonicalConfigJson(result.world));
      const digest = await crypto.subtle.digest("SHA-256", bytes);
      const sha256 = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
      if (sha256 !== worldSha256) throw new Error(mismatch);
      return result;
    }, "Loading recorded world…", recordedWorld);
  }, [client, load, recordedWorld]);

  function validate(source: () => unknown | Promise<unknown>, message: string) {
    return load(async (signal) => {
      const world = await source();
      signal.throwIfAborted();
      return client.validateWorld(world, signal);
    }, message);
  }

  function importFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (file) void validate(() => readWorldFile(file), "Importing and validating…");
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void validate(() => worldFromDraft(draft), "Validating configuration…");
  }

  const canShape = draft.name === "slow-internet" || draft.name === "custom";
  const valid = activity.state === "valid" && activity.client === client ? activity : null;
  const validated = valid?.result;
  const recorded = valid?.recorded;
  const checking = activity.state === "checking" && activity.client === client ? activity : null;
  const invalid = activity.state === "error" && activity.client === client ? activity : null;

  function numeric(field: NumericField, disabled = false) {
    return <NumberInput field={field} value={draft[field]} disabled={disabled}
      invalid={invalid?.field === field}
      change={(value) => update((current) => ({ ...current, [field]: value }))} />;
  }

  if (recorded && validated && validated.world.version !== 1) {
    const { world } = validated;
    const { network } = world;
    const outage = "outage" in network.http ? network.http.outage : null;
    return (
      <section className="panel world-workspace" aria-labelledby={title}>
        <div className="section-head world-workspace__head">
          <h2 ref={heading} id={title} tabIndex={-1}>World configuration</h2>
          <span className="subtle">Schema v{world.version} · Read only</span>
        </div>
        <div className="world-workspace__topology">
          <h3>{outage ? "Recorded HTTP outage" : "Recorded service responses"}</h3>
          {outage && <p>Only accepted HTTP requests count, starting at 1.</p>}
          <dl className="world-workspace__services">
            {outage && <>
              {outage.first > 1 && <div><dt>Before the outage</dt><dd>HTTP 200</dd></div>}
              <div><dt>Outage</dt><dd>{outage.count === 1 ? `Request ${outage.first}`
                : `Requests ${outage.first}–${outage.first + outage.count - 1}`} · HTTP 503</dd></div>
              <div><dt>Recovery</dt><dd>HTTP 200 from request {outage.first + outage.count} onward</dd></div>
            </>}
            <div><dt>DNS</dt><dd>{network.dns.response === "address" ? "Simulated address" : "NXDOMAIN"}</dd></div>
            {"https" in network && <>
              <div><dt>HTTP</dt><dd>{network.http.status_code}</dd></div>
              <div><dt>HTTPS</dt><dd>{network.https.status_code}</dd></div>
              <div><dt>Response delay</dt><dd>{network.latency_ms} ms</dd></div>
              <div><dt>Response loss</dt><dd>{network.packet_loss_percent}%</dd></div>
              {network.loss_seed !== undefined && <div><dt>Loss seed</dt><dd>{network.loss_seed}</dd></div>}
            </>}
            <div><dt>Internet access</dt><dd>Blocked in configuration</dd></div>
            <div><dt>Timeout</dt><dd>{validated.world.experiment.timeout_seconds} seconds</dd></div>
          </dl>
          <div className="world-workspace__validation" role="status">
            <span>Recorded world from{recorded.source === "candidate" ? " candidate evidence" : ""}</span>
            <code>{recorded.runId}</code>
            <span>Validated SHA-256</span><code>{validated.world_sha256}</code>
          </div>
          <div className="toolbar world-workspace__actions">
            <button type="button" className="button primary" onClick={() => downloadWorld(validated)}>Export JSON</button>
            <button type="button" className="button" onClick={() => {
              setActivity({ state: "idle" });
              heading.current?.focus();
            }}>Return to v1 editor</button>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="panel world-workspace" aria-labelledby={title}>
      <div className="section-head world-workspace__head">
        <h2 ref={heading} id={title} tabIndex={-1}>World configuration</h2>
        <span className="subtle">Schema v1</span>
      </div>
      <div className="toolbar world-workspace__toolbar">
        <label className="field world-workspace__preset">
          <span>Preset</span>
          <select aria-label="Preset" value={draft.name} onChange={(event) => {
            const preset = event.currentTarget.value as WorldName;
            update(() => draftFromWorld(PRESETS[preset].world));
          }}>
            {Object.entries(PRESETS).map(([key, preset]) => <option key={key} value={key}>{preset.label}</option>)}
          </select>
        </label>
        {draft.name !== "custom" && (
          <button type="button" className="button" onClick={() => update((current) => ({ ...current, name: "custom" }))}>
            Edit as Custom
          </button>
        )}
        <button type="button" className="button" onClick={() => update(() => draftFromWorld(PRESETS[draft.name].world))}>
          Reset preset
        </button>
        <label className="button world-workspace__import">
          <input type="file" accept=".json,application/json" onChange={importFile} />
          <span>Import JSON</span>
        </label>
      </div>

      <div className="world-workspace__layout">
        <TopologyPreview draft={draft} />
        <form className="world-workspace__form" onSubmit={submit}>
          <fieldset>
            <legend>Simulated services</legend>
            <div className="world-workspace__fields">
              <label className="field">
                <span>DNS response</span>
                <select value={draft.dns} disabled={draft.name !== "custom"} onChange={(event) => {
                  const dns = event.currentTarget.value as DnsChoice;
                  update((current) => ({ ...current, dns }));
                }}>
                  <option value="disabled">Disabled</option>
                  <option value="address">Fixed IPv4 address</option>
                  <option value="nxdomain">NXDOMAIN</option>
                </select>
              </label>
              <label className="field">
                <span>HTTP response</span>
                <select value={draft.http} disabled={draft.name !== "custom"} onChange={(event) => {
                  const http = event.currentTarget.value as HttpChoice;
                  update((current) => ({ ...current, http }));
                }}>
                  <option value="disabled">Disabled</option>
                  <option value="200">200 OK</option>
                  <option value="503">503 Unavailable</option>
                </select>
              </label>
            </div>
          </fieldset>
          <fieldset>
            <legend>Simulator egress</legend>
            <div className="world-workspace__fields">
              {numeric("latency", !canShape)}
              {numeric("loss", !canShape)}
              {numeric("seed", !canShape || !(Number(draft.loss) > 0))}
            </div>
          </fieldset>
          <fieldset>
            <legend>Experiment</legend>
            <div className="world-workspace__fields">
              {numeric("timeout")}
              <div className="field"><span>Restore snapshot</span><span className="world-workspace__required">Required</span></div>
            </div>
          </fieldset>
          <div className="toolbar world-workspace__actions">
            <button type="submit" className="button primary" disabled={checking !== null}>Validate configuration</button>
            <button type="button" className="button" disabled={!validated} onClick={() => {
              if (validated) downloadWorld(validated);
            }}>Export JSON</button>
          </div>
          {invalid && <p className="error" role="alert">{invalid.message}</p>}
          <div className="world-workspace__validation" role="status">
            {checking && <span className="subtle">{checking.message}</span>}
            {recorded && <>
              <span>Recorded world from{recorded.source === "candidate" ? " candidate evidence" : ""}</span>
              <code>{recorded.runId}</code>
            </>}
            {validated && <><span>Validated SHA-256</span><code>{validated.world_sha256}</code></>}
          </div>
        </form>
      </div>
    </section>
  );
}
