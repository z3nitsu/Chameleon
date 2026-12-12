// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useRef, useState } from "react";
import type {
  EvidenceSource, FixtureNetworkCorroborationReport, FixtureProfileIdentity, FixtureProfileReport, FixtureProfileRun,
  FixtureReceipt, FixtureReceiptKind,
  RecordedWorldSelection, ResearchClient, ResearchEvent, WorldConfig,
} from "./api";
import { FixtureNetworkCorroboration } from "./FixtureNetworkCorroboration";
import { useFixtureInspection, type FixtureInspectionTarget } from "./FixtureInspection";
import type { PinnedEvidenceSelection } from "./RunWorkspace";

const COHORTS = ["baseline", "candidate"] as const;
type Cohort = typeof COHORTS[number];
const COHORT_LABEL = { baseline: "Baseline", candidate: "Candidate" };
const WORLD_NAME: Record<WorldConfig["name"], string> = {
  blackout: "Blackout", "ghost-internet": "Ghost Internet", "broken-internet": "Broken Internet",
  "slow-internet": "Slow Internet", custom: "Custom",
};
const RECEIPTS = ["dns", "http", "terminal"] as const;
const RECEIPT_LABEL = { dns: "DNS", http: "HTTP", terminal: "terminal" };
const FIELD_LABELS: Record<string, string> = {
  "lab.binding_sha256": "Deployment binding", "lab.vm_uuid": "VM UUID", "lab.snapshot_name": "Snapshot",
  "lab.baseline_sha256": "Baseline snapshot digest", collectors: "Collectors", required_coverage: "Required coverage",
  world_sha256: "World digest", timeout_seconds: "Timeout", "world.name": "World", "world.network": "Network settings",
};

type CorroborationState = {
  report: FixtureProfileReport;
  client: ResearchClient;
  cohort: Cohort;
  run: FixtureProfileRun;
  source: EvidenceSource;
} & (
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; evidence: FixtureNetworkCorroborationReport }
);

function readable(value: string) {
  return value.replaceAll("-", " ").replaceAll("_", " ");
}

function sameReceipt(actual: FixtureReceipt | null, expected: FixtureReceipt | null): boolean {
  if (!actual || !expected) return actual === expected;
  return actual.event === expected.event && actual.outcome === expected.outcome && actual.rcode === expected.rcode
    && actual.status_code === expected.status_code && actual.error === expected.error
    && actual.raw_ref.artifact_id === expected.raw_ref.artifact_id && actual.raw_ref.offset === expected.raw_ref.offset
    && actual.raw_ref.length === expected.raw_ref.length;
}

function valueLines(identity: FixtureProfileIdentity, field: string, fallback: unknown): string[] {
  const network = identity.world.network;
  switch (field) {
    case "lab.binding_sha256": return [identity.lab.binding_sha256];
    case "lab.vm_uuid": return [identity.lab.vm_uuid];
    case "lab.snapshot_name": return [identity.lab.snapshot_name];
    case "lab.baseline_sha256": return [identity.lab.baseline_sha256];
    case "collectors": return identity.collectors.map(({ id, version }) => `${id} v${version}`);
    case "required_coverage": return identity.required_coverage.map(({ collector_id, event_type }) =>
      `${collector_id} · ${readable(event_type)}`
    );
    case "timeout_seconds": return [`${identity.timeout_seconds} seconds`];
    case "world_sha256": return [identity.world_sha256];
    case "world.name": return [WORLD_NAME[identity.world.name]];
    case "world.network": return [
      network.dns.mode === "simulated" ? `DNS simulated · ${network.dns.response}` : "DNS disabled",
      network.http.enabled ? `HTTP ${network.http.status_code}` : "HTTP disabled",
      `Simulator egress · ${network.latency_ms ?? 0} ms latency · ${network.packet_loss_percent ?? 0}% packet loss`,
      ...(network.loss_seed === undefined ? [] : [`Loss seed ${network.loss_seed}`]),
    ];
    default: return [typeof fallback === "string" ? fallback : JSON.stringify(fallback) ?? "Unavailable"];
  }
}

function ReceiptCell({ run, cohort, source, kind, inspect }: {
  run: FixtureProfileRun;
  cohort: Cohort;
  source: EvidenceSource;
  kind: FixtureReceiptKind;
  inspect: (target: FixtureInspectionTarget) => void;
}) {
  const receipt = run.fixture_receipts[kind];
  if (!receipt) return <span className="subtle">{run.fixture_receipts.artifact_id === null ? "Missing artifact" : "Missing receipt"}</span>;
  const label = `${RECEIPT_LABEL[kind]} receipt`;
  let description: string;
  if (kind === "terminal") {
    description = receipt.exit_code === undefined
      ? readable(receipt.event) + (receipt.error_type ? ` · ${readable(receipt.error_type)}` : "")
      : `Reported exit ${receipt.exit_code}`;
  } else if (receipt.outcome === "unavailable") {
    description = "Reported unavailable" + (receipt.error ? ` · ${readable(receipt.error)}` : "");
  } else if (kind === "dns") {
    description = `Observed DNS RCODE ${receipt.rcode}` + (receipt.rcode === 3 ? " (NXDOMAIN)" : "");
  } else {
    description = `Observed HTTP ${receipt.status_code}`;
  }
  return <div className="compare-profile-observation">
    <span>{description}</span>
    <button type="button" className="compare-evidence-link" onClick={() => inspect({
      run: run.experiment_id, manifestSha256: run.manifest_sha256,
      source, context: COHORT_LABEL[cohort], locator: receipt.raw_ref, label,
      reference: { kind: "receipt", id: kind },
    })}>Inspect {label}</button>
  </div>;
}

function TraceCell({ run, cohort, source, inspect }: {
  run: FixtureProfileRun;
  cohort: Cohort;
  source: EvidenceSource;
  inspect: (target: FixtureInspectionTarget) => void;
}) {
  const { references, recorded_exit_reference: exit } = run.trace;
  function reference(event: ResearchEvent, label: string) {
    return <button type="button" className="compare-evidence-link" onClick={() => inspect({
      run: run.experiment_id, manifestSha256: run.manifest_sha256,
      source, context: COHORT_LABEL[cohort], locator: event.raw_ref, label,
      reference: { kind: "event", id: event.event_id },
    })}>Inspect {label}</button>;
  }
  if (!references.length && !exit) return <span className="subtle">No retained references</span>;
  return <ul className="compare-references">
    {references.map((event) => <li key={event.event_id}>{reference(event, readable(event.event_type))}</li>)}
    {exit && <li>{reference(exit, "recorded fixture exit")}</li>}
  </ul>;
}

export function FixtureProfileResults({ client, report, candidateSource, onEvidence, onOpenWorld, onExport }: {
  client: ResearchClient;
  report: FixtureProfileReport;
  candidateSource: EvidenceSource;
  onEvidence: (selection: PinnedEvidenceSelection) => void;
  onOpenWorld: (selection: RecordedWorldSelection) => void;
  onExport: () => void;
}) {
  const { inspect, clear, inspector, networkCheck } = useFixtureInspection(client, "Fixture profile original bytes");
  const [checked, setChecked] = useState<CorroborationState | null>(null);
  const checkRequest = useRef<AbortController | null>(null);
  const checkPanel = useRef<HTMLElement>(null);
  const checkButton = useRef<HTMLButtonElement>(null);
  const sources: Record<Cohort, EvidenceSource> = { baseline: "primary", candidate: candidateSource };
  const check = checked?.report === report && checked.client === client && checked.source === sources[checked.cohort]
    ? checked : null;

  useEffect(() => {
    clear();
    return () => checkRequest.current?.abort();
  }, [client, report, candidateSource, clear]);
  useEffect(() => {
    if (check?.status === "loading") checkPanel.current?.focus();
  }, [check?.run, check?.status]);

  async function checkNetwork(run: FixtureProfileRun, cohort: Cohort) {
    checkRequest.current?.abort();
    clear();
    const controller = new AbortController();
    checkRequest.current = controller;
    const source = sources[cohort];
    const selection = { report, client, cohort, run, source };
    setChecked({ ...selection, status: "loading" });
    try {
      const evidence = await client.networkCorroboration(run.experiment_id, run.manifest_sha256, source, controller.signal);
      const { identity } = report[cohort];
      if (evidence.world_sha256 !== identity.world_sha256 || evidence.fixture.id !== identity.fixture.id
        || evidence.fixture.sha256 !== identity.fixture.sha256 || !sameReceipt(evidence.dns.fixture_receipt, run.fixture_receipts.dns)
        || !sameReceipt(evidence.http.fixture_receipt, run.fixture_receipts.http)) {
        throw new Error("The network corroboration does not match the selected fixture evidence.");
      }
      if (!controller.signal.aborted) setChecked({ ...selection, status: "ready", evidence });
    } catch (error) {
      if (!controller.signal.aborted) setChecked({ ...selection, status: "error",
        message: error instanceof Error ? error.message : "Independent network evidence is unavailable." });
    } finally {
      if (checkRequest.current === controller) checkRequest.current = null;
    }
  }

  return <section className="panel compare-profile-results">
    <div className="section-head">
      <h3>Fixture profile results</h3>
      <button className="button" type="button" onClick={onExport}>Export report JSON</button>
    </div>
    <div className="compare-two-columns compare-profile-worlds">
      {COHORTS.map((cohort) => <div key={cohort}>
        <h4>{COHORT_LABEL[cohort]} world</h4>
        <p>{WORLD_NAME[report[cohort].identity.world.name]}</p>
        <code className="mono subtle">{report[cohort].identity.world_sha256}</code>
      </div>)}
    </div>
    <div className="compare-table-scroll compare-profile-table">
      <table className="data-table compare-profile-receipts" aria-label="Fixture receipts by run">
        <thead><tr>
          <th scope="col">Cohort</th><th scope="col">Run</th><th scope="col">DNS receipt</th>
          <th scope="col">HTTP receipt</th><th scope="col">Terminal receipt</th><th scope="col">Trace references</th>
        </tr></thead>
        <tbody>{COHORTS.flatMap((cohort) => report[cohort].runs.map((run) => <tr key={`${cohort}-${run.experiment_id}`}>
          <td>{COHORT_LABEL[cohort]}</td>
          <th scope="row" className="compare-profile-run">
            <code className="mono">{run.experiment_id}</code>
            <span>Outcome {readable(run.outcome)} · cleanup {readable(run.cleanup)}</span>
            <span>Evidence {readable(run.evidence_status)} · recorded exit {run.recorded_exit_code ?? "unavailable"}</span>
            {run.fixture_receipts.issues.length > 0 && <span className="subtle">
              Receipt issues · {[...new Set(run.fixture_receipts.issues.map((issue) => readable(issue.code)))].join(", ")}
            </span>}
            <button className="compare-evidence-link" type="button" onClick={() => onOpenWorld({
              runId: run.experiment_id, worldSha256: report[cohort].identity.world_sha256, source: sources[cohort],
            })}>Open recorded world</button>
            <button className="compare-evidence-link" type="button" onClick={(event) => {
              checkButton.current = event.currentTarget;
              void checkNetwork(run, cohort);
            }}>
              Check independent evidence
            </button>
          </th>
          {RECEIPTS.map((kind) => <td key={kind}><ReceiptCell run={run} cohort={cohort} source={sources[cohort]} kind={kind} inspect={inspect} /></td>)}
          <td><TraceCell run={run} cohort={cohort} source={sources[cohort]} inspect={inspect} /></td>
        </tr>))}</tbody>
      </table>
    </div>
    {check && <section className="inspector compare-profile-inspector" aria-label="Network corroboration"
      aria-busy={check.status === "loading"} ref={checkPanel} tabIndex={-1}>
      <div className="section-head">
        <h4>Independent network evidence</h4>
        <button className="button" type="button" onClick={() => {
          checkRequest.current?.abort();
          setChecked(null);
          if (networkCheck) clear();
          checkButton.current?.focus();
        }}>Close check</button>
      </div>
      <p>{COHORT_LABEL[check.cohort]} run <code className="mono">{check.run.experiment_id}</code></p>
      {check.status === "ready" && check.evidence.dns.independent.health &&
        <button type="button" className="compare-evidence-link" onClick={() => onEvidence({
          runId: check.run.experiment_id, source: check.source, manifestSha256: check.run.manifest_sha256,
          capture: check.evidence,
        })}>Open packet sequence</button>}
      {check.status === "loading" && <p role="status">Checking retained observations…</p>}
      {check.status === "error" && <p className="error" role="alert">{check.message}</p>}
      {check.status === "ready" && <FixtureNetworkCorroboration report={check.evidence} inspectEvent={(reference, label) => {
        void inspect({ run: check.run.experiment_id, manifestSha256: check.run.manifest_sha256,
          source: check.source, context: COHORT_LABEL[check.cohort], locator: reference.raw_ref, label,
          reference: { kind: "event", id: reference.event_id }, networkCheck: true });
      }} inspectSynAck={(locator) => {
        void inspect({ run: check.run.experiment_id, manifestSha256: check.run.manifest_sha256,
          source: check.source, context: COHORT_LABEL[check.cohort], locator, label: "TAP SYN-ACK",
          reference: { kind: "syn-ack", id: "syn-ack" }, networkCheck: true });
      }} />}
    </section>}
    {inspector}
    <h4>Profile differences</h4>
    {report.differences.length ? <div className="compare-table-scroll compare-profile-table">
      <table className="data-table" aria-label="Profile differences">
        <thead><tr><th scope="col">Field</th><th scope="col">Baseline</th><th scope="col">Candidate</th></tr></thead>
        <tbody>{report.differences.map((difference) => <tr key={difference.field}>
          <th scope="row">{FIELD_LABELS[difference.field] ?? difference.field}</th>
          {COHORTS.map((cohort) => {
            const values = valueLines(report[cohort].identity, difference.field, difference[cohort]);
            return <td key={cohort}><ul className="compare-profile-values">
              {values.length ? values.map((line, index) => <li key={index}>{line}</li>) : <li>None required</li>}
            </ul></td>;
          })}
        </tr>)}</tbody>
      </table>
    </div> : <p className="subtle">No profile differences were recorded.</p>}
    <div className="compare-profile-limitations">
      <h4>Limitations</h4>
      <ul>{report.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
    </div>
  </section>;
}
