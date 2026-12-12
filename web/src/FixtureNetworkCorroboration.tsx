// SPDX-License-Identifier: GPL-3.0-or-later
import type {
  FixtureCorroborationIndependentStatus, FixtureCorroborationStatus, FixtureNetworkCorroborationReport,
  FixtureTcpTapObservation, RawReference,
} from "./api";

const PROTOCOLS = ["dns", "http"] as const;
type Protocol = typeof PROTOCOLS[number];
const CHECK_LABEL: Record<FixtureCorroborationStatus, string> = {
  corroborated: "Corroborated", mismatch: "Mismatch", ambiguous: "Ambiguous exchange",
  "scope-required": "Capture scope unavailable", invalid: "Evidence failed verification",
  "missing-fixture": "Fixture receipt missing", "missing-independent": "No independent exchange retained",
  unavailable: "Fixture reported unavailable",
};
const SOURCE_LABEL: Record<FixtureCorroborationIndependentStatus, string> = {
  matched: "Linked exchange", ambiguous: "Ambiguous exchange", invalid: "Source failed verification",
  interrupted: "Capture interrupted before verification finished",
  "not-selected": "Collector was not selected", "missing-artifacts": "Capture artifacts missing",
  "no-linked-exchange": "No linked exchange", "scope-required": "Capture scope unavailable",
};

type InspectEvent = (reference: { event_id: string; raw_ref: RawReference }, label: string) => void;
type InspectSynAck = (locator: RawReference) => void;

const TCP_UNTIMED: Record<Exclude<FixtureTcpTapObservation["status"], "paired-timestamps">, string> = {
  ambiguous: "Ambiguous setup",
  "capture-gaps": "Capture gaps recorded",
  "timestamps-not-increasing": "Timestamps did not increase",
  unavailable: "No complete setup retained",
};

function TcpSetup({ tap, inspectEvent, inspectSynAck }: {
  tap: FixtureTcpTapObservation | null | undefined;
  inspectEvent: InspectEvent;
  inspectSynAck: InspectSynAck;
}) {
  const { syn, syn_ack: reply, ack } = tap ?? {};
  return <div role="group" aria-label="TCP setup at the analysis TAP">
    <p><strong>TCP setup</strong> · {tap?.status === "paired-timestamps"
      ? <>Host TAP SYN to SYN-ACK <span className="mono">{tap.syn_to_syn_ack_ns} ns</span></>
      : <span className="subtle">{tap ? TCP_UNTIMED[tap.status] : "Transport observation unavailable"}</span>}</p>
    {syn && reply && ack && <p>
      <button className="compare-evidence-link" type="button" onClick={() => inspectEvent(syn, "TAP SYN")}>
        Inspect TAP SYN
      </button> · <button className="compare-evidence-link" type="button" onClick={() => inspectSynAck(reply.raw_ref)}>
        Inspect TAP SYN-ACK
      </button> · <button className="compare-evidence-link" type="button" onClick={() => inspectEvent(ack, "TAP ACK")}>
        Inspect TAP ACK
      </button>
    </p>}
  </div>;
}

function protocolCode(protocol: Protocol, code: number | undefined): string {
  if (code === undefined) return "Code unavailable";
  if (protocol === "http") return `HTTP ${code}`;
  return `DNS RCODE ${code}${code === 3 ? " (NXDOMAIN)" : ""}`;
}

export function FixtureNetworkCorroboration({ report, inspectEvent, inspectSynAck }: {
  report: FixtureNetworkCorroborationReport;
  inspectEvent: InspectEvent;
  inspectSynAck: InspectSynAck;
}) {
  return <>
    <div className="compare-table-scroll compare-profile-table">
      <table className="data-table" aria-label="Independent network observations">
        <thead><tr>
          <th scope="col">Protocol</th><th scope="col">Fixture receipt</th>
          <th scope="col">Independent observation</th><th scope="col">Agreement</th>
        </tr></thead>
        <tbody>{PROTOCOLS.map((protocol) => {
          const check = report[protocol];
          const { independent, fixture_receipt: receipt } = check;
          const tap = protocol === "dns" ? report.dns.tap_observation : null;
          const pairs = independent.status === "invalid" ? [] : independent.pairs;
          return <tr key={protocol}>
            <th scope="row">{protocol.toUpperCase()}</th>
            <td>{receipt === null ? "Missing receipt" : receipt.outcome === "unavailable" ? "Reported unavailable"
              : protocolCode(protocol, protocol === "dns" ? receipt.rcode : receipt.status_code)}</td>
            <td><div className="compare-profile-observation">
              <span>{protocol === "dns" ? "TAP capture" : "Simulator access log"}</span>
              {independent.status !== "matched" && independent.status !== check.status &&
                <span className="subtle">{SOURCE_LABEL[independent.status]}</span>}
              {pairs.map((pair, index) => <div className="compare-profile-observation" key={pair.response.event_id}>
                <span>{protocolCode(protocol, pair.code)}</span>
                {pair.answers?.length ? <span className="subtle mono">A {pair.answers.join(", ")}</span> : null}
                {protocol === "dns" ? <>
                  <button className="compare-evidence-link" type="button" onClick={() => inspectEvent(pair.request, "TAP query")}>
                    Inspect TAP query
                  </button>
                  <button className="compare-evidence-link" type="button" onClick={() => inspectEvent(pair.response, "TAP response")}>
                    Inspect TAP response
                  </button>
                </> : <button className="compare-evidence-link" type="button"
                  onClick={() => inspectEvent(pair.response, "simulator access row")}>
                  Inspect simulator access row{pairs.length > 1 ? ` ${index + 1}` : ""}
                </button>}
              </div>)}
              {pairs.length > 0 && independent.matching_pairs > pairs.length && <span className="subtle">
                {pairs.length} of {independent.matching_pairs} linked exchanges shown
              </span>}
              {tap?.request && pairs.length === 0 && <button className="compare-evidence-link" type="button"
                onClick={() => tap.request && inspectEvent(tap.request, "TAP query")}>
                Inspect TAP query
              </button>}
              {tap?.status === "capture-gaps" && <span className="subtle">Capture gaps recorded</span>}
              {tap?.status === "paired-timestamps" && <span className="subtle mono">TAP interval {tap.timestamp_delta_ns} ns</span>}
            </div></td>
            <td>{CHECK_LABEL[check.status]}</td>
          </tr>;
        })}</tbody>
      </table>
    </div>
    <TcpSetup tap={report.tcp_tap} inspectEvent={inspectEvent} inspectSynAck={inspectSynAck} />
    <details className="compare-profile-limitations">
      <summary>Observation scope</summary>
      <ul>{report.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
    </details>
  </>;
}
