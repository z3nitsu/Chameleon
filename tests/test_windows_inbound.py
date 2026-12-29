# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline Sysmon inbound observations retain both endpoints and their original direction."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.events import Event, EventValidationError
from chameleon.evidence import EvidenceBundle, EvidenceError
from chameleon.evidence_manifest import canonical_json
from chameleon.research_api import ResearchAPI
from chameleon.windows_bundle import check_sysmon_source, import_windows_trace, select_windows_process
from test_windows_bundle import digest
from test_windows_comparison import AFTER, BEFORE
from test_windows_sysmon import GUID, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import RUN, line, parse, record


INBOUND = "connection-inbound"
PAYLOAD = {"pid": 42, "protocol": "tcp", "source_ip": "192.0.2.8", "source_port": 51000,
           "destination_ip": "192.0.2.10", "destination_port": 443}


def inbound(sequence, **changes):
    fields = {"Initiated": "false", "SourceIp": "192.0.2.8", "SourcePort": "51000"}
    return sysmon_event(3, sequence, **(fields | changes))


class WindowsInboundTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def seal(self, *rows, run=RUN):
        guid = {BEFORE: GUID.replace("0123", "abcd"), AFTER: GUID.replace("0123", "bcde")}.get(run, GUID)
        trace = sysmon_trace(*rows).replace(GUID.encode(), guid.encode())
        context = line(sysmon_context(trace, experiment_id=run, root_process_guid=guid))
        return import_windows_trace(self.root, context, trace, context_sha256=digest(context))

    def test_mixed_export_rechecks_source_and_retains_the_selected_element(self):
        raw = inbound(9).replace(b'"', b"'")
        other = inbound(5, ProcessGuid=GUID.replace("0123", "2345"))
        source = sysmon_trace(sysmon_event(1, 2), other, raw, sysmon_event(3, 11))
        context = line(sysmon_context(source))
        selected = select_windows_process(context, source, context_sha256=digest(context))
        sealed = import_windows_trace(
            self.root, selected.context, selected.trace, context_sha256=digest(selected.context),
        )
        bundle = EvidenceBundle.open(self.root, RUN)
        events = bundle.verify()
        _, incoming, outgoing = events
        self.assertEqual([event.source_sequence for event in events], [2, 9, 11])
        self.assertEqual(incoming.event_type.value, INBOUND)
        self.assertEqual(incoming.to_dict()["payload"], PAYLOAD)
        self.assertEqual(bundle.inspect(incoming.raw_ref), raw)
        coverage = {row.event_type.value: row.status.value for row in sealed.coverage}
        self.assertEqual(coverage[INBOUND], "partial")
        self.assertEqual(outgoing.event_type.value, "connection-attempt")
        self.assertEqual(outgoing.to_dict()["payload"], {
            "pid": 42, "protocol": "tcp", "destination_ip": "192.0.2.10", "destination_port": 443,
        })

        plan, xml = self.root / "context", self.root / "source.xml"
        plan.write_bytes(context)
        xml.write_bytes(source)
        result = check_sysmon_source(sealed, events, plan, digest(context), xml, rendered_xml_sha256=None, sequence=9)
        self.assertEqual(result["source_ref"], {"offset": source.index(raw), "length": len(raw)})
        self.assertEqual(result["selected_ref"], incoming.raw_ref.to_dict())
        changed = source.replace(raw, raw.replace(b"51000", b"51001"))
        updated = line(sysmon_context(changed))
        plan.write_bytes(updated)
        xml.write_bytes(changed)
        with self.assertRaises(EvidenceError):
            check_sysmon_source(sealed, events, plan, digest(updated), xml, rendered_xml_sha256=None, sequence=9)

    def test_ipv6_udp_includes_both_port_limits(self):
        row = inbound(2, Protocol="udp", SourceIp="2001:db8::1", DestinationIp="2001:db8::2",
                      SourcePort="0", DestinationPort="65535", SourceIsIpv6="true", DestinationIsIpv6="true")
        self.seal(sysmon_event(1, 1), row)
        event = EvidenceBundle.open(self.root, RUN).verify()[1]
        self.assertEqual(event.to_dict()["payload"], {
            "pid": 42, "protocol": "udp", "source_ip": "2001:db8::1", "source_port": 0,
            "destination_ip": "2001:db8::2", "destination_port": 65535,
        })

    def test_loopback_directions_are_independent_even_for_one_process(self):
        endpoints = dict(Protocol="udp", SourceIp="127.0.0.1", SourcePort="52001",
                         DestinationIp="127.0.0.1", DestinationPort="43172")
        start, outgoing = sysmon_event(1, 1), sysmon_event(3, 2, **endpoints)
        self.seal(start, outgoing, run=BEFORE)
        self.seal(start, outgoing, inbound(3, **endpoints), run=AFTER)
        report = ResearchAPI(self.root).compare([BEFORE], [AFTER]).to_dict()
        self.assertTrue(any("Initiated=false" in text for text in report["limitations"]))
        rows = {row["event_type"]: row for row in report["findings"]}
        self.assertEqual(set(rows), {"process-start", "connection-attempt", INBOUND})
        self.assertEqual(rows["connection-attempt"]["classification"], "observed-in-both")
        self.assertEqual(rows[INBOUND]["classification"], "indeterminate")
        self.assertEqual(rows[INBOUND]["baseline"]["runs"][0]["comparison_limited_by"], "coverage-missing")
        self.assertEqual(rows[INBOUND]["candidate"]["runs"][0]["references"][0]["event_id"], "windows-3")

    def test_invalid_endpoints_and_direction_rejected_before_allocation(self):
        invalid = [{"Initiated": None}, {"Initiated": "False"}, {"Initiated": "0"}, {"Protocol": "icmp"},
                   {"Protocol": None}, {"SourceIp": "2001:db8::1"}]
        for side in ("Source", "Destination"):
            invalid.append({side + "IsIpv6": "true"})
            invalid.extend({side + "Port": port} for port in (None, "-1", "65536", "１", "+1", " 1"))
            invalid.extend({side + "Ip": ip} for ip in (None, "fixture.example", "192.0.2.256"))
            invalid.append({"SourceIp": "fe80::1", "DestinationIp": "fe80::2", side + "Ip": "fe80::3%2"})
        for changes in invalid:
            with self.subTest(changes=changes):
                with self.assertRaises(EvidenceError):
                    self.seal(sysmon_event(1, 1), inbound(2, **changes))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_typed_ports_are_integers_and_v1_profile_does_not_accept_inbound(self):
        with self.assertRaises(EvidenceError):
            parse(line(record(1, INBOUND, PAYLOAD)))
        self.seal(sysmon_event(1, 1), inbound(2))
        event = EvidenceBundle.open(self.root, RUN).verify()[1].to_dict()
        for field in ("source_port", "destination_port"):
            for port in (True, "443", 443.0, -1, 65536):
                with self.subTest(field=field, port=port), self.assertRaises(EventValidationError):
                    Event.from_mapping(event | {"payload": PAYLOAD | {field: port}})

    def test_matching_keeps_direction_remote_address_and_port_across_pid_changes(self):
        for run, pid in ((BEFORE, "42"), (AFTER, "77"), (RUN, "19")):
            rows = [sysmon_event(1, 1, ProcessId=pid), sysmon_event(3, 2, ProcessId=pid)]
            if run != RUN:
                rows.append(inbound(3, ProcessId=pid))
            if run == AFTER:
                rows.extend([inbound(4, ProcessId=pid, SourceIp="192.0.2.9"),
                             inbound(5, ProcessId=pid, SourcePort="51001")])
            manifest = self.seal(*rows, run=run)
        self.assertNotIn(INBOUND, {row.event_type.value for row in manifest.coverage})
        api = ResearchAPI(self.root)
        report = api.compare([BEFORE], [AFTER]).to_dict()
        outbound, = [row for row in report["findings"] if row["event_type"] == "connection-attempt"]
        self.assertEqual(outbound["classification"], "observed-in-both")
        inbound_rows = [row for row in report["findings"] if row["event_type"] == INBOUND]
        self.assertEqual(len(inbound_rows), 3)
        matches = {}
        for row in inbound_rows:
            key = row["normalized"]
            self.assertNotIn("pid", key)
            self.assertEqual(key["process"]["anchor"], "selected-sysmon-process")
            matches[key["source_ip"], key["source_port"]] = row["classification"]
        self.assertEqual(matches, {
            ("192.0.2.8", 51000): "observed-in-both",
            ("192.0.2.9", 51000): "indeterminate",
            ("192.0.2.8", 51001): "indeterminate",
        })
        self.assertEqual(api.verify_saved_report(canonical_json(report))["report"], report)
        missing = api.compare([BEFORE], [RUN]).to_dict()
        finding, = [row for row in missing["findings"] if row["event_type"] == INBOUND]
        self.assertEqual(finding["classification"], "indeterminate")
        self.assertIsNone(finding["candidate"]["runs"][0]["observed_count"])
