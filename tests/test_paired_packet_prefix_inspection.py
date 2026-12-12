# SPDX-License-Identifier: GPL-3.0-or-later
"""Read interrupted TAP records without promoting them to linked exchanges."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
import unittest

from chameleon import network_smoke_store as storage
from chameleon.__main__ import main
from chameleon.config import decode_json_object
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.events import RawReference
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.fixture_network_corroboration import corroborate_fixture_network
from chameleon.paired_dns_capture_evidence import PairedPacketPrefix
from chameleon.paired_packet_inspection import inspect_paired_packets
from chameleon.research_api import ResearchAPI
from test_fixture_network_corroboration import exchange, fixture_console, handshake, stage_paired_readiness
from test_http_log import LINE
from test_network_smoke_store import RUN
from test_paired_dns_capture_evidence import AFTER, BEFORE, auxdata, capture
import test_paired_dns_capture_store as dns_fixture
import test_paired_http_store as http_fixture
from test_pcap import record as pcap_record
import test_research_http as research_fixture


class PairedPacketPrefixInspectionTests(unittest.TestCase):
    def publish(self, *, tcp=False):
        staged = http_fixture.PairedHttpStoreTests()
        self.addCleanup(staged.doCleanups)
        staged.setUp()
        stage_paired_readiness(staged, retain_scope=True, include_tcp=tcp)
        staged.store.stage_capture(RUN, fixture_console())
        frames = (*exchange(), *handshake()) if tcp else exchange()
        prefix = PairedPacketPrefix(
            run_id=RUN, before=BEFORE, after=AFTER, pcap=capture(*frames).to_bytes(), packet_records=len(frames),
            limit=None, include_tcp=tcp, packet_auxdata=tuple(auxdata(frame, 9) for frame in frames),
        )
        staged.store.stage_packet_prefix(RUN, prefix)
        staged.store.stage_http_capture(RUN, staged.evidence)
        terminal = staged._terminal(outcome=Outcome.FAILED, exit_code=None, evidence=EvidenceStatus.PARTIAL)
        return staged.store.publish(terminal), prefix, frames

    def assert_prefix(self, report, prefix):
        self.assertEqual(report["scope"], "retained-paired-packet-prefix")
        self.assertEqual(report["capture_completeness"], "incomplete")
        self.assertIsNone(report["kernel_packets"])
        self.assertIsNone(report["kernel_drops"])
        self.assertIs(report["kernel_metadata_retained"], True)
        self.assertEqual(report["packet_records"], prefix.packet_records)
        self.assertEqual(report["protocol_scope"], list(prefix.protocol_scope))
        self.assertEqual(report["pcap_sha256"], sha256(prefix.pcap).hexdigest())

    def test_cli_and_reader_resolve_original_frames_and_auxiliary_bytes_in_capture_order(self):
        bundle, prefix, frames = self.publish(tcp=True)
        pin = bundle.manifest.sha256
        report = inspect_paired_packets(bundle, manifest_sha256=pin)
        self.assert_prefix(report, prefix)
        self.assertEqual([row["protocol"] for row in report["records"]], ["udp", "udp", "tcp", "tcp", "tcp"])
        marker = b'"packet_auxdata_hex":"'
        aux_offset = prefix.metadata_bytes.index(marker) + len(marker)
        offset = 24
        for number, (row, frame) in enumerate(zip(report["records"], frames, strict=True), start=1):
            raw = pcap_record(frame, second=100, stamp=123 * number)
            reference = RawReference("paired-packet-prefix-pcap", offset, len(raw))
            auxiliary = RawReference("paired-packet-prefix-metadata", aux_offset, 40)
            self.assertEqual(row["record"], number)
            self.assertEqual(row["raw_ref"], reference.to_dict())
            self.assertEqual(bundle.inspect(reference), raw)
            self.assertEqual(row["kernel"]["raw_ref"], auxiliary.to_dict())
            self.assertEqual(bundle.inspect(auxiliary), auxdata(frame, 9).hex().encode("ascii"))
            self.assertNotIn("raw_base64", row)
            offset += len(raw)
            aux_offset += 40
        self.assertEqual(offset, len(prefix.pcap))
        selected = inspect_paired_packets(bundle, manifest_sha256=pin, record=4, include_raw=True)
        self.assert_prefix(selected, prefix)
        row, = selected["records"]
        self.assertEqual(row["tcp_flags"], 0x12)
        self.assertEqual(b64decode(row["raw_base64"], validate=True), pcap_record(frames[3], second=100, stamp=492))
        for args, expected in (([], report), (["--record", "4", "--include-raw"], selected)):
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                code = main(["evidence", "inspect-paired-packets", str(bundle._path.parent), RUN,
                             "--manifest-sha256", pin, *args])
            self.assertEqual((code, stderr.getvalue()), (0, ""))
            self.assertEqual(json.loads(stdout.getvalue()), {"ok": True, **expected})

    def test_http_requires_the_pinned_prefix_and_reverifies_unselected_bytes(self):
        bundle, prefix, frames = self.publish()
        pin = bundle.manifest.sha256
        target = f"/api/v1/runs/{RUN}/paired-packets?manifest_sha256={pin}&source=candidate"
        client = research_fixture.ResearchHTTPTests()
        self.addCleanup(client.doCleanups)
        client.setUp()
        api = ResearchAPI(client.root, candidate_root=bundle._path.parent)
        client.server._api = api
        report = api.paired_packets(RUN, manifest_sha256=pin, source="candidate")
        self.assert_prefix(report, prefix)
        self.assertEqual(report["source"], "candidate")
        self.assertTrue(all("raw_base64" not in row for row in report["records"]))
        status, _, overview = client.exchange("GET", target)
        self.assertEqual((status, overview), (200, report))
        status, _, selected = client.exchange("GET", f"{target}&record=1")
        self.assertEqual(status, 200)
        self.assert_prefix(selected, prefix)
        row, = selected["records"]
        self.assertEqual(b64decode(row["raw_base64"], validate=True)[16:], frames[0])
        client.assert_error(client.exchange("GET", target.replace(pin, "0" * 64)), 409, "incompatible")
        client.assert_error(client.exchange("GET", f"{target}&record=3"), 404, "not_found")
        path = bundle._path / "artifact-paired-packet-prefix-pcap.raw"
        path.write_bytes(prefix.pcap[:-1] + bytes((prefix.pcap[-1] ^ 1,)))
        client.assert_error(client.exchange("GET", f"{target}&record=1"), 503, "unavailable")

    def test_matching_dns_and_tcp_controls_cannot_corroborate_but_independent_http_survives(self):
        for tcp in (False, True):
            with self.subTest(tcp=tcp):
                bundle, _, _ = self.publish(tcp=tcp)
                report = corroborate_fixture_network(bundle, manifest_sha256=bundle.manifest.sha256)
                dns = report["dns"]
                self.assertEqual(dns["fixture_receipt"]["rcode"], 0)
                self.assertNotEqual(dns["status"], "corroborated")
                self.assertEqual(dns["independent"]["status"], "interrupted")
                self.assertEqual(dns["independent"]["matching_pairs"], 0)
                self.assertEqual(dns["independent"]["pairs"], [])
                self.assertIsNone(dns["independent"]["health"])
                self.assertEqual(dns["tap_observation"], {
                    "status": "unavailable", "clock": "host-realtime", "request": None, "response": None,
                    "timestamp_delta_ns": None,
                })
                self.assertIsNone(report["tcp_tap"])
                self.assertEqual(report["http"]["status"], "corroborated")
                pair, = report["http"]["independent"]["pairs"]
                self.assertEqual(bundle.inspect(RawReference.from_mapping(pair["response"]["raw_ref"])), LINE)

    def test_even_an_explicit_scope_cannot_replace_sealed_admission_or_hide_a_changed_receipt(self):
        bundle, prefix, _ = self.publish()
        scope = prefix.before.namespace, prefix.before.identity.ifindex
        with self.assertRaises(EvidenceError):
            inspect_paired_packets(bundle, manifest_sha256="0" * 64)
        with self.assertRaises(EvidenceError):
            inspect_paired_packets(bundle, manifest_sha256=bundle.manifest.sha256, expected_scope=(scope[0], scope[1] + 1))
        admission = storage.read_paired_host_admission(bundle, storage.read_paired_network_smoke_provenance(bundle))
        with bundle.open_artifact(storage.PAIRED_STARTUP_INDEX) as stream:
            index = decode_json_object(stream.read())
        index["host_admission"] = replace(admission, capture_scope=None).to_dict()
        metadata = decode_json_object(prefix.metadata_bytes)
        metadata["packet_auxdata_hex"] = "00" + metadata["packet_auxdata_hex"][2:]
        fixture = dns_fixture.PairedDnsCaptureStoreTests()
        self.addCleanup(fixture.doCleanups)
        for name, data in ((storage.PAIRED_STARTUP_INDEX, index), (storage.PACKET_PREFIX_METADATA_ARTIFACT, metadata)):
            with self.subTest(artifact=name):
                altered = fixture._reseal(bundle, artifact_replacements={name: canonical_json(data) + b"\n"})
                with self.assertRaises(EvidenceError):
                    inspect_paired_packets(altered, manifest_sha256=altered.manifest.sha256,
                                           expected_scope=scope, record=2, include_raw=True)
                report = corroborate_fixture_network(altered, manifest_sha256=altered.manifest.sha256, expected_dns_scope=scope)
                self.assertEqual(report["dns"]["independent"]["status"], "invalid")
                self.assertEqual(report["http"]["status"], "corroborated")


if __name__ == "__main__":
    unittest.main()
