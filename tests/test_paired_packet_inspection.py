# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect sealed synthetic TAP observations by original PCAP record number."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
import unittest

from chameleon import network_smoke_store as storage
from chameleon.__main__ import main
from chameleon.evidence_manifest import EvidenceError
from chameleon.events import EventType, RawReference
from chameleon.packet_capture_pcap import PacketCapturePcap
from chameleon.paired_packet_inspection import inspect_paired_packets
from test_network_smoke_store import RUN
from test_paired_dns_capture_evidence import NAMESPACE, SOCKET, auxdata, envelope, tcp_control
import test_paired_dns_capture_store as capture_fixture
from test_paired_dns_measurement import udp_checksum_frame
import test_paired_network_smoke_store as startup_fixture
from test_pcap import record as pcap_record


_SCOPE = NAMESPACE, SOCKET.ifindex
_SECOND = 1_800_000_000


class PairedPacketInspectionTests(unittest.TestCase):
    def setUp(self):
        self.capture = capture_fixture.PairedDnsCaptureStoreTests()
        self.addCleanup(self.capture.doCleanups)
        self.capture.setUp()
        startup = startup_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(startup.doCleanups)
        startup.setUp()
        startup.prefix = self.capture.prefix
        self.admission = replace(startup._host_admission(host_boot_id=NAMESPACE.boot_id), capture_scope=_SCOPE)
        self.query, self.reply = self.capture.query, self.capture.reply

    def publish(self, frames, statuses, *, tcp=False):
        self.capture.prepare(include_tcp=tcp, host_admission=self.admission)
        encoder = PacketCapturePcap()
        for index, frame in enumerate(frames, start=1):
            encoder.append(frame, seconds=_SECOND, nanoseconds=123 * index)
        auxiliary = tuple(auxdata(frame, status) for frame, status in zip(frames, statuses, strict=True))
        evidence = envelope(encoder, run_id=RUN, include_tcp=tcp, packet_auxdata=auxiliary,
                            kernel_packets=len(frames) + 2, kernel_drops=1)
        self.capture.store.stage_dns_capture(RUN, evidence)
        return self.capture.store.publish(self.capture.terminal()), evidence

    def inspect(self, bundle, **options):
        return inspect_paired_packets(bundle, manifest_sha256=bundle.manifest.sha256, **options)

    def test_combined_capture_resolves_original_syn_ack_and_every_auxiliary_record(self):
        frames = (
            udp_checksum_frame(self.query, "partial"), self.query[:12] + tcp_control(0x02, 10)[12:],
            self.reply[:12] + tcp_control(0x12, 30, 11, reply=True)[12:], udp_checksum_frame(self.reply, "full"),
            self.query[:12] + tcp_control(0x10, 11, 31)[12:],
        )
        # The SYN and final ACK have identical auxiliary bytes at different offsets.
        statuses = (129, 9, 1, 9, 9)
        bundle, evidence = self.publish(frames, statuses, tcp=True)
        report = self.inspect(bundle)
        self.assertEqual(report["manifest_sha256"], bundle.manifest.sha256)
        self.assertEqual(report["experiment_id"], RUN)
        self.assertEqual(report["pcap_sha256"], sha256(evidence.pcap).hexdigest())
        self.assertIs(report["kernel_metadata_retained"], True)
        self.assertEqual((report["packet_records"], report["kernel_packets"], report["kernel_drops"]), (5, 7, 1))
        self.assertEqual(report["capture_completeness"], "unknown")
        rows = report["records"]
        self.assertEqual([row["record"] for row in rows], [1, 2, 3, 4, 5])
        self.assertEqual([row["protocol"] for row in rows], ["udp", "tcp", "tcp", "udp", "tcp"])
        self.assertEqual([row["direction"] for row in rows], [
            "analysis-to-simulator", "analysis-to-simulator", "simulator-to-analysis",
            "simulator-to-analysis", "analysis-to-simulator",
        ])
        # Classify the original bytes independently of the status supplied by the socket.
        self.assertEqual([row["udp_checksum_form"] for row in rows], ["partial", None, None, "full", None])
        self.assertEqual([row["kernel"]["checksum_status"] for row in rows],
                         ["valid", "not-ready", "unreported", "not-ready", "not-ready"])
        marker = b'"packet_auxdata_hex":"'
        auxiliary_offset = evidence.metadata_bytes.index(marker) + len(marker)
        packet_offset = 24
        for number, (row, frame, status) in enumerate(zip(rows, frames, statuses, strict=True), start=1):
            with self.subTest(record=number):
                raw = pcap_record(frame, second=_SECOND, stamp=123 * number)
                reference = RawReference.from_mapping(row["raw_ref"])
                self.assertEqual(reference, RawReference(storage.TRANSPORT_PCAP_ARTIFACT, packet_offset, len(raw)))
                self.assertEqual(bundle.inspect(reference), raw)
                self.assertEqual(row["frame_sha256"], sha256(frame).hexdigest())
                self.assertEqual(row["timestamp_ns"], str(_SECOND * 1_000_000_000 + 123 * number))
                self.assertNotIn("raw_base64", row)
                self.assertEqual(row["kernel"]["status"], status)
                self.assertEqual(row["kernel"]["raw_hex"], auxdata(frame, status).hex())
                auxiliary = RawReference.from_mapping(row["kernel"]["raw_ref"])
                self.assertEqual(auxiliary, RawReference(storage.TRANSPORT_METADATA_ARTIFACT, auxiliary_offset, 40))
                self.assertEqual(bundle.inspect(auxiliary), auxdata(frame, status).hex().encode("ascii"))
                packet_offset += len(raw)
                auxiliary_offset += 40
        self.assertEqual(packet_offset, len(evidence.pcap))

        # The SYN/ACK contributes to a later outcome without emitting its own normalized event.
        self.assertNotIn(rows[2]["raw_ref"], [event.raw_ref.to_dict() for event in bundle.verify()])
        selected = self.inspect(bundle, record=3)
        self.assertEqual(selected["packet_records"], 5)
        self.assertEqual(selected["records"], [rows[2]])
        self.assertEqual(rows[2]["tcp_flags"], 0x12)
        self.assertEqual(rows[2]["source"], {"address": "192.0.2.2", "port": 8080})
        self.assertEqual(rows[2]["destination"], {"address": "192.0.2.1", "port": 15353})
        self.assert_cli(bundle, report)
        self.assert_cli(bundle, selected, "--record", "3")
        original = self.inspect(bundle, record=3, include_raw=True)
        self.assertEqual(len(original["records"]), 1)
        raw = b64decode(original["records"][0]["raw_base64"], validate=True)
        self.assertEqual(raw, pcap_record(frames[2], second=_SECOND, stamp=369))
        self.assert_cli(bundle, original, "--record", "3", "--include-raw")

    def assert_cli(self, bundle, expected, *options):
        run_id = bundle.manifest.run.experiment_id
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(["evidence", "inspect-paired-packets", str(self.capture.root), run_id,
                         "--manifest-sha256", bundle.manifest.sha256, *options])
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(json.loads(stdout.getvalue()), {"ok": True, **expected})

    def test_dns_only_keeps_unverified_and_omitted_checksums_distinct_from_kernel_flags(self):
        invalid = self.reply[:40] + b"\x12\x34" + self.reply[42:]
        bundle, _ = self.publish((self.query, invalid), (9, 129))
        query, reply = self.inspect(bundle)["records"]
        self.assertEqual((query["udp_checksum_form"], query["kernel"]["checksum_status"]), ("omitted", "not-ready"))
        self.assertEqual((reply["udp_checksum_form"], reply["kernel"]["checksum_status"]), ("unverified", "valid"))
        self.assertEqual((query["udp_checksum_hex"], reply["udp_checksum_hex"]), ("0000", "1234"))
        self.assertEqual(reply["raw_ref"]["artifact_id"], storage.DNS_PCAP_ARTIFACT)
        self.assertEqual(reply["kernel"]["raw_ref"]["artifact_id"], storage.DNS_METADATA_ARTIFACT)
        self.assertEqual(bundle.inspect(RawReference.from_mapping(reply["raw_ref"]))[16:], invalid)

    def test_legacy_metadata_requires_independent_scope_and_leaves_kernel_status_unknown(self):
        for tcp, run in ((False, RUN), (True, "b" * 32)):
            with self.subTest(tcp=tcp):
                bundle = self.capture._publish_packet_run(run, include_tcp=tcp)
                with self.assertRaises(EvidenceError):
                    self.inspect(bundle)
                result = self.inspect(bundle, expected_scope=_SCOPE)
                self.assertEqual((result["experiment_id"], result["packet_records"]), (run, 5 if tcp else 2))
                self.assertEqual(len(result["records"]), result["packet_records"])
                self.assertIs(result["kernel_metadata_retained"], False)
                self.assertTrue(all(row["kernel"] is None for row in result["records"]))
                self.assertEqual(result["records"][0]["udp_checksum_form"], "omitted")
                self.assert_cli(bundle, result, "--dns-scope", NAMESPACE.boot_id, str(NAMESPACE.device),
                                str(NAMESPACE.inode), str(SOCKET.ifindex))

    def test_external_tap_scope_cannot_override_the_original_host_boot(self):
        admission = replace(self.admission, capture_scope=None)
        bundle = self.capture._publish_packet_run(RUN, host_admission=admission)
        self.assertEqual(self.inspect(bundle, expected_scope=_SCOPE)["packet_records"], 2)
        other = replace(NAMESPACE, boot_id="11111111-2222-4333-8444-555555555555")
        prior = storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE)
        changed = replace(prior, before=replace(prior.before, namespace=other),
                          after=replace(prior.after, namespace=other), closed=replace(prior.closed, namespace=other))
        replacements = {storage.DNS_METADATA_ARTIFACT: changed.metadata_bytes}
        resealed = self.capture._reseal(bundle, artifact_replacements=replacements)
        with self.assertRaises(EvidenceError):
            self.inspect(resealed, expected_scope=(other, SOCKET.ifindex))

    def test_empty_capture_retains_scope_and_counts_without_claiming_absence(self):
        bundle, _ = self.publish((), ())
        result = self.inspect(bundle)
        self.assertEqual((result["packet_records"], result["records"]), (0, []))
        self.assertEqual((result["kernel_packets"], result["kernel_drops"]), (2, 1))
        self.assertEqual(result["capture_completeness"], "unknown")
        self.assertIs(result["kernel_metadata_retained"], True)
        with self.assertRaises(EvidenceError):
            self.inspect(bundle, record=1)

    def test_refuses_bad_pins_indices_and_conflicting_tap_scope(self):
        bundle = self.capture._publish_packet_run(RUN, host_admission=self.admission)
        self.assertEqual(self.inspect(bundle, expected_scope=_SCOPE, record=1)["records"][0]["record"], 1)
        for pin in ("0" * 64, "", None, bundle.manifest.sha256.upper()):
            with self.subTest(pin=pin), self.assertRaises(EvidenceError):
                inspect_paired_packets(bundle, manifest_sha256=pin)
        for index in (True, False, -1, 0, 3, "1", 1.0):
            with self.subTest(index=index), self.assertRaises(EvidenceError):
                self.inspect(bundle, record=index)
        with self.assertRaises(EvidenceError):
            self.inspect(bundle, include_raw=1)
        for scope in ((NAMESPACE, True), (NAMESPACE, SOCKET.ifindex + 1), list(_SCOPE),
                      (replace(NAMESPACE, inode=NAMESPACE.inode + 1), SOCKET.ifindex)):
            with self.subTest(scope=scope), self.assertRaises(EvidenceError):
                self.inspect(bundle, expected_scope=scope)
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(["evidence", "inspect-paired-packets", str(self.capture.root), RUN,
                         "--manifest-sha256", "0" * 64, "--record", "1"])
        self.assertEqual((code, stdout.getvalue()), (1, ""))
        self.assertIs(json.loads(stderr.getvalue())["ok"], False)

    def test_single_record_cannot_bypass_validation_of_other_records_or_their_sources(self):
        bundle, evidence = self.publish((self.query, self.reply), (1, 9))
        for change in ("payload", "locator", "coverage", "alias"):
            with self.subTest(change=change):
                altered = self.capture._reseal(bundle, change=change, kind=EventType.DNS_QUERY)
                with self.assertRaises(EvidenceError):
                    self.inspect(altered, record=2)
        original = evidence.metadata_bytes
        changed = original.replace(auxdata(self.query).hex().encode("ascii"), auxdata(self.reply).hex().encode("ascii"))
        self.assertNotEqual(changed, original)
        altered = self.capture._reseal(bundle, artifact_replacements={storage.DNS_METADATA_ARTIFACT: changed})
        with self.assertRaises(EvidenceError):
            self.inspect(altered, record=2)

        path = self.capture.root / RUN / f"artifact-{storage.DNS_PCAP_ARTIFACT}.raw"
        path.write_bytes(evidence.pcap[:-1] + bytes((evidence.pcap[-1] ^ 1,)))
        with self.assertRaises(EvidenceError):
            self.inspect(bundle, record=1)

    def test_missing_capture_is_not_an_empty_capture(self):
        bundle = self.capture._publish_packet_run(RUN, host_admission=self.admission, retain_capture=False)
        with self.assertRaises(EvidenceError):
            self.inspect(bundle)
