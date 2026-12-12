# SPDX-License-Identifier: GPL-3.0-or-later
"""Check paired packet readback before serving research events or raw bytes."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
import unittest

from chameleon.__main__ import main
from chameleon.collection import ingest_dns_pcap
from chameleon.config import decode_json_object
from chameleon.evidence import EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, canonical_json
from chameleon.events import EventType
from chameleon.network_smoke_store import DNS_METADATA_ARTIFACT
from chameleon.pcap import PCAP_COLLECTOR
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from test_evidence import metadata
from test_network_smoke_store import RUN
from test_paired_dns_capture_evidence import NAMESPACE, SOCKET, auxdata
import test_paired_dns_capture_store as capture_fixture
import test_paired_network_smoke_store as startup_fixture


class ResearchPacketVerificationTests(unittest.TestCase):
    def setUp(self):
        self.capture = capture_fixture.PairedDnsCaptureStoreTests()
        self.addCleanup(self.capture.doCleanups)
        self.capture.setUp()

    def assert_packet_readable(self, bundle, kind):
        api = ResearchAPI(self.capture.root)
        run_id, pin = bundle.manifest.run.experiment_id, bundle.manifest.sha256
        event, = api.events(run_id, event_type=kind, manifest_sha256=pin).events
        window = api.event_window(run_id, event.event_id, manifest_sha256=pin)
        self.assertIn(event, window.events)
        inspected = api.inspect(run_id, event.event_id, manifest_sha256=pin)
        self.assertEqual(inspected.raw_ref, event.raw_ref)
        self.assertEqual(b64decode(inspected.data, validate=True), bundle.inspect(event.raw_ref))

    def assert_reseal_refused(self, bundle, kind):
        # Use the altered bundle's valid pin to isolate verification against the packet sources.
        run_id, pin = bundle.manifest.run.experiment_id, bundle.manifest.sha256
        anchor = next(event for event in bundle.verify() if event.event_type is kind)
        api = ResearchAPI(bundle._path.parent)
        for method, args, options in (
            (api.events, (), {"event_type": EventType.PROCESS_START}),
            (api.event_window, (anchor.event_id,), {}),
            (api.inspect, (anchor.event_id,), {}),
        ):
            with self.subTest(method=method.__name__):
                with self.assertRaises(ResearchAPIError) as failure:
                    method(run_id, *args, manifest_sha256=pin, **options)
                self.assertIs(failure.exception.problem, ResearchProblem.UNAVAILABLE)

    def test_rechecks_the_enrolled_tap_and_original_auxiliary_extents(self):
        startup = startup_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(startup.doCleanups)
        startup.setUp()
        startup.prefix = self.capture.prefix
        admission = replace(startup._host_admission(host_boot_id=NAMESPACE.boot_id), capture_scope=(NAMESPACE, SOCKET.ifindex))
        self.capture.prepare(host_admission=admission)
        records = (auxdata(self.capture.query, 129), auxdata(self.capture.reply, 9))
        evidence = replace(self.capture.evidence, packet_auxdata=records)
        self.capture.store.stage_dns_capture(RUN, evidence)
        bundle = self.capture.store.publish(self.capture.terminal())
        self.assert_packet_readable(bundle, EventType.DNS_QUERY)

        for change in ("interface", "auxiliary-order"):
            with self.subTest(change=change):
                receipt = decode_json_object(evidence.metadata_bytes)
                if change == "interface":
                    receipt["socket"]["ifindex"] += 1
                else:
                    receipt["packet_auxdata_hex"] = b"".join(reversed(records)).hex()
                altered = self.capture._reseal(bundle, artifact_replacements={
                    DNS_METADATA_ARTIFACT: canonical_json(receipt) + b"\n",
                })
                self.assert_reseal_refused(altered, EventType.DNS_QUERY)

    def test_rebuilds_dns_and_transport_events_from_legacy_captures(self):
        for tcp, run_id, kind in ((False, RUN, EventType.DNS_QUERY), (True, "d" * 32, EventType.CONNECTION_ATTEMPT)):
            with self.subTest(kind=kind):
                bundle = self.capture._publish_packet_run(run_id, include_tcp=tcp)
                self.assert_packet_readable(bundle, kind)
                for change in ("payload", "locator"):
                    with self.subTest(change=change):
                        altered = self.capture._reseal(bundle, change=change, kind=kind)
                        self.assert_reseal_refused(altered, kind)

    def test_missing_capture_must_keep_explicit_unavailable_coverage(self):
        bundle = self.capture._publish_packet_run(RUN, retain_capture=False)
        page = ResearchAPI(self.capture.root).events(RUN, collector_id=PCAP_COLLECTOR.id, manifest_sha256=bundle.manifest.sha256)
        self.assertEqual(page.events, ())
        self.assertEqual([(scope.event_type, scope.status) for scope in page.coverage], [
            (EventType.DNS_QUERY, CoverageStatus.UNAVAILABLE), (EventType.DNS_RESPONSE, CoverageStatus.UNAVAILABLE),
        ])
        self.assert_reseal_refused(self.capture._reseal(bundle, change="omit-coverage"), EventType.PROCESS_START)

    def test_general_evidence_commands_reject_resealed_changes_even_when_reading_another_packet(self):
        original = self.capture._publish_packet_run(RUN)
        reply = next(item for item in original.verify() if item.event_type is EventType.DNS_RESPONSE)
        altered = self.capture._reseal(original, change="payload", kind=EventType.DNS_QUERY)
        for action, args in (("verify", []), ("inspect", [reply.event_id])):
            for bundle, pin in ((original, original.manifest.sha256), (original, "0" * 64), (altered, altered.manifest.sha256)):
                with self.subTest(action=action, original=bundle is original, matching_pin=pin == bundle.manifest.sha256):
                    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                        code = main(["evidence", action, str(bundle._path.parent), RUN, *args, "--manifest-sha256", pin])
                    if bundle is original and pin == original.manifest.sha256:
                        self.assertEqual((code, stderr.getvalue()), (0, ""))
                        self.assertTrue(json.loads(stdout.getvalue())["ok"])
                    else:
                        self.assertEqual((code, stdout.getvalue()), (1, ""))
                        self.assertFalse(json.loads(stderr.getvalue())["ok"])

    def test_unpaired_pcap_does_not_need_a_managed_capture_receipt(self):
        run = metadata() | {"experiment_id": RUN, "collectors": [PCAP_COLLECTOR.to_dict()], "required_coverage": []}
        writer = EvidenceWriter(self.capture.root, run)
        ingest_dns_pcap(writer, self.capture.evidence.pcap, artifact_id="generic-pcap")
        writer.seal(ended_at="2026-12-08T15:00:01Z", outcome="failed", exit_code=None, cleanup="verified",
                    coverage=[], limitations=[])
        api = ResearchAPI(self.capture.root)
        query, reply = api.events(RUN).events
        self.assertEqual((query.event_type, reply.event_type), (EventType.DNS_QUERY, EventType.DNS_RESPONSE))
        raw = api.inspect(RUN, reply.event_id)
        self.assertEqual(b64decode(raw.data, validate=True)[16:], self.capture.reply)
