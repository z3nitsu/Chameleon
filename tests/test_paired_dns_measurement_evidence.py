# SPDX-License-Identifier: GPL-3.0-or-later
"""Publish synthetic managed captures and verify the full measurement readback."""

from base64 import b64encode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.events import EventType, RawReference
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
from chameleon.network_smoke_store import NetworkSmokeStoreError
from chameleon.paired_dns_measurement_evidence import PairedDnsMeasurementEvidenceError, verify_paired_dns_measurement
from chameleon.paired_dns_measurement_protocol import ATTEMPT_COUNT, ATTEMPT_WINDOW_NS, PROFILE, attempt_identity, build_query, encode_line
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.replay_verification import verify_replay_bundles
from fixtures import blackout_smoke_supervisor as supervisor
from test_network_smoke_evidence import result
from test_paired_dns_capture_evidence import NAMESPACE, SOCKET, capture, envelope
import test_paired_network_smoke_store as paired_fixture
from test_pcap import A_RECORD, dns, frame


_BASELINE = "1" * 32
_CANDIDATE = "2" * 32
_SCOPE = (NAMESPACE, SOCKET.ifindex)


class PairedDnsMeasurementEvidenceTests(unittest.TestCase):
    def setUp(self):
        staged = paired_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(staged.doCleanups)
        staged.setUp()
        digest = NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
        staged.spec = replace(staged.spec, fixture_sha256=digest)
        staged.provenance = replace(staged.provenance, analysis_image=replace(staged.provenance.analysis_image, fixture_sha256=digest))
        staged.reservation.update(spec=staged.spec, paired=staged.provenance)
        self.staged = staged
        self.analysis_mac = bytes.fromhex(staged.provenance.analysis_peer.analysis_mac.replace(":", ""))
        self.simulator_mac = bytes.fromhex(staged.provenance.simulator_peer.simulator_mac.replace(":", ""))

    def transcript(self, *, failed=False):
        rows = []
        packets = []
        count = 3 if failed else ATTEMPT_COUNT
        for index in range(count):
            port, transaction = attempt_identity(index)
            query = frame(build_query(transaction), client_port=port)
            reply = dns(transaction=transaction, flags=0x8400, answers=(A_RECORD,))
            packets.append(self.simulator_mac + self.analysis_mac + query[12:])
            if index != 4:
                received = frame(reply, client_port=port, response=True)
                packets.append(self.analysis_mac + self.simulator_mac + received[12:])
            start = index * 700_000_000
            cutoff = start + ATTEMPT_WINDOW_NS
            outcome = {1: "deadline", 2: "late", 4: "deadline"}.get(index, "datagram")
            time = {"deadline": cutoff, "late": cutoff + 50, "datagram": start + 300}[outcome]
            rows.append([index, port, transaction, start, start + 100, cutoff, start + 200, time, outcome,
                         None if outcome == "deadline" else b64encode(reply).decode("ascii")])
        exit_code = int(failed)
        terminal = {"end_ns": rows[-1][7] + 1, "attempts": count, "exit_code": exit_code, "error": "receive" if failed else None}
        stdout = b"".join(encode_line(row) for row in ({"profile": PROFILE, "origin_ns": 1_000}, *rows, terminal))
        trace = (
            b'72 1760001000.000000 execve("/usr/bin/python3.14", ["/usr/bin/python3.14", "-I", "-S", "-B", '
            b'"/fixture/paired_dns_measurement.py"], NULL) = 0\n'
            + f"72 1760001001.500000 +++ exited with {exit_code} +++\n".encode("ascii")
        )
        recorded = supervisor._Capture(outcome="exited", returncode=exit_code)
        recorded.stdout.append(stdout)
        recorded.trace.append(trace)
        raw = BytesIO()
        supervisor._emit(raw, recorded, prefix=supervisor._NETWORK_PREFIX)
        return result(raw.getvalue()), tuple(packets)

    def seal(self, run_id=_BASELINE, *, failed=False, drops=0, include_capture=True, replay_of=None):
        staged = self.staged
        source = (None if replay_of is None else replay_of.manifest.run.experiment_id)
        pin = (None if replay_of is None else replay_of.manifest.sha256)
        staged.store.reserve(run_id, **staged.reservation, dns_scope=_SCOPE,
                             replay_of=source, replay_source_manifest_sha256=pin)
        admission = replace(staged._host_admission(run_id=run_id, host_boot_id=NAMESPACE.boot_id), capture_scope=_SCOPE)
        staged.store.stage_simulator_readiness(run_id, staged.prefix, host_admission=admission)
        analysis, packets = self.transcript(failed=failed)
        observed = staged.store.stage_capture(run_id, analysis)
        self.assertEqual((observed.exit_code, observed.evidence_status), (int(failed), EvidenceStatus.COMPLETE))
        if include_capture:
            staged.store.stage_dns_capture(run_id, envelope(
                capture(*packets), run_id=run_id, kernel_packets=len(packets) + drops, kernel_drops=drops,
            ))
        return staged.store.publish(staged.terminal(run_id=run_id, outcome=Outcome.COMPLETED, exit_code=int(failed)))

    def read(self, bundle):
        return verify_paired_dns_measurement(bundle, manifest_sha256=bundle.manifest.sha256)

    def reseal(self, bundle, *, changed_artifact=None, change_exit_locator=False, extra_dns_source=False):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        manifest = bundle.manifest
        metadata = manifest.run.to_dict()
        alternate = {"id": "alternate-network", "version": "1"}
        if extra_dns_source:
            metadata["collectors"].append(alternate)
        writer = EvidenceWriter(root, metadata)
        for artifact in manifest.artifacts:
            with bundle.open_artifact(artifact.artifact_id) as reader:
                raw = reader.read()
            if artifact.artifact_id == changed_artifact:
                raw = raw.replace(b'"exit_code":0', b'"exit_code":1')
            writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(raw))
        events = bundle.events()
        process_start = next(event for event in events if event.event_type is EventType.PROCESS_START)
        for event in events:
            value = event.to_dict()
            if change_exit_locator and event.event_type is EventType.FIXTURE_EXIT:
                value["raw_ref"] = process_start.raw_ref.to_dict()
            writer.add_event(value)
        if extra_dns_source:
            query = next(event for event in events if event.event_type is EventType.DNS_QUERY)
            raw = bundle.inspect(query.raw_ref)
            writer.add_artifact("alternate-query", alternate["id"], BytesIO(raw))
            writer.add_event({**query.to_dict(), "collector": alternate, "event_id": "alternate-dns-query",
                              "source_sequence": 1, "raw_ref": RawReference("alternate-query", 0, len(raw)).to_dict()})
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=[scope.to_dict() for scope in manifest.coverage],
            limitations=list(manifest.limitations),
        )
        rebuilt = EvidenceBundle.open(root, manifest.run.experiment_id)
        rebuilt.verify()
        return rebuilt

    def test_managed_spool_readback_cli_and_replay_share_verified_originals(self):
        bundle = self.seal()
        report = self.read(bundle)
        self.assertEqual((report["observed_before_cutoff"], report["elapsed_receive_cutoffs"], report["late_datagrams"]), (5, 2, 1))
        self.assertEqual(report["manifest_sha256"], bundle.manifest.sha256)
        self.assertEqual(report["capture_completeness"], "unknown")
        self.assertIn(b"CHAMELEON_SIMULATOR_LINK", bundle.inspect(RawReference.from_mapping(report["simulator_link"])))
        for index, row in enumerate(report["attempts"]):
            self.assertEqual(json.loads(bundle.inspect(RawReference.from_mapping(row["guest_receipt"])))[0], index)
            _, transaction = attempt_identity(index)
            self.assertTrue(bundle.inspect(RawReference.from_mapping(row["tap_query"])).endswith(build_query(transaction)))
        self.assertIsNotNone(report["attempts"][1]["tap_response"])
        self.assertIsNone(report["attempts"][4]["tap_response"])
        self.assertEqual(report["attempts"][0]["guest_elapsed_bounds_ns"], (200, 300))

        cli_out, cli_err = StringIO(), StringIO()
        with redirect_stdout(cli_out), redirect_stderr(cli_err):
            status = main(["evidence", "verify-paired-dns-measurement", str(self.staged.root), _BASELINE,
                           "--manifest-sha256", bundle.manifest.sha256])
        self.assertEqual((status, cli_err.getvalue()), (0, ""))
        self.assertEqual(json.loads(cli_out.getvalue()), {"ok": True, **json.loads(json.dumps(report))})
        candidate = self.seal(_CANDIDATE, replay_of=bundle)
        self.assertEqual(verify_replay_bundles(bundle, candidate)["source"]["manifest_sha256"], bundle.manifest.sha256)
        self.assertTrue(compare_bundles([bundle], [candidate]).to_dict()["findings"])

    def test_refuses_unselected_manifest_and_resealed_receipt_or_exit_changes(self):
        original = self.seal()
        with patch.object(original, "verify") as read_events:
            with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, "selected digest"):
                verify_paired_dns_measurement(original, manifest_sha256="a" * 64)
            read_events.assert_not_called()
        candidate = self.seal(_CANDIDATE)
        for forged, reason in ((self.reseal(original, changed_artifact="fixture-stdout"), "original console frames"),
                               (self.reseal(original, change_exit_locator=True), "events or coverage")):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, reason):
                    self.read(forged)
                with self.assertRaises(ReplayError):
                    prepare_bundle_replay(forged)
                with self.assertRaises(ComparisonError):
                    compare_bundles([forged], [candidate])

    def test_analysis_with_capture_drops_or_explicit_failure_remains_replayable(self):
        dropped = self.seal(drops=1)
        failed = self.seal(_CANDIDATE, failed=True)
        for bundle, reason in ((dropped, "drops or incomplete"), (failed, "complete guest")):
            with self.subTest(reason=reason):
                self.assertEqual(prepare_bundle_replay(bundle).fixture_sha256, self.staged.spec.fixture_sha256)
                with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, reason):
                    self.read(bundle)

    def test_readback_replay_and_comparison_refuse_foreign_packet_observations(self):
        forged = self.reseal(self.seal(), extra_dns_source=True)
        with self.assertRaisesRegex(NetworkSmokeStoreError, "reviewed packet collector"):
            self.read(forged)
        with self.assertRaises(ReplayError):
            prepare_bundle_replay(forged)
        with self.assertRaises(ComparisonError):
            compare_bundles([forged], [self.seal(_CANDIDATE)])

    def test_requires_enrolled_dns_capture_and_an_original_sealed_packet_sample(self):
        for options in ({}, {"dns_scope": _SCOPE, "include_tcp": True}):
            with self.subTest(options=options), self.assertRaisesRegex(NetworkSmokeStoreError, "DNS-only capture"):
                self.staged.store.reserve(_BASELINE, **self.staged.reservation, **options)
        missing = self.seal(include_capture=False)
        with self.assertRaisesRegex(NetworkSmokeStoreError, "capture artifacts"):
            self.read(missing)
        with self.assertRaises(ReplayError):
            prepare_bundle_replay(missing)
