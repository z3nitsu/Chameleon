# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise managed DNS staging and publication with synthetic capture bytes."""

import unittest
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

from chameleon import network_smoke_store as storage, smoke_evidence
from chameleon.collection import ingest_dns_pcap
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.comparison_verification import ReportVerificationError, verify_comparison_report
from chameleon.config import decode_json_object
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, EvidenceError, canonical_json
from chameleon.events import EventType, RawReference
from chameleon.fixture_receipts import FixtureId
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.pcap import PCAP_COLLECTOR
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.worlds import load_world
from test_network_smoke_definition import BOOT as ANALYSIS_BOOT, PAIRED_IMAGE, PEER as ANALYSIS_PEER, inputs
from test_network_smoke_evidence import result, transcript
from test_network_smoke_store import DEPLOYMENT, EXAMPLES, RUN
from test_paired_dns_capture_evidence import NAMESPACE, SOCKET, auxdata, capture, envelope, tcp_control
import test_paired_network_smoke_store as startup_fixture
from test_pcap import A_RECORD, dns, frame
from test_simulator_paired_console import link_frame, ready_frame
from test_simulator_paired_definition import BOOT, BOOT_POLICY, IMAGE, PEER, bind


_SCOPE = (NAMESPACE, SOCKET.ifindex)
_CANDIDATE = "d" * 32
_PROFILE_RUNS = ((False, RUN, _CANDIDATE), (True, "e" * 32, "f" * 32))


def _peer_frame(payload, *, response=False):
    raw = frame(payload, response=response)
    analysis = bytes.fromhex(ANALYSIS_PEER.analysis_mac.replace(":", ""))
    simulator = bytes.fromhex(PEER.simulator_mac.replace(":", ""))
    return (analysis + simulator if response else simulator + analysis) + raw[12:]


class PairedDnsCaptureStoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store = storage.NetworkSmokeEvidenceStore(self.root)
        self.stage = self.root / ".network-smoke" / RUN
        analysis_binding, _ = inputs(paired=True)
        provenance = storage.PairedNetworkSmokeProvenance(
            deployment_sha256=DEPLOYMENT, pair_enrollment_sha256="3" * 64,
            analysis=storage.PairedNetworkSmokeRole.from_binding(analysis_binding, ANALYSIS_BOOT),
            simulator=storage.PairedNetworkSmokeRole.from_binding(bind(), BOOT_POLICY),
            analysis_image=PAIRED_IMAGE, analysis_peer=ANALYSIS_PEER, simulator_image=IMAGE, simulator_boot=BOOT, simulator_peer=PEER,
        )
        self.world = provenance.simulator_boot.world
        self.spec = RunSpec(FixtureId.NETWORK, NETWORK_SMOKE_FIXTURE_SHA256, self.world.sha256, self.world.timeout_seconds)
        self.reservation = {
            "spec": self.spec, "world": self.world, "lab_binding_sha256": DEPLOYMENT, "vm_uuid": analysis_binding.domain_uuid,
            "snapshot_name": analysis_binding.snapshot_name, "baseline_sha256": analysis_binding.snapshot_xml_sha256,
            "paired": provenance, "dns_scope": _SCOPE,
        }
        self.prefix = link_frame() + ready_frame()
        self.query = _peer_frame(dns())
        self.reply = _peer_frame(dns(flags=0x8400, answers=(A_RECORD,)), response=True)
        self.evidence = envelope(capture(self.query, self.reply), run_id=RUN, kernel_packets=4, kernel_drops=1)

    def reserve(self, *, run_id=RUN, **changes):
        self.store.reserve(run_id, **(self.reservation | changes))

    def prepare(self, *, run_id=RUN, analysis=True, host_admission=None, **changes):
        self.reserve(run_id=run_id, **changes)
        self.store.stage_simulator_readiness(run_id, self.prefix, host_admission=host_admission)
        if analysis:
            self.store.stage_capture(run_id, result(transcript(0)[0]))

    def _publish_packet_run(self, run_id, *, include_tcp=False, retain_capture=True, host_admission=None):
        self.prepare(run_id=run_id, include_tcp=include_tcp, host_admission=host_admission)
        if retain_capture:
            frames = (self.query, self.reply)
            if include_tcp:
                frames = (
                    self.query, self.query[:12] + tcp_control(0x02, 10)[12:],
                    self.reply[:12] + tcp_control(0x12, 30, 11, reply=True)[12:],
                    self.reply, self.query[:12] + tcp_control(0x10, 11, 31)[12:],
                )
            evidence = envelope(capture(*frames), run_id=run_id, include_tcp=include_tcp)
            self.store.stage_dns_capture(run_id, evidence)
        return self.store.publish(self.terminal(run_id=run_id))

    def terminal(self, **changes):
        return replace(RunRecord(
            RUN, "paired-analysis-lab", DEPLOYMENT, self.spec, "2026-12-08T00:00:00Z", "2026-12-08T00:00:02Z",
            Outcome.COMPLETED, 0, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, True, True,
        ), **changes)

    def dns_coverage(self, bundle):
        return [item for item in bundle.manifest.coverage if item.collector_id == PCAP_COLLECTOR.id]

    def test_completed_run_seals_both_raw_artifacts_and_only_partial_dns_scopes(self):
        self.prepare()
        self.store.stage_dns_capture(RUN, self.evidence)
        self.assertEqual(decode_json_object((self.stage / "reservation.json").read_bytes())["schema_version"], 3)
        self.assertEqual((self.stage / "paired-dns.stage").read_bytes(), self.evidence.metadata_bytes + self.evidence.pcap)
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        self.assertEqual(reopened.observation(RUN).evidence_status, EvidenceStatus.COMPLETE)
        record = self.terminal()
        self.assertIsNone(reopened.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        bundle = reopened.publish(record)
        self.assertEqual(dict(bundle.manifest.run.collectors)[PCAP_COLLECTOR.id], PCAP_COLLECTOR.version)
        self.assertEqual(storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE), self.evidence)
        for name, expected in ((storage.DNS_PCAP_ARTIFACT, self.evidence.pcap),
                               (storage.DNS_METADATA_ARTIFACT, self.evidence.metadata_bytes)):
            self.assertEqual(bundle.inspect(RawReference(name, 0, len(expected))), expected)
        self.assertEqual([item.status for item in self.dns_coverage(bundle)], [CoverageStatus.PARTIAL, CoverageStatus.PARTIAL])
        events = [event for event in bundle.verify() if event.collector == PCAP_COLLECTOR]
        self.assertEqual([event.event_type for event in events], [EventType.DNS_QUERY, EventType.DNS_RESPONSE])
        for event, packet in zip(events, (self.query, self.reply), strict=True):
            self.assertEqual(bundle.inspect(event.raw_ref)[16:], packet)
        reopened.stage_dns_capture(RUN, self.evidence)
        with self.assertRaisesRegex(EvidenceError, "differs"):
            reopened.stage_dns_capture(RUN, replace(self.evidence, kernel_packets=10))

    def test_extended_receipt_survives_staging_restart_and_publication_for_both_profiles(self):
        for tcp, run_id, _ in _PROFILE_RUNS:
            with self.subTest(tcp=tcp):
                self.prepare(run_id=run_id, include_tcp=tcp)
                frames = (self.query, self.reply) * 32
                observed = envelope(
                    capture(*frames), run_id=run_id, include_tcp=tcp,
                    packet_auxdata=(auxdata(self.query, 9), auxdata(self.reply, 129)) * 32,
                )
                self.assertGreater(len(observed.metadata_bytes), 2048)
                self.store.stage_dns_capture(run_id, observed)
                reopened = storage.NetworkSmokeEvidenceStore(self.root)
                bundle = reopened.publish(self.terminal(run_id=run_id))
                retained = storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE, include_tcp=tcp)
                self.assertEqual(retained, observed)
                name = storage.TRANSPORT_METADATA_ARTIFACT if tcp else storage.DNS_METADATA_ARTIFACT
                self.assertEqual(bundle.inspect(RawReference(name, 0, len(observed.metadata_bytes))), observed.metadata_bytes)

    def test_resealed_receipt_with_swapped_auxiliary_frame_extents_fails_managed_verification(self):
        self.prepare()
        records = (auxdata(self.query, 9), auxdata(self.reply, 129))
        observed = replace(self.evidence, packet_auxdata=records)
        self.store.stage_dns_capture(RUN, observed)
        bundle = self.store.publish(self.terminal())
        changed = decode_json_object(observed.metadata_bytes)
        changed["packet_auxdata_hex"] = b"".join(reversed(records)).hex()
        altered = self._reseal(bundle, artifact_replacements={storage.DNS_METADATA_ARTIFACT: canonical_json(changed) + b"\n"})
        events = altered.verify()
        with self.assertRaisesRegex(EvidenceError, "DNS capture evidence is invalid"):
            storage.verify_paired_packet_events(altered, verified_events=events)

    def test_selected_missing_is_unavailable_and_cannot_be_added_after_publication(self):
        self.prepare()
        bundle = self.store.publish(self.terminal())
        self.assertEqual(dict(bundle.manifest.run.collectors)[PCAP_COLLECTOR.id], "1")
        self.assertEqual([item.status for item in self.dns_coverage(bundle)], [CoverageStatus.UNAVAILABLE] * 2)
        self.assertTrue(any("selected and no capture" in text for text in bundle.manifest.limitations))
        self.assertEqual([item for item in bundle.manifest.artifacts if item.collector_id == PCAP_COLLECTOR.id], [])
        with self.assertRaisesRegex(EvidenceError, "after paired evidence publication"):
            self.store.stage_dns_capture(RUN, self.evidence)
        with self.assertRaisesRegex(EvidenceError, "lacks the two reviewed"):
            storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE)

    def test_combined_profile_cannot_seal_or_replay_a_dns_only_capture(self):
        with self.assertRaisesRegex(EvidenceError, "explicit paired packet scope"):
            self.reserve(dns_scope=None, include_tcp=True)
        self.reserve(include_tcp=True)
        self.assertEqual(decode_json_object((self.stage / "reservation.json").read_bytes())["schema_version"], 4)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        self.store.stage_capture(RUN, result(transcript(0)[0]))
        with self.assertRaisesRegex(EvidenceError, "reserved protocol scope"):
            self.store.stage_dns_capture(RUN, self.evidence)
        self.assertFalse((self.stage / "paired-dns.stage").exists())
        combined = replace(self.evidence, include_tcp=True)
        self.store.stage_dns_capture(RUN, combined)
        bundle = storage.NetworkSmokeEvidenceStore(self.root).publish(self.terminal())
        self.assertEqual(dict(bundle.manifest.run.collectors)[PCAP_COLLECTOR.id], "2")
        self.assertEqual([(item.event_type, item.status) for item in self.dns_coverage(bundle)], [
            (EventType.CONNECTION_ATTEMPT, CoverageStatus.UNAVAILABLE), (EventType.CONNECTION_OUTCOME, CoverageStatus.UNAVAILABLE),
            (EventType.DNS_QUERY, CoverageStatus.PARTIAL), (EventType.DNS_RESPONSE, CoverageStatus.PARTIAL),
        ])
        self.assertEqual(bundle.inspect(RawReference(storage.TRANSPORT_PCAP_ARTIFACT, 0, len(combined.pcap))), combined.pcap)
        with self.assertRaisesRegex(EvidenceError, "optional DNS capture collector"):
            storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE)
        self.assertEqual(storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE, include_tcp=True), combined)

    def test_header_only_retains_capture_without_positive_or_absence_claim(self):
        self.prepare(analysis=False)
        empty = envelope(capture(), run_id=RUN, kernel_packets=2, kernel_drops=2)
        self.store.stage_dns_capture(RUN, empty)
        record = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(self.store.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        bundle = self.store.publish(record)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.UNAVAILABLE)
        self.assertEqual(bundle.verify(), ())
        self.assertEqual([item.status for item in self.dns_coverage(bundle)], [CoverageStatus.UNAVAILABLE] * 2)
        self.assertEqual(storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE), empty)

    def test_dns_only_interrupted_run_promotes_to_partial_with_one_positive_scope(self):
        self.prepare(analysis=False)
        observed = envelope(capture(self.query), run_id=RUN)
        self.store.stage_dns_capture(RUN, observed)
        record = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIs(self.store.publish_terminal(record, Budget(RUN, monotonic() + 5)), EvidenceStatus.PARTIAL)
        bundle = self.store.publish(record)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
        self.assertEqual([item.status for item in self.dns_coverage(bundle)], [CoverageStatus.PARTIAL, CoverageStatus.UNAVAILABLE])
        self.assertEqual([event.event_type for event in bundle.verify()], [EventType.DNS_QUERY])
        self.assertIsNone(bundle.manifest.exit_code)

    def test_dns_requires_matching_reservation_scope_run_and_prior_startup(self):
        for scope in ([NAMESPACE, SOCKET.ifindex], (NAMESPACE, True), (NAMESPACE, 0), (None, 1)):
            with self.subTest(scope=scope), self.assertRaisesRegex(EvidenceError, "namespace and analysis interface"):
                self.reserve(dns_scope=scope)
        blackout = load_world(EXAMPLES / "blackout.v1.json")
        with self.assertRaisesRegex(EvidenceError, "requires a paired"):
            self.reserve(world=blackout, spec=replace(self.spec, world_sha256=blackout.sha256), paired=None)
        self.reserve()
        with self.assertRaisesRegex(EvidenceError, "earlier simulator startup"):
            self.store.stage_dns_capture(RUN, self.evidence)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        with self.assertRaisesRegex(EvidenceError, "evidence is invalid"):
            self.store.stage_dns_capture(RUN, replace(self.evidence, run_id="e" * 32))
        foreign = replace(SOCKET, ifindex=SOCKET.ifindex + 1)
        wrong = replace(self.evidence, before=replace(self.evidence.before, identity=foreign),
                        after=replace(self.evidence.after, identity=foreign))
        with self.assertRaisesRegex(EvidenceError, "reserved namespace and interface scope"):
            self.store.stage_dns_capture(RUN, wrong)
        self.assertFalse((self.stage / "paired-dns.stage").exists())

    def test_refuses_valid_pcap_with_a_foreign_ethernet_peer(self):
        self.prepare(analysis=False)
        foreign = self.query[:6] + b"\x02\x10\x01\x01\x01\x99" + self.query[12:]
        observed = envelope(capture(foreign), run_id=RUN)
        self.assertEqual(len(observed.normalize(artifact_id=storage.DNS_PCAP_ARTIFACT).events), 1)
        with self.assertRaisesRegex(EvidenceError, "paired DNS capture evidence is invalid"):
            self.store.stage_dns_capture(RUN, observed)
        self.assertFalse((self.stage / "paired-dns.stage").exists())

    def test_original_paired_profile_stays_version_two_without_dns_collector(self):
        self.reserve(dns_scope=None)
        self.assertEqual(decode_json_object((self.stage / "reservation.json").read_bytes())["schema_version"], 2)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        with self.assertRaisesRegex(EvidenceError, "enrolled paired capture selection"):
            self.store.stage_dns_capture(RUN, self.evidence)
        bundle = self.store.publish(self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE))
        self.assertNotIn(PCAP_COLLECTOR.id, dict(bundle.manifest.run.collectors))

    def test_stage_retry_retains_exact_envelope_and_tamper_blocks_publication(self):
        self.prepare(analysis=False)
        path = self.stage / "paired-dns.stage"
        with patch.object(smoke_evidence, "_sync_directory", side_effect=OSError("lost staging acknowledgement")):
            with self.assertRaisesRegex(EvidenceError, "durably stage"):
                self.store.stage_dns_capture(RUN, self.evidence)
        original = path.read_bytes()
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        reopened.stage_dns_capture(RUN, self.evidence)
        self.assertEqual(path.read_bytes(), original)
        path.write_bytes(original[:-1] + bytes((original[-1] ^ 1,)))
        with self.assertRaisesRegex(EvidenceError, "DNS capture evidence is invalid"):
            reopened.publish(self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.PARTIAL))
        self.assertFalse((self.root / RUN).exists())

    def test_sealed_reader_rejects_resealed_changed_dns_record_and_scope(self):
        self.prepare()
        self.store.stage_dns_capture(RUN, self.evidence)
        bundle = self.store.publish(self.terminal())
        with self.assertRaisesRegex(EvidenceError, "reserved namespace and interface scope"):
            storage.read_paired_dns_capture_evidence(bundle, expected_scope=(NAMESPACE, SOCKET.ifindex + 1))
        changed = self._reseal(bundle, change="payload")
        with self.assertRaisesRegex(EvidenceError, "sealed DNS records or coverage differ"):
            storage.read_paired_dns_capture_evidence(changed, expected_scope=_SCOPE)

    def _reseal(self, bundle, *, change=None, kind=EventType.DNS_QUERY, artifact_replacements=None, extra_limitations=()):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        manifest = bundle.manifest
        metadata = manifest.run.to_dict()
        source = PCAP_COLLECTOR.id
        alias = "alternate-packet-source" if change == "alias" else source
        names = {artifact.artifact_id: f"alias-{artifact.artifact_id}" for artifact in manifest.artifacts
                 if artifact.collector_id == source and change == "alias"}
        if change == "alias":
            for collector in metadata["collectors"]:
                if collector["id"] == source:
                    collector["id"] = alias
        writer = EvidenceWriter(root, metadata)
        for artifact in manifest.artifacts:
            if artifact_replacements is not None and artifact.artifact_id in artifact_replacements:
                data = artifact_replacements[artifact.artifact_id]
            else:
                with bundle.open_artifact(artifact.artifact_id) as stream:
                    data = stream.read()
            collector = alias if artifact.collector_id == source else artifact.collector_id
            writer.add_artifact(names.get(artifact.artifact_id, artifact.artifact_id), collector, BytesIO(data))
        for event in bundle.verify():
            data = event.to_dict()
            if event.collector.id == source:
                data["collector"]["id"] = alias
                data["raw_ref"]["artifact_id"] = names.get(event.raw_ref.artifact_id, event.raw_ref.artifact_id)
                if event.event_type is kind:
                    if change == "payload" and kind is EventType.DNS_QUERY:
                        data["payload"]["name"] = "altered.test"
                    if change == "payload" and kind is EventType.CONNECTION_ATTEMPT:
                        data["payload"]["destination_port"] += 1
                    if change == "locator":
                        data["raw_ref"]["offset"] += 1
                        data["raw_ref"]["length"] -= 1
            writer.add_event(data)
        coverage = []
        for item in manifest.coverage:
            if item.collector_id == source:
                item = replace(item, collector_id=alias, artifact_id=names.get(item.artifact_id, item.artifact_id))
                if item.event_type is kind:
                    if change == "coverage":
                        item = replace(item, status=CoverageStatus.COMPLETE)
                    if change == "omit-coverage":
                        continue
            coverage.append(item.to_dict())
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=coverage, limitations=[*manifest.limitations, *extra_limitations],
        )
        changed = EvidenceBundle.open(root, manifest.run.experiment_id)
        changed.verify()
        return changed

    def test_completed_managed_capture_cannot_also_claim_no_capture(self):
        for include_tcp, baseline_id, candidate_id in _PROFILE_RUNS:
            baseline = self._publish_packet_run(baseline_id, include_tcp=include_tcp)
            candidate = self._publish_packet_run(candidate_id, include_tcp=include_tcp)
            for marker in (
                "Managed DNS capture was selected and no capture was committed.",
                "Managed packet capture was selected and no capture was committed.",
            ):
                with self.subTest(include_tcp=include_tcp, marker=marker):
                    changed = self._reseal(candidate, extra_limitations=(marker,))
                    with self.assertRaises(storage.NetworkSmokeStoreError):
                        storage.read_paired_packet_sample(changed, expected_scope=_SCOPE)
                    with self.assertRaises(ComparisonError):
                        compare_bundles((baseline,), (changed,))

    def test_strict_comparison_replays_dns_and_combined_transport_events(self):
        for include_tcp, baseline_id, candidate_id in _PROFILE_RUNS:
            with self.subTest(include_tcp=include_tcp):
                baseline = self._publish_packet_run(baseline_id, include_tcp=include_tcp)
                candidate = self._publish_packet_run(candidate_id, include_tcp=include_tcp)
                report = compare_bundles((baseline,), (candidate,)).to_dict()
                findings = [item for item in report["findings"] if item["collector_id"] == PCAP_COLLECTOR.id]
                expected = {"dns-query", "dns-response"}
                if include_tcp:
                    expected |= {"connection-attempt", "connection-outcome"}
                self.assertEqual({item["event_type"] for item in findings}, expected)
                self.assertTrue(all(item["classification"] == "observed-in-both" for item in findings))
                self.assertTrue(any("Collection scope and clock labels are recorded declarations" in text
                                    for text in report["limitations"]))

                kind = EventType.CONNECTION_ATTEMPT if include_tcp else EventType.DNS_QUERY
                for change in ("payload", "locator", "coverage"):
                    with self.subTest(change=change), self.assertRaisesRegex(ComparisonError, "Evidence verification failed"):
                        compare_bundles((baseline,), (self._reseal(candidate, change=change, kind=kind),))

    def test_replay_checks_retained_packet_locators_and_unavailable_coverage(self):
        for include_tcp, baseline_id, candidate_id in _PROFILE_RUNS:
            with self.subTest(include_tcp=include_tcp):
                original = self._publish_packet_run(baseline_id, include_tcp=include_tcp)
                missing = self._publish_packet_run(candidate_id, include_tcp=include_tcp, retain_capture=False)
                for bundle in (original, missing):
                    self.assertEqual(prepare_bundle_replay(bundle).source_manifest_sha256, bundle.manifest.sha256)
                kind = EventType.CONNECTION_ATTEMPT if include_tcp else EventType.DNS_QUERY
                for altered in (self._reseal(original, change="locator", kind=kind), self._reseal(missing, change="omit-coverage")):
                    with self.subTest(run=altered.manifest.run.experiment_id), self.assertRaises(ReplayError):
                        prepare_bundle_replay(altered, manifest_sha256=altered.manifest.sha256)

    def test_strict_comparison_keeps_only_exact_packet_no_capture_coverage(self):
        for include_tcp, baseline_id, candidate_id in _PROFILE_RUNS:
            with self.subTest(include_tcp=include_tcp):
                baseline = self._publish_packet_run(baseline_id, include_tcp=include_tcp)
                candidate = self._publish_packet_run(candidate_id, include_tcp=include_tcp, retain_capture=False)
                self.assertEqual([item.status for item in self.dns_coverage(candidate)],
                                 [CoverageStatus.UNAVAILABLE] * (4 if include_tcp else 2))
                outcomes = compare_bundles((baseline,), (candidate,)).to_dict()["findings"]
                findings = [item for item in outcomes if item["collector_id"] == PCAP_COLLECTOR.id]
                self.assertEqual(len(findings), 4 if include_tcp else 2)
                self.assertTrue(all(item["classification"] == "indeterminate" for item in findings))
                with self.assertRaisesRegex(ComparisonError, "Evidence verification failed"):
                    compare_bundles((baseline,), (self._reseal(candidate, change="omit-coverage"),))

    def test_strict_comparison_refuses_aliased_paired_packet_collectors(self):
        for include_tcp, baseline_id, candidate_id in _PROFILE_RUNS:
            with self.subTest(include_tcp=include_tcp):
                baseline, candidate = (
                    self._reseal(self._publish_packet_run(run_id, include_tcp=include_tcp), change="alias")
                    for run_id in (baseline_id, candidate_id)
                )
                with self.assertRaisesRegex(ComparisonError, "Evidence verification failed"):
                    compare_bundles((baseline,), (candidate,))

    def test_unpaired_generic_pcap_remains_comparable_without_a_paired_envelope(self):
        metadata = self._publish_packet_run(RUN).manifest.run.to_dict()
        metadata.update(collectors=[PCAP_COLLECTOR.to_dict()], required_coverage=[])
        root = self.root / "generic"
        root.mkdir()
        bundles = []
        for run_id in (RUN, _CANDIDATE):
            writer = EvidenceWriter(root, metadata | {"experiment_id": run_id})
            ingest_dns_pcap(writer, self.evidence.pcap, artifact_id="generic-pcap")
            writer.seal(ended_at="2026-12-08T00:00:02Z", outcome="failed", exit_code=None, cleanup="verified",
                        coverage=[], limitations=[])
            bundles.append(EvidenceBundle.open(root, run_id))
        report = compare_bundles(bundles[:1], bundles[1:]).to_dict()
        self.assertEqual({item["event_type"] for item in report["findings"]}, {"dns-query", "dns-response"})
        self.assertEqual({item["classification"] for item in report["findings"]}, {"observed-in-both"})

    def test_saved_report_with_current_manifest_pin_rejects_a_resealed_packet_locator(self):
        baseline = self._publish_packet_run(RUN)
        candidate = self._publish_packet_run(_CANDIDATE)
        report_path = self.root / "comparison.json"
        report = compare_bundles((baseline,), (candidate,)).to_dict()
        with patch("chameleon.comparison.verify_paired_packet_events"):
            legacy = compare_bundles((baseline,), (candidate,)).to_dict()
        self.assertEqual(canonical_json(report), canonical_json(legacy))
        report_path.write_bytes(canonical_json(legacy) + b"\n")
        self.assertEqual(verify_comparison_report(report_path, self.root).kind, "strict")

        altered = self._reseal(candidate, change="locator")
        report["candidate"]["runs"][0]["manifest_sha256"] = altered.manifest.sha256
        report_path.write_bytes(canonical_json(report) + b"\n")
        with self.assertRaisesRegex(ReportVerificationError, "Evidence required by the report failed verification"):
            verify_comparison_report(report_path, self.root, candidate_root=altered._path.parent)

    def test_strict_comparison_checks_recorded_tap_scope_and_legacy_host_boot_identity(self):
        startup = startup_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(startup.doCleanups)
        startup.setUp()
        startup.prefix = self.prefix
        for scoped, baseline_id, candidate_id in _PROFILE_RUNS:
            with self.subTest(scoped=scoped):
                bundles = []
                for run_id in (baseline_id, candidate_id):
                    admission = startup._host_admission(run_id=run_id, host_boot_id=NAMESPACE.boot_id)
                    if scoped:
                        admission = replace(admission, capture_scope=_SCOPE)
                    bundles.append(self._publish_packet_run(run_id, host_admission=admission))
                compare_bundles(bundles[:1], bundles[1:])

                evidence = envelope(capture(self.query, self.reply), run_id=candidate_id)
                wrong_namespace = NAMESPACE if scoped else replace(NAMESPACE, boot_id="a" * 8 + "-1234-4234-8234-123456789abc")
                wrong_socket = replace(SOCKET, ifindex=SOCKET.ifindex + 1) if scoped else SOCKET
                wrong = replace(
                    evidence, before=replace(evidence.before, namespace=wrong_namespace, identity=wrong_socket),
                    after=replace(evidence.after, namespace=wrong_namespace, identity=wrong_socket),
                    closed=replace(evidence.closed, namespace=wrong_namespace),
                )
                altered = self._reseal(bundles[1], artifact_replacements={storage.DNS_METADATA_ARTIFACT: wrong.metadata_bytes})
                if scoped:
                    with self.assertRaisesRegex(EvidenceError, "reserved namespace and interface scope"):
                        storage.read_paired_dns_capture_evidence(altered)
                with self.assertRaisesRegex(ComparisonError, "Evidence verification failed") as failure:
                    compare_bundles(bundles[:1], (altered,))
                expected = "namespace and interface scope" if scoped else "capture boot identity differs"
                self.assertIn(expected, str(failure.exception.__cause__))

    def test_selected_scope_is_immutable_and_canonical_in_the_reservation(self):
        self.reserve()
        with self.assertRaisesRegex(EvidenceError, "differs"):
            self.reserve(dns_scope=(NAMESPACE, SOCKET.ifindex + 1))
        data = self.stage / "reservation.json"
        payload = decode_json_object(data.read_bytes())
        payload["dns_scope"]["unknown"] = True
        data.write_bytes(canonical_json(payload) + b"\n")
        with self.assertRaisesRegex(EvidenceError, "canonical enrollment"):
            self.store.stage_simulator_readiness(RUN, self.prefix)


if __name__ == "__main__":
    unittest.main()
