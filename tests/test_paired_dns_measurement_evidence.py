# SPDX-License-Identifier: GPL-3.0-or-later
"""Publish synthetic managed captures and verify the full measurement readback."""

from base64 import b64encode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.events import EventType, RawReference
from chameleon.network_frames import UdpFrame, _checksum, _encode_udp_frame
from chameleon.network_smoke_enrollment import (
    NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256, SimulatorNeighborEnrollment,
)
from chameleon.network_smoke_store import NetworkSmokeStoreError
from chameleon.paired_dns_measurement_evidence import PairedDnsMeasurementEvidenceError, verify_paired_dns_measurement
from chameleon.paired_dns_measurement_protocol import (
    ATTEMPT_COUNT, ATTEMPT_WINDOW_NS, PROFILE, TERMINAL_CLIENT_PORT, TERMINAL_TRANSACTION_ID, attempt_identity, build_query, encode_line,
)
from chameleon.paired_dns_study import PairedDnsStudyError, compare_paired_dns_study
from chameleon.paired_dns_study_plan import decode_paired_dns_study_plan
from chameleon.paired_qdisc_console import encode_paired_qdisc_sample
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.replay_verification import verify_replay_bundles
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.simulation import ANALYSIS_ADDRESS, DNS_PORT, SIMULATOR_ADDRESS, compile_simulation
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_dns_terminal import SimulatorDnsAttemptIngress, SimulatorDnsTerminalObservation
from chameleon.simulator_qdisc_sample import SimulatorQdiscSample
from chameleon.worlds import validate_world
from fixtures import blackout_smoke_supervisor as supervisor
from test_network_smoke_evidence import result
from test_paired_dns_capture_evidence import NAMESPACE, SOCKET, capture, envelope
from test_paired_dns_measurement import udp_checksum_frame
import test_paired_network_smoke_store as paired_fixture
from test_paired_qdisc_console import _NAMESPACE, _OBSERVATION, _listing
from test_pcap import A_RECORD, dns, frame
from test_simulator_dns_terminal import PARTIAL
from test_simulator_netem import listing, shaped
from test_simulator_paired_console import link_frame, ready_frame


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

    def query_frame(self, port, transaction):
        return _encode_udp_frame(UdpFrame(
            self.analysis_mac, self.simulator_mac, ANALYSIS_ADDRESS, SIMULATOR_ADDRESS,
            port, DNS_PORT, build_query(transaction),
        ))

    def transcript(self, *, failed=False, queue=False, no_replies=False):
        rows = []
        packets = []
        count = 3 if failed else ATTEMPT_COUNT
        for index in range(count):
            port, transaction = attempt_identity(index)
            reply = dns(transaction=transaction, flags=0x8400, answers=(A_RECORD,))
            packets.append(self.query_frame(port, transaction))
            if not no_replies and index != 4:
                received = frame(reply, client_port=port, response=True)
                packets.append(self.analysis_mac + self.simulator_mac + received[12:])
            start = index * 700_000_000
            cutoff = start + ATTEMPT_WINDOW_NS
            outcome = "deadline" if no_replies else {1: "deadline", 2: "late", 4: "deadline"}.get(index, "datagram")
            time = {"deadline": cutoff, "late": cutoff + 50, "datagram": start + 300}[outcome]
            rows.append([index, port, transaction, start, start + 100, cutoff, start + 200, time, outcome,
                         None if outcome == "deadline" else b64encode(reply).decode("ascii")])
        exit_code = int(failed)
        terminal = {"end_ns": rows[-1][7] + 1, "attempts": count, "exit_code": exit_code, "error": "receive" if failed else None}
        stdout = b"".join(encode_line(row) for row in ({"profile": PROFILE, "origin_ns": 1_000}, *rows, terminal))
        script = b"paired_dns_qdisc_measurement.py" if queue else b"paired_dns_measurement.py"
        trace = (
            b'72 1760001000.000000 execve("/usr/bin/python3.14", ["/usr/bin/python3.14", "-I", "-S", "-B", '
            + b'"/fixture/' + script + b'"], NULL) = 0\n'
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

    @staticmethod
    def changed_ip_ttl(frame):
        header = bytearray(frame[14:34])
        header[8] -= 1
        header[10:12] = b"\0\0"
        header[10:12] = _checksum(bytes(header)).to_bytes(2, "big")
        return frame[:14] + bytes(header) + frame[34:]

    def seal_queue(
        self, run_id=_BASELINE, *, change_ingress=False, permanent=True, full_loss=False, no_replies=False,
        ingress_indices=None, changed_attempt=None, first_tap_checksum=None, terminal_reply=False,
    ):
        staged = self.staged
        provenance = staged.provenance
        digest = NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256
        boot, peer, analysis = provenance.simulator_boot, provenance.simulator_peer, provenance.analysis_peer
        observation = _OBSERVATION
        if full_loss:
            settings = boot.world.settings()
            settings["name"] = "custom"
            settings["network"].update(packet_loss_percent=100, loss_seed=7)
            world = validate_world(settings)
            boot = enroll_simulator_boot(world, boot.pins)
            peer = replace(peer, boot_enrollment_sha256=boot.sha256)
            observation = replace(
                observation, plan=compile_simulation(world).netem, qdisc_kind="netem", qdisc_handle="1:",
                observed_seed=7, raw_qdisc=listing(shaped(delay=0, loss=100)),
            )
        neighbor = SimulatorNeighborEnrollment(peer.simulator_mac, peer.link_policy_sha256)
        staged.world = boot.world
        staged.spec = replace(staged.spec, fixture_sha256=digest, world_sha256=boot.world.sha256)
        staged.provenance = replace(
            provenance, simulator_boot=boot, simulator_peer=peer,
            analysis_image=replace(
                provenance.analysis_image, fixture_sha256=digest,
                dns_qdisc_simulator_neighbor_sha256=neighbor.sha256 if permanent else None,
            ),
            simulator_image=replace(
                provenance.simulator_image, dns_qdisc_analysis_peer_sha256=analysis.sha256,
                dns_qdisc_permanent_neighbors=True if permanent else None,
                enrollment_sha256=boot.sha256, peer_enrollment_sha256=peer.sha256,
            ),
        )
        staged.reservation.update(spec=staged.spec, paired=staged.provenance, world=staged.world)
        tap = self.query_frame(TERMINAL_CLIENT_PORT, TERMINAL_TRANSACTION_ID)
        ingress = tap[:40] + PARTIAL[40:42] + tap[42:]
        if change_ingress:
            ingress = self.changed_ip_ttl(ingress)
        observed = None
        if ingress_indices is not None:
            observations = []
            for index in ingress_indices:
                query = self.query_frame(*attempt_identity(index))
                wire = query[:40] + PARTIAL[40:42] + query[42:]
                if index == changed_attempt:
                    wire = self.changed_ip_ttl(wire)
                observations.append(SimulatorDnsAttemptIngress(index, wire, 120 + index))
            observed = tuple(observations)
        first = SimulatorQdiscSample(_NAMESPACE, 100, 110, _listing(observation.raw_qdisc))
        counters = {"drops": 9} if full_loss and no_replies else {"bytes_count": 400, "packets": 4, "drops": 3}
        last = SimulatorQdiscSample(_NAMESPACE, 300, 310, _listing(observation.raw_qdisc, **counters))
        args = {"boot": boot, "peer": peer, "analysis": analysis, "observation": observation}
        before = encode_paired_qdisc_sample("before", sample=first, ingress=() if observed is not None else None, **args)
        after = encode_paired_qdisc_sample(
            "after", sample=last, terminal=SimulatorDnsTerminalObservation(ingress, 200), ingress=observed, **args,
        )
        staged.prefix = link_frame(observation.raw_qdisc, boot=boot, peer=peer) + before + ready_frame(boot)
        staged.store.reserve(run_id, **staged.reservation, dns_scope=_SCOPE, capture_qdisc=True)
        admission = replace(
            staged._host_admission(run_id=run_id, host_boot_id=NAMESPACE.boot_id, retain_role_identities=True),
            capture_scope=_SCOPE,
        )
        staged.store.stage_simulator_readiness(run_id, staged.prefix, host_admission=admission)
        captured, packets = self.transcript(queue=True, no_replies=no_replies)
        if first_tap_checksum is not None:
            first_query = packets[0]
            packets = (first_query[:40] + first_tap_checksum + first_query[42:], *packets[1:])
        staged.store.stage_capture(run_id, captured)
        packets = [*packets, tap]
        if terminal_reply:
            answer = dns(transaction=TERMINAL_TRANSACTION_ID, flags=0x8400, answers=(A_RECORD,))
            raw = frame(answer, client_port=TERMINAL_CLIENT_PORT, response=True)
            packets.append(udp_checksum_frame(self.analysis_mac + self.simulator_mac + raw[12:], "partial"))
        staged.store.stage_dns_capture(run_id, envelope(capture(*packets), run_id=run_id, kernel_packets=len(packets)))
        console = staged.prefix + b"\n" + after
        staged.store.stage_qdisc_capture(run_id, ConsoleCaptureResult(
            console, CaptureEnd.EOF, len(console), admission.role_identities[1].output,
        ))
        return staged.store.publish(staged.terminal(run_id=run_id))

    def test_terminal_wire_links_the_sealed_queue_brackets(self):
        bundle = self.seal_queue()
        self._check_generic_readback(bundle, EventType.FIXTURE_EXIT)
        report = self.read(bundle)
        window = report["queue_window"]
        self.assertEqual(report["attempt_count"], 8)
        self.assertEqual(window["neighbor_mode"], "permanent")
        self.assertEqual(window["delta"], {"bytes_count": 400, "packets": 4, "drops": 3})
        self.assertNotEqual(window["terminal_query"]["tap_frame_sha256"], window["terminal_query"]["simulator_frame_sha256"])
        record = bundle.inspect(RawReference.from_mapping(window["after"]["record"]))
        self.assertTrue(record.startswith(b"CHAMELEON_PAIRED_QDISC_V2 "))

    def _checksums(self, bundle):
        return verify_paired_dns_measurement(bundle, manifest_sha256=bundle.manifest.sha256, include_query_checksums=True)

    def test_complete_checksum_report_resolves_each_response_including_cutoff_and_terminal(self):
        bundle = self.seal_queue(ingress_indices=(0, 2), terminal_reply=True)
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(["evidence", "verify-paired-dns-measurement", str(self.staged.root), _BASELINE,
                         "--manifest-sha256", bundle.manifest.sha256, "--include-checksums"])
        self.assertEqual((code, err.getvalue()), (0, ""))
        report = json.loads(out.getvalue())
        self.assertEqual(report["schema_version"], 4)
        self.assertNotIn("query_checksums", report)
        checks = report["checksums"]
        queries = self._checksums(bundle)["query_checksums"]
        for match, row, query in zip(report["attempts"], checks["attempts"], queries["attempts"], strict=True):
            self.assertEqual(row["index"], match["index"])
            self.assertEqual((row["tap_query"], row["simulator_ingress"]), (query["tap"], query["simulator"]))
            point = row["tap_response"]
            if match["index"] == 4:
                self.assertIsNone(point)
                continue
            self.assertEqual(point["record"], match["tap_response"])
            original = bundle.inspect(RawReference.from_mapping(point["record"]))[16:]
            self.assertEqual((point["frame_sha256"], point["form"]), (sha256(original).hexdigest(), "omitted"))
        self.assertEqual(report["attempts"][1]["guest_outcome"], "deadline")
        self.assertIsNotNone(checks["attempts"][1]["tap_response"])
        terminal = checks["terminal"]
        self.assertEqual(terminal["tap_query"], queries["terminal"]["tap"])
        self.assertEqual(terminal["simulator_ingress"], queries["terminal"]["simulator"])
        point = terminal["tap_response"]
        record = bundle.inspect(RawReference.from_mapping(point["record"]))
        self.assertEqual(point["form"], "partial")
        self.assertEqual(sha256(record[16:]).hexdigest(), point["frame_sha256"])
        self.assertEqual(int.from_bytes(record[58:60], "big"), TERMINAL_TRANSACTION_ID)

    def test_checksum_report_preserves_missing_responses_and_nonqueue_scope(self):
        plain = self.seal()
        report = verify_paired_dns_measurement(plain, manifest_sha256=plain.manifest.sha256, include_checksums=True)
        self.assertIsNone(report["checksums"]["terminal"])
        for attempt in report["checksums"]["attempts"]:
            self.assertIsNone(attempt["simulator_ingress"])
            self.assertEqual(attempt["tap_query"]["form"], "full")
        queue = self.seal_queue(_CANDIDATE, full_loss=True, no_replies=True, ingress_indices=(2,))
        report = verify_paired_dns_measurement(queue, manifest_sha256=queue.manifest.sha256, include_checksums=True)
        self.assertTrue(all(row["tap_response"] is None for row in report["checksums"]["attempts"]))
        self.assertIsNone(report["checksums"]["terminal"]["tap_response"])
        with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, "one DNS checksum"):
            verify_paired_dns_measurement(queue, manifest_sha256=queue.manifest.sha256, include_query_checksums=True,
                                          include_checksums=True)
        with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, "boolean"):
            verify_paired_dns_measurement(queue, manifest_sha256=queue.manifest.sha256, include_checksums=1)

    def test_query_checksum_cli_preserves_sparse_ingress_and_exact_frame_references(self):
        indices = (0, 2, 7)
        bundle = self.seal_queue(ingress_indices=indices)
        original = self.read(bundle)
        self.assertEqual(original["schema_version"], 2)
        self.assertNotIn("query_checksums", original)
        report = self._checksums(bundle)
        self.assertEqual(report["schema_version"], 3)
        self.assertEqual(report["queue_window"], original["queue_window"])
        self.assertEqual(report["attempts"], original["attempts"])
        checksums = report["query_checksums"]
        self.assertEqual([row["index"] for row in checksums["attempts"]], list(range(ATTEMPT_COUNT)))
        window = original["queue_window"]
        for row in [*checksums["attempts"], checksums["terminal"]]:
            index = row.get("index")
            if index is None:
                expected = self.query_frame(TERMINAL_CLIENT_PORT, TERMINAL_TRANSACTION_ID)
                reference = window["terminal_query"]["tap_record"]
            else:
                expected = self.query_frame(*attempt_identity(index))
                reference = original["attempts"][index]["tap_query"]
            point = row["tap"]
            self.assertEqual(point["record"], reference)
            self.assertEqual(bundle.inspect(RawReference.from_mapping(point["record"]))[16:], expected)
            self.assertEqual((point["form"], point["frame_sha256"]), ("full", sha256(expected).hexdigest()))
            if index is not None and index not in indices:
                self.assertIsNone(row["simulator"])
                continue
            point = row["simulator"]
            self.assertEqual(point["record"], window["after"]["record"])
            partial = expected[:40] + PARTIAL[40:42] + expected[42:]
            self.assertIn(b64encode(partial), bundle.inspect(RawReference.from_mapping(point["record"])))
            self.assertEqual((point["form"], point["frame_sha256"]), ("partial", sha256(partial).hexdigest()))

        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(["evidence", "verify-paired-dns-measurement", str(self.staged.root), _BASELINE,
                         "--manifest-sha256", bundle.manifest.sha256, "--include-query-checksums"])
        self.assertEqual((code, err.getvalue()), (0, ""))
        self.assertEqual(json.loads(out.getvalue()), {"ok": True, **json.loads(json.dumps(report))})
        self.assertEqual(self.read(bundle), original)

    def test_legacy_query_checksums_keep_partial_tap_and_unobserved_simulator_attempts(self):
        report = self._checksums(self.seal_queue(first_tap_checksum=PARTIAL[40:42]))
        checksums = report["query_checksums"]
        self.assertNotIn("attempt_ingress", report["queue_window"])
        self.assertEqual([row["tap"]["form"] for row in checksums["attempts"]], ["partial"] + ["full"] * (ATTEMPT_COUNT - 1))
        self.assertTrue(all(row["simulator"] is None for row in checksums["attempts"]))
        self.assertEqual(checksums["terminal"]["simulator"]["form"], "partial")

    def test_query_checksums_reject_invalid_tap_even_without_a_simulator_observation(self):
        bundle = self.seal_queue(ingress_indices=(1, 7), first_tap_checksum=b"\0\0")
        self.assertEqual(self.read(bundle)["queue_window"]["attempt_ingress"]["observed_count"], 2)
        with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, "UDP checksum"):
            self._checksums(bundle)

    def test_query_checksums_require_queue_profile(self):
        bundle = self.seal()
        self.assertEqual(self.read(bundle)["schema_version"], 1)
        with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, "queue measurement"):
            self._checksums(bundle)
        with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, "boolean"):
            verify_paired_dns_measurement(bundle, manifest_sha256=bundle.manifest.sha256, include_query_checksums=1)

    def test_full_loss_queue_report_requires_cutoffs_and_preserves_aggregate_drops(self):
        bundle = self.seal_queue(full_loss=True, no_replies=True, ingress_indices=tuple(range(ATTEMPT_COUNT)))
        report = self.read(bundle)
        self.assertEqual(report["full_loss_control"], {
            "status": "expected-observations", "guest_cutoffs": 8, "tap_attempt_replies": 0,
            "tap_terminal_reply": False, "aggregate_queue_drops": 9, "simulator_queries_observed": 8,
        })
        queue = report["queue_window"]
        self.assertEqual(queue["delta"]["drops"], 9)
        ingress = queue["attempt_ingress"]
        record = bundle.inspect(RawReference.from_mapping(ingress["simulator_record"]))
        self.assertTrue(record.startswith(b"CHAMELEON_PAIRED_QDISC_V3 "))
        self.assertEqual([row["index"] for row in ingress["observations"]], list(range(ATTEMPT_COUNT)))
        for item in ingress["observations"]:
            original = bundle.inspect(RawReference.from_mapping(item["tap_query"]))
            self.assertEqual(original[16:], self.query_frame(*attempt_identity(item["index"])))

    def test_full_loss_report_counts_sparse_simulator_ingress_as_incomplete(self):
        report = self.read(self.seal_queue(full_loss=True, no_replies=True, ingress_indices=(0, 2, 4, 7)))
        self.assertEqual(report["full_loss_control"]["status"], "simulator-ingress-incomplete")
        self.assertEqual(report["full_loss_control"]["simulator_queries_observed"], 4)
        self.assertEqual([item["index"] for item in report["queue_window"]["attempt_ingress"]["observations"]], [0, 2, 4, 7])

    def test_full_loss_report_marks_legacy_ingress_unavailable(self):
        report = self.read(self.seal_queue(full_loss=True, no_replies=True))
        self.assertEqual(report["full_loss_control"]["status"], "requires-simulator-ingress")
        self.assertIsNone(report["full_loss_control"]["simulator_queries_observed"])
        self.assertNotIn("attempt_ingress", report["queue_window"])

    def test_scheduled_ingress_rejects_a_valid_frame_from_a_different_tap_path(self):
        bundle = self.seal_queue(ingress_indices=(0, 5), changed_attempt=5)
        with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, "DNS attempt 5 differs"):
            self.read(bundle)

    def test_initial_scheduled_ingress_profile_requires_the_reciprocal_neighbor_mode(self):
        with self.assertRaisesRegex(NetworkSmokeStoreError, "Scheduled simulator DNS ingress requires the permanent-neighbor profile"):
            self.seal_queue(permanent=False, ingress_indices=())

    def test_full_loss_report_with_dynamic_neighbors_preserves_the_legacy_observations(self):
        report = self.read(self.seal_queue(permanent=False, full_loss=True, no_replies=True))
        self.assertEqual(report["queue_window"]["neighbor_mode"], "dynamic")
        self.assertEqual(report["full_loss_control"]["status"], "requires-permanent-neighbors")

    def test_full_loss_report_surfaces_a_retained_reply_as_unexpected(self):
        report = self.read(self.seal_queue(full_loss=True))
        self.assertEqual(report["full_loss_control"]["status"], "unexpected-observations")
        self.assertEqual(report["full_loss_control"]["tap_attempt_replies"], 7)

    def test_queue_study_does_not_treat_a_neighbor_mode_change_as_shaping(self):
        reference = self.seal_queue()
        shaped = self.__class__()
        self.addCleanup(shaped.doCleanups)
        shaped.setUp()
        candidate = shaped.seal_queue(_CANDIDATE, permanent=False, full_loss=True, no_replies=True)
        plan = decode_paired_dns_study_plan({"version": 1, **{
            label: {
                "world_sha256": run.manifest.run.to_dict()["world_sha256"],
                "runs": [{"experiment_id": run.manifest.run.experiment_id, "manifest_sha256": run.manifest.sha256}],
            } for label, run in (("reference", reference), ("shaped", candidate))
        }})
        with self.assertRaisesRegex(PairedDnsStudyError, "same DNS neighbor mode"):
            compare_paired_dns_study(plan, reference_root=self.staged.root, shaped_root=shaped.staged.root)

    def test_terminal_wire_refuses_a_resealed_ip_header_change(self):
        bundle = self.seal_queue(change_ingress=True)
        with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, "differs between the analysis TAP and simulator console"):
            self.read(bundle)

    def test_terminal_wire_bundle_refuses_an_unreviewed_process_collector(self):
        bundle = self.reseal(self.seal_queue(), extra_event=EventType.PROCESS_START)
        with self.assertRaisesRegex(PairedDnsMeasurementEvidenceError, "reviewed DNS measurement collector roster"):
            self.read(bundle)

    def reseal(self, bundle, *, changed_artifact=None, change_exit_locator=False, extra_event=None):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        manifest = bundle.manifest
        metadata = manifest.run.to_dict()
        alternate = {"id": "alternate-network", "version": "1"}
        if extra_event is not None:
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
        if extra_event is not None:
            event = next(event for event in events if event.event_type is extra_event)
            raw = bundle.inspect(event.raw_ref)
            writer.add_artifact("alternate-source", alternate["id"], BytesIO(raw))
            writer.add_event({**event.to_dict(), "collector": alternate, "event_id": "alternate-observation",
                              "source_sequence": 1, "raw_ref": RawReference("alternate-source", 0, len(raw)).to_dict()})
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

    @staticmethod
    def _invoke(bundle, action, *args):
        run_id = bundle.manifest.run.experiment_id
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(["evidence", action, str(bundle._path.parent), run_id, *args,
                         "--manifest-sha256", bundle.manifest.sha256])
        return code, out.getvalue(), err.getvalue()

    def test_generic_readers_reject_resealed_dns_measurement_observations(self):
        original = self.seal()
        exit_id = next(event.event_id for event in original.verify() if event.event_type is EventType.FIXTURE_EXIT)
        for change in (
            {"changed_artifact": "fixture-stdout"}, {"change_exit_locator": True}, {"extra_event": EventType.PROCESS_START},
        ):
            forged = self.reseal(original, **change)
            api = ResearchAPI(forged._path.parent)
            for action, args in (("verify", ()), ("inspect", (exit_id,))):
                with self.subTest(change=change, command=action):
                    code, out, err = self._invoke(forged, action, *args)
                    self.assertEqual(code, 1)
                    self.assertEqual(out, "")
                    self.assertIs(json.loads(err)["ok"], False)
            for reader, args in ((api.events, ()), (api.inspect, (exit_id,))):
                with self.subTest(change=change, reader=reader.__name__):
                    with self.assertRaises(ResearchAPIError) as failure:
                        reader(_BASELINE, *args, manifest_sha256=forged.manifest.sha256)
                    self.assertIs(failure.exception.problem, ResearchProblem.UNAVAILABLE)

    def _check_generic_readback(self, bundle, kind):
        run_id, pin = bundle.manifest.run.experiment_id, bundle.manifest.sha256
        code, out, err = self._invoke(bundle, "verify")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["evidence_status"], bundle.manifest.evidence_status.value)
        api = ResearchAPI(self.staged.root)
        page = api.events(run_id, manifest_sha256=pin)
        self.assertEqual(page.events, bundle.verify())
        self.assertEqual(page.observed_absence, ())
        if kind is None:
            self.assertEqual(page.events, ())
            return
        event, = (item for item in page.events if item.event_type is kind)
        encoded = b64encode(bundle.inspect(event.raw_ref)).decode("ascii")
        code, out, err = self._invoke(bundle, "inspect", event.event_id)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["raw_base64"], encoded)
        self.assertEqual(api.inspect(run_id, event.event_id, manifest_sha256=pin).data, encoded)

    def test_interrupted_dns_run_keeps_independent_packets_without_a_complete_console(self):
        staged = self.staged
        cases = ((b"partial boot", True), (None, True), (b"partial boot", False), (None, False))
        for number, (prefix, tap) in enumerate(cases, start=1):
            with self.subTest(prefix=prefix, tap=tap):
                run_id = str(number) * 32
                staged.store.reserve(run_id, **staged.reservation, dns_scope=_SCOPE)
                admission = replace(staged._host_admission(run_id=run_id, host_boot_id=NAMESPACE.boot_id), capture_scope=_SCOPE)
                staged.store.stage_simulator_readiness(run_id, staged.prefix, host_admission=admission)
                if prefix is not None:
                    staged.store.stage_capture(run_id, result(prefix), interrupted=True)
                if tap:
                    packet = self.query_frame(*attempt_identity(0))
                    staged.store.stage_dns_capture(run_id, envelope(capture(packet), run_id=run_id, kernel_packets=1))
                bundle = staged.store.publish(staged.terminal(
                    run_id=run_id, outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE,
                ))
                if prefix is None:
                    self.assertNotIn("network-smoke-console", {item.artifact_id for item in bundle.manifest.artifacts})
                else:
                    code, out, err = self._invoke(bundle, "inspect-network-smoke-console")
                    self.assertEqual((code, err), (0, ""))
                    self.assertEqual(json.loads(out)["raw_base64"], b64encode(prefix).decode("ascii"))
                self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL if tap else EvidenceStatus.UNAVAILABLE)
                self._check_generic_readback(bundle, EventType.DNS_QUERY if tap else None)
                with self.assertRaises(PairedDnsMeasurementEvidenceError):
                    self.read(bundle)

    def test_readback_replay_and_comparison_refuse_foreign_packet_observations(self):
        forged = self.reseal(self.seal(), extra_event=EventType.DNS_QUERY)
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
        self._check_generic_readback(missing, EventType.FIXTURE_EXIT)
        with self.assertRaisesRegex(NetworkSmokeStoreError, "capture artifacts"):
            self.read(missing)
        with self.assertRaises(ReplayError):
            prepare_bundle_replay(missing)
