# SPDX-License-Identifier: GPL-3.0-or-later
"""Round-trip retained concurrent UDP evidence using synthetic provider facts."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import errno
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import udp_peer_probe_batch_packet as batch_packet
from chameleon import udp_peer_probe_packet as packet
from chameleon.__main__ import main
from chameleon.cgroup_workload_evidence import (
    CGROUP_WORKLOAD_ARTIFACT, MAX_CGROUP_WORKLOAD_BYTES, NativeCgroupWorkload, encode_cgroup_workload,
)
from chameleon.config import decode_json_object
from chameleon.controller import Budget, RunCancelled
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_environment import validate_network_environment
from chameleon.network_frames import ArpRequest, decode_network_frame, encode_arp_reply
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOwner
from chameleon.qemu_ethernet_environment import EthernetDelivery, EthernetExchange
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from chameleon.qemu_native_launcher import NativeQemuExit
from chameleon.qemu_udp_peer_batch import NativeUdpProbeBatchResult, NativeUdpProbePair
from chameleon.qemu_udp_peer_qualification import NativeUdpProbeResult
from chameleon.qemu_udp_probe_config import _configuration
from chameleon.udp_peer_probe_capture import project_udp_peer_probe_trace
from chameleon.udp_peer_probe_console import find_udp_peer_receiver_started
from chameleon.udp_peer_probe_enrollment import (
    CONTROL_PAYLOAD, CONTROL_PORT, DENIED_PAYLOAD, PROBE_PAYLOAD, RECEIVER_PORT, SENDER_PORT,
    compile_udp_peer_probe, enrolled_udp_payload,
)
from chameleon.udp_peer_probe_evidence import verify_udp_peer_probe_evidence
from test_cgroup_workload_evidence import snapshot
from test_network_dns_port import arp_request
from test_qemu_udp_probe_config import _document
from test_udp_peer_probe_evidence import packet as udp_frame, transcript


RUN = "a" * 32
BOOT = "00000000-0000-0000-0000-000000000100"


def _json(data):
    return canonical_json(data) + b"\n"


def _probes(plan, instance):
    return compile_udp_peer_probe(plan, sender="sender", receiver="receiver", sender_mac="02:00:00:00:00:01",
                                  receiver_mac="02:00:00:00:00:02", instance_id=instance)


def _pair(instance, first_id, *, physical_instance=None):
    topology, document = _document()
    plan = validate_network_environment(topology)
    for index, probe in enumerate(_probes(plan, instance), first_id):
        guest = document[probe.role]
        guest["port"]["instance_id"] = instance
        guest["port"]["attachment"]["segment_id"] = f"{physical_instance or instance}-{probe.role}"
        guest["domain_uuid"] = f"00000000-0000-0000-0000-{index:012x}"
        guest["image"]["udp_probe_sha256"] = probe.sha256
        guest["image"]["archive_sha256"] = f"{index:064x}"
        guest["boot_artifacts"]["initrd"]["sha256"] = guest["image"]["archive_sha256"]
    config = _configuration(document, plan)
    return NativeUdpProbePair(config.environment, config.sender, config.receiver)


def _retained(pair, first_id, *, tagged=True):
    environment = pair.environment
    sender, receiver = pair.sender.guest.port, pair.receiver.guest.port
    sender_probe, receiver_probe = _probes(environment.plan, environment.instance_id if tagged else None)
    router = EthernetPeerRouter(environment, (sender, receiver))
    created = []
    for port, probe, base, source, destination in (
        (sender, sender_probe, PROBE_PAYLOAD, SENDER_PORT, RECEIVER_PORT),
        (receiver, receiver_probe, DENIED_PAYLOAD, RECEIVER_PORT, SENDER_PORT),
        (receiver, receiver_probe, CONTROL_PAYLOAD, RECEIVER_PORT, CONTROL_PORT),
    ):
        frame = udp_frame(port, probe.local_address, probe.peer_address, source, destination, enrolled_udp_payload(base, probe))
        route = router.route(port, frame)
        delivery = None if route is None else EthernetDelivery(port, route.egress, route.decision, route.kind, route.frame)
        created.append(EthernetExchange(port, frame, delivery))
    capture = EthernetServiceResult(
        environment.instance_id, "ports-closed", None,
        (EthernetPortCapture(sender, tuple(created[:1]), True, (40,)),
         EthernetPortCapture(receiver, tuple(created[1:]), True, (45, 50))),
        False, 10, 100, environment.plan.sha256,
    )
    sender_routes, receiver_routes = (compile_scoped_guest_routes(environment.plan, probe.role, port.guest_mac.hex(":"))
                                     for probe, port in ((sender_probe, sender), (receiver_probe, receiver)))
    sender_console = transcript(sender_routes, sender_probe)
    receiver_console = transcript(receiver_routes, receiver_probe)
    prefix = receiver_console.partition(b"guest status\n")[0]
    started = find_udp_peer_receiver_started(prefix, routes=receiver_routes, probe=receiver_probe)
    trace = project_udp_peer_probe_trace(capture, environment=environment, sender=sender, receiver=receiver)
    evidence = verify_udp_peer_probe_evidence(environment, sender=sender, receiver=receiver, sender_console=sender_console,
                                              receiver_console=receiver_console, broker_trace=trace, tagged=tagged)
    # Launch order follows the journal's member keys, independent of exit serialization.
    ticks = {"receiver": 6000 + first_id, "sender": 6001 + first_id}
    exits = tuple(
        NativeQemuExit(
            BatchOwner(RUN, BOOT, BatchMember(environment.instance_id, guest.guest.port.attachment.machine_id,
                                             guest.guest.binding.domain_uuid), f"{index:032x}"),
            BatchGeneration(2000 + index, ticks[guest.guest.port.attachment.machine_id], f"{index:064x}"),
        )
        for index, guest in enumerate((pair.sender, pair.receiver), first_id)
    )
    return NativeUdpProbeResult(RUN, exits, started, prefix, receiver_console, sender_console, capture, trace, evidence)


class UdpPeerProbeBatchPacketTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.directory = self.root / RUN
        self.directory.mkdir()
        self.pairs = (_pair("alpha", 1), _pair("beta", 3))
        retained = tuple(_retained(pair, index) for pair, index in zip(self.pairs, (1, 3), strict=True))
        owners = tuple(pair.exits[role].owner.member for role in (1, 0) for pair in retained)
        self.result = NativeUdpProbeBatchResult(RUN, retained, tuple(zip(owners, (16, 20, 28, 30), strict=True)), 22)

    def prepare(self, *, pairs=None, result=None):
        return batch_packet._prepare_batch(RUN, self.pairs if pairs is None else pairs, self.result if result is None else result)

    def measured_result(self, *, exact_membership=False):
        guests = tuple(exit.generation for pair in self.result.pairs for exit in pair.exits)
        controller = frozenset({1234}) if exact_membership else None
        members = controller.union(guest.pid for guest in guests) if controller is not None else None
        workload = NativeCgroupWorkload(
            run_id=RUN, boot_id=BOOT, controller_pid=1234, guests=guests[::-1],
            before=snapshot(2, 4, 1, peak=700, usage=100, pids=controller),
            admitted=snapshot(12, 14, 5, peak=900, usage=124, pids=members),
            retired=snapshot(101, 106, 1, peak=1024, usage=183, pids=controller),
        )
        return replace(self.result, workload=workload)

    def make_packet(self, *, result=None):
        payloads, raw, report = self.prepare(result=result)
        for name, value in payloads.items():
            (self.directory / name).write_bytes(value)
        (self.directory / "complete.json").write_bytes(raw)
        return decode_json_object(raw), report

    def rewrite(self, marker, name, raw):
        (self.directory / name).write_bytes(raw)
        marker["artifacts"][name] = {"size_bytes": len(raw), "sha256": sha256(raw).hexdigest()}

    def install_marker(self, marker):
        (self.directory / "complete.json").write_bytes(_json(marker))

    def verify_cli(self, digest):
        argv = ["network", "verify-udp-probe-batch-packet", str(self.directory), "--manifest-sha256", digest]
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(argv)
        self.assertEqual((stdout if code else stderr).getvalue(), "")
        return code, json.loads((stderr if code else stdout).getvalue())

    def test_pinned_cli_and_python_replay_both_packet_versions(self):
        for result in (self.result, self.measured_result(exact_membership=True)):
            with self.subTest(measured=result.workload is not None):
                _, report = self.make_packet(result=result)
                digest = sha256((self.directory / "complete.json").read_bytes()).hexdigest()
                self.assertEqual(batch_packet.verify_udp_probe_batch_packet(self.directory, expected_manifest_sha256=digest), report)
                self.assertEqual(self.verify_cli(digest), (0, decode_json_object(_json({"ok": True, **report}))))

    def test_launch_ticks_can_tie_but_cannot_reverse_between_environments(self):
        marker, _ = self.make_packet()
        alpha = decode_json_object((self.directory / "alpha.exits.json").read_bytes())
        beta = decode_json_object((self.directory / "beta.exits.json").read_bytes())
        # Each pair remains valid in isolation. Alpha's sender launches just before beta's receiver.
        sender = alpha["exits"][0]["generation"]
        receiver = beta["exits"][1]["generation"]
        receiver["start_ticks"] = sender["start_ticks"]
        self.rewrite(marker, "beta.exits.json", _json(beta))
        self.install_marker(marker)
        batch_packet.verify_udp_probe_batch_packet(self.directory, expected_manifest_sha256=sha256(_json(marker)).hexdigest())

        receiver["start_ticks"] -= 1
        self.rewrite(marker, "beta.exits.json", _json(beta))
        self.install_marker(marker)
        with self.assertRaisesRegex(EvidenceError, "start ticks"):
            batch_packet.verify_udp_probe_batch_packet(self.directory, expected_manifest_sha256=sha256(_json(marker)).hexdigest())

    def test_matching_pin_still_requires_intact_artifacts(self):
        _, report = self.make_packet(result=self.measured_result(exact_membership=True))
        (self.directory / "beta.sender.raw").write_bytes(b"wrong bytes")
        with self.assertRaisesRegex(EvidenceError, "integrity verification"):
            batch_packet.verify_udp_probe_batch_packet(self.directory, expected_manifest_sha256=report["manifest_sha256"])

    def test_malformed_pin_precedes_reads_and_stale_pin_precedes_packet_replay(self):
        marker, report = self.make_packet()
        digest = report["manifest_sha256"]
        with patch.object(batch_packet, "_read_file") as read:
            for invalid in ("", "A" * 64, digest[:-1], digest + "\n", digest.encode(), True):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(EvidenceError, "lowercase manifest SHA-256"):
                    batch_packet.verify_udp_probe_batch_packet(self.directory, expected_manifest_sha256=invalid)
            code, failure = self.verify_cli("")
            self.assertEqual((code, failure["ok"]), (1, False))
            self.assertIn("lowercase manifest SHA-256", failure["error"])
            read.assert_not_called()

        self.install_marker(marker | {"receiver_barrier_ns": 23})
        self.assertEqual(batch_packet.verify_udp_probe_batch_packet(self.directory)["receiver_barrier_ns"], 23)
        with patch.object(batch_packet, "_verify_udp_batch_packet_contents") as replay:
            with self.assertRaisesRegex(EvidenceError, "recorded manifest SHA-256"):
                batch_packet.verify_udp_probe_batch_packet(self.directory, expected_manifest_sha256=digest)
            code, failure = self.verify_cli(digest)
            self.assertEqual((code, failure["ok"]), (1, False))
            self.assertIn("recorded manifest SHA-256", failure["error"])
            replay.assert_not_called()

    def test_pinned_packet_rechecks_the_marker_after_replay(self):
        marker, report = self.make_packet()
        verify = batch_packet._verify_udp_batch_packet_contents

        def change_after_replay(*args, **kwargs):
            result = verify(*args, **kwargs)
            self.install_marker(marker | {"receiver_barrier_ns": 23})
            return result

        with patch.object(batch_packet, "_verify_udp_batch_packet_contents", side_effect=change_after_replay):
            with self.assertRaisesRegex(EvidenceError, "changed during verification"):
                batch_packet.verify_udp_probe_batch_packet(self.directory, expected_manifest_sha256=report["manifest_sha256"])

    def test_reopens_both_pairs_and_preserves_original_artifact_locators(self):
        marker, report = self.make_packet()
        self.assertEqual(marker["instances"], ["alpha", "beta"])
        self.assertEqual((marker["version"], report["version"]), (1, 1))
        self.assertNotIn("workload_resources", report)
        self.assertNotIn(CGROUP_WORKLOAD_ARTIFACT, marker["artifacts"])
        self.assertFalse((self.directory / CGROUP_WORKLOAD_ARTIFACT).exists())
        self.assertEqual(report, batch_packet.verify_udp_probe_batch_packet(self.directory))
        self.assertEqual(report["scope"], batch_packet.BATCH_UDP_PROBE_SCOPE)
        self.assertEqual((report["window_start_ns"], report["receiver_barrier_ns"], report["window_end_ns"]), (10, 22, 100))
        self.assertEqual([row["machine_id"] for row in report["resume_ack_ns"]], ["receiver", "receiver", "sender", "sender"])
        self.assertEqual(report["manifest_sha256"], sha256((self.directory / "complete.json").read_bytes()).hexdigest())
        for retained, row in zip(self.result.pairs, report["pairs"], strict=True):
            trace = (self.directory / row["artifacts"]["broker.jsonl"]).read_bytes()
            self.assertEqual(trace, retained.broker_trace)
            self.assertEqual(row["traffic_tag_sha256"], retained.evidence.traffic_tag_sha256)
            self.assertEqual([trace[item["offset"]:item["offset"] + item["length"]] for item in row["exchanges"]],
                             trace.splitlines(keepends=True))
        with self.assertRaises(EvidenceError):
            packet.verify_udp_probe_packet(self.directory)

    def test_measured_v2_packet_preserves_exact_workload_bytes_and_verified_summary(self):
        for version, membership in ((1, "count-only"), (2, "exact-pid-set")):
            with self.subTest(workload_version=version):
                result = self.measured_result(exact_membership=version == 2)
                marker, report = self.make_packet(result=result)
                self.assertEqual((marker["version"], report["version"]), (2, 2))
                raw = (self.directory / CGROUP_WORKLOAD_ARTIFACT).read_bytes()
                self.assertEqual(raw, encode_cgroup_workload(result.workload))
                self.assertEqual(decode_json_object(raw)["schema_version"], version)
                digest = sha256(raw).hexdigest()
                self.assertEqual(marker["artifacts"][CGROUP_WORKLOAD_ARTIFACT], {"sha256": digest, "size_bytes": len(raw)})
                self.assertEqual(report["workload_resources"], {
                    "scope": "native-udp-batch-cgroup-v2", "scope_sha256": "d" * 64, "guest_count": 4,
                    "membership_verification": membership,
                    "window_start_ns": 2, "window_end_ns": 106, "cpu_usage_delta_usec": 83,
                    "memory_peak_before_bytes": 700, "lifetime_memory_peak_bytes": 1024,
                    "peak_increased_during_observation": True,
                    "artifact": CGROUP_WORKLOAD_ARTIFACT, "artifact_sha256": digest,
                })
                self.assertEqual(batch_packet.verify_udp_probe_batch_packet(self.directory), report)

    def test_rehashed_batch_rejects_one_argument_digest_shared_across_environments(self):
        for result in (self.result, self.measured_result(exact_membership=True)):
            with self.subTest(measured=result.workload is not None):
                marker, report = self.make_packet(result=result)
                digest = report["pairs"][0]["recorded_clean_exits"][0]["generation"]["argv_sha256"]
                exits = decode_json_object((self.directory / "beta.exits.json").read_bytes())
                generation = exits["exits"][0]["generation"]
                self.assertNotEqual(generation["argv_sha256"], digest)
                generation["argv_sha256"] = digest
                self.rewrite(marker, "beta.exits.json", _json(exits))
                if result.workload is not None:
                    workload = decode_json_object((self.directory / CGROUP_WORKLOAD_ARTIFACT).read_bytes())
                    guest = next(row for row in workload["guests"] if row["pid"] == generation["pid"])
                    guest["argv_sha256"] = digest
                    self.rewrite(marker, CGROUP_WORKLOAD_ARTIFACT, _json(workload))
                self.install_marker(marker)
                pin = sha256(_json(marker)).hexdigest()
                with self.assertRaisesRegex(EvidenceError, "argument digest"):
                    batch_packet.verify_udp_probe_batch_packet(self.directory, expected_manifest_sha256=pin)

    def test_rehashed_same_count_workload_cannot_substitute_an_exited_guest_pid(self):
        marker, _ = self.make_packet(result=self.measured_result(exact_membership=True))
        workload = decode_json_object((self.directory / CGROUP_WORKLOAD_ARTIFACT).read_bytes())
        member = workload["guests"][0]["pid"]
        reads = workload["admitted"]["membership"]
        for boundary, original in reads.items():
            reads[boundary] = original.replace(f"{member}\n", "9999\n")
        self.rewrite(marker, CGROUP_WORKLOAD_ARTIFACT, _json(workload))
        self.install_marker(marker)
        with self.assertRaisesRegex(EvidenceError, "expected phase roster"):
            batch_packet.verify_udp_probe_batch_packet(self.directory)

    def test_rehashed_workload_must_match_raw_counters_exit_generations_and_resume_window(self):
        for target, modify, diagnostic in (
            (CGROUP_WORKLOAD_ARTIFACT, lambda data: data["retired"].update(cpu_usage_usec=184), "observation counters"),
            ("beta.exits.json", lambda data: data["exits"][0]["generation"].update(start_ticks=9999), "guest generation"),
            (CGROUP_WORKLOAD_ARTIFACT, lambda data: data["admitted"].update(window_end_ns=17), "bracket native broker"),
        ):
            with self.subTest(diagnostic=diagnostic):
                marker, _ = self.make_packet(result=self.measured_result())
                data = decode_json_object((self.directory / target).read_bytes())
                modify(data)
                self.rewrite(marker, target, _json(data))
                self.install_marker(marker)
                with self.assertRaisesRegex(EvidenceError, diagnostic):
                    batch_packet.verify_udp_probe_batch_packet(self.directory)

        measured = self.measured_result()
        invalid = replace(measured.workload, admitted=measured.workload.admitted | {"window_end_ns": 17})
        output = packet._UdpProbePacketOutput([], 1000, RUN, (0, 0))
        with patch.object(output, "_recheck"), patch.object(output, "_publish_prepared") as publish:
            with self.assertRaisesRegex(EvidenceError, "bracket native broker"):
                batch_packet.publish_udp_probe_batch_packet(output, self.pairs, replace(measured, workload=invalid))
            publish.assert_not_called()

    def test_workload_artifact_inventory_depends_strictly_on_version_and_declared_bound(self):
        legacy, _ = self.make_packet()
        self.install_marker(legacy | {"version": 2})
        with self.assertRaisesRegex(EvidenceError, "artifact inventory"):
            batch_packet.verify_udp_probe_batch_packet(self.directory)

        measured, _ = self.make_packet(result=self.measured_result())
        for version in (1, 3, True):
            with self.subTest(version=version):
                self.install_marker(measured | {"version": version})
                with self.assertRaises(EvidenceError):
                    batch_packet.verify_udp_probe_batch_packet(self.directory)
        measured["artifacts"][CGROUP_WORKLOAD_ARTIFACT]["size_bytes"] = MAX_CGROUP_WORKLOAD_BYTES + 1
        self.install_marker(measured)
        with self.assertRaisesRegex(EvidenceError, "invalid size or digest"):
            batch_packet.verify_udp_probe_batch_packet(self.directory)

    def test_public_publisher_claims_one_output_and_passes_exact_prepared_bytes(self):
        payloads, marker, report = self.prepare()
        output = packet._UdpProbePacketOutput([], 1000, RUN, (0, 0))
        with patch.object(output, "_recheck"), patch.object(output, "_publish_prepared") as publish:
            self.assertEqual(batch_packet.publish_udp_probe_batch_packet(output, self.pairs, self.result), report)
            publish.assert_called_once_with(payloads, marker, check_budget=None)
            with self.assertRaisesRegex(EvidenceError, "already attempted"):
                batch_packet.publish_udp_probe_batch_packet(output, self.pairs, self.result)

    def test_publication_binds_the_exact_marker_and_passes_the_cancellation_budget(self):
        _, marker, _ = self.prepare()
        output = packet._UdpProbePacketOutput([SimpleNamespace(fd=42)], 1000, RUN, (0, 0))
        cancellation = Event()
        budget = Budget(RUN, monotonic() + 5, cancellation)

        def bind(digest, device, inode):
            self.assertEqual((digest, device, inode), (sha256(marker).hexdigest(), 7, 11))
            write.assert_not_called()
            cancellation.set()

        with (
            patch.object(output, "_recheck"), patch.object(output, "_publication_identity", return_value=(7, 11)),
            patch.object(packet, "_write_new") as write,
            patch.object(output, "_require_names"),
        ):
            with self.assertRaises(RunCancelled):
                batch_packet.publish_udp_probe_batch_packet(output, self.pairs, self.result, bind_publication=bind, budget=budget)
        write.assert_not_called()

    def _stage_native_publication(self, name, result):
        root = self.root / name
        root.mkdir(mode=0o700)
        directory = root / RUN
        pin = {}

        def bind(digest, device, inode):
            self.assertEqual(tuple(directory.iterdir()), ())
            info = directory.stat()
            self.assertEqual((device, inode), (info.st_dev, info.st_ino))
            pin.update(manifest_sha256=digest, directory_device=device, directory_inode=inode)

        with packet.open_udp_probe_packet_output(root, owner_uid=os.geteuid(), run_id=RUN) as output, patch.object(
            packet, "_install_completion_marker", side_effect=OSError(errno.EIO, "scripted interrupted completion"),
        ):
            with self.assertRaisesRegex(OSError, "interrupted completion"):
                batch_packet.publish_udp_probe_batch_packet(
                    output, self.pairs, result, bind_publication=bind, budget=Budget(RUN, monotonic() + 5),
                )
        self.assertEqual(sha256((directory / "complete.pending").read_bytes()).hexdigest(), pin["manifest_sha256"])
        return root, pin

    def _resume_native_publication(self, root, pin):
        return batch_packet.resume_udp_probe_batch_packet(
            root, owner_uid=os.geteuid(), run_id=RUN, budget=Budget(RUN, monotonic() + 5), **pin,
        )

    @unittest.skipUnless(sys.platform == "linux", "Native publication requires Linux")
    def test_recovers_both_packet_versions_and_retries_the_original_completion_idempotently(self):
        for version, result in ((1, self.result), (2, self.measured_result(exact_membership=True))):
            with self.subTest(version=version):
                root, pin = self._stage_native_publication(f"resume-v{version}", result)
                directory = root / RUN
                expected_payloads, expected_marker, expected_report = self.prepare(result=result)
                with self.assertRaises(EvidenceError):
                    batch_packet.verify_udp_probe_batch_packet(directory)
                original_inode = (directory / "complete.pending").stat().st_ino
                self.assertEqual(self._resume_native_publication(root, pin), expected_report)
                self.assertEqual(batch_packet.verify_udp_probe_batch_packet(directory), expected_report)
                complete = directory / "complete.json"
                installed = complete.stat()
                self.assertEqual((expected_report["version"], installed.st_ino), (version, original_inode))
                self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()},
                                 {**expected_payloads, complete.name: expected_marker})
                self.assertEqual(self._resume_native_publication(root, pin), expected_report)
                self.assertEqual((complete.stat().st_ino, complete.stat().st_mtime_ns), (installed.st_ino, installed.st_mtime_ns))

    @unittest.skipUnless(sys.platform == "linux", "Native publication requires Linux")
    def test_recovery_refuses_a_wrong_directory_pin_or_torn_marker_or_pair_artifact(self):
        root, pin = self._stage_native_publication("torn-publication", self.measured_result(exact_membership=True))
        directory = root / RUN
        pending = directory / "complete.pending"
        marker = pending.read_bytes()
        with self.assertRaisesRegex(EvidenceError, "original private publication directory"):
            self._resume_native_publication(root, pin | {"directory_inode": pin["directory_inode"] + 1})
        pending.write_bytes(marker[:-1])
        with self.assertRaisesRegex(EvidenceError, "journal's pinned SHA-256"):
            self._resume_native_publication(root, pin)
        self.assertEqual(pending.read_bytes(), marker[:-1])
        pending.write_bytes(marker)
        artifact = directory / "beta.sender.raw"
        original = artifact.read_bytes()
        artifact.write_bytes(original[:-1])
        with self.assertRaisesRegex(EvidenceError, "artifact failed integrity verification"):
            self._resume_native_publication(root, pin)
        self.assertEqual(artifact.read_bytes(), original[:-1])
        self.assertEqual(pending.read_bytes(), marker)
        self.assertFalse((directory / "complete.json").exists())

    def test_rehashed_packet_refuses_legacy_pair_without_tagged_binding(self):
        marker, _ = self.make_packet()
        pair = self.pairs[1]
        legacy = _retained(pair, 3, tagged=False)
        payloads, _, _ = packet._prepare_packet(RUN, pair.environment, pair.sender.guest.port, pair.receiver.guest.port, legacy)
        for name, raw in payloads.items():
            self.rewrite(marker, f"beta.{name}", raw)
        self.install_marker(marker)
        with self.assertRaisesRegex(EvidenceError, "exact tagged evidence"):
            batch_packet.verify_udp_probe_batch_packet(self.directory)

    def test_refuses_wrong_resume_order_or_out_of_window_and_accepts_clock_ties(self):
        marker, _ = self.make_packet()
        rows = marker["resume_ack_ns"]
        for modified, message in (
            (marker | {"resume_ack_ns": [rows[2], rows[1], rows[0], rows[3]]}, "receiver-first order"),
            (marker | {"receiver_barrier_ns": 15}, "receiver barrier"),
            (marker | {"resume_ack_ns": [*rows[:3], rows[-1] | {"monotonic_ns": 100}]}, "ordered broker window"),
            (marker | {"resume_ack_ns": [*rows[:3], rows[-1] | {"monotonic_ns": 42}]}, "before all guests"),
            (marker | {"receiver_barrier_ns": True}, "bounded monotonic"),
        ):
            with self.subTest(message=message):
                self.install_marker(modified)
                with self.assertRaisesRegex(EvidenceError, message):
                    batch_packet.verify_udp_probe_batch_packet(self.directory)
        tied = [row | {"monotonic_ns": 22} for row in rows]
        self.install_marker(marker | {"resume_ack_ns": tied})
        self.assertEqual(batch_packet.verify_udp_probe_batch_packet(self.directory)["receiver_barrier_ns"], 22)

    def test_rehashed_pair_must_share_boot_window_and_distinct_processes(self):
        for key, change in (
            ("beta.broker-observations.json", lambda row: row.update(window_end_ns=101)),
            ("beta.exits.json", lambda row: row["exits"][0]["generation"].update(pid=2001)),
            ("beta.exits.json", lambda row: [exit["owner"].update(boot_id="00000000-0000-0000-0000-000000000101")
                                             for exit in row["exits"]]),
        ):
            with self.subTest(key=key):
                marker, _ = self.make_packet()
                changed = decode_json_object((self.directory / key).read_bytes())
                change(changed)
                self.rewrite(marker, key, _json(changed))
                self.install_marker(marker)
                with self.assertRaisesRegex(EvidenceError, "one boot and broker window"):
                    batch_packet.verify_udp_probe_batch_packet(self.directory)

    def test_rehashed_non_udp_write_must_replay_the_enrolled_broker_decision(self):
        pair = self.pairs[1]
        retained = self.result.pairs[1]
        sender, receiver = pair.sender.guest.port, pair.receiver.guest.port
        probe, _ = _probes(pair.environment.plan, pair.environment.instance_id)
        request = arp_request(source=probe.local_address, target=probe.peer_address,
                              source_mac=sender.guest_mac, sender_mac=sender.guest_mac)
        route = EthernetPeerRouter(pair.environment, (sender, receiver)).route(sender, request)
        self.assertIsNotNone(route)
        self.assertEqual((route.kind, route.egress), ("arp", sender))
        arp_exchange = EthernetExchange(sender, request, EthernetDelivery(sender, sender, route.decision, "arp", route.frame))
        sender_capture, receiver_capture = retained.broker_capture.captures
        sender_capture = replace(sender_capture, exchanges=(arp_exchange, *sender_capture.exchanges),
                                 completed_ns=(35, *sender_capture.completed_ns))
        with_arp = replace(retained, broker_capture=replace(retained.broker_capture, captures=(sender_capture, receiver_capture)))
        marker, report = self.make_packet(result=replace(self.result, pairs=(self.result.pairs[0], with_arp)))
        self.assertEqual(batch_packet.verify_udp_probe_batch_packet(self.directory), report)

        full_capture = "beta.broker-observations.json"
        projected_trace = self.directory / "beta.broker.jsonl"
        original_trace = projected_trace.read_bytes()
        broker = decode_json_object((self.directory / full_capture).read_bytes())
        sender_rows = next(capture["exchanges"] for capture in broker["captures"] if capture["role"] == "sender")
        observed = sender_rows[0]
        self.assertEqual(observed["write"], {"role": "sender", "kind": "arp", "frame": route.frame.hex()})
        decoded = decode_network_frame(bytes.fromhex(observed["ingress_frame"]))
        self.assertIsInstance(decoded, ArpRequest)
        altered = encode_arp_reply(decoded, frontend_mac=bytes.fromhex("020000001234"))
        self.assertNotEqual(altered, route.frame)
        observed["write"]["frame"] = altered.hex()
        self.rewrite(marker, full_capture, _json(broker))
        self.install_marker(marker)
        self.assertEqual(projected_trace.read_bytes(), original_trace)
        with self.assertRaisesRegex(EvidenceError, "enrolled frame policy"):
            batch_packet.verify_udp_probe_batch_packet(self.directory)

    def test_rejects_cross_pair_segment_alias_and_configured_domain_mismatch(self):
        second = _pair("beta", 3, physical_instance="alpha")
        changed_result = replace(self.result, pairs=(self.result.pairs[0], _retained(second, 3)))
        with self.assertRaisesRegex(EvidenceError, "independent enrolled adapter segments"):
            self.prepare(pairs=(self.pairs[0], second), result=changed_result)
        other_domain = _pair("beta", 9)
        with self.assertRaisesRegex(EvidenceError, "enrolled tag or domain"):
            self.prepare(pairs=(self.pairs[0], other_domain))

    def test_rejects_incomplete_marker_bad_digest_and_unexpected_files(self):
        self.make_packet()
        (self.directory / "beta.sender.raw").write_bytes(b"wrong bytes")
        with self.assertRaisesRegex(EvidenceError, "integrity verification"):
            batch_packet.verify_udp_probe_batch_packet(self.directory)
        self.make_packet()
        (self.directory / "unexpected").write_bytes(b"ignored by no reader")
        with self.assertRaisesRegex(EvidenceError, "unexpected entries"):
            batch_packet.verify_udp_probe_batch_packet(self.directory)
        (self.directory / "unexpected").unlink()
        (self.directory / "complete.json").unlink()
        with self.assertRaises(EvidenceError):
            batch_packet.verify_udp_probe_batch_packet(self.directory)
