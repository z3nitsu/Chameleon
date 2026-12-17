# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify UDP packet bytes and publication on disposable owned storage."""

from dataclasses import replace
import ctypes
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import udp_peer_probe_packet as packets
from chameleon.config import decode_json_object
from chameleon.controller import Budget, RunCancelled
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_frames import TCP_SYN, decode_network_frame, encode_arp_reply
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOwner
from chameleon.qemu_native_launcher import NativeQemuExit
from chameleon.qemu_udp_peer_qualification import NativeUdpProbeResult
from chameleon.udp_peer_probe_console import UdpPeerProbeConsoleError, find_udp_peer_receiver_started
from chameleon.udp_peer_probe_evidence import UdpPeerProbeEvidenceError
from chameleon.udp_peer_probe_trace import encode_udp_peer_probe_trace
from test_network_dns_port import arp_request
from test_network_policy import HTTP_FRONTEND
from test_network_tcp_peer import tcp_peer_frame
import test_udp_peer_probe_evidence as fixture


_RUN = "7" * 32
_BOOT = "00000000-0000-0000-0000-000000000100"


class UdpPeerProbePacketTests(unittest.TestCase):
    def setUp(self):
        self.prepare_fixture()
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def prepare_fixture(self, *, tagged=False):
        self.fixture = fixture.UdpPeerProbeEvidenceTests()
        self.fixture.prepare_fixture(tagged=tagged)
        self.environment, self.sender, self.receiver = self.fixture.environment, self.fixture.sender, self.fixture.receiver
        route = compile_scoped_guest_routes(self.environment.plan, self.receiver.attachment.machine_id, self.receiver.guest_mac.hex(":"))
        prefix = self.fixture.receiver_console.partition(b"guest status\n")[0]
        started = find_udp_peer_receiver_started(prefix, routes=route, probe=self.fixture.receiver_probe)
        self.assertIsNotNone(started)
        # The sender (dev-client) precedes the receiver (fin-client) in the journal.
        exits = tuple(
            NativeQemuExit(BatchOwner(_RUN, _BOOT, BatchMember(port.instance_id, port.attachment.machine_id,
                                                             f"00000000-0000-0000-0000-{index:012x}"), f"{index:032x}"),
                           BatchGeneration(3500 + index, 2**54 + (1 if port is self.sender else 2), str(index) * 64))
            for index, port in enumerate((self.receiver, self.sender), 1)
        )
        self.result = NativeUdpProbeResult(
            _RUN, exits, started, prefix, self.fixture.receiver_console, self.fixture.sender_console,
            self.fixture.completed_capture(), self.fixture.trace, self.fixture.verify(),
        )

    def prepare(self, result=None):
        return packets._prepare_packet(_RUN, self.environment, self.sender, self.receiver,
                                       self.result if result is None else result)

    def make_packet(self):
        raw, manifest, report = self.prepare()
        directory = self.root / _RUN
        directory.mkdir()
        for name, payload in raw.items():
            (directory / name).write_bytes(payload)
        (directory / "complete.json").write_bytes(manifest)
        return directory, report

    def rewrite_artifact_with_new_manifest(self, directory, name, document):
        self.rewrite_raw_artifact_with_new_manifest(directory, name, canonical_json(document) + b"\n")

    def rewrite_raw_artifact_with_new_manifest(self, directory, name, raw):
        (directory / name).write_bytes(raw)
        marker = directory / "complete.json"
        manifest = decode_json_object(marker.read_bytes())
        manifest["artifacts"][name] = {"size_bytes": len(raw), "sha256": sha256(raw).hexdigest()}
        marker.write_bytes(canonical_json(manifest) + b"\n")

    def test_packet_retains_all_original_console_and_capture_bytes_and_roles(self):
        directory, report = self.make_packet()
        self.assertEqual(packets.verify_udp_probe_packet(directory), report)
        self.assertEqual(decode_json_object((directory / "ports.json").read_bytes())["version"], 1)
        self.assertNotIn("traffic_tag_sha256", report)
        self.assertEqual((directory / "sender.raw").read_bytes(), self.result.sender_console)
        self.assertEqual((directory / "receiver.raw").read_bytes(), self.result.receiver_console)
        self.assertEqual((directory / "receiver-startup.raw").read_bytes(), self.result.receiver_startup_prefix)
        self.assertEqual((directory / "broker.jsonl").read_bytes(), self.result.broker_trace)
        self.assertEqual((directory / "topology.json").read_bytes(), self.environment.plan.canonical_json)
        document = decode_json_object((directory / "broker-observations.json").read_bytes())
        receiver, sender = document["captures"]
        self.assertEqual((receiver["role"], sender["role"]), ("receiver", "sender"))
        self.assertEqual([row["completed_ns"] for row in receiver["exchanges"]], [30, 40])
        arp, dropped_arp, datagram = sender["exchanges"]
        original_arp = self.result.broker_capture.captures[1].exchanges[0]
        self.assertEqual(arp["ingress_frame"], original_arp.ingress_frame.hex())
        self.assertEqual(arp["write"], {"role": "sender", "kind": "arp", "frame": original_arp.delivery.frame.hex()})
        self.assertIsNone(dropped_arp["write"])
        self.assertEqual(datagram["write"]["frame"], self.fixture.records[0].egress_frame.hex())
        self.assertEqual([entry["role"] for entry in report["recorded_clean_exits"]], ["sender", "receiver"])
        self.assertEqual(report["recorded_clean_exits"][0]["generation"]["start_ticks"], 2**54 + 1)

    def test_tagged_packet_round_trips_with_original_broker_and_console_spans(self):
        self.prepare_fixture(tagged=True)
        directory, prepared = self.make_packet()
        report = packets.verify_udp_probe_packet(directory)
        self.assertEqual(report, prepared)
        ports = decode_json_object((directory / "ports.json").read_bytes())
        self.assertEqual(set(ports), {"version", "environment_sha256", "sender", "receiver"})
        self.assertEqual(ports["version"], 2)
        self.assertEqual(ports["environment_sha256"], self.environment.plan.sha256)
        self.assertEqual(report["traffic_tag_sha256"], self.fixture.sender_probe.traffic_tag_sha256)
        self.assertEqual(report["manifest_sha256"], sha256((directory / "complete.json").read_bytes()).hexdigest())
        self.assertEqual((directory / "receiver-startup.raw").read_bytes(), self.result.receiver_startup_prefix)
        self.assertEqual((directory / "sender.raw").read_bytes(), self.result.sender_console)
        self.assertEqual((directory / "receiver.raw").read_bytes(), self.result.receiver_console)
        broker = (directory / "broker.jsonl").read_bytes()
        self.assertEqual(broker, self.result.broker_trace)
        for row, exchange in zip(broker.splitlines(keepends=True), report["exchanges"], strict=True):
            start = exchange["offset"]
            self.assertEqual(broker[start:start + exchange["length"]], row)

    def test_resealed_tagged_packet_cannot_be_verified_as_legacy(self):
        self.prepare_fixture(tagged=True)
        directory, _ = self.make_packet()
        ports = decode_json_object((directory / "ports.json").read_bytes())
        ports["version"] = 1
        self.rewrite_artifact_with_new_manifest(directory, "ports.json", ports)
        with self.assertRaises(EvidenceError) as caught:
            packets.verify_udp_probe_packet(directory)
        self.assertIsInstance(caught.exception.__cause__, UdpPeerProbeConsoleError)

    def test_resealed_raw_sources_still_refuse_a_probe_from_another_tagged_instance(self):
        self.prepare_fixture(tagged=True)
        directory, _ = self.make_packet()
        foreign = fixture.UdpPeerProbeEvidenceTests()
        foreign.prepare_fixture(tagged=True, instance_id="other-environment")
        foreign_frame = foreign.records[0].ingress_frame
        projected = self.fixture.replay(self.sender, foreign_frame)
        self.assertEqual(projected.egress, self.receiver)
        rows = (projected, *self.fixture.records[1:])
        self.rewrite_raw_artifact_with_new_manifest(directory, "broker.jsonl", encode_udp_peer_probe_trace(rows))

        broker = decode_json_object((directory / "broker-observations.json").read_bytes())
        sender = next(port for port in broker["captures"] if port["role"] == "sender")
        probe = sender["exchanges"][-1]
        probe["ingress_frame"] = foreign_frame.hex()
        probe["write"]["frame"] = projected.egress_frame.hex()
        self.rewrite_artifact_with_new_manifest(directory, "broker-observations.json", broker)
        with self.assertRaises(EvidenceError) as caught:
            packets.verify_udp_probe_packet(directory)
        self.assertIsInstance(caught.exception.__cause__, UdpPeerProbeEvidenceError)
        self.assertRegex(str(caught.exception.__cause__), "UDP fixture datagram")

    def test_cli_reopens_the_completed_packet_without_writing_it(self):
        directory, report = self.make_packet()
        before = {item.name: (item.stat().st_mtime_ns, item.read_bytes()) for item in directory.iterdir()}
        result = subprocess.run(
            [sys.executable, "-B", "-m", "chameleon", "network", "verify-udp-probe-packet", str(directory)],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(json.loads(result.stdout), json.loads(json.dumps({"ok": True, **report})))
        after = {item.name: (item.stat().st_mtime_ns, item.read_bytes()) for item in directory.iterdir()}
        self.assertEqual(after, before)

    def test_prepare_refuses_foreign_run_stale_receipt_or_changed_startup_prefix(self):
        original = self.result
        for result in (
            replace(original, run_id="8" * 32),
            replace(original, evidence=replace(original.evidence, broker_sha256="0" * 64)),
            replace(original, receiver_startup_prefix=b"unexpected\n" + original.receiver_startup_prefix),
            replace(original, exits=(original.exits[0], replace(original.exits[1], generation=original.exits[0].generation))),
        ):
            with self.subTest(result=result), self.assertRaises(EvidenceError):
                self.prepare(result)

    def test_tampered_bytes_and_partial_markers_fail_verification(self):
        directory, _ = self.make_packet()
        original = (directory / "sender.raw").read_bytes()
        (directory / "sender.raw").write_bytes(b"x" + original[1:])
        with self.assertRaisesRegex(EvidenceError, "integrity"):
            packets.verify_udp_probe_packet(directory)
        (directory / "sender.raw").write_bytes(original)
        marker = directory / "complete.json"
        marker.rename(directory / "complete.pending")
        with self.assertRaises(EvidenceError):
            packets.verify_udp_probe_packet(directory)

    def test_resealed_bad_broker_time_and_wrong_exit_role_are_rejected(self):
        directory, _ = self.make_packet()
        broker = "broker-observations.json"
        original = decode_json_object((directory / broker).read_bytes())
        changed = decode_json_object((directory / broker).read_bytes())
        changed["captures"][0]["exchanges"][1]["completed_ns"] = 29
        self.rewrite_artifact_with_new_manifest(directory, broker, changed)
        with self.assertRaisesRegex(EvidenceError, "completion time"):
            packets.verify_udp_probe_packet(directory)
        self.rewrite_artifact_with_new_manifest(directory, broker, original)
        exits = decode_json_object((directory / "exits.json").read_bytes())
        exits["exits"][0]["role"] = "receiver"
        self.rewrite_artifact_with_new_manifest(directory, "exits.json", exits)
        with self.assertRaisesRegex(EvidenceError, "exit assignments"):
            packets.verify_udp_probe_packet(directory)

    def test_resealed_pair_rejects_sender_started_one_tick_after_receiver(self):
        directory, _ = self.make_packet()
        exits = decode_json_object((directory / "exits.json").read_bytes())
        sender, receiver = exits["exits"]
        sender["generation"]["start_ticks"] = receiver["generation"]["start_ticks"] + 1
        self.rewrite_artifact_with_new_manifest(directory, "exits.json", exits)
        with self.assertRaisesRegex(EvidenceError, "start ticks"):
            packets.verify_udp_probe_packet(directory)

    def test_resealed_pair_rejects_one_argument_digest_shared_by_both_guests(self):
        directory, _ = self.make_packet()
        exits = decode_json_object((directory / "exits.json").read_bytes())
        sender, receiver = exits["exits"]
        receiver["generation"]["argv_sha256"] = sender["generation"]["argv_sha256"]
        self.rewrite_artifact_with_new_manifest(directory, "exits.json", exits)
        with self.assertRaisesRegex(EvidenceError, "argument digest"):
            packets.verify_udp_probe_packet(directory)

    def test_resealed_non_udp_rows_must_match_complete_broker_decisions(self):
        directory, _ = self.make_packet()
        broker = "broker-observations.json"
        original = (directory / broker).read_bytes()
        protocol_trace = (directory / "broker.jsonl").read_bytes()
        for changed_row in ("wrong-arp-reply", "missing-arp-reply", "unexpected-arp-write"):
            with self.subTest(changed_row=changed_row):
                document = decode_json_object(original)
                sender = next(port for port in document["captures"] if port["role"] == "sender")
                arp, dropped_arp, _ = sender["exchanges"]
                if changed_row == "wrong-arp-reply":
                    reply = bytes.fromhex(arp["write"]["frame"])
                    arp["write"]["frame"] = (reply[:5] + bytes([reply[5] ^ 1]) + reply[6:]).hex()
                elif changed_row == "missing-arp-reply":
                    arp["write"] = None
                else:
                    dropped_arp["write"] = arp["write"].copy()
                self.rewrite_artifact_with_new_manifest(directory, broker, document)
                self.assertEqual((directory / "broker.jsonl").read_bytes(), protocol_trace)
                with self.assertRaisesRegex(EvidenceError, "enrolled frame policy"):
                    packets.verify_udp_probe_packet(directory)

    def test_legacy_capture_replays_tcp_service_arp(self):
        directory, original = self.make_packet()
        broker = "broker-observations.json"
        document = decode_json_object((directory / broker).read_bytes())
        sender = next(port for port in document["captures"] if port["role"] == "sender")
        request = arp_request(source=self.fixture.sender_probe.local_address, target=HTTP_FRONTEND,
                              source_mac=self.sender.guest_mac, sender_mac=self.sender.guest_mac)
        response = encode_arp_reply(decode_network_frame(request), frontend_mac=self.sender.frontend_mac)
        sender["exchanges"].insert(0, {
            "completed_ns": document["window_start_ns"], "ingress_frame": request.hex(),
            "write": {"role": "sender", "kind": "arp", "frame": response.hex()},
        })

        self.rewrite_artifact_with_new_manifest(directory, broker, document)
        with self.assertRaisesRegex(EvidenceError, "enrolled frame policy"):
            packets.verify_udp_probe_packet(directory)

        document["version"] = 1
        self.rewrite_artifact_with_new_manifest(directory, broker, document)
        self.assertEqual(packets.verify_udp_probe_packet(directory)["exchanges"], original["exchanges"])

    def test_legacy_capture_verifies_stateless_rows_and_refuses_ambiguous_tcp(self):
        directory, _ = self.make_packet()
        broker = "broker-observations.json"
        document = decode_json_object((directory / broker).read_bytes())
        self.assertEqual(document["version"], 2)
        document["version"] = 1
        self.rewrite_artifact_with_new_manifest(directory, broker, document)
        report = packets.verify_udp_probe_packet(directory)
        self.assertEqual(len(report["exchanges"]), 3)

        sender = next(port for port in document["captures"] if port["role"] == "sender")
        frame = tcp_peer_frame(
            source=self.fixture.sender_probe.local_address, target=self.fixture.sender_probe.peer_address,
            source_mac=self.sender.guest_mac, destination_mac=self.sender.frontend_mac,
            source_port=40531, destination_port=40532, sequence=1, acknowledgment=0, flags=TCP_SYN,
        )
        sender["exchanges"].insert(0, {
            "completed_ns": document["window_start_ns"], "ingress_frame": frame.hex(), "write": None,
        })
        self.rewrite_artifact_with_new_manifest(directory, broker, document)
        with self.assertRaisesRegex(EvidenceError, "legacy UDP capture includes TCP traffic"):
            packets.verify_udp_probe_packet(directory)

        document["version"] = 2
        self.rewrite_artifact_with_new_manifest(directory, broker, document)
        self.assertEqual(packets.verify_udp_probe_packet(directory)["exchanges"], report["exchanges"])

    def publish(self, output, **options):
        return output.publish(self.environment, sender=self.sender, receiver=self.receiver, result=self.result, **options)

    def _resume(self, pin):
        return packets.resume_udp_probe_packet(self.root, owner_uid=os.geteuid(), run_id=_RUN,
                                               budget=Budget(_RUN, monotonic() + 5), **pin)

    def test_publication_binds_verified_bytes_before_observing_cancellation_at_staging(self):
        _, marker, _ = self.prepare()
        output = packets._UdpProbePacketOutput([SimpleNamespace(fd=42)], 1000, _RUN, (0, 0))
        cancellation = Event()
        budget = Budget(_RUN, monotonic() + 5, cancellation)

        def bind(digest, device, inode):
            self.assertEqual((digest, device, inode), (sha256(marker).hexdigest(), 7, 11))
            write.assert_not_called()
            cancellation.set()

        with (
            patch.object(output, "_recheck"), patch.object(output, "_publication_identity", return_value=(7, 11)),
            patch.object(output, "_require_names"), patch.object(packets, "_write_new") as write,
        ):
            with self.assertRaises(RunCancelled):
                self.publish(output, bind_publication=bind, budget=budget)
        write.assert_not_called()

    def test_completion_uses_fixed_no_replace_rename_and_preserves_errno(self):
        def fail_rename(*_arguments):
            ctypes.set_errno(errno.ENOSPC)
            return -1

        libc = Mock()
        libc.renameat2.side_effect = fail_rename
        with patch("chameleon.linux_file_publication.ctypes.CDLL", return_value=libc) as load, self.assertRaises(OSError) as error:
            packets._install_completion_marker(42)
        load.assert_called_once_with(None, use_errno=True)
        libc.renameat2.assert_called_once_with(42, b"complete.pending", 42, b"complete.json", 1)
        self.assertEqual(error.exception.errno, errno.ENOSPC)

    def test_completion_refuses_libc_without_atomic_rename(self):
        with patch("chameleon.linux_file_publication.ctypes.CDLL", return_value=object()), self.assertRaises(OSError) as error:
            packets._install_completion_marker(42)
        self.assertEqual(error.exception.errno, errno.ENOSYS)

    @unittest.skipUnless(sys.platform == "linux", "requires Linux anchored directory operations")
    def test_native_publication_round_trips_and_refuses_overwrite(self):
        with packets.open_udp_probe_packet_output(self.root, owner_uid=os.geteuid(), run_id=_RUN) as output:
            report = self.publish(output)
            with self.assertRaisesRegex(EvidenceError, "already attempted"):
                self.publish(output)
        directory = self.root / _RUN
        self.assertFalse((directory / "complete.pending").exists())
        self.assertEqual((directory / "complete.json").stat().st_nlink, 1)
        self.assertEqual(packets.verify_udp_probe_packet(directory), report)
        with self.assertRaises(FileExistsError), packets.open_udp_probe_packet_output(
            self.root, owner_uid=os.geteuid(), run_id=_RUN,
        ):
            self.fail("The prior packet must remain immutable")

    @unittest.skipUnless(sys.platform == "linux", "requires Linux anchored directory operations")
    def test_marker_fault_recovers_the_original_v1_packet_and_refuses_a_foreign_scope(self):
        payloads, manifest, report = self.prepare()
        directory = self.root / _RUN
        pin = {}

        def bind(digest, device, inode):
            self.assertEqual(tuple(directory.iterdir()), ())
            info = directory.stat()
            self.assertEqual((digest, device, inode), (sha256(manifest).hexdigest(), info.st_dev, info.st_ino))
            pin.update(manifest_sha256=digest, directory_device=device, directory_inode=inode)

        with packets.open_udp_probe_packet_output(self.root, owner_uid=os.geteuid(), run_id=_RUN) as output, patch.object(
            packets, "rename_noreplace", side_effect=OSError(errno.EIO, "scripted completion fault"),
        ):
            with self.assertRaisesRegex(OSError, "completion fault"):
                self.publish(output, bind_publication=bind, budget=Budget(_RUN, monotonic() + 5))
        pending = directory / "complete.pending"
        complete = directory / "complete.json"
        self.assertEqual(pending.read_bytes(), manifest)
        self.assertFalse(complete.exists())
        with self.assertRaises(EvidenceError):
            packets.verify_udp_probe_packet(directory)

        foreign = packets._json(decode_json_object(manifest) | {"scope": "retained-native-udp-peer-probe-batch"})
        pending.write_bytes(foreign)
        with self.assertRaisesRegex(EvidenceError, "reserved run or scope"):
            self._resume(pin | {"manifest_sha256": sha256(foreign).hexdigest()})
        self.assertEqual(pending.read_bytes(), foreign)
        self.assertFalse(complete.exists())
        pending.write_bytes(manifest)

        original_inode = pending.stat().st_ino
        self.assertEqual(self._resume(pin), report)
        self.assertEqual(packets.verify_udp_probe_packet(directory), report)
        installed = complete.stat()
        self.assertEqual(installed.st_ino, original_inode)
        self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()}, {**payloads, complete.name: manifest})
        self.assertEqual(self._resume(pin), report)
        self.assertEqual((complete.stat().st_ino, complete.stat().st_mtime_ns), (installed.st_ino, installed.st_mtime_ns))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux atomic no-replace rename")
    def test_marker_collision_preserves_earlier_bytes_and_leaves_pending_packet(self):
        install = packets._install_completion_marker
        directory = self.root / _RUN
        earlier_marker = directory / "complete.json"
        earlier_bytes = b"earlier completion marker\n"

        def collide(directory_fd):
            with earlier_marker.open("xb") as stream:
                stream.write(earlier_bytes)
            install(directory_fd)

        with packets.open_udp_probe_packet_output(self.root, owner_uid=os.geteuid(), run_id=_RUN) as output:
            with patch.object(packets, "_install_completion_marker", side_effect=collide), self.assertRaises(FileExistsError):
                self.publish(output)
        self.assertEqual(earlier_marker.read_bytes(), earlier_bytes)
        self.assertEqual((directory / "complete.pending").stat().st_nlink, 1)
        self.assertEqual((directory / "sender.raw").read_bytes(), self.result.sender_console)
        with self.assertRaisesRegex(EvidenceError, "unexpected entries"):
            packets.verify_udp_probe_packet(directory)

    @unittest.skipUnless(sys.platform == "linux", "requires Linux anchored directory operations")
    def test_disk_failure_leaves_visible_partial_packet_without_reuse(self):
        write = packets._write_new
        pin = {}

        def bind(digest, device, inode):
            pin.update(manifest_sha256=digest, directory_device=device, directory_inode=inode)

        def fail_marker(directory_fd, file_flags, name, raw, uid):
            if name == "complete.pending":
                raise OSError(errno.ENOSPC, "scripted capacity exhaustion")
            return write(directory_fd, file_flags, name, raw, uid)

        with packets.open_udp_probe_packet_output(self.root, owner_uid=os.geteuid(), run_id=_RUN) as output:
            with patch.object(packets, "_write_new", side_effect=fail_marker), self.assertRaises(OSError) as error:
                self.publish(output, bind_publication=bind)
            self.assertEqual(error.exception.errno, errno.ENOSPC)
        directory = self.root / _RUN
        self.assertEqual((directory / "sender.raw").read_bytes(), self.result.sender_console)
        self.assertFalse((directory / "complete.json").exists())
        with self.assertRaisesRegex(EvidenceError, "incomplete"):
            packets.verify_udp_probe_packet(directory)
        with self.assertRaisesRegex(EvidenceError, "exactly one staged or complete marker"):
            self._resume(pin)
        self.assertFalse((directory / "complete.json").exists())


if __name__ == "__main__":
    unittest.main()
