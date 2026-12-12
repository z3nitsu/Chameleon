# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise tagged native probe batching through a scripted launch boundary."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import replace
from errno import ENOSPC
import os
from pathlib import Path, PurePosixPath
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, monotonic_ns
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_udp_peer_batch as probes, qemu_udp_probe_batch_cli as batch_cli, udp_peer_probe_packet
from chameleon.cgroup_counters import CgroupResourceError
from chameleon.cgroup_workload_evidence import encode_cgroup_workload, verify_cgroup_workload
from chameleon.config import read_json_object
from chameleon.console_capture import ActiveConsolePrefix, LogIdentity
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from chameleon.network_dns_port import DnsEthernetSession
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.network_policy import NetworkPolicy
from chameleon.probe_profile import UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOperation, BatchOwner, BatchPhase, QemuBatchJournal
from chameleon.qemu_ethernet_batch import serve_paused_qemu_ethernet_batch
from chameleon.qemu_ethernet_environment import EthernetDelivery, EthernetExchange, _QemuEthernetEnvironment
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from chameleon.qemu_managed_batch import ManagedQemuEthernetBatch
from chameleon.qemu_native_firmware import parse_native_qemu_firmware
from chameleon.qemu_native_launcher import NativeQemuEthernetBatch, NativeQemuExit, NativeQemuGuest, NativeQemuLaunchPolicy
from chameleon.qemu_native_state import NativeQemuStateEnrollment, create_native_qemu_state, open_native_qemu_state
from chameleon.qemu_stream_attachment import QemuStreamAttachment
from chameleon.qemu_stream_launch import NativeQemuBinding
from chameleon.qemu_stream_network import QemuFrameStream
from chameleon.qemu_udp_peer_qualification import NativeUdpProbeActiveRun, NativeUdpProbeGuest
from chameleon.qemu_udp_probe_batch_config import NativeUdpProbeBatchConfiguration
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from chameleon.scoped_route_probe_receipt import ScopedRouteProbeReceipt
from chameleon.udp_peer_probe_batch_packet import publish_udp_probe_batch_packet, verify_udp_probe_batch_packet
from chameleon.udp_peer_probe_console import UdpPeerProbeConsoleError
from chameleon.udp_peer_probe_enrollment import (
    CONTROL_PAYLOAD, CONTROL_PORT, DENIED_PAYLOAD, PROBE_PAYLOAD, RECEIVER_PORT, SENDER_PORT,
    compile_udp_peer_probe, enrolled_udp_payload,
)
from chameleon.udp_peer_probe_evidence import UdpPeerProbeEvidenceError
from chameleon.udp_peer_probe_packet import open_udp_probe_packet_output
from chameleon.unix_stream_diag import UnixSocketIdentity
from chameleon.unix_stream_peer import UnixStreamPair
from cgroup_fixtures import memory_sample
from test_boot_artifacts import UID, policy as boot_policy
from test_network_dns_port import frame_with_length, recv_exact
from test_qemu_batch_journal import DEPLOYMENT, RUN
from test_qemu_dns_environment import EXECUTABLE, NAMESPACE, NAMESPACE_COOKIE, candidate, receipt
from test_qemu_udp_probe_config import _firmware_document
from test_udp_peer_probe_evidence import packet, transcript


_MACS = ("02:00:00:00:00:01", "02:00:00:00:00:02")
_CONTROLLER_PID = 500
_CGROUP_SCOPE = "c" * 64


class NativeUdpPeerBatchTests(unittest.TestCase):
    def setUp(self):
        self.namespace = PinnedNetworkNamespace(24, 25, NAMESPACE)
        self.cancellation = Event()
        self.budget = Budget(RUN, monotonic() + 8, self.cancellation)
        self.policy = NativeQemuLaunchPolicy(EXECUTABLE.sha256, UID, "chameleon-qemu", 128 * 1024, 4, 2048)
        self.events = []
        self.resumed = []
        self.ready_counts = {}
        self.ready = {}
        self.transcripts = {}
        self.frames = {}
        self.handles = {}
        self.member_by_port = {}
        example = Path(__file__).resolve().parents[1] / "examples/networks/udp-peer.json"
        self.plan = validate_network_environment(read_json_object(example))
        self.pairs = tuple(self.enroll_pair(instance, index) for index, instance in enumerate(("tagged-left", "tagged-right")))
        members = tuple(self.member_by_port.values())
        self.state = NativeQemuStateEnrollment(PurePosixPath("/var/lib/chameleon/batch-state"), UID, 7, 20, 21, DEPLOYMENT, members)
        self.exits = tuple(
            NativeQemuExit(BatchOwner(RUN, NAMESPACE.boot_id, member, f"{index:032x}"),
                           BatchGeneration(600 + index, 44, f"{index:064x}"))
            for index, member in enumerate(members, 1)
        )
        self.active = None
        self.batch = Mock()
        self.batch.active_run_id.side_effect = lambda: self.active
        self.batch.serve.side_effect = self.serve
        self.batch.require_clean_exits.side_effect = self.observe_exits
        self.batch.stop.side_effect = self.stop
        self.launch = self.enterContext(patch.object(probes, "open_native_qemu_ethernet_batch", side_effect=self.launch_batch))
        self.console = self.enterContext(patch.object(probes, "open_native_udp_probe_console", side_effect=self.open_console))
        self.enterContext(patch.object(probes, "sleep"))

    def compile_probes(self, instance=None):
        return compile_udp_peer_probe(self.plan, sender="sender", receiver="receiver",
                                      sender_mac=_MACS[0], receiver_mac=_MACS[1], instance_id=instance)

    def enroll_pair(self, instance, index):
        enrollment = self.compile_probes(instance)
        attachments = tuple(NetworkAttachment(probe.role, f"{probe.role}-segment", "eth", f"{instance}-{probe.role}",
                                              f"{instance}-{probe.role}", "generation") for probe in enrollment)
        environment = NetworkEnvironmentBindings(instance, self.plan, attachments)
        guests = []
        for slot, (attachment, probe, mac) in enumerate(zip(attachments, enrollment, _MACS, strict=True), 1):
            number = 2 * index + slot
            port = EthernetPort(instance, attachment, bytes.fromhex(mac.replace(":", "")), bytes((2, 250, 0, 0, 0, slot)))
            guest, raw = self.enroll_guest(number, environment, port, probe)
            guests.append(guest)
            self.transcripts[port] = raw
            handle = Mock(writer_fd=30 + number)
            handle.read_stopped.side_effect = lambda port=port: self.read_stopped(port)
            self.handles[guest.console] = handle
            if probe.role == "receiver":
                self.ready[port] = raw.partition(b"guest status\n")[0]
                handle.read_prefix.side_effect = lambda previous, port=port: self.read_ready(port, previous)
        sender, receiver = (item.guest.port for item in guests)
        flows = ((sender, enrollment[0], SENDER_PORT, RECEIVER_PORT, PROBE_PAYLOAD),
                 (receiver, enrollment[1], RECEIVER_PORT, SENDER_PORT, DENIED_PAYLOAD),
                 (receiver, enrollment[1], RECEIVER_PORT, CONTROL_PORT, CONTROL_PAYLOAD))
        self.frames[instance] = tuple(
            packet(port, probe.local_address, probe.peer_address, source, destination, enrolled_udp_payload(payload, probe))
            for port, probe, source, destination, payload in flows
        )
        return probes.NativeUdpProbePair(environment, *guests)

    def enroll_guest(self, number, environment, port, probe):
        directory = f"/var/lib/chameleon/udp-batch-{number}"
        boot = boot_policy(directory)
        digest = f"{number:064x}"
        boot = replace(boot, initrd=replace(boot.initrd, sha256=digest))
        binding = NativeQemuBinding(f"b13f0a5e-7e21-4a3e-9655-{number:012x}")
        guest = NativeQemuGuest(binding, port, boot, UDP_PEER_PROBE_KERNEL_COMMAND_LINE, 1, 512, 5)
        routes = compile_scoped_guest_routes(environment.plan, port.attachment.machine_id, port.guest_mac.hex(":"))
        image = ScopedRouteProbeReceipt(
            guest.kernel_cmdline, routes.machine_id, routes.environment_sha256, routes.sha256,
            "4" * 64, "5" * 64, "6" * 64, digest, 8192 + number, probe.sha256,
        )
        console = NativeUdpProbeConsole(PurePosixPath(f"{directory}/serial"), LogIdentity(7, 40 + number), LogIdentity(7, 50 + number))
        self.member_by_port[port] = BatchMember(environment.instance_id, routes.machine_id, binding.domain_uuid)
        return NativeUdpProbeGuest(guest, image, console), transcript(routes, probe)

    @contextmanager
    def launch_batch(self, state, environments, *, guests, policy, namespace, open_console, operator_authorized):
        self.assertEqual((state, policy, namespace, operator_authorized), (self.state, self.policy, self.namespace, True))
        self.assertEqual(environments, tuple(pair.environment for pair in self.pairs))
        self.assertEqual(guests, tuple(replace(guest.guest, initrd_bytes=guest.image.archive_bytes)
                                      for pair in self.pairs for guest in (pair.sender, pair.receiver)))
        self.launch_console = open_console
        self.events.append("lease acquired")
        try:
            yield self.batch
        finally:
            self.events.append("lease released")

    def open_console(self, console, *, owner_uid, max_bytes):
        self.assertEqual((owner_uid, max_bytes), (self.policy.uid, self.policy.serial_limit_bytes))
        return nullcontext(self.handles[console])

    def read_ready(self, port, previous):
        self.assertEqual(set(self.resumed), set(self.ready), "Readiness must follow both receiver resumes and precede all senders")
        raw = self.ready[port]
        self.ready_counts[port] = self.ready_counts.get(port, 0) + 1
        self.events.append(("read readiness", port))
        if previous is None:
            raw = raw[:raw.index(b"CHAMELEON_")]
        else:
            self.assertTrue(raw.startswith(previous.data))
        console = next(pair.receiver.console for pair in self.pairs if pair.receiver.guest.port == port)
        return ActiveConsolePrefix(console.identity, len(raw), raw)

    def read_stopped(self, port):
        self.assertIn("exits proved", self.events)
        self.events.append(("read stopped", port))
        return self.transcripts[port]

    def serve(self, namespace, *, budget, max_ports, max_frames_per_port, operator_authorized, startup, scope):
        self.assertEqual((namespace, budget, max_ports, max_frames_per_port, operator_authorized, scope),
                         (self.namespace, self.budget, 4, 128, True, "udp-qualification-v1"))
        self.active = RUN
        by_member = {self.member_by_port[guest.guest.port]: guest for pair in self.pairs for guest in (pair.sender, pair.receiver)}
        for exit_receipt in self.exits:
            guest = by_member[exit_receipt.owner.member]
            with self.launch_console(exit_receipt.owner, budget) as fd:
                self.assertEqual(fd, self.handles[guest.console].writer_fd)
        self.assertEqual(set(startup.order[:2]), set(self.ready))
        self.assertEqual(set(startup.order[2:]), set(self.member_by_port) - set(self.ready))
        self.window_start = monotonic_ns()
        if startup.before_resume is not None:
            ports = {member: port for port, member in self.member_by_port.items()}
            participants = []
            for slot, entry in enumerate(reversed(self.exits), 1):
                pair = UnixStreamPair(NAMESPACE, NAMESPACE_COOKIE, UnixSocketIdentity(1, slot), UnixSocketIdentity(2, slot))
                generation = entry.generation
                observed = QemuStreamAttachment(generation.pid, generation.start_ticks, generation.argv_sha256, 34, pair)
                participants.append((ports[entry.owner.member], observed))
            startup.before_resume(tuple(participants), budget)
        for port in startup.order:
            if port not in self.ready:
                for receiver in self.ready:
                    self.assertGreaterEqual(self.ready_counts.get(receiver, 0), 2,
                                            "Every full readiness prefix must precede the first sender")
            self.resumed.append(port)
            self.events.append(("resume", port))
            startup.after_resume(port, budget)
        self.events.append("broker released")
        stamp = monotonic_ns()
        # Deliberately reverse the broker inventory to exercise source matching by instance.
        return tuple(self.capture(pair, stamp) for pair in reversed(self.pairs))

    def capture(self, pair, stamp):
        environment = pair.environment
        sender, receiver = pair.sender.guest.port, pair.receiver.guest.port
        router = EthernetPeerRouter(environment, (sender, receiver))
        exchanges = []
        for port, frame in zip((sender, receiver, receiver), self.frames[environment.instance_id], strict=True):
            routed = router.route(port, frame)
            delivery = None if routed is None else EthernetDelivery(port, routed.egress, routed.decision, routed.kind, routed.frame)
            exchanges.append(EthernetExchange(port, frame, delivery))
        captures = (EthernetPortCapture(sender, tuple(exchanges[:1]), True, (stamp,)),
                    EthernetPortCapture(receiver, tuple(exchanges[1:]), True, (stamp, stamp)))
        return EthernetServiceResult(environment.instance_id, "ports-closed", None, captures, False,
                                     self.window_start, stamp + 1, environment.plan.sha256)

    def observe_exits(self, *, budget):
        self.assertIs(budget, self.budget)
        self.events.append("exits proved")
        return self.exits[::-1]

    def stop(self, *, budget):
        self.assertEqual(budget.run_id, RUN)
        self.assertIsNone(budget.cancellation)
        self.assertGreater(budget.deadline, monotonic())
        self.events.append("retired")
        self.active = None

    def run_probe(self, **changes):
        options = dict(policy=self.policy, namespace=self.namespace, budget=self.budget,
                       cleanup_seconds=5, operator_authorized=True) | changes
        return probes.run_native_udp_peer_probe_batch(self.state, options.pop("pairs", self.pairs), **options)

    def scripted_workload_cgroup(self, *, fail_at=None, boot_id=NAMESPACE.boot_id, legacy_at=None, missing_at=None,
                                 change_limit_at=None, rollback_at=None):
        self.policy = replace(self.policy, firmware=parse_native_qemu_firmware(_firmware_document()))
        group = Mock(boot_id=boot_id, pid=_CONTROLLER_PID, scope_sha256=_CGROUP_SCOPE)
        phase_names = iter(("before", "admitted", "retired"))
        counter = iter(range(100, 1_000, 10))

        def clock():
            return next(counter)

        self.enterContext(patch.object(probes, "monotonic_ns", side_effect=clock))
        self.enterContext(patch(f"{__name__}.monotonic_ns", side_effect=clock))

        def observe(budget, *, expected_pids, retain_membership):
            phase = next(phase_names)
            self.events.append(f"cgroup {phase}")
            self.assertIs(retain_membership, True)
            if phase == "admitted":
                self.assertEqual((self.active, self.resumed), (RUN, []))
                self.assertIs(budget, self.budget)
                expected = {_CONTROLLER_PID, *(entry.generation.pid for entry in self.exits)}
            else:
                self.assertIsNone(self.active)
                expected = {_CONTROLLER_PID}
                if phase == "retired":
                    self.assertIn("retired", self.events[:-1])
                    self.assertIsNone(budget.cancellation)
            self.assertEqual(expected_pids, frozenset(expected))
            start = monotonic_ns()
            descendants = int(phase == fail_at == "before")
            if phase == fail_at == "admitted":
                raise CgroupResourceError("scripted unexpected cgroup member")
            if phase == fail_at == "retired":
                raise CgroupResourceError("scripted unavailable final counters")
            cpu = len(expected) + (10 if phase == "retired" else 0)
            if phase == rollback_at:
                cpu = 0
            snapshot = {
                "schema_version": 1 if phase == legacy_at else 2,
                "scope": "current-cgroup-v2-counters", "scope_sha256": _CGROUP_SCOPE,
                "window_start_ns": start, "window_end_ns": max(start + 1, monotonic_ns()), "process_count": len(expected),
                "descendants": descendants, "dying_descendants": 0, "memory_current_bytes": 100,
                "lifetime_memory_peak_bytes": 200, "cpu_usage_usec": cpu, "cpu_user_usec": cpu, "cpu_system_usec": 0,
                "raw": {"memory.current": "100\n", "memory.peak": "200\n",
                        "cpu.stat": f"usage_usec {cpu}\nuser_usec {cpu}\nsystem_usec 0\n",
                        "cgroup.stat": f"nr_descendants {descendants}\nnr_dying_descendants 0\n"},
            }
            if phase not in (legacy_at, missing_at):
                snapshot["membership"] = {
                    "before": "".join(f"{pid}\n" for pid in sorted(expected)),
                    "after": "".join(f"{pid}\n" for pid in sorted(expected, reverse=True)),
                }
            if phase == legacy_at:
                return snapshot
            return memory_sample(snapshot, limit=None if phase == change_limit_at else 1048576,
                                 events=(0, int(phase == "retired"), 0, 0, 0))

        @contextmanager
        def open_group(*, budget, workload_controls):
            self.assertIs(workload_controls, True)
            self.assertIs(budget, self.budget)
            self.events.append("cgroup opened")
            try:
                yield group
            finally:
                self.events.append("cgroup closed")

        group.observe.side_effect = observe
        self.enterContext(patch.object(probes, "open_current_cgroup", side_effect=open_group))
        return group

    def open_private_streams(self, streams):
        runtimes, peers = [], {}
        service_batch = object()
        for index, pair in enumerate(self.pairs):
            policy = NetworkPolicy((pair.environment,))
            admitted = []
            for slot, role in enumerate((pair.sender, pair.receiver), 1):
                port = role.guest.port
                broker, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                streams.enter_context(broker)
                peers[port] = streams.enter_context(peer)
                peer.settimeout(2)
                stream = streams.enter_context(QemuFrameStream(broker, duplex=True))
                identity = 10 * index + slot
                observed = receipt(candidate(pair.environment, port.attachment.machine_id, identity), identity)
                admitted.append((DnsEthernetSession(policy, port, stream), observed))
            runtimes.append(_QemuEthernetEnvironment(
                pair.environment, tuple(admitted), service_batch=service_batch, service_batch_size=len(self.pairs),
            ))
        return tuple(runtimes), peers

    def exchange_private_frames(self, peers):
        for pair in self.pairs:
            frame, _, _ = self.frames[pair.environment.instance_id]
            peers[pair.sender.guest.port].sendall(frame_with_length(frame))
        for pair in self.pairs:
            sender, receiver = pair.sender.guest.port, pair.receiver.guest.port
            frame, deny, control = self.frames[pair.environment.instance_id]
            router = EthernetPeerRouter(pair.environment, (sender, receiver))
            forward = frame_with_length(router.route(sender, frame).frame)
            self.assertEqual(recv_exact(peers[receiver], len(forward)), forward)
            peers[receiver].sendall(frame_with_length(deny) + frame_with_length(control))
            response = frame_with_length(router.route(receiver, control).frame)
            self.assertEqual(recv_exact(peers[sender], len(response)), response)
        for peer in peers.values():
            peer.shutdown(socket.SHUT_WR)

    def serve_private_broker(self, namespace, *, budget, max_ports, max_frames_per_port, operator_authorized, startup, scope):
        self.assertEqual((namespace, operator_authorized, scope), (self.namespace, True, "udp-qualification-v1"))
        self.active = RUN
        with ExitStack() as streams:
            runtimes, peers = self.open_private_streams(streams)

            def resume(port, _attachment, _budget):
                if port not in self.ready:
                    self.assertTrue(all(self.ready_counts.get(receiver, 0) >= 2 for receiver in self.ready))
                self.resumed.append(port)
                return True

            control = Mock()
            control.verify_paused.return_value = True
            control.resume_journaled.side_effect = resume
            with ThreadPoolExecutor(max_workers=1) as fixture:
                workload = fixture.submit(self.exchange_private_frames, peers)
                try:
                    captured = serve_paused_qemu_ethernet_batch(
                        runtimes, control=control, budget=budget, max_ports=max_ports,
                        max_frames_per_port=max_frames_per_port, startup=startup,
                    )
                    workload.result(timeout=3)
                finally:
                    for peer in peers.values():
                        peer.close()
            return captured

    @unittest.skipUnless(sys.platform == "linux" and hasattr(socket, "AF_UNIX"), "Requires Linux private Unix stream sockets")
    def test_managed_receiver_barrier_drives_one_real_broker_for_overlapping_tagged_pairs(self):
        self.batch.serve.side_effect = self.serve_private_broker
        result = self.run_probe()
        self.assertEqual(len(result.pairs), 2)
        self.assertEqual(tuple(item.evidence.traffic_tag_sha256 for item in result.pairs),
                         tuple(pair.traffic_tag_sha256 for pair in self.pairs))
        self.assertIsNone(self.active)
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            with open_udp_probe_packet_output(root, owner_uid=os.geteuid(), run_id=RUN) as output:
                report = publish_udp_probe_batch_packet(output, self.pairs, result)
            self.assertEqual(verify_udp_probe_batch_packet(root / RUN), report)

    @unittest.skipUnless(
        sys.platform == "linux" and hasattr(socket, "AF_UNIX") and os.geteuid() != 0,
        "Requires an unprivileged Linux account and private Unix stream sockets",
    )
    def test_runner_publication_recovers_real_staged_packet_without_provider_or_namespace(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        output_root = root / "packets"
        output_root.mkdir(mode=0o700)
        self.policy = replace(self.policy, uid=os.geteuid(), firmware=parse_native_qemu_firmware(_firmware_document()))
        self.state = create_native_qemu_state(
            PurePosixPath(root / "state"), deployment_sha256=DEPLOYMENT, members=self.state.members, operator_authorized=True,
        )
        config = NativeUdpProbeBatchConfiguration(self.state, self.policy, NAMESPACE, self.pairs)
        environments = tuple(pair.environment for pair in self.pairs)
        self.batch.serve.side_effect = self.serve_private_broker
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        provider.stop_verified.return_value = True
        with open_native_qemu_state(self.state, operator_authorized=True) as lease, ExitStack() as packet:
            journal = lease.journal
            owners = {owner.member: owner for owner in journal.reserve(RUN, NAMESPACE.boot_id)}
            self.exits = tuple(replace(entry, owner=owners[entry.owner.member]) for entry in self.exits)
            for entry in self.exits:
                journal.acknowledge(journal.begin(entry.owner, BatchOperation.START_PAUSED), generation=entry.generation)
            for entry in self.exits:
                journal.acknowledge(journal.begin(entry.owner, BatchOperation.RESUME))
            managed = ManagedQemuEthernetBatch(journal, provider, environments)
            native = NativeQemuEthernetBatch(
                lease, provider, environments, self.namespace, {}, policy=self.policy, prepare_inputs=lambda _: nullcontext(),
                recovery_only=False,
            )

            def observe_exits(*, budget):
                exits = self.observe_exits(budget=budget)
                native._clean_exits.update(exits)
                return exits

            def stop(*, budget):
                managed.stop(budget=budget)
                self.stop(budget=budget)

            output = None

            def reserve_output():
                nonlocal output
                output = packet.enter_context(open_udp_probe_packet_output(output_root, owner_uid=self.policy.uid, run_id=RUN))

            def publish_retired(result, bind_publication):
                self.assertIsNone(journal.active_run_id())
                self.assertTrue(all(state.phase is BatchPhase.RETIRED for state in journal.states(RUN)))
                self.assertIsNotNone(output)
                publish_udp_probe_batch_packet(output, self.pairs, result, bind_publication=bind_publication)

            self.batch.require_clean_exits.side_effect = observe_exits
            self.batch.stop.side_effect = stop
            self.batch.record_udp_batch_packet_publication.side_effect = native.record_udp_batch_packet_publication
            with (
                patch.object(udp_peer_probe_packet, "_install_completion_marker", side_effect=OSError(ENOSPC, "scripted rename")),
                self.assertRaises(OSError) as caught,
            ):
                self.run_probe(reserve_output=reserve_output, publish_retired=publish_retired)
            self.assertEqual(caught.exception.errno, ENOSPC)
            self.batch.record_udp_batch_packet_publication.assert_called_once()

        directory = output_root / RUN
        self.assertTrue((directory / "complete.pending").is_file())
        self.assertFalse((directory / "complete.json").exists())
        effects = provider.mock_calls[:]
        with (
            patch.object(batch_cli, "load_native_udp_probe_batch_config", return_value=config),
            patch.object(batch_cli, "pin_network_namespace", side_effect=AssertionError("publication opened a live namespace")),
        ):
            code, reopened = batch_cli.resume_udp_probe_batch_publication_command(
                lab=root / "lab.json", output=output_root, run_id=RUN, operator_authorized=True, timeout=10,
            )
        self.assertEqual((code, reopened), (0, {"ok": True, **verify_udp_probe_batch_packet(directory)}))
        self.assertFalse((directory / "complete.pending").exists())
        self.assertEqual(provider.mock_calls, effects)
        self.launch.assert_called_once()

    def test_one_lease_and_broker_retain_each_exact_tagged_pair_after_shared_receiver_barrier(self):
        def reserve_output():
            self.assertEqual(self.events, ["lease acquired"])
            self.console.assert_not_called()
            self.batch.serve.assert_not_called()
            self.events.append("output reserved")

        result = self.run_probe(reserve_output=reserve_output)
        self.assertEqual(result.run_id, RUN)
        self.assertIsNone(result.workload)
        self.assertEqual(self.events[-2:], ["retired", "lease released"])
        self.launch.assert_called_once()
        self.batch.serve.assert_called_once()
        self.batch.require_clean_exits.assert_called_once()
        self.batch.stop.assert_called_once()
        self.assertIsNone(self.active)
        self.assertEqual(tuple(member for member, _ in result.resume_ack_ns), tuple(self.member_by_port[port] for port in self.resumed))
        ack_times = tuple(value for _, value in result.resume_ack_ns)
        self.assertEqual(ack_times, tuple(sorted(ack_times)))
        self.assertLessEqual(ack_times[1], result.receiver_barrier_ns)
        self.assertLessEqual(result.receiver_barrier_ns, ack_times[2])
        tags = set()
        for pair, observed in zip(self.pairs, result.pairs, strict=True):
            instance = pair.environment.instance_id
            self.assertEqual((observed.run_id, observed.evidence.instance_id), (RUN, instance))
            self.assertEqual({receipt.owner.member for receipt in observed.exits},
                             {self.member_by_port[guest.guest.port] for guest in (pair.sender, pair.receiver)})
            self.assertEqual(observed.receiver_startup_prefix, self.ready[pair.receiver.guest.port])
            self.assertEqual(observed.receiver_started.probe_sha256, pair.receiver.image.udp_probe_sha256)
            self.assertEqual(observed.evidence.traffic_tag_sha256, self.compile_probes(instance)[0].traffic_tag_sha256)
            tags.add(observed.evidence.traffic_tag_sha256)
            self.assertEqual(tuple(exchange.outcome for exchange in observed.evidence.exchanges),
                             ("probe-forwarded", "reply-denied", "control-forwarded"))
        self.assertEqual(len(tags), 2)

    def test_workload_cgroup_brackets_output_reservation_admission_and_verified_retirement(self):
        self._check_measured_batch()

    def test_matching_leaf_limit_allows_measurement_and_publication(self):
        self._check_measured_batch(required_leaf_memory_bytes=1048576)

    def _check_measured_batch(self, **options):
        group = self.scripted_workload_cgroup()
        observed = []

        def reserve_output():
            self.assertEqual(self.events, ["lease acquired", "cgroup opened", "cgroup before"])
            self.events.append("output reserved")

        def publish_retired(result, bind_publication):
            self.assertEqual(self.events[-2:], ["retired", "cgroup retired"])
            self.assertIsNone(self.active)
            self.assertIsNotNone(result.workload)
            bind_publication("a" * 64, 21, 22)
            observed.append(result)
            self.events.append("published")

        result = self.run_probe(measure_workload_cgroup=True, reserve_output=reserve_output,
                                publish_retired=publish_retired, **options)
        self.assertEqual(observed, [result])
        self.batch.record_udp_batch_packet_publication.assert_called_once_with(
            RUN, self.exits, manifest_sha256="a" * 64, directory_device=21, directory_inode=22,
            enrollment_sha256=probes.udp_paused_enrollment_sha256(
                self.state, self.pairs, policy=self.policy, namespace=NAMESPACE,
            ),
        )
        workload = result.workload
        self.assertEqual((workload.run_id, workload.boot_id, workload.controller_pid), (RUN, NAMESPACE.boot_id, _CONTROLLER_PID))
        guests = tuple(entry.generation for entry in self.exits)
        self.assertEqual(workload.guests, guests)
        self.assertEqual(group.observe.call_count, 3)
        self.assertTrue(all(row["schema_version"] == 3 for row in (workload.before, workload.admitted, workload.retired)))
        self.assertEqual(workload.before["membership"], {"before": "500\n", "after": "500\n"})
        self.assertEqual(workload.retired["membership"], workload.before["membership"])
        self.assertNotEqual(workload.admitted["membership"]["before"], workload.admitted["membership"]["after"])
        self.assertEqual(self.events[-5:], ["retired", "cgroup retired", "published", "lease released", "cgroup closed"])
        capture = result.pairs[0].broker_capture
        summary = verify_cgroup_workload(
            encode_cgroup_workload(workload), run_id=RUN, boot_id=NAMESPACE.boot_id, guests=guests,
            broker_window=(capture.window_start_ns, capture.window_end_ns), first_resume_ns=result.resume_ack_ns[0][1],
            domain_initrds={entry.owner.member.domain_uuid: None for entry in self.exits},
        )
        self.assertEqual(summary["membership_verification"], "exact-pid-set")
        self.assertEqual(summary["memory_control"], {
            "limit_bytes": 1048576, "events_delta": {"low": 0, "high": 1, "max": 0, "oom": 0, "oom_kill": 0},
        })
        self.assertEqual(summary["launch_profile"]["executable_sha256"], self.policy.executable_sha256)
        self.assertEqual(len(summary["launch_profile"]["guests"]), len(self.exits))

    def test_leaf_limit_requires_measurement_and_a_positive_integer_before_opening_the_batch(self):
        reserve = Mock()
        with self.assertRaisesRegex(ContainmentRejected, r"memory\.max"):
            self.run_probe(required_leaf_memory_bytes=1048576, reserve_output=reserve)
        for limit in (0, -1, 2**64, True, 1048576.0, "1048576"):
            with self.subTest(limit=limit), self.assertRaisesRegex(ContainmentRejected, r"memory\.max"):
                self.run_probe(measure_workload_cgroup=True, required_leaf_memory_bytes=limit, reserve_output=reserve)
        self.launch.assert_not_called()
        reserve.assert_not_called()

    def test_leaf_limit_mismatch_releases_the_lease_before_output_or_dispatch(self):
        for required, unbounded in ((524288, False), (2097152, False), (1048576, True)):
            with self.subTest(required=required, unbounded=unbounded):
                group = self.scripted_workload_cgroup(change_limit_at="before" if unbounded else None)
                reserve, publish = Mock(), Mock()
                with self.assertRaisesRegex(ContainmentRejected, r"memory\.max"):
                    self.run_probe(measure_workload_cgroup=True, required_leaf_memory_bytes=required,
                                   reserve_output=reserve, publish_retired=publish)
                group.observe.assert_called_once()
                reserve.assert_not_called()
                publish.assert_not_called()
                self.console.assert_not_called()
                self.batch.serve.assert_not_called()
                self.batch.stop.assert_not_called()
                self.assertEqual(self.events[-3:], ["cgroup before", "lease released", "cgroup closed"])

    def test_selected_workload_rejects_legacy_snapshot_before_output_or_launch(self):
        group = self.scripted_workload_cgroup(legacy_at="before")
        reserve_output = Mock()
        with self.assertRaisesRegex(ContainmentRejected, "requires retained cgroup membership"):
            self.run_probe(measure_workload_cgroup=True, reserve_output=reserve_output)
        group.observe.assert_called_once()
        reserve_output.assert_not_called()
        self.console.assert_not_called()
        self.batch.serve.assert_not_called()
        self.batch.stop.assert_not_called()
        self.assertEqual(self.events[-2:], ["lease released", "cgroup closed"])

    def test_selected_workload_rejects_missing_paused_membership_without_resuming(self):
        group = self.scripted_workload_cgroup(missing_at="admitted")
        with self.assertRaisesRegex(ContainmentRejected, "requires retained cgroup membership"):
            self.run_probe(measure_workload_cgroup=True)
        self.assertEqual(group.observe.call_count, 2)
        self.assertEqual(self.resumed, [])
        self.batch.require_clean_exits.assert_not_called()
        self.batch.stop.assert_called_once()
        self.assertIsNone(self.active)
        self.assertEqual(self.events[-3:], ["retired", "lease released", "cgroup closed"])

    def test_workload_cgroup_precondition_refuses_before_output_or_launch(self):
        self.scripted_workload_cgroup(fail_at="before")
        reserve_output = Mock()
        with self.assertRaisesRegex(ContainmentRejected, "no live or dying descendants"):
            self.run_probe(measure_workload_cgroup=True, reserve_output=reserve_output)
        reserve_output.assert_not_called()
        self.console.assert_not_called()
        self.batch.serve.assert_not_called()
        self.batch.stop.assert_not_called()
        self.assertEqual(self.events[-2:], ["lease released", "cgroup closed"])

    def test_workload_cgroup_paused_failure_prevents_resume_but_retires_the_batch(self):
        group = self.scripted_workload_cgroup(fail_at="admitted")
        with self.assertRaisesRegex(CgroupResourceError, "unexpected cgroup member"):
            self.run_probe(measure_workload_cgroup=True)
        self.assertEqual(group.observe.call_count, 2)
        self.assertEqual(self.resumed, [])
        self.batch.stop.assert_called_once()
        self.assertIsNone(self.active)
        self.assertEqual(self.events[-3:], ["retired", "lease released", "cgroup closed"])

    def test_limit_removed_while_paused_blocks_resume_and_retires_the_batch(self):
        group = self.scripted_workload_cgroup(change_limit_at="admitted")
        publish = Mock()
        with self.assertRaisesRegex(ContainmentRejected, "memory.max limit changed"):
            self.run_probe(measure_workload_cgroup=True, publish_retired=publish)
        self.assertEqual(group.observe.call_count, 2)
        self.assertEqual(self.resumed, [])
        publish.assert_not_called()
        self.batch.stop.assert_called_once()
        self.assertIsNone(self.active)

    def test_decreasing_cpu_while_paused_prevents_resume_and_retires_the_batch(self):
        group = self.scripted_workload_cgroup(rollback_at="admitted")
        publish = Mock()
        with self.assertRaisesRegex(ContainmentRejected, "cumulative counters decreased"):
            self.run_probe(measure_workload_cgroup=True, publish_retired=publish)
        self.assertEqual(group.observe.call_count, 2)
        self.assertEqual(self.resumed, [])
        publish.assert_not_called()
        self.batch.stop.assert_called_once()
        self.assertIsNone(self.active)
        self.assertEqual(self.events[-3:], ["retired", "lease released", "cgroup closed"])

    def test_workload_cgroup_final_read_failure_preserves_verified_retirement(self):
        group = self.scripted_workload_cgroup(fail_at="retired")
        publish_retired = Mock()
        with self.assertRaisesRegex(CgroupResourceError, "unavailable final counters"):
            self.run_probe(measure_workload_cgroup=True, publish_retired=publish_retired)
        self.assertEqual(group.observe.call_count, 3)
        self.assertEqual(len(self.resumed), len(self.exits))
        self.batch.stop.assert_called_once()
        publish_retired.assert_not_called()
        self.assertIsNone(self.active)
        self.assertEqual(self.events[-4:], ["retired", "cgroup retired", "lease released", "cgroup closed"])

    def test_publication_failure_leaves_batch_retired_and_releases_original_lease(self):
        failure = OSError("scripted publication failure")

        def publish_retired(_result, _bind_publication):
            self.assertIsNone(self.active)
            self.assertEqual(self.events[-1], "retired")
            self.events.append("publish failed")
            raise failure

        with self.assertRaises(OSError) as caught:
            self.run_probe(publish_retired=publish_retired)
        self.assertIs(caught.exception, failure)
        self.assertEqual(self.events[-3:], ["retired", "publish failed", "lease released"])
        self.batch.stop.assert_called_once()
        self.batch.record_udp_batch_packet_publication.assert_not_called()

    def test_cancelled_receiver_barrier_never_resumes_senders_and_still_retires(self):
        receiver = self.pairs[0].receiver

        def cancel(previous):
            self.cancellation.set()
            return self.read_ready(receiver.guest.port, previous)

        self.handles[receiver.console].read_prefix.side_effect = cancel
        with self.assertRaises(RunCancelled):
            self.run_probe()
        self.assertEqual(set(self.resumed), set(self.ready))
        self.assertNotIn("broker released", self.events)
        self.batch.require_clean_exits.assert_not_called()
        self.assertEqual(self.events[-2:], ["retired", "lease released"])

    def test_foreign_tagged_prefix_and_wire_payload_both_withhold_batch_evidence(self):
        left, right = self.pairs
        port = left.receiver.guest.port
        original = self.ready[port]
        self.ready[port] = self.ready[right.receiver.guest.port]
        with self.assertRaisesRegex(UdpPeerProbeConsoleError, "expected phase or enrollment"):
            self.run_probe()
        self.assertEqual(set(self.resumed), set(self.ready))
        self.assertNotIn("broker released", self.events)
        self.assertEqual(self.events[-2:], ["retired", "lease released"])

        self.events.clear()
        self.resumed.clear()
        self.ready_counts.clear()
        self.ready[port] = original
        left_id, right_id = left.environment.instance_id, right.environment.instance_id
        self.frames[left_id] = (self.frames[right_id][0], *self.frames[left_id][1:])
        with self.assertRaisesRegex(UdpPeerProbeEvidenceError, "UDP fixture datagram"):
            self.run_probe()
        self.assertIn("exits proved", self.events)
        self.assertEqual(self.events[-2:], ["retired", "lease released"])

    def test_capture_claiming_traffic_before_the_shared_broker_window_is_rejected(self):
        def early_capture(*args, **kwargs):
            first, second = self.serve(*args, **kwargs)
            sender, receiver = first.captures
            too_early = replace(sender, completed_ns=(first.window_start_ns - 1,))
            return replace(first, captures=(too_early, receiver)), second

        self.batch.serve.side_effect = early_capture
        with self.assertRaisesRegex(ContainmentRejected, "traffic barriers"):
            self.run_probe()
        self.batch.require_clean_exits.assert_not_called()
        self.assertEqual(self.events[-2:], ["retired", "lease released"])

    def test_successful_capture_does_not_return_evidence_after_failed_retirement_inventory(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        path = directory / "batch.sqlite3"
        journal = QemuBatchJournal(path, deployment_sha256=DEPLOYMENT, members=self.state.members)
        owners = {owner.member: owner for owner in journal.reserve(RUN, NAMESPACE.boot_id)}
        self.exits = tuple(replace(entry, owner=owners[entry.owner.member]) for entry in self.exits)
        for entry in self.exits:
            journal.acknowledge(journal.begin(entry.owner, BatchOperation.START_PAUSED), generation=entry.generation)
        for entry in self.exits:
            journal.acknowledge(journal.begin(entry.owner, BatchOperation.RESUME))

        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        provider.stop_verified.return_value = True
        managed = ManagedQemuEthernetBatch(journal, provider, tuple(pair.environment for pair in self.pairs))
        self.batch.stop.side_effect = managed.stop
        publish_retired = Mock()

        def refuse_inventory(budget):
            self.assertEqual(budget.run_id, RUN)
            self.assertIsNone(budget.cancellation)
            self.assertCountEqual([call.args[0].owner for call in provider.stop_verified.call_args_list], owners.values())
            self.assertEqual(journal.active_run_id(), RUN)
            self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None for state in journal.states(RUN)))
            raise RecoveryRequired("scripted retirement inventory unavailable")

        with (
            patch.object(managed, "_verify_retired_environment", side_effect=refuse_inventory) as verify_retirement,
            self.assertRaisesRegex(RecoveryRequired, "retirement inventory unavailable"),
        ):
            self.run_probe(publish_retired=publish_retired)
        self.batch.require_clean_exits.assert_called_once()
        verify_retirement.assert_called_once()
        publish_retired.assert_not_called()
        reopened = QemuBatchJournal(path, deployment_sha256=DEPLOYMENT, members=self.state.members, existing_only=True)
        self.assertEqual(reopened.active_run_id(), RUN)
        self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None for state in reopened.states(RUN)))
        self.assertEqual(self.events[-1], "lease released")

    def test_active_journal_preempts_output_console_and_serve(self):
        self.active = "9" * 32
        reserve_output = Mock()
        with self.assertRaises(NativeUdpProbeActiveRun) as caught:
            self.run_probe(reserve_output=reserve_output)
        self.assertEqual(caught.exception.run_id, self.active)
        reserve_output.assert_not_called()
        self.console.assert_not_called()
        self.batch.serve.assert_not_called()
        self.batch.stop.assert_not_called()
        self.assertEqual(self.events, ["lease acquired", "lease released"])

    def test_paused_qualification_holds_the_complete_enrollment_without_serving_or_collecting(self):
        self.policy = replace(self.policy, firmware=parse_native_qemu_firmware(_firmware_document()))
        expected = probes.udp_paused_enrollment_sha256(self.state, self.pairs, policy=self.policy, namespace=NAMESPACE)
        result = {"version": 2, "run_id": RUN, "deployment_sha256": DEPLOYMENT, "enrollment_sha256": expected}, "e" * 64
        descriptors = {
            self.member_by_port[role.guest.port]: self.handles[role.console].writer_fd
            for pair in self.pairs for role in (pair.sender, pair.receiver)
        }

        def qualify(namespace, *, budget, cleanup_seconds, operator_authorized, scope, enrollment_sha256):
            self.assertEqual((namespace, budget, cleanup_seconds, operator_authorized, scope),
                             (self.namespace, self.budget, 2, True, "udp-qualification-v1"))
            self.assertEqual(enrollment_sha256, expected)
            self.assertEqual(self.events, ["lease acquired"])
            self.assertEqual(self.console.call_count, len(self.exits))
            for exit_receipt in self.exits:
                with self.launch_console(exit_receipt.owner, budget) as fd:
                    self.assertEqual(fd, descriptors[exit_receipt.owner.member])
            return result

        self.batch.qualify_paused.side_effect = qualify
        output = probes.qualify_native_udp_peer_probe_batch_paused(
            self.state, self.pairs, policy=self.policy, namespace=self.namespace, budget=self.budget, cleanup_seconds=2,
            operator_authorized=True,
        )
        self.assertEqual(output, result)
        self.assertEqual(self.events, ["lease acquired", "lease released"])
        self.batch.serve.assert_not_called()
        self.batch.require_clean_exits.assert_not_called()
        self.batch.stop.assert_not_called()

    def test_failed_output_reservation_never_opens_consoles_or_starts_the_batch(self):
        reserve_output = Mock(side_effect=PermissionError("scripted unsafe output"))
        with self.assertRaisesRegex(PermissionError, "unsafe output"):
            self.run_probe(reserve_output=reserve_output)
        reserve_output.assert_called_once()
        self.console.assert_not_called()
        self.batch.serve.assert_not_called()
        self.batch.stop.assert_not_called()
        self.assertIsNone(self.active)
        self.assertEqual(self.events, ["lease acquired", "lease released"])

    def test_legacy_enrollment_and_duplicate_pair_refuse_before_opening_the_deployment(self):
        left, right = self.pairs
        legacy = self.compile_probes()
        sender, receiver = tuple(replace(guest, image=replace(guest.image, udp_probe_sha256=probe.sha256))
                                 for guest, probe in zip((left.sender, left.receiver), legacy, strict=True))
        with self.assertRaises((ContainmentRejected, ValueError)):
            probes.NativeUdpProbePair(left.environment, sender, receiver)
        with self.assertRaises((ContainmentRejected, ValueError)):
            self.run_probe(pairs=(left, left))
        alias = replace(right.sender.console, identity=left.sender.console.identity)
        conflicting = replace(right, sender=replace(right.sender, console=alias))
        with self.assertRaisesRegex(ContainmentRejected, "distinct console"):
            self.run_probe(pairs=(left, conflicting))
        self.launch.assert_not_called()
        self.console.assert_not_called()


if __name__ == "__main__":
    unittest.main()
