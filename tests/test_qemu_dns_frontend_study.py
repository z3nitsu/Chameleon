# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the managed DNS study with real local sockets and owned state."""

from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
import errno
from hashlib import sha256
from io import StringIO
from ipaddress import IPv4Address
import json
import os
from pathlib import Path, PurePosixPath
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_dns_frontend_study as study, qemu_managed_batch, udp_peer_probe_packet
from chameleon.__main__ import main
from chameleon.config import read_json_object
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.dns_frontend_probe_console import encode_dns_frontend_result
from chameleon.dns_frontend_probe_enrollment import compile_dns_frontend_probe
from chameleon.dns_frontend_probe_evidence import DnsFrontendProbeEvidenceError, _read_broker_row
from chameleon.dns_frontend_study_packet import (
    inspect_dns_frontend_study_artifact, open_dns_frontend_study_output,
    publish_dns_frontend_study_packet, resume_dns_frontend_study_packet, verify_dns_frontend_study_packet,
)
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.host_link_identity import pin_network_namespace
from chameleon.network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from chameleon.network_dns_port import DnsEthernetSession, respond_to_dns_frame
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_frames import UdpFrame, _encode_udp_frame, decode_network_frame, encode_arp_reply
from chameleon.network_policy import NetworkPolicy
from chameleon.probe_profile import SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchOperation, BatchPhase, DnsPacketPublicationReceipt
from chameleon.qemu_dns_frontend_config import NativeDnsFrontendConfiguration
from chameleon.qemu_dns_session import QemuDnsPortEnrollment
from chameleon.qemu_ethernet_environment import _QemuEthernetEnvironment
from chameleon.qemu_guard_identity import QemuGuardIdentity
from chameleon.qemu_managed_batch import StartedBatchPort
from chameleon.qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES, NativeQemuFirmware
from chameleon.qemu_native_launcher import NativeQemuEthernetBatch, NativeQemuExit, NativeQemuGuest, NativeQemuLaunchPolicy
from chameleon.qemu_native_state import create_native_qemu_state, open_native_qemu_state
from chameleon.qemu_stream_launch import NativeQemuBinding
from chameleon.qemu_stream_network import QemuFrameStream
from chameleon.qemu_udp_probe_consoles import observe_empty_udp_probe_console
from chameleon.route_netlink import RouteNetlinkError
from chameleon.scoped_route_probe_console import expected_scoped_route_readiness
from chameleon.scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt
from chameleon.simulation import DNS_PORT
from test_boot_artifacts import policy as boot_policy
from test_network_dns_port import arp_request
from test_qemu_batch_journal import DEPLOYMENT, RUN
from test_qemu_dns_environment import EXECUTABLE, candidate, receipt


_EXAMPLES = Path(__file__).resolve().parents[1] / "examples/networks"


def _groups(root, uid, *, example: Path | None = None):
    plan = validate_network_environment(read_json_object(example or _EXAMPLES / "shared-dns.json"))
    machines = plan.settings()["machines"]
    groups = []
    for batch_index, instance in enumerate(("alpha", "beta")):
        attachments = tuple(
            NetworkAttachment(row["id"], row["network"], "native", f"{instance}-{row['network']}", row["id"], "version-1")
            for row in machines
        )
        environment = NetworkEnvironmentBindings(instance, plan, attachments)
        clients = []
        for index, attachment in enumerate(attachments, 1):
            number = batch_index * len(attachments) + index
            port = EthernetPort(instance, attachment, bytes((2, 0, 0, 0, 0, index)), bytes((2, 0, 0, 0, 1, index)))
            probe = compile_dns_frontend_probe(plan, attachment.machine_id, port.guest_mac.hex(":"), instance_id=instance)
            boot = boot_policy(f"/private/dns-study/{number}")
            digest = f"{number:064x}"
            boot = replace(boot, initrd=replace(boot.initrd, sha256=digest))
            binding = NativeQemuBinding(f"b13f0a5e-7e21-4a3e-9655-{number:012x}")
            guest = NativeQemuGuest(binding, port, boot, SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE, 1, 512, 5)
            image = ScopedDnsFrontendProbeReceipt(guest.kernel_cmdline, attachment.machine_id, plan.sha256, probe.routes_sha256,
                                                   "4" * 64, "5" * 64, "6" * 64, digest, 8192 + number, probe.sha256)
            parent = root / str(number)
            parent.mkdir(mode=0o700)
            file = parent / "serial"
            os.close(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            console = observe_empty_udp_probe_console(PurePosixPath(file), owner_uid=uid)
            clients.append(study.NativeDnsFrontendClient(guest, image, console))
        groups.append(study.NativeDnsFrontendEnvironment(environment, tuple(clients)))
    return tuple(groups)


class _DnsFrontendFixture:
    example = None

    def setUp(self):
        uid = os.geteuid()
        if uid == 0:
            self.skipTest("Native state and console qualification requires an unprivileged owner")
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.groups = _groups(self.root, uid, example=self.example)
        self.clients = tuple(client for group in self.groups for client in group.clients)
        self.members = tuple(client.member for client in self.clients)
        self.state = create_native_qemu_state(self.root / "state", deployment_sha256=DEPLOYMENT, members=self.members,
                                              operator_authorized=True)
        firmware = NativeQemuFirmware(
            "/private/dns-study/firmware", 0, tuple((name, "7" * 64) for name in NATIVE_QEMU_FIRMWARE_FILES),
        )
        self.policy = NativeQemuLaunchPolicy(EXECUTABLE.sha256, uid, "chameleon-qemu", 128 * 1024, 4, 2048, firmware=firmware)
        self.namespace = self.enterContext(pin_network_namespace())
        self.owned = self.enterContext(ExitStack())
        self.candidates, self.attachments, self.peer_channels, self.files = {}, {}, {}, {}
        self.provider = Mock()
        self.provider.read_boot_id.return_value = self.namespace.identity.boot_id
        self.provider.verify_paused.return_value = True
        self.provider.resume.return_value = True
        self.provider.stop_verified.return_value = True
        self.provider.prove_retired.return_value = True
        group_by_instance = {group.environment.instance_id: group for group in self.groups}
        for index, client in enumerate(self.clients, 1):
            group = group_by_instance[client.member.instance_id]
            port = client.guest.port
            broker, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            self.owned.enter_context(broker)
            self.owned.enter_context(peer)
            self.peer_channels[port] = peer
            template = candidate(group.environment, port.attachment.machine_id, index)
            configured = replace(template, broker=broker, enrollment=QemuDnsPortEnrollment(client.member.domain_uuid, port))
            observed = receipt(configured, index)
            self.attachments[port] = observed
            generation = BatchGeneration(observed.pid, observed.start_ticks, observed.argv_sha256)
            self.candidates[client.member] = StartedBatchPort(configured, generation)
        self.corrupt_console = False
        self.retirement_failure = False
        self.enterContext(patch.object(study, "open_native_qemu_ethernet_batch", side_effect=self.attach_provider))
        self.enterContext(patch.object(qemu_managed_batch, "open_enrolled_qemu_ethernet_environments", side_effect=self.open_groups))
        self.final_inventory = self.enterContext(patch("chameleon.qemu_native_launcher.require_loopback_only"))

    @contextmanager
    def open_groups(self, inventory, **_options):
        with ExitStack() as streams:
            admitted = []
            admission = object()
            for environment, entries in inventory:
                policy = NetworkPolicy((environment,))
                sessions = tuple((DnsEthernetSession(
                    policy, item.enrollment.port, streams.enter_context(QemuFrameStream(item.broker, duplex=True)),
                ), self.attachments[item.enrollment.port]) for item in entries)
                admitted.append(_QemuEthernetEnvironment(environment, sessions, service_batch=admission,
                                                          service_batch_size=len(inventory), tcp_peers=True, tcp_services=True, shaping=True))
            yield tuple(admitted)

    def traffic(self):
        cases = tuple((group, client, probe) for group in self.groups
                      for client, probe in zip(group.clients, group.probes, strict=True))
        with ExitStack() as peers:
            streams = {port: peers.enter_context(QemuFrameStream(channel, duplex=True))
                       for port, channel in self.peer_channels.items()}
            deadline = monotonic() + 10
            neighbor_requests = {}
            for _, client, probe in cases:
                port = client.guest.port
                request = arp_request(source=probe.local_address, target=probe.frontend_address,
                                      source_mac=port.guest_mac, sender_mac=port.guest_mac)
                streams[port].write_frame(request, deadline=deadline)
                neighbor_requests[port] = decode_network_frame(request)
            for port, request in neighbor_requests.items():
                self.assertEqual(streams[port].read_frame(deadline=deadline), encode_arp_reply(request, frontend_mac=port.frontend_mac))
            for _, client, probe in cases:
                port = client.guest.port
                frame = _encode_udp_frame(UdpFrame(port.guest_mac, port.frontend_mac, probe.local_address,
                                                  probe.frontend_address, probe.source_port, DNS_PORT, probe.query))
                streams[port].write_frame(frame, deadline=deadline)
            for index, (group, client, probe) in enumerate(cases):
                port = client.guest.port
                reply = decode_network_frame(streams[port].read_frame(deadline=deadline))
                self.assertIsInstance(reply, UdpFrame)
                self.assertEqual((reply.source_address, reply.destination_address), (probe.frontend_address, probe.local_address))
                self.assertEqual((reply.source_mac, reply.destination_mac), (port.frontend_mac, port.guest_mac))
                self.assertEqual((reply.source_port, reply.destination_port), (DNS_PORT, probe.source_port))
                self.assertEqual(reply.payload, probe.expected_reply)
                routes = compile_scoped_guest_routes(group.environment.plan, probe.machine_id, port.guest_mac.hex(":"))
                output = expected_scoped_route_readiness(routes)
                if not self.corrupt_console or index != 0:
                    output += encode_dns_frontend_result(probe, reply.payload)
                self.assertEqual(os.write(self.files[client.member], output), len(output))
            for peer in self.peer_channels.values():
                peer.shutdown(socket.SHUT_WR)
            for stream in streams.values():
                self.assertIsNone(stream.read_frame(deadline=deadline))

    @contextmanager
    def attach_provider(self, enrollment, environments, *, guests, policy, namespace, open_console, operator_authorized, recover=False):
        self.assertIs(enrollment, self.state)
        self.assertIs(operator_authorized, True)
        if recover:
            with open_native_qemu_state(self.state, operator_authorized=True, recover=True) as lease:
                def unexpected_launch(budget):
                    self.fail("The recovery scope attempted to prepare a native launch")

                batch = NativeQemuEthernetBatch(lease, self.provider, environments, namespace, {}, policy=policy,
                                                 prepare_inputs=unexpected_launch, recovery_only=True)
                yield batch
            return
        self.assertEqual(tuple(guest.initrd_bytes for guest in guests), tuple(client.image.archive_bytes for client in self.clients))
        with open_native_qemu_state(self.state, operator_authorized=True) as lease, ThreadPoolExecutor(max_workers=1) as fixture:
            def start(intent, budget):
                self.assertEqual(intent.operation, BatchOperation.START_PAUSED)
                self.assertEqual(lease.journal.active_run_id(), RUN)
                started = self.candidates[intent.owner.member]
                generation = started.generation
                lease.journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=namespace.identity)
                lease.journal.record_native_guard(intent, identity=QemuGuardIdentity(
                    pid=generation.pid, boot_id=intent.owner.boot_id, start_ticks=generation.start_ticks,
                    process_device=17, process_inode=generation.pid + 1, pid_namespace_device=4, pid_namespace_inode=23,
                    time_namespace_device=4, time_namespace_inode=24, proc_mount_device=17, proc_mount_inode=1,
                    pidfd_device=27, pidfd_inode=generation.pid + 2,
                ), argv_sha256=generation.argv_sha256)
                with open_console(intent.owner, budget) as writer_fd:
                    self.files[intent.owner.member] = writer_fd
                return started

            self.provider.start_paused.side_effect = start
            batch = NativeQemuEthernetBatch(lease, self.provider, environments, namespace, {}, policy=policy,
                                             prepare_inputs=lambda budget: nullcontext(), recovery_only=False)
            pending = None
            serve_batch = batch.serve

            def serve(*args, **kwargs):
                nonlocal pending
                self.assertIsNone(pending)
                pending = fixture.submit(self.traffic)
                return serve_batch(*args, **kwargs)

            def observe_exits(*, budget):
                self.assertIsNotNone(pending)
                pending.result(timeout=max(0, budget.deadline - monotonic()))
                states = lease.journal.states(RUN)
                self.assertTrue(all(entry.phase is BatchPhase.RUNNING and entry.pending is None for entry in states))
                receipts = tuple(NativeQemuExit(entry.owner, entry.generation) for entry in states)
                batch._clean_exits.update(receipts)
                return receipts

            with (
                patch.object(batch, "_prepare_launch", return_value=nullcontext()),
                patch.object(batch, "serve", side_effect=serve),
                patch.object(batch, "require_clean_exits", side_effect=observe_exits),
            ):
                try:
                    yield batch
                finally:
                    for peer in self.peer_channels.values():
                        peer.close()
                    self.assertEqual(lease.journal.active_run_id(), RUN if self.retirement_failure else None)

    def qualify(self, groups=None, *, reserve_output=None, publish_retired=None):
        return study.run_native_dns_frontend_study(
            self.state, self.groups if groups is None else groups, policy=self.policy, namespace=self.namespace,
            budget=Budget(RUN, monotonic() + 12), operator_authorized=True, cleanup_seconds=5,
            reserve_output=reserve_output, publish_retired=publish_retired,
        )

    def qualify_paused(self):
        return study.qualify_native_dns_frontend_study_paused(
            self.state, self.groups, policy=self.policy, namespace=self.namespace,
            budget=Budget(RUN, monotonic() + 5), operator_authorized=True, cleanup_seconds=5,
        )

    def _enrollment_sha256(self):
        return study.dns_paused_enrollment_sha256(self.state, self.groups, policy=self.policy, namespace=self.namespace.identity)

    def _retained_cli(self, action, *options, config=None):
        state = Path(self.state.root)
        journal = state / "batch.sqlite3"
        original_journal = journal.read_bytes()
        original_entries = set(state.iterdir())
        provider_calls = self.provider.mock_calls.copy()
        if config is None:
            config = NativeDnsFrontendConfiguration(self.state, self.policy, self.namespace.identity, self.groups)
        lab = self.root / "dns-study.json"
        stdout, stderr = StringIO(), StringIO()
        with (
            patch("chameleon.qemu_dns_frontend_cli.load_native_dns_frontend_config", return_value=config) as load,
            patch("chameleon.qemu_dns_frontend_cli.pin_network_namespace") as pin,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            actual = main(["network", action, RUN, "--lab", str(lab), "--operator-authorized", *options])
        load.assert_called_once_with(lab)
        pin.assert_not_called()
        self.assertEqual(self.provider.mock_calls, provider_calls)
        self.assertEqual(journal.read_bytes(), original_journal)
        self.assertEqual(set(state.iterdir()), original_entries)
        output, silent = (stderr, stdout) if actual else (stdout, stderr)
        self.assertEqual(silent.getvalue(), "")
        return actual, json.loads(output.getvalue())

    def _resume_publication(self, packet_root, *, config=None):
        return self._retained_cli("resume-dns-frontend-study-publication", "--output", str(packet_root), config=config)


@unittest.skipUnless(sys.platform == "linux", "Requires Linux native state and anonymous Unix socketpairs")
class NativeDnsFrontendIntegrationTests(_DnsFrontendFixture, unittest.TestCase):

    def _read_paused(self, config=None):
        return self._retained_cli("show-dns-frontend-study-paused", config=config)

    def assert_paused_readback(self, *, code, expected):
        self.assertEqual(self._read_paused(), (code, {
            "run_id": RUN, "scope": "managed-dns-frontend-study-paused", **expected,
        }))

    def test_paused_study_verifies_all_ports_and_retains_report_after_retirement(self):
        def verify_paused(owner, generation, port, attachment, budget):
            self.assertEqual(budget.run_id, RUN)
            self.assertEqual(owner.member, next(client.member for client in self.clients if client.guest.port == port))
            self.assertEqual(generation, self.candidates[owner.member].generation)
            self.assertEqual(attachment, self.attachments[port])
            self.assertCountEqual(self.files, self.members)
            self.assertTrue(all(os.fstat(fd).st_size == 0 for fd in self.files.values()))
            return True

        self.provider.verify_paused.side_effect = verify_paused
        with (
            patch.object(self, "traffic") as traffic,
            patch.object(qemu_managed_batch, "serve_paused_qemu_ethernet_batch") as broker,
            patch.object(QemuFrameStream, "read_frame") as read,
            patch.object(QemuFrameStream, "write_frame") as write,
        ):
            report, digest = self.qualify_paused()
        for operation in (traffic, broker, read, write, self.provider.resume):
            operation.assert_not_called()
        mutations_and_proofs = [
            entry[0] for entry in self.provider.mock_calls
            if entry[0] in ("start_paused", "verify_paused", "stop_verified")
        ]
        self.assertEqual(mutations_and_proofs, ["start_paused"] * 4 + ["verify_paused"] * 4 + ["stop_verified"] * 4)
        self.assertCountEqual((call.args[0].member for call in self.provider.verify_paused.call_args_list), self.members)
        self.assertCountEqual((call.args[0].owner.member for call in self.provider.stop_verified.call_args_list), self.members)
        self.assertEqual(report, {
            "version": 2, "scope": "native-qemu-batch-paused-qualification", "run_id": RUN,
            "deployment_sha256": DEPLOYMENT,
            "enrollment_sha256": study.dns_paused_enrollment_sha256(
                self.state, self.groups, policy=self.policy, namespace=self.namespace.identity,
            ),
            "instances": [{
                "instance_id": group.environment.instance_id,
                "environment_sha256": group.environment.plan.sha256,
                "machine_ids": sorted(client.member.machine_id for client in group.clients),
            } for group in self.groups],
        })
        self.assertEqual(digest, sha256(canonical_json(report)).hexdigest())
        with open_native_qemu_state(self.state, operator_authorized=True) as lease:
            self.assertIsNone(lease.journal.active_run_id())
            self.assertEqual(lease.journal.paused_report(RUN, native_namespace=self.namespace.identity), (report, digest))
            states = lease.journal.states(RUN)
            self.assertCountEqual((entry.owner.member for entry in states), self.members)
            self.assertTrue(all(entry.phase is BatchPhase.RETIRED and entry.pending is None for entry in states))
        for client in self.clients:
            self.assertEqual(Path(client.console.path).read_bytes(), b"")
        self.assert_paused_readback(code=0, expected={
            "ok": True, "enrollment_verification": "exact-enrollment",
            "paused_observation": report, "paused_report_sha256": digest,
        })
        name, _ = self.policy.firmware.files[0]
        firmware = replace(self.policy.firmware, files=((name, "8" * 64), *self.policy.firmware.files[1:]))
        changed = NativeDnsFrontendConfiguration(
            self.state, replace(self.policy, firmware=firmware), self.namespace.identity, self.groups,
        )
        code, rejected = self._read_paused(changed)
        self.assertEqual((code, rejected["ok"], rejected["run_id"]), (1, False, RUN))
        self.assertIn("exact enrolled native configuration", rejected["error"])
        self.assertNotIn("paused_observation", rejected)
        self.assertNotIn("paused_report_sha256", rejected)

    def test_paused_study_uncertain_retirement_stays_active_and_cannot_yield_report(self):
        self.retirement_failure = True
        self.provider.stop_verified.side_effect = [False, True, True, True]
        with self.assertRaisesRegex(RecoveryRequired, "cleanup remains unresolved"):
            self.qualify_paused()
        self.provider.resume.assert_not_called()
        self.assertEqual(self.provider.verify_paused.call_count, 4)
        with open_native_qemu_state(self.state, operator_authorized=True, recover=True) as lease:
            self.assertEqual(lease.journal.active_run_id(), RUN)
            pending, = (entry.pending for entry in lease.journal.states(RUN) if entry.pending is not None)
            self.assertIs(pending.operation, BatchOperation.STOP)
            with self.assertRaisesRegex(RecoveryRequired, "original finished run"):
                lease.journal.paused_report(RUN, native_namespace=self.namespace.identity)

        study.recover_native_dns_frontend_study(
            self.state, self.groups, policy=self.policy, namespace=self.namespace,
            budget=Budget(RUN, monotonic() + 5), operator_authorized=True,
        )
        self.provider.prove_retired.assert_called_once()
        with open_native_qemu_state(self.state, operator_authorized=True, recover=True) as lease:
            self.assertIsNone(lease.journal.active_run_id())
            self.assertIsNone(lease.journal.paused_report(RUN, native_namespace=self.namespace.identity))
        self.assert_paused_readback(code=1, expected={"ok": False, "status": "no-paused-report"})

    def test_managed_study_retains_distinct_dns_responses_in_two_overlapping_environments(self):
        packet_root = self.root / "packets"
        packet_root.mkdir(mode=0o700)
        directory = packet_root / RUN
        marker = directory / "complete.json"
        output = None
        with ExitStack() as artifacts:
            def reserve_output():
                nonlocal output
                self.assertIsNone(output)
                self.provider.start_paused.assert_not_called()
                self.provider.resume.assert_not_called()
                self.provider.stop_verified.assert_not_called()
                output = artifacts.enter_context(open_dns_frontend_study_output(packet_root, owner_uid=self.policy.uid, run_id=RUN))
                self.assertTrue(directory.is_dir())
                self.assertFalse(marker.exists())

            result = self.qualify(reserve_output=reserve_output)
            self.assertIsNotNone(output)
            self.assertEqual(self.provider.stop_verified.call_count, 4)
            self.assertFalse(marker.exists())
            report = publish_dns_frontend_study_packet(output, self.groups, result)
        self.assertTrue(marker.is_file())
        self.assertEqual(verify_dns_frontend_study_packet(directory), report)
        self.assertEqual(report["manifest_sha256"], sha256(marker.read_bytes()).hexdigest())
        self.assertEqual((report["scope"], report["run_id"], report["boot_id"]), (
            "retained-native-dns-frontend-study", RUN, self.namespace.identity.boot_id,
        ))
        self.assertEqual((result.run_id, len(result.exits), len(result.resume_ack_ns)), (RUN, 4, 4))
        self.assertEqual({summary.evidence.instance_id for summary in result.environments}, {"alpha", "beta"})
        self.assertEqual([env["instance_id"] for env in report["environments"]], ["alpha", "beta"])
        for environment, published in zip(result.environments, report["environments"], strict=True):
            self.assertEqual({exchange.response for exchange in environment.evidence.exchanges}, {"address", "nxdomain"})
            self.assertEqual(len(environment.consoles), 2)
            for capture in environment.capture.captures:
                self.assertEqual([exchange.delivery.kind for exchange in capture.exchanges], ["arp", "dns"])
            self.assert_retained_exchanges(directory, report["manifest_sha256"], environment, published)
        self.assertEqual((self.provider.start_paused.call_count, self.provider.resume.call_count,
                          self.provider.stop_verified.call_count), (4, 4, 4))

        alpha, beta = report["environments"]
        stdout = StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(main(["network", "verify-dns-frontend-study", str(directory)]), 0)
        self.assertEqual(json.loads(stdout.getvalue()), {"ok": True, **report})
        stdout = StringIO()
        selected = beta["exchanges"][0]
        with redirect_stdout(stdout):
            self.assertEqual(main([
                "network", "inspect-dns-frontend-study", str(directory), "--instance", "beta", "--machine", selected["machine_id"],
                "--kind", "broker", "--manifest-sha256", report["manifest_sha256"],
            ]), 0)
        actual = json.loads(stdout.getvalue())
        self.assertEqual((actual["offset"], actual["length"]), (selected["broker"]["offset"], selected["broker"]["length"]))
        with self.assertRaisesRegex(EvidenceError, "selected manifest"):
            inspect_dns_frontend_study_artifact(
                directory, instance_id="beta", machine_id=beta["exchanges"][0]["machine_id"],
                kind="broker", manifest_sha256="0" * 64,
            )
        original_marker = marker.read_bytes()
        altered = json.loads(original_marker)
        first_frame = min(item.evidence.first_completed_ns for item in result.environments)
        first_query = min(row["completed_ns"] for env in report["environments"] for row in env["exchanges"])
        self.assertLess(first_frame, first_query)
        altered["resume_ack_ns"][-1]["monotonic_ns"] = first_query
        marker.write_bytes(canonical_json(altered) + b"\n")
        with self.assertRaisesRegex(EvidenceError, "precedes its final resume acknowledgment"):
            verify_dns_frontend_study_packet(directory)
        marker.write_bytes(original_marker)

        corrupted = directory / alpha["exchanges"][0]["console"]["artifact"]
        original = corrupted.read_bytes()
        corrupted.write_bytes(bytes((original[0] ^ 1,)) + original[1:])
        with self.assertRaises(EvidenceError):
            verify_dns_frontend_study_packet(directory)
        with self.assertRaises(EvidenceError):
            inspect_dns_frontend_study_artifact(
                directory, instance_id=beta["instance_id"], machine_id=beta["exchanges"][0]["machine_id"],
                kind="broker", manifest_sha256=report["manifest_sha256"],
            )

    def assert_retained_exchanges(self, directory, manifest_sha256, environment, published):
        evidence = environment.evidence
        instance = evidence.instance_id
        self.assertEqual((published["instance_id"], published["environment_sha256"], published["broker_sha256"]),
                         (instance, evidence.environment_sha256, evidence.broker_sha256))
        self.assertEqual(published["dns_service_id"], "shared-dns")
        self.assertEqual(published["broker_artifact"], f"{instance}.broker.bin")
        self.assertEqual((directory / published["broker_artifact"]).read_bytes(), evidence.broker_trace)
        published_by_machine = {exchange["machine_id"]: exchange for exchange in published["exchanges"]}
        self.assertEqual(set(published_by_machine), {exchange.machine_id for exchange in evidence.exchanges})
        consoles = dict(environment.consoles)
        for exchange in evidence.exchanges:
            row = published_by_machine[exchange.machine_id]
            self.assertEqual((row["response"], row["completed_ns"]), (exchange.response, exchange.completed_ns))
            self.assertEqual((row["network_id"], row["frontend_address"]), ("staff", "192.0.2.53"))
            console = consoles[exchange.port]
            self.assertEqual(row["console"]["routes"], {
                "offset": exchange.console.route.offset, "length": exchange.console.route.length,
            })
            for kind, artifact, raw, offset, length in (
                ("broker", f"{instance}.broker.bin", evidence.broker_trace, exchange.offset, exchange.length),
                ("console", f"{instance}.{exchange.machine_id}.console.raw", console,
                 exchange.console.result.offset, exchange.console.result.length),
            ):
                with self.subTest(instance=instance, machine=exchange.machine_id, kind=kind):
                    self.assertEqual((row[kind]["artifact"], row[kind]["offset"], row[kind]["length"]),
                                     (artifact, offset, length))
                    inspection = inspect_dns_frontend_study_artifact(
                        directory, instance_id=instance, machine_id=exchange.machine_id, kind=kind, manifest_sha256=manifest_sha256,
                    )
                    encoded = inspection.pop("data")
                    self.assertEqual(inspection, {
                        "encoding": "base64", "artifact": artifact, "offset": offset,
                        "length": length, "instance_id": instance, "machine_id": exchange.machine_id, "run_id": RUN,
                        "manifest_sha256": manifest_sha256,
                    })
                    self.assertEqual(b64decode(encoded, validate=True), raw[offset:offset + length])

    def test_missing_result_withholds_evidence_after_retiring_the_run(self):
        self.corrupt_console = True
        with self.assertRaisesRegex(DnsFrontendProbeEvidenceError, "complete result"):
            self.qualify()
        self.assertEqual(self.provider.stop_verified.call_count, 4)

    def test_failed_retirement_inventory_withholds_publication_after_all_guests_stop(self):
        self.retirement_failure = True
        publish_retired = Mock()

        def refuse_inventory(*, deadline):
            self.assertGreater(deadline, monotonic())
            self.assertCountEqual([call.args[0].owner.member for call in self.provider.stop_verified.call_args_list], self.members)
            raise RouteNetlinkError("scripted unexpected link at retirement")

        self.final_inventory.side_effect = refuse_inventory
        with self.assertRaisesRegex(RecoveryRequired, "verified loopback-only"):
            self.qualify(publish_retired=publish_retired)
        publish_retired.assert_not_called()
        self.final_inventory.assert_called_once()
        with open_native_qemu_state(self.state, operator_authorized=True, recover=True) as lease:
            self.assertEqual(lease.journal.active_run_id(), RUN)
            self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None for state in lease.journal.states(RUN)))

        self.final_inventory.side_effect = None
        study.recover_native_dns_frontend_study(
            self.state, self.groups, policy=self.policy, namespace=self.namespace,
            budget=Budget(RUN, monotonic() + 5), operator_authorized=True,
        )
        self.assertEqual(self.final_inventory.call_count, 2)
        self.assertEqual(self.provider.stop_verified.call_count, len(self.members))
        self.provider.prove_retired.assert_not_called()
        with open_native_qemu_state(self.state, operator_authorized=True, recover=True) as lease:
            self.assertIsNone(lease.journal.active_run_id())
            self.assertIsNone(lease.journal.dns_packet_publication(
                RUN, enrollment_sha256=self._enrollment_sha256(), native_namespace=self.namespace.identity,
            ))

    def test_console_alias_blocks_provider_entry(self):
        left, right = self.groups
        alias = replace(right.clients[0], console=left.clients[0].console)
        with self.assertRaisesRegex(ContainmentRejected, "distinct enrolled"):
            self.qualify(groups=(left, replace(right, clients=(alias, right.clients[1]))))
        self.provider.start_paused.assert_not_called()

    def test_unresolved_stop_preserves_the_original_run_for_recovery(self):
        self.retirement_failure = True
        self.provider.stop_verified.side_effect = [False, True, True, True]
        with self.assertRaisesRegex(RecoveryRequired, "cleanup remains unresolved"):
            self.qualify()

        def recover(run_id):
            study.recover_native_dns_frontend_study(
                self.state, self.groups, policy=self.policy, namespace=self.namespace,
                budget=Budget(run_id, monotonic() + 5), operator_authorized=True,
            )

        with self.assertRaisesRegex(RecoveryRequired, "original QEMU Ethernet batch run ID"):
            recover("b" * 32)
        self.provider.prove_retired.assert_not_called()
        recover(RUN)
        self.provider.prove_retired.assert_called_once()
        self.assertEqual((self.provider.start_paused.call_count, self.provider.resume.call_count), (4, 4))
        with open_native_qemu_state(self.state, operator_authorized=True, recover=True) as lease:
            self.assertIsNone(lease.journal.active_run_id())


@unittest.skipUnless(sys.platform == "linux", "Requires Linux native state and anonymous Unix socketpairs")
class NativeDnsFrontendSegmentIntegrationTests(_DnsFrontendFixture, unittest.TestCase):
    example = _EXAMPLES / "shared-dns-segments.json"

    def test_shared_service_preserves_each_local_frontend_and_original_reply_across_overlapping_environments(self):
        expected = {
            "address-client": ("staff", "192.0.2.53", "address", 0, 1),
            "nxdomain-client": ("applications", "198.51.100.53", "nxdomain", 3, 0),
        }
        wire_by_instance = {}
        for group in self.groups:
            instance = group.environment.instance_id
            policy = NetworkPolicy((group.environment,))
            wire_by_instance[instance] = {}
            for client, probe in zip(group.clients, group.probes, strict=True):
                port = client.guest.port
                network, frontend, *_ = expected[probe.machine_id]
                self.assertEqual((port.attachment.network_id, port.attachment.segment_id, probe.frontend_address),
                                 (network, f"{instance}-{network}", frontend))
                wire_by_instance[instance][probe.machine_id] = (
                    probe.local_address, probe.frontend_address, port.guest_mac, port.frontend_mac,
                )
                other_frontend, = {row[1] for row in expected.values()} - {frontend}
                wrong_segment = _encode_udp_frame(UdpFrame(
                    port.guest_mac, port.frontend_mac, probe.local_address, other_frontend, probe.source_port, DNS_PORT, probe.query,
                ))
                self.assertIsNone(respond_to_dns_frame(policy, port, wrong_segment))
        self.assertEqual(wire_by_instance["alpha"], wire_by_instance["beta"])
        self.assertTrue(all(left.query != right.query for left, right in zip(self.groups[0].probes, self.groups[1].probes, strict=True)))

        packet_root = self.root / "packets"
        packet_root.mkdir(mode=0o700)
        with open_dns_frontend_study_output(packet_root, owner_uid=self.policy.uid, run_id=RUN) as output:
            result = self.qualify()
            report = publish_dns_frontend_study_packet(output, self.groups, result)
        directory = packet_root / RUN
        self.assertEqual(verify_dns_frontend_study_packet(directory), report)
        self.assertEqual((self.provider.resume.call_count, self.provider.stop_verified.call_count), (4, 4))
        for group, published in zip(self.groups, report["environments"], strict=True):
            instance = group.environment.instance_id
            self.assertEqual((published["instance_id"], published["dns_service_id"]), (instance, "shared-dns"))
            self.assertEqual({row["machine_id"] for row in published["exchanges"]}, set(expected))
            probes = {probe.machine_id: probe for probe in group.probes}
            for row in published["exchanges"]:
                machine = row["machine_id"]
                network, frontend, response, rcode, answers = expected[machine]
                self.assertEqual((row["network_id"], row["frontend_address"], row["response"]), (network, frontend, response))
                location = row["broker"]
                start, length = location["offset"], location["length"]
                raw = (directory / location["artifact"]).read_bytes()
                inspected = inspect_dns_frontend_study_artifact(
                    directory, instance_id=instance, machine_id=machine, kind="broker", manifest_sha256=report["manifest_sha256"],
                )
                original = b64decode(inspected["data"], validate=True)
                self.assertEqual((inspected["offset"], inspected["length"], original), (start, length, raw[start:start + length]))
                metadata, ingress, egress, end = _read_broker_row(original, 0)
                self.assertEqual(end, length)
                self.assertEqual(metadata["payload"], {
                    "environment_id": instance, "ingress_machine": machine, "ingress_network": network,
                    "disposition": "written", "delivery_kind": "dns", "egress_machine": machine, "egress_network": network,
                })
                self.assertEqual((sha256(ingress).hexdigest(), sha256(egress).hexdigest()),
                                 (location["ingress_sha256"], location["egress_sha256"]))
                query, reply = decode_network_frame(ingress), decode_network_frame(egress)
                self.assertIsInstance(query, UdpFrame)
                self.assertIsInstance(reply, UdpFrame)
                probe = probes[machine]
                self.assertEqual((query.destination_address, reply.source_address, reply.destination_address),
                                 (frontend, frontend, probe.local_address))
                self.assertEqual((query.payload, reply.payload), (probe.query, probe.expected_reply))
                self.assertEqual((reply.payload[3] & 0x0f, int.from_bytes(reply.payload[6:8], "big")), (rcode, answers))
                if answers:
                    self.assertEqual(reply.payload[-4:], IPv4Address(frontend).packed)

        self.assert_rehashed_other_segment_reply_is_refused(directory, report)

    def assert_rehashed_other_segment_reply_is_refused(self, directory, report):
        alpha = report["environments"][0]
        staff = next(row for row in alpha["exchanges"] if row["network_id"] == "staff")
        apps = next(row for row in alpha["exchanges"] if row["network_id"] == "applications")
        broker = staff["broker"]
        path = directory / broker["artifact"]
        raw = path.read_bytes()
        _, _, egress, end = _read_broker_row(raw, broker["offset"])
        reply = decode_network_frame(egress)
        self.assertIsInstance(reply, UdpFrame)
        foreign_egress = _encode_udp_frame(replace(reply, source_address=apps["frontend_address"]))
        self.assertEqual(len(foreign_egress), len(egress))
        modified = raw[:end - len(egress)] + foreign_egress + raw[end:]
        path.write_bytes(modified)
        marker = directory / "complete.json"
        manifest = json.loads(marker.read_bytes())
        manifest["artifacts"][path.name]["sha256"] = sha256(modified).hexdigest()
        marker.write_bytes(canonical_json(manifest) + b"\n")
        with self.assertRaisesRegex(EvidenceError, "differs from its enrolled same-port reply"):
            verify_dns_frontend_study_packet(directory)

    def test_recovers_only_the_bound_complete_pending_packet_after_the_marker_rename_fails(self):
        packet_root = self.root / "recovery-packets"
        packet_root.mkdir(mode=0o700)
        directory = packet_root / RUN
        pending, complete = directory / "complete.pending", directory / "complete.json"
        bindings = []
        original_traces = {}
        with ExitStack() as scope:
            output = None

            def reserve():
                nonlocal output
                output = scope.enter_context(open_dns_frontend_study_output(packet_root, owner_uid=self.policy.uid, run_id=RUN))

            def publish_retired(result, bind):
                self.assertIsNotNone(output)
                self.assertEqual(len(result.exits), 4)
                self.assertEqual(self.provider.stop_verified.call_count, 4)
                original_traces.update({f"{item.evidence.instance_id}.broker.bin": item.evidence.broker_trace
                                        for item in result.environments})

                def bind_publication(digest, device, inode):
                    self.assertEqual(tuple(directory.iterdir()), ())
                    self.assertEqual((device, inode), (directory.stat().st_dev, directory.stat().st_ino))
                    with self.assertRaisesRegex(RecoveryRequired, "already has a lease"):
                        with open_native_qemu_state(self.state, operator_authorized=True):
                            self.fail("Publication released its original lease")
                    bind(digest, device, inode)
                    bindings.append((digest, device, inode))

                publish_dns_frontend_study_packet(output, self.groups, result, bind_publication=bind_publication)

            with patch.object(udp_peer_probe_packet, "rename_noreplace",
                              side_effect=OSError(errno.ENOSPC, "injected marker cutoff")) as rename:
                with self.assertRaises(OSError) as interrupted:
                    self.qualify(reserve_output=reserve, publish_retired=publish_retired)
                self.assertEqual(interrupted.exception.errno, errno.ENOSPC)
                rename.assert_called_once()
                self.assertEqual(rename.call_args.args[1:], (pending.name, complete.name))

        self.assertEqual(len(bindings), 1)
        self.assertFalse(complete.exists())
        self.assertTrue(pending.is_file())
        with self.assertRaises(EvidenceError):
            verify_dns_frontend_study_packet(directory)
        original_marker = pending.read_bytes()
        digest, device, inode = bindings[0]
        enrollment = self._enrollment_sha256()
        expected_binding = DnsPacketPublicationReceipt(
            manifest_sha256=digest, directory_device=device, directory_inode=inode, enrollment_verification="exact-enrollment",
        )
        self.assertEqual(sha256(original_marker).hexdigest(), digest)
        with open_native_qemu_state(self.state, operator_authorized=True) as lease:
            self.assertIsNone(lease.journal.active_run_id())
            self.assertTrue(all(entry.phase is BatchPhase.RETIRED for entry in lease.journal.states(RUN)))
            self.assertEqual(lease.journal.dns_packet_publication(
                RUN, enrollment_sha256=enrollment, native_namespace=self.namespace.identity,
            ), expected_binding)
        retained = {path.name: path.read_bytes() for path in directory.iterdir()}
        self.assertEqual({name: retained[name] for name in original_traces}, original_traces)
        self.assertEqual(set(original_traces), {"alpha.broker.bin", "beta.broker.bin"})
        marker_stat = pending.stat()

        config = NativeDnsFrontendConfiguration(self.state, self.policy, self.namespace.identity, self.groups)
        wrong_inode = 2 if config.namespace.inode == 1 else 1
        for label, changed in (
            ("policy", replace(config, policy=replace(config.policy, executable_sha256="1" * 64))),
            ("namespace", replace(config, namespace=replace(config.namespace, inode=wrong_inode))),
        ):
            with self.subTest(replaced=label), patch("chameleon.qemu_dns_frontend_cli.resume_dns_frontend_study_packet") as resume:
                code, refused = self._resume_publication(packet_root, config=changed)
                resume.assert_not_called()
                self.assertEqual((code, refused["ok"], refused["run_id"]), (1, False, RUN))
                reason = "reserved network namespace" if label == "namespace" else "original guest generations or enrollment"
                self.assertIn(reason, refused["error"])
                self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()}, retained)
                self.assertEqual(pending.stat().st_ino, marker_stat.st_ino)

        def retry(root=packet_root):
            with open_native_qemu_state(self.state, operator_authorized=True) as lease:
                binding = lease.journal.dns_packet_publication(
                    RUN, enrollment_sha256=enrollment, native_namespace=self.namespace.identity,
                )
                self.assertEqual(binding, expected_binding)
                return resume_dns_frontend_study_packet(
                    root, owner_uid=self.policy.uid, run_id=RUN, manifest_sha256=binding.manifest_sha256,
                    directory_device=binding.directory_device, directory_inode=binding.directory_inode,
                    budget=Budget(RUN, monotonic() + 5),
                )

        foreign_root = self.root / "foreign-packets"
        foreign_root.mkdir(mode=0o700)
        foreign = foreign_root / RUN
        foreign.mkdir(mode=0o700)
        for name, raw in retained.items():
            copied = foreign / name
            copied.write_bytes(raw)
            copied.chmod(0o600)
        self.assertNotEqual(foreign.stat().st_ino, inode)
        with self.assertRaisesRegex(EvidenceError, "differs from the original private publication directory"):
            retry(foreign_root)
        self.assertFalse((foreign / complete.name).exists())
        self.assertEqual((foreign / pending.name).read_bytes(), original_marker)

        console_name = "alpha.address-client.console.raw"
        console = directory / console_name
        original_console = retained[console_name]
        console.write_bytes(original_console[:-1])
        with self.assertRaisesRegex(EvidenceError, "artifact failed integrity verification"):
            retry()
        self.assertFalse(complete.exists())
        self.assertEqual(pending.read_bytes(), original_marker)
        self.assertEqual(console.read_bytes(), original_console[:-1])

        replacement = original_console + b"Unrelated retained console line\n"
        forged = json.loads(original_marker)
        forged["artifacts"][console_name] = {"size_bytes": len(replacement), "sha256": sha256(replacement).hexdigest()}
        forged_marker = canonical_json(forged) + b"\n"
        (foreign / console_name).write_bytes(replacement)
        (foreign / pending.name).write_bytes(forged_marker)
        (foreign / pending.name).rename(foreign / complete.name)
        self.assertEqual(verify_dns_frontend_study_packet(foreign)["manifest_sha256"], sha256(forged_marker).hexdigest())
        console.write_bytes(replacement)
        pending.write_bytes(forged_marker)
        with self.assertRaisesRegex(EvidenceError, "differs from the journal's pinned SHA-256"):
            retry()
        self.assertFalse(complete.exists())
        self.assertEqual(pending.read_bytes(), forged_marker)
        self.assertEqual(console.read_bytes(), replacement)

        console.write_bytes(original_console)
        pending.write_bytes(original_marker)

        fsync = os.fsync

        def fail_directory_sync(fd, *, after_rename):
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) == (device, inode) and complete.exists() is after_rename:
                raise OSError(errno.EIO, "injected directory sync interruption")
            fsync(fd)

        with patch.object(os, "fsync", side_effect=lambda fd: fail_directory_sync(fd, after_rename=False)):
            with self.assertRaisesRegex(EvidenceError, "Could not recover"):
                retry()
        self.assertFalse(complete.exists())
        self.assertEqual(pending.stat().st_ino, marker_stat.st_ino)

        with patch.object(os, "fsync", side_effect=lambda fd: fail_directory_sync(fd, after_rename=True)):
            with self.assertRaisesRegex(EvidenceError, "Could not recover"):
                retry()
        self.assertFalse(pending.exists())
        self.assertEqual(complete.stat().st_ino, marker_stat.st_ino)

        report = retry()
        self.assertEqual(report, verify_dns_frontend_study_packet(directory))
        self.assertEqual((report["run_id"], report["manifest_sha256"]), (RUN, digest))
        self.assertFalse(pending.exists())
        self.assertEqual(complete.stat().st_ino, marker_stat.st_ino)
        expected = {name: raw for name, raw in retained.items() if name != pending.name} | {complete.name: original_marker}
        self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()}, expected)
        finished = complete.stat()
        self.assertEqual(self._resume_publication(packet_root), (0, {"ok": True, "enrollment_verification": "exact-enrollment", **report}))
        self.assertEqual((complete.stat().st_ino, complete.stat().st_mtime_ns), (finished.st_ino, finished.st_mtime_ns))
        self.assertEqual((self.provider.start_paused.call_count, self.provider.resume.call_count,
                          self.provider.stop_verified.call_count), (4, 4, 4))

    def test_cancellation_before_initial_marker_install_leaves_a_recoverable_packet(self):
        packet_root = self.root / "cancelled-publication"
        packet_root.mkdir(mode=0o700)
        cancellation = Event()
        with ExitStack() as scope:
            output = None

            def reserve():
                nonlocal output
                output = scope.enter_context(open_dns_frontend_study_output(packet_root, owner_uid=self.policy.uid, run_id=RUN))

            def publish_retired(result, bind):
                require_names = output._require_names

                def inspect_names(names):
                    require_names(names)
                    if "complete.pending" in names:
                        cancellation.set()

                with patch.object(output, "_require_names", side_effect=inspect_names):
                    publish_dns_frontend_study_packet(
                        output, self.groups, result, bind_publication=bind,
                        budget=Budget(RUN, monotonic() + 5, cancellation),
                    )

            with self.assertRaises(RunCancelled):
                self.qualify(reserve_output=reserve, publish_retired=publish_retired)

        directory = packet_root / RUN
        self.assertTrue((directory / "complete.pending").is_file())
        self.assertFalse((directory / "complete.json").exists())
        with open_native_qemu_state(self.state, operator_authorized=True) as lease:
            self.assertIsNone(lease.journal.active_run_id())
            binding = lease.journal.dns_packet_publication(
                RUN, enrollment_sha256=self._enrollment_sha256(), native_namespace=self.namespace.identity,
            )
            self.assertIsNotNone(binding)
            self.assertEqual(binding.enrollment_verification, "exact-enrollment")
        code, report = self._resume_publication(packet_root)
        verified = verify_dns_frontend_study_packet(directory)
        self.assertEqual(verified["manifest_sha256"], binding.manifest_sha256)
        self.assertEqual((code, report), (0, {"ok": True, "enrollment_verification": "exact-enrollment", **verified}))
        self.assertFalse((directory / "complete.pending").exists())
