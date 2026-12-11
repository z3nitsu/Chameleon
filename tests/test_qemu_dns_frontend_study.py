# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the managed DNS study with real local sockets and owned state."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import replace
import os
from pathlib import Path, PurePosixPath
import socket
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_dns_frontend_study as study, qemu_managed_batch
from chameleon.config import read_json_object
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired
from chameleon.dns_frontend_probe_console import encode_dns_frontend_result
from chameleon.dns_frontend_probe_enrollment import compile_dns_frontend_probe
from chameleon.dns_frontend_probe_evidence import DnsFrontendProbeEvidenceError
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.host_link_identity import pin_network_namespace
from chameleon.network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from chameleon.network_dns_port import DnsEthernetSession
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_frames import UdpFrame, _encode_udp_frame, decode_network_frame, encode_arp_reply
from chameleon.network_policy import NetworkPolicy
from chameleon.probe_profile import SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchOperation, BatchPhase
from chameleon.qemu_dns_session import QemuDnsPortEnrollment
from chameleon.qemu_ethernet_environment import _QemuEthernetEnvironment
from chameleon.qemu_managed_batch import StartedBatchPort
from chameleon.qemu_native_launcher import NativeQemuEthernetBatch, NativeQemuExit, NativeQemuGuest, NativeQemuLaunchPolicy
from chameleon.qemu_native_state import create_native_qemu_state, open_native_qemu_state
from chameleon.qemu_stream_launch import NativeQemuBinding
from chameleon.qemu_stream_network import QemuFrameStream
from chameleon.qemu_udp_probe_consoles import observe_empty_udp_probe_console
from chameleon.scoped_route_probe_console import expected_scoped_route_readiness
from chameleon.scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt
from chameleon.simulation import DNS_PORT
from test_boot_artifacts import policy as boot_policy
from test_network_dns_port import arp_request
from test_qemu_batch_journal import DEPLOYMENT, RUN
from test_qemu_dns_environment import EXECUTABLE, candidate, receipt


def _groups(root, uid):
    example = Path(__file__).resolve().parents[1] / "examples/networks/shared-dns.json"
    plan = validate_network_environment(read_json_object(example))
    groups = []
    for batch_index, instance in enumerate(("alpha", "beta")):
        attachments = tuple(NetworkAttachment(machine, "staff", "native", f"{instance}-staff", machine, "version-1")
                            for machine in ("address-client", "nxdomain-client"))
        environment = NetworkEnvironmentBindings(instance, plan, attachments)
        clients = []
        for index, attachment in enumerate(attachments, 1):
            number = batch_index * 2 + index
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


@unittest.skipUnless(sys.platform == "linux", "Requires Linux native state and anonymous Unix socketpairs")
class NativeDnsFrontendIntegrationTests(unittest.TestCase):
    def setUp(self):
        uid = os.geteuid()
        if uid == 0:
            self.skipTest("Native state and console qualification requires an unprivileged owner")
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.groups = _groups(root, uid)
        self.clients = tuple(client for group in self.groups for client in group.clients)
        self.members = tuple(client.member for client in self.clients)
        self.state = create_native_qemu_state(root / "state", deployment_sha256=DEPLOYMENT, members=self.members,
                                              operator_authorized=True)
        self.policy = NativeQemuLaunchPolicy(EXECUTABLE.sha256, uid, "chameleon-qemu", 128 * 1024, 4, 2048)
        self.namespace = self.enterContext(pin_network_namespace())
        self.owned = self.enterContext(ExitStack())
        self.candidates, self.attachments, self.peer_channels, self.files = {}, {}, {}, {}
        self.provider = Mock()
        self.provider.read_boot_id.return_value = self.namespace.identity.boot_id
        self.provider.verify_paused.return_value = True
        self.provider.resume.return_value = True
        self.provider.stop_verified.return_value = True
        self.provider.prove_retired.return_value = True
        for index, client in enumerate(self.clients, 1):
            group = self.groups[(index - 1) // 2]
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
                with open_console(intent.owner, budget) as writer_fd:
                    self.files[intent.owner.member] = writer_fd
                return self.candidates[intent.owner.member]

            self.provider.start_paused.side_effect = start
            batch = NativeQemuEthernetBatch(lease, self.provider, environments, namespace, {}, policy=policy,
                                             prepare_inputs=lambda budget: nullcontext(), recovery_only=False)

            def observe_exits(*, budget):
                pending.result(timeout=max(0, budget.deadline - monotonic()))
                states = lease.journal.states(RUN)
                self.assertTrue(all(entry.phase is BatchPhase.RUNNING and entry.pending is None for entry in states))
                return tuple(NativeQemuExit(entry.owner, entry.generation) for entry in states)

            with patch.object(batch, "_prepare_launch", return_value=nullcontext()), patch.object(
                batch, "require_clean_exits", side_effect=observe_exits,
            ):
                pending = fixture.submit(self.traffic)
                try:
                    yield batch
                finally:
                    for peer in self.peer_channels.values():
                        peer.close()
                    self.assertEqual(lease.journal.active_run_id(), RUN if self.retirement_failure else None)

    def qualify(self, groups=None):
        return study.run_native_dns_frontend_study(
            self.state, self.groups if groups is None else groups, policy=self.policy, namespace=self.namespace,
            budget=Budget(RUN, monotonic() + 12), operator_authorized=True, cleanup_seconds=5,
        )

    def test_managed_study_retains_distinct_dns_responses_in_two_overlapping_environments(self):
        result = self.qualify()
        self.assertEqual((result.run_id, len(result.exits), len(result.resume_ack_ns)), (RUN, 4, 4))
        self.assertEqual({summary.evidence.instance_id for summary in result.environments}, {"alpha", "beta"})
        for environment in result.environments:
            self.assertEqual({exchange.response for exchange in environment.evidence.exchanges}, {"address", "nxdomain"})
            self.assertEqual(len(environment.consoles), 2)
            for capture in environment.capture.captures:
                self.assertEqual([exchange.delivery.kind for exchange in capture.exchanges], ["arp", "dns"])
        self.assertEqual((self.provider.start_paused.call_count, self.provider.resume.call_count,
                          self.provider.stop_verified.call_count), (4, 4, 4))

    def test_missing_result_withholds_evidence_after_retiring_the_run(self):
        self.corrupt_console = True
        with self.assertRaisesRegex(DnsFrontendProbeEvidenceError, "complete result"):
            self.qualify()
        self.assertEqual(self.provider.stop_verified.call_count, 4)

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
