# SPDX-License-Identifier: GPL-3.0-or-later
"""Multi-port DNS admission with scripted observations and local frame I/O."""

import socket
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from struct import unpack_from
from threading import Event
from time import monotonic
from unittest.mock import Mock, patch

from chameleon.controller import Budget
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from chameleon.network_dns_port import DnsEthernetSession
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_dns_environment import QemuDnsPortCandidate, open_enrolled_qemu_dns_environment
from chameleon.qemu_dns_session import QemuDnsPortEnrollment, _inspect_enrolled_qemu_dns_port, _open_verified_dns_session
from chameleon.qemu_executable import QemuExecutableFacts
from chameleon.qemu_stream_attachment import QemuStreamAttachment, QemuStreamAttachmentError
from chameleon.qemu_stream_launch import QemuStreamLaunchProfile
from chameleon.qemu_stream_network import QemuFrameStream, QemuFrameStreamError
from chameleon.unix_stream_diag import UnixSocketIdentity
from chameleon.unix_stream_peer import UnixStreamPair, _ObservedUnixStream
from test_network_dns_port import frame_with_length, register_port, udp_query
from test_network_environment import enterprise, machine, world
from test_network_policy import BROKEN, GHOST, machine_settings, policy_fixture
from test_qemu_runtime import BINDING, PROBE_KERNEL_COMMAND_LINE


NAMESPACE = NetworkNamespaceIdentity(boot_id="ad6651c6-486e-44e6-aaee-8c5ac81c64f4", device=7, inode=8)
NAMESPACE_COOKIE = 0x21BE7857
EXECUTABLE = QemuExecutableFacts("/usr/bin/qemu-system-x86_64", "a" * 64, 31, 210, 4096, 0, 0, 0o755, 12, 13)
UDP_SCOPE = "udp-qualification-v1"


def environment(instance):
    document = enterprise()
    document["allow"] = []
    document["networks"] = [network for network in document["networks"] if network["id"] == "engineering"]
    for service in document["services"]:
        service["frontends"] = [frontend for frontend in service["frontends"] if frontend["network"] == "engineering"]
    document["machines"] = [entry for entry in document["machines"] if entry["id"] in (GHOST, "vault")]
    document["machines"].append(machine(BROKEN, "engineering", "10.60.1.12", "broken-internet", "shared-dns", "shared-web"))
    return NetworkEnvironmentBindings(
        instance, validate_network_environment(document), tuple(
            NetworkAttachment(machine_id, "engineering", "adapter-1", f"{instance}-engineering", f"port-{machine_id}", "generation-1")
            for machine_id in (GHOST, BROKEN)
        ),
    )


def with_machine_world(binding, machine_id, profile):
    document = binding.plan.settings()
    selected = next(machine for machine in document["machines"] if machine["id"] == machine_id)
    selected["world"] = world(profile)
    return replace(binding, plan=validate_network_environment(document))


def without_shaping(binding):
    """Keep the test services and peer rules while removing fixture impairment."""
    document = binding.plan.settings()
    for machine in document["machines"]:
        profile = machine["world"]
        if profile["name"] == "slow-internet":
            machine["world"] = world("ghost-internet")
        elif profile["name"] == "custom":
            network = profile["network"]
            network.update(latency_ms=0, packet_loss_percent=0)
            network.pop("loss_seed", None)
    return replace(binding, plan=validate_network_environment(document))


def candidate(binding, machine_id, identity):
    domain = f"chameleon-{identity}"
    uuid = f"186fbe51-4243-43b4-9ad6-{identity:012x}"
    guest_mac = bytes([0x02, 0, 0, 0, 0, identity])
    path = f"/var/lib/chameleon/{domain}"
    profile = QemuStreamLaunchProfile(
        replace(BINDING, domain_uuid=uuid, disk_path=f"{path}/base.qcow2"), domain, identity,
        f"{path}/kernel", f"{path}/initrd", PROBE_KERNEL_COMMAND_LINE, guest_mac, 34, 5,
    )
    broker = Mock(spec=socket.socket, family=socket.AF_UNIX)
    broker.fileno.return_value = 100 + identity
    broker.getsockname.return_value = ""
    broker.getpeername.return_value = ""
    broker.getsockopt.return_value = socket.SOCK_STREAM
    port = register_port(binding, machine_id, guest_mac)
    return QemuDnsPortCandidate(QemuDnsPortEnrollment(uuid, port), broker, 200 + identity, profile,
                                1000 + identity, 4000 + identity, EXECUTABLE)


def receipt(port, identity):
    pair = UnixStreamPair(
        NAMESPACE, NAMESPACE_COOKIE, UnixSocketIdentity(6000 + identity, 7000 + identity),
        UnixSocketIdentity(8000 + identity, 9000 + identity),
    )
    return QemuStreamAttachment(port.pid, port.start_ticks, f"{identity:064x}", port.profile.expected_backend_fd, pair)


class QemuDnsEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        self.binding = environment("primary")
        self.first = candidate(self.binding, GHOST, 21)
        self.second = candidate(self.binding, BROKEN, 22)
        self.ports = (self.first, self.second)
        self.receipts = {self.first.broker: receipt(self.first, 1), self.second.broker: receipt(self.second, 2)}
        self.namespace = PinnedNetworkNamespace(41, 42, NAMESPACE)
        self.enterContext(patch.object(self.namespace, "recheck"))
        self.budget = Budget("dns-environment-fixture", monotonic() + 10, Event())
        self.prove = self.enterContext(patch("chameleon.qemu_dns_environment._inspect_enrolled_qemu_dns_port"))
        self.prove.side_effect = self.prove_scripted_port
        self.activate = self.enterContext(patch("chameleon.qemu_dns_environment._open_verified_dns_session"))
        self.activate.side_effect = self.open_scripted_port
        self.proved = []
        self.opened = []
        self.closed = []
        self.fail_proof = None
        self.fail_activation = None

    def prove_scripted_port(self, broker, **_kwargs):
        if self.proved and self.fail_proof is not None:
            raise self.fail_proof
        self.proved.append(broker)
        return self.receipts[broker]

    @contextmanager
    def open_scripted_port(self, broker, **kwargs):
        self.assertEqual(self.proved, [port.broker for port in self.ports])
        if self.opened and self.fail_activation is not None:
            raise self.fail_activation
        self.assertEqual(kwargs["attachment"], self.receipts[broker])
        self.opened.append(broker)
        try:
            with QemuFrameStream(broker) as stream:
                yield DnsEthernetSession(kwargs["policy"], kwargs["enrollment"].port, stream), kwargs["attachment"]
        finally:
            self.closed.append(broker)

    def open_environment(self, ports=None, *, scope=UDP_SCOPE, **changes):
        scope_option = {} if scope is None else {"scope": scope}
        inputs = {"namespace": self.namespace, "budget": self.budget, "operator_authorized": True} | scope_option | changes
        return open_enrolled_qemu_dns_environment(self.binding, self.ports if ports is None else ports, **inputs)

    def frame_for(self, port):
        settings = machine_settings(self.binding, port.enrollment.port.attachment.machine_id)
        return udp_query(source=settings["address"], source_mac=port.enrollment.port.guest_mac)

    def change_second_attachment(self, **changes):
        original = self.second.enrollment.port
        changed = replace(original, attachment=replace(original.attachment, **changes))
        return replace(self.second, enrollment=replace(self.second.enrollment, port=changed))

    def test_yields_all_and_only_connected_ports_after_every_admission_succeeds(self):
        with self.open_environment() as ports:
            self.assertIsInstance(ports, tuple)
            self.assertEqual(len(ports), len(self.binding.attachments))
            self.assertEqual(self.opened, [self.first.broker, self.second.broker])
            self.assertEqual(self.closed, [])
            self.assertEqual([(session.port.attachment.machine_id, observed) for session, observed in ports], [
                (GHOST, self.receipts[self.first.broker]), (BROKEN, self.receipts[self.second.broker]),
            ])
            calls_by_broker = {request.args[0]: request.kwargs for request in self.prove.call_args_list}
            for candidate_port in self.ports:
                with self.subTest(machine=candidate_port.enrollment.port.attachment.machine_id):
                    passed = calls_by_broker[candidate_port.broker]
                    self.assertIs(passed["namespace"], self.namespace)
                    self.assertIs(passed["budget"], self.budget)
                    self.assertIs(passed["operator_authorized"], True)
                    for field in ("enrollment", "process_dir", "profile", "pid", "start_ticks", "executable"):
                        self.assertEqual(passed[field], getattr(candidate_port, field))
        self.assertEqual(self.closed, list(reversed(self.opened)))
        for port in self.ports:
            port.broker.recv.assert_not_called()
            port.broker.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            port.broker.close.assert_called_once_with()

    def test_one_environment_accepts_more_than_two_ports_across_distinct_segments(self):
        _, primary, _ = policy_fixture()
        self.binding = without_shaping(primary)
        attachments = self.binding.attachments
        self.assertGreater(len(attachments), 2)
        self.assertGreater(len({attachment.segment_id for attachment in attachments}), 1)
        self.ports = tuple(candidate(self.binding, attachment.machine_id, index)
                           for index, attachment in enumerate(reversed(attachments), 50))
        self.receipts = {port.broker: receipt(port, index) for index, port in enumerate(self.ports, 1)}
        with self.open_environment() as ports:
            self.assertEqual([session.port.attachment for session, _ in ports], list(reversed(attachments)))
            for session, _ in ports:
                self.assertTrue(session.policy.has_attachment(self.binding.instance_id, session.port.attachment))
        self.assertEqual(self.closed, [port.broker for port in reversed(self.ports)])

    def test_complete_scope_and_invalid_scope_refuse_before_touching_brokers(self):
        for scope in (None, "udp", True):
            with self.subTest(scope=scope), self.assertRaises(QemuFrameStreamError), self.open_environment(scope=scope):
                self.fail("Unsupported admission scope exposed sessions")
        self.prove.assert_not_called()
        self.activate.assert_not_called()
        for port in self.ports:
            self.assertEqual(port.broker.mock_calls, [])

    def test_explicit_qualification_refuses_any_shaped_active_source_before_inspection(self):
        self.binding = with_machine_world(self.binding, BROKEN, "slow-internet")
        with self.assertRaises(QemuFrameStreamError), self.open_environment():
            self.fail("An unsupported shaped source exposed sessions")
        self.prove.assert_not_called()
        self.activate.assert_not_called()
        for port in self.ports:
            self.assertEqual(port.broker.mock_calls, [])

    def test_refuses_missing_duplicate_stale_and_foreign_attachments_before_opening_any(self):
        foreign = candidate(environment("separate"), BROKEN, 23)
        duplicate = replace(self.second, enrollment=replace(
            self.second.enrollment, port=replace(self.first.enrollment.port, guest_mac=self.second.profile.expected_mac),
        ))
        for case, ports in (
            ("missing", (self.first,)), ("duplicate attachment", (self.first, duplicate)),
            ("foreign environment", (self.first, foreign)), ("extra port", (*self.ports, foreign)),
            ("stale generation", (self.first, self.change_second_attachment(generation="stale"))),
            ("wrong network", (self.first, self.change_second_attachment(network_id="finance"))),
        ):
            with self.subTest(case=case), self.assertRaises(QemuFrameStreamError), self.open_environment(ports):
                self.fail("An invalid port inventory exposed sessions")
        self.prove.assert_not_called()
        self.activate.assert_not_called()
        for port in (*self.ports, foreign):
            port.broker.close.assert_not_called()

    def test_refuses_duplicate_domain_pid_and_broker_fd_before_opening_any(self):
        same_uuid = self.first.enrollment.domain_uuid
        duplicate_domain = replace(
            self.second, enrollment=replace(self.second.enrollment, domain_uuid=same_uuid),
            profile=replace(self.second.profile, binding=replace(self.second.profile.binding, domain_uuid=same_uuid)),
        )
        for second in (duplicate_domain, replace(self.second, pid=self.first.pid)):
            with self.subTest(second=second), self.assertRaises(QemuFrameStreamError), self.open_environment((self.first, second)):
                self.fail("Duplicate process or domain exposed sessions")
        self.second.broker.fileno.return_value = self.first.broker.fileno.return_value
        with self.assertRaises(QemuFrameStreamError), self.open_environment():
            self.fail("Two handles for one descriptor exposed sessions")
        self.prove.assert_not_called()
        self.activate.assert_not_called()
        for port in self.ports:
            port.broker.close.assert_not_called()

    def test_requires_explicit_operator_authorization_before_opening_any_port(self):
        for auth in (False, 1, None):
            with self.subTest(authorized=auth), self.assertRaises(QemuFrameStreamError), self.open_environment(operator_authorized=auth):
                self.fail("Unauthorized caller received sessions")
        self.prove.assert_not_called()
        self.activate.assert_not_called()

    def test_second_proof_failure_leaves_both_brokers_with_the_caller(self):
        self.fail_proof = QemuStreamAttachmentError("second peer was not the enrolled endpoint")
        with self.assertRaises(QemuStreamAttachmentError) as failure, self.open_environment():
            self.fail("The context body ran before all ports were admitted")
        self.assertIs(failure.exception, self.fail_proof)
        self.assertEqual(self.prove.call_count, 2)
        self.activate.assert_not_called()
        self.assertEqual(self.proved, [self.first.broker])
        for port in self.ports:
            port.broker.recv.assert_not_called()
            port.broker.shutdown.assert_not_called()
            port.broker.close.assert_not_called()

    def test_second_activation_failure_rolls_back_only_the_first_open_context(self):
        self.fail_activation = QemuFrameStreamError("second socket changed after proof")
        with self.assertRaises(QemuFrameStreamError) as failure, self.open_environment():
            self.fail("The context body ran before all ports were opened")
        self.assertIs(failure.exception, self.fail_activation)
        self.assertEqual(self.prove.call_count, 2)
        self.assertEqual(self.activate.call_count, 2)
        self.assertEqual(len(self.opened), 1)
        self.assertEqual(self.closed, self.opened)
        for port in self.ports:
            port.broker.recv.assert_not_called()
            self.assertEqual(port.broker.close.call_count, int(port.broker in self.opened))

    def test_reused_or_reversed_endpoint_cookie_never_transfers_socket_ownership(self):
        first_pair = self.receipts[self.first.broker].pair
        original = self.receipts[self.second.broker]
        second_pair = original.pair
        for pair in (
            replace(second_pair, broker=replace(second_pair.broker, cookie=first_pair.peer.cookie)),
            replace(second_pair, peer=replace(second_pair.peer, cookie=first_pair.broker.cookie)),
            replace(second_pair, broker=first_pair.peer, peer=first_pair.broker),
        ):
            with self.subTest(pair=pair):
                self.receipts[self.second.broker] = replace(original, pair=pair)
                self.proved.clear()
                for port in self.ports:
                    port.broker.reset_mock()
                with self.assertRaises(QemuFrameStreamError), self.open_environment():
                    self.fail("Reused endpoint authority exposed sessions")
                self.assertEqual(len(self.proved), 2)
                self.activate.assert_not_called()
                for port in self.ports:
                    port.broker.recv.assert_not_called()
                    port.broker.shutdown.assert_not_called()
                    port.broker.close.assert_not_called()

    def test_admitted_peer_makes_progress_while_another_port_has_an_incomplete_frame(self):
        self.prove.side_effect = _inspect_enrolled_qemu_dns_port
        self.activate.side_effect = _open_verified_dns_session

        def inspect(*, broker, **_kwargs):
            return self.receipts[broker]

        def observe(broker):
            pair = self.receipts[broker].pair
            return _ObservedUnixStream(pair.broker, 9, pair.namespace_cookie)

        self.enterContext(patch("chameleon.qemu_dns_session.inspect_pinned_qemu_stream", side_effect=inspect))
        self.enterContext(patch("chameleon.qemu_dns_session._observe_stream", side_effect=observe))
        stalled = Event()
        finish_stall = Event()
        a_header = frame_with_length(self.frame_for(self.first))[:4]
        packet_b = self.frame_for(self.second)
        b_header = frame_with_length(packet_b)[:4]

        def recv_partial(size):
            if size == 4:
                return a_header[:2]
            self.assertEqual(size, 2)
            stalled.set()
            if not finish_stall.wait(4):
                raise AssertionError("Test did not release the scripted partial read")
            raise TimeoutError("scripted port timeout")

        self.first.broker.recv.side_effect = recv_partial
        self.second.broker.recv.side_effect = (b_header, packet_b, b_header, packet_b)
        with self.open_environment() as ports, ThreadPoolExecutor(max_workers=2) as workers:
            by_machine = {session.port.attachment.machine_id: session for session, _ in ports}
            a, b = by_machine[GHOST], by_machine[BROKEN]
            pending = workers.submit(a.serve_frame, deadline=monotonic() + 6)
            try:
                self.assertTrue(stalled.wait(2))
                reply = workers.submit(b.serve_frame, deadline=monotonic() + 4).result(timeout=2)
                self.assertFalse(pending.done())
                self.assertIsNotNone(reply)
                self.assertEqual(reply.decision.source.machine_id, BROKEN)
                self.assertEqual(unpack_from("!H", reply.frame, 44)[0], 0x8403)
                self.second.broker.sendall.assert_called_once_with(frame_with_length(reply.frame))
                self.first.broker.sendall.assert_not_called()
            finally:
                finish_stall.set()
            with self.assertRaises(TimeoutError):
                pending.result(timeout=2)
            self.first.broker.close.assert_called_once_with()
            self.second.broker.close.assert_not_called()
            self.assertEqual(b.serve_frame(deadline=monotonic() + 2), reply)
            self.assertEqual(self.second.broker.sendall.call_count, 2)
        self.first.broker.close.assert_called_once_with()
        self.second.broker.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
