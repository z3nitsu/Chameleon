# SPDX-License-Identifier: GPL-3.0-or-later
"""Atomic Ethernet group admission on scripted and private Unix sockets."""

import select
import socket
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from struct import unpack_from
from threading import Event, Lock, get_ident, local
from time import monotonic
from unittest.mock import patch

from chameleon.controller import Budget
from chameleon.host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from chameleon.network_environment import validate_network_environment
from chameleon.network_frames import TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, decode_tcp_frame
from chameleon.qemu_dns_session import _open_verified_dns_session
from chameleon.qemu_ethernet_environment import _QemuEthernetEnvironment, open_enrolled_qemu_ethernet_environments
from chameleon.qemu_ethernet_service import serve_qemu_ethernet_environments
from chameleon.qemu_stream_attachment import QemuStreamAttachmentError
from chameleon.qemu_stream_network import QemuFrameStream, QemuFrameStreamError
from chameleon.simulation import HTTP_PORT
from chameleon.simulator_http import build_http_readiness_request, verify_http_readiness_reply
from chameleon.unix_stream_peer import UnixStreamPair, _ObservedUnixStream, _observe_stream
from test_network_dns_port import QUESTION, frame_with_length, recv_exact, udp_query
from test_network_environment import grant
from test_network_peer_port import UDP_PORT
from test_network_policy import BROKEN, DNS_FRONTEND, GHOST, HTTP_FRONTEND, machine_settings
from test_network_tcp_peer import CLIENT_ISN, CLIENT_PORT, SERVER_ISN, SERVER_PORT, tcp_peer_frame
from test_qemu_dns_environment import NAMESPACE, UDP_SCOPE, candidate, environment, receipt, with_machine_world


def group_environments():
    left, right = environment("left"), environment("right")
    groups = []
    for binding in (left, right):
        settings = binding.plan.settings()
        settings["networks"].append({"id": "finance", "subnet": "10.60.2.0/24"})
        peer = next(machine for machine in settings["machines"] if machine["id"] == BROKEN)
        peer.update(network="finance", address="10.60.2.12")
        finance_frontends = {"dns": "10.60.2.53", "http": "10.60.2.80"}
        for service in settings["services"]:
            service["frontends"].append({"network": "finance", "address": finance_frontends[service["kind"]]})
        if binding is left:
            settings["allow"].append(grant(GHOST, BROKEN, "udp", UDP_PORT))
        else:
            source = next(machine for machine in settings["machines"] if machine["id"] == GHOST)
            source["world"] = peer["world"]
        attachments = tuple(
            replace(port, network_id="finance", segment_id=f"{binding.instance_id}-finance")
            if port.machine_id == BROKEN else port for port in binding.attachments
        )
        groups.append(replace(binding, plan=validate_network_environment(settings), attachments=attachments))
    return tuple(groups)


def group_candidates(binding, first_identity):
    ports = []
    for index, machine in enumerate((GHOST, BROKEN), 1):
        item = candidate(binding, machine, first_identity + index)
        shared_mac = bytes((2, 0, 0, 0, 0, index))
        ethernet = replace(item.enrollment.port, guest_mac=shared_mac)
        item.broker.send.side_effect = len
        item.broker.recv.side_effect = AssertionError("Received on a broker without a scripted frame")
        ports.append(replace(item, enrollment=replace(item.enrollment, port=ethernet),
                             profile=replace(item.profile, expected_mac=shared_mac)))
    return tuple(ports)


class QemuEthernetGroupTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        self.left, self.right = group_environments()
        self.left_ports = group_candidates(self.left, 32)
        self.right_ports = group_candidates(self.right, 42)
        self.groups = ((self.right, self.right_ports), (self.left, self.left_ports))
        self.receipts = {item.broker: receipt(item, index) for index, item in enumerate(self.all_candidates(), 1)}
        self.namespace = PinnedNetworkNamespace(41, 42, NAMESPACE)
        self.budget = Budget("group-fixture", monotonic() + 10)
        self.enterContext(patch.object(self.namespace, "recheck"))
        self.enterContext(patch.object(QemuFrameStream, "_wait_ready", autospec=True))
        self.enterContext(patch("chameleon.qemu_dns_session._observe_stream", side_effect=self.observe_broker))
        self.prove = self.enterContext(patch("chameleon.qemu_dns_environment._inspect_enrolled_qemu_dns_port",
                                            side_effect=self.prove_broker))
        self.activate = self.enterContext(patch("chameleon.qemu_dns_environment._open_verified_dns_session",
                                               side_effect=self.activate_broker))

    def all_candidates(self):
        return (*self.right_ports, *self.left_ports)

    def open_groups(self, groups=None, *, scope=UDP_SCOPE):
        scope_option = {} if scope is None else {"scope": scope}
        return open_enrolled_qemu_ethernet_environments(
            self.groups if groups is None else groups, namespace=self.namespace, budget=self.budget,
            operator_authorized=True, **scope_option,
        )

    def prove_broker(self, broker, **_kwargs):
        return self.receipts[broker]

    def observe_broker(self, broker):
        pair = self.receipts[broker].pair
        return _ObservedUnixStream(pair.broker, 9, pair.namespace_cookie)

    def activate_broker(self, broker, **kwargs):
        self.assertEqual(self.prove.call_count, len(self.all_candidates()))
        self.assertIs(kwargs["duplex"], True)
        return _open_verified_dns_session(broker, **kwargs)

    def with_right(self, binding, ports):
        return ((binding, ports), (self.left, self.left_ports))

    def rebind_right(self, **changes):
        binding = replace(self.right, **changes)
        by_machine = {item.machine_id: item for item in binding.attachments}
        ports = []
        for item in self.right_ports:
            original = item.enrollment.port
            ethernet = replace(original, instance_id=binding.instance_id, attachment=by_machine[original.attachment.machine_id])
            ports.append(replace(item, enrollment=replace(item.enrollment, port=ethernet)))
        return self.with_right(binding, tuple(ports))

    def assert_no_activation_or_owned_brokers(self):
        self.activate.assert_not_called()
        for item in self.all_candidates():
            item.broker.setblocking.assert_not_called()
            item.broker.recv.assert_not_called()
            item.broker.send.assert_not_called()
            item.broker.shutdown.assert_not_called()
            item.broker.close.assert_not_called()

    def incoming(self, item, *frames, eof=False):
        chunks = [part for frame in frames for part in (frame_with_length(frame)[:4], frame)]
        item.broker.recv.side_effect = [*chunks, b""] if eof else chunks

    def assert_dns_reply(self, runtime, source, flags):
        port = source.enrollment.port
        response = runtime.serve_frame(port, deadline=monotonic() + 3)
        self.assertIsNotNone(response)
        self.assertEqual((response.kind, response.ingress, response.egress), ("dns", port, port))
        self.assertEqual(unpack_from("!H", response.frame, 44)[0], flags)
        source.broker.send.assert_called_once()
        self.assertEqual(bytes(source.broker.send.call_args.args[0]), frame_with_length(response.frame))

    def test_overlapping_addresses_and_macs_stay_in_their_own_environment(self):
        left_source, left_peer = self.left_ports
        right_source, right_peer = self.right_ports
        left_port, right_port = left_source.enrollment.port, right_source.enrollment.port
        self.assertEqual(left_port.guest_mac, right_port.guest_mac)
        left_address = machine_settings(self.left, GHOST)["address"]
        peer_address = machine_settings(self.left, BROKEN)["address"]
        self.assertEqual(left_address, machine_settings(self.right, GHOST)["address"])
        self.assertEqual(peer_address, machine_settings(self.right, BROKEN)["address"])
        ethernet = {"source": left_address, "source_mac": left_port.guest_mac, "dest_mac": left_port.frontend_mac}
        data = udp_query(**ethernet, target=peer_address, port=UDP_PORT, question=b"fixture peer data")
        dns = udp_query(**ethernet, target=DNS_FRONTEND, question=QUESTION)
        for source in (left_source, right_source):
            self.incoming(source, data, dns)

        with self.open_groups() as (right, left):
            self.assertEqual((right.instance_id, left.instance_id), ("right", "left"))
            for runtime, ports in ((right, self.right_ports), (left, self.left_ports)):
                self.assertEqual(runtime.ports, tuple(item.enrollment.port for item in ports))
                self.assertEqual(runtime.attachments, tuple(self.receipts[item.broker] for item in ports))
            with self.assertRaises(QemuFrameStreamError):
                right.serve_frame(left_port, deadline=monotonic() + 3)
            right_source.broker.recv.assert_not_called()

            delivery = left.serve_frame(left_port, deadline=monotonic() + 3)
            self.assertEqual((delivery.kind, delivery.egress), ("udp", left_peer.enrollment.port))
            self.assertEqual(delivery.decision.source.instance_id, "left")
            self.assertEqual(bytes(left_peer.broker.send.call_args.args[0]), frame_with_length(delivery.frame))
            right_source.broker.recv.assert_not_called()
            right_peer.broker.send.assert_not_called()
            self.assertIsNone(right.serve_frame(right_port, deadline=monotonic() + 3))
            right_peer.broker.send.assert_not_called()
            left_peer.broker.send.assert_called_once()

            self.assert_dns_reply(left, left_source, 0x8400)
            left.close()
            for item in self.left_ports:
                item.broker.close.assert_called_once_with()
            for item in self.right_ports:
                item.broker.close.assert_not_called()
            with self.assertRaisesRegex(QemuFrameStreamError, "closed"):
                left.serve_frame(left_port, deadline=monotonic() + 3)
            self.assert_dns_reply(right, right_source, 0x8403)
        for item in self.all_candidates():
            item.broker.close.assert_called_once_with()

    def test_joint_admission_supplies_one_service_batch(self):
        right_source, right_peer = self.right_ports
        left_source, left_peer = self.left_ports
        source_address = machine_settings(self.left, GHOST)["address"]
        peer_address = machine_settings(self.right, BROKEN)["address"]
        port = right_source.enrollment.port  # Same wire addresses as the left source.
        ethernet = dict(source=source_address, source_mac=port.guest_mac, dest_mac=port.frontend_mac)
        denied = udp_query(**ethernet, target=peer_address, port=UDP_PORT, question=b"no cross-group delivery")
        dns = udp_query(**ethernet, target=DNS_FRONTEND, question=QUESTION)
        self.incoming(right_source, denied, dns, eof=True)
        self.incoming(left_source, dns, eof=True)
        self.incoming(right_peer, eof=True)
        self.incoming(left_peer, eof=True)
        timestamps = {}
        clock_lock = Lock()
        stage_samples = iter((100, 130))
        thread_timestamp = local()
        supervisor = get_ident()
        observe = _QemuEthernetEnvironment._observe_service_frame

        def observed(runtime, ingress, *, deadline):
            exchange = observe(runtime, ingress, deadline=deadline)
            if exchange is not None:
                thread_timestamp.frame = (runtime.instance_id, exchange.ingress_frame)
            return exchange

        def sample():
            if get_ident() != supervisor:
                with clock_lock:
                    stamp = 110 + 10 * len(timestamps)
                    timestamps[thread_timestamp.frame] = stamp
                    return stamp
            stamp = next(stage_samples)
            for item in self.all_candidates():
                if stamp == 100:
                    item.broker.recv.assert_not_called()
                else:
                    item.broker.close.assert_called_once_with()
            return stamp

        with self.open_groups() as runtimes, patch.object(
            _QemuEthernetEnvironment, "_observe_service_frame", observed,
        ), patch("chameleon.ethernet_broker_service.monotonic_ns", side_effect=sample) as clock:
            results = serve_qemu_ethernet_environments(runtimes, budget=self.budget, max_ports=4, max_frames_per_port=2)

        self.assertEqual(clock.call_count, 5)
        self.assertEqual(set(timestamps.values()), {110, 120, 130})
        self.assertEqual([(item.instance_id, item.reason) for item in results],
                         [("right", "capture-limit"), ("left", "ports-closed")])
        right, left = results
        self.assertEqual((right.environment_sha256, left.environment_sha256), (self.right.plan.sha256, self.left.plan.sha256))
        self.assertEqual([(item.window_start_ns, item.window_end_ns) for item in results], [(100, 131), (100, 131)])
        self.assertEqual(right.captures[0].completed_ns, (timestamps["right", denied], timestamps["right", dns]))
        self.assertEqual(left.captures[0].completed_ns, (timestamps["left", dns],))
        self.assertEqual([exchange.ingress_frame for exchange in right.captures[0].exchanges], [denied, dns])
        self.assertIsNone(right.captures[0].exchanges[0].delivery)
        self.assertEqual(left.captures[0].exchanges[0].delivery.kind, "dns")
        for runtime, result in zip(runtimes, results, strict=True):
            self.assertEqual([capture.port for capture in result.captures], list(runtime.ports))
            self.assertEqual(result.captures[1].completed_ns, ())
            for capture in result.captures:
                self.assertEqual(len(capture.completed_ns), len(capture.exchanges))
                self.assertTrue(all(result.window_start_ns <= ns < result.window_end_ns for ns in capture.completed_ns))

    def assert_pre_stopped_service_window(self, budget, reason):
        with self.open_groups() as runtimes, patch("chameleon.ethernet_broker_service.monotonic_ns", side_effect=(7, 8)):
            results = serve_qemu_ethernet_environments(runtimes, budget=budget, max_ports=4, max_frames_per_port=2)
            for item in self.all_candidates():
                item.broker.recv.assert_not_called()
                item.broker.close.assert_called_once_with()
        for result, (environment, _) in zip(results, self.groups, strict=True):
            self.assertEqual((result.reason, result.window_start_ns, result.window_end_ns), (reason, 7, 8))
            self.assertEqual(result.environment_sha256, environment.plan.sha256)
            self.assertTrue(all(not capture.exchanges and not capture.completed_ns and not capture.eof for capture in result.captures))

    def test_cancelled_service_still_reports_the_shared_window_without_port_io(self):
        cancellation = Event()
        cancellation.set()
        self.assert_pre_stopped_service_window(replace(self.budget, cancellation=cancellation), "cancelled")

    def test_expired_service_still_reports_the_shared_window_without_port_io(self):
        self.assert_pre_stopped_service_window(replace(self.budget, deadline=0), "deadline")

    def test_complete_scope_serves_the_same_http_frontend_by_each_enrolled_profile(self):
        request = build_http_readiness_request()
        with self.open_groups(scope=None) as (broken, ghost):
            for runtime, binding, source, status in (
                (broken, self.right, self.right_ports[0], 503), (ghost, self.left, self.left_ports[0], 200),
            ):
                port = source.enrollment.port
                fields = {
                    "source": machine_settings(binding, GHOST)["address"], "target": HTTP_FRONTEND,
                    "source_mac": port.guest_mac, "destination_mac": port.frontend_mac,
                    "source_port": 40210, "destination_port": HTTP_PORT,
                }
                self.incoming(source, tcp_peer_frame(**fields, sequence=100, acknowledgment=0, flags=TCP_SYN))
                syn_ack = runtime.serve_frame(port, deadline=self.budget.deadline)
                self.assertEqual((syn_ack.kind, syn_ack.egress), ("tcp-service", port))
                handshake = decode_tcp_frame(syn_ack.frame)
                self.assertEqual((handshake.flags, handshake.acknowledgment), (TCP_SYN | TCP_ACK, 101))
                query = tcp_peer_frame(**fields, sequence=101, acknowledgment=(handshake.sequence + 1) % 2**32,
                                       flags=TCP_ACK | TCP_PSH, payload=request)
                self.incoming(source, query)
                reply = runtime.serve_frame(port, deadline=self.budget.deadline)
                self.assertEqual((reply.decision.source.instance_id, reply.egress), (runtime.instance_id, port))
                response = decode_tcp_frame(reply.frame)
                self.assertEqual((response.flags, response.acknowledgment), (TCP_ACK | TCP_PSH | TCP_FIN, 101 + len(request)))
                verify_http_readiness_reply(response.payload, expected_status=status)
                self.assertEqual([bytes(call.args[0]) for call in source.broker.send.call_args_list],
                                 [frame_with_length(item.frame) for item in (syn_ack, reply)])

    def test_duplicate_instance_or_physical_segment_in_different_groups_fails_before_proof(self):
        left_attachment = self.left_ports[0].enrollment.port.attachment
        duplicate_segment = tuple(
            replace(item, segment_id=left_attachment.segment_id) if item.network_id == left_attachment.network_id else item
            for item in self.right.attachments
        )
        for changes in ({"instance_id": self.left.instance_id}, {"attachments": duplicate_segment}):
            with self.subTest(changes=changes), self.assertRaises(QemuFrameStreamError), self.open_groups(self.rebind_right(**changes)):
                self.fail("Shared environment identity exposed a runtime")
        self.prove.assert_not_called()
        self.assert_no_activation_or_owned_brokers()

    def test_aggregate_port_limit_rejects_individually_bounded_groups_before_touching_brokers(self):
        limit = 3
        self.assertTrue(all(len(ports) <= limit for _, ports in self.groups))
        self.assertEqual(sum(len(ports) for _, ports in self.groups), limit + 1)

        with patch("chameleon.qemu_dns_environment.MAX_MACHINES", limit):
            with self.assertRaises(QemuFrameStreamError), self.open_groups(scope=None):
                self.fail("Oversized aggregate admission exposed an Ethernet runtime")

        self.prove.assert_not_called()
        self.activate.assert_not_called()
        self.namespace.recheck.assert_not_called()
        for item in self.all_candidates():
            self.assertEqual(item.broker.mock_calls, [])

    def test_exact_aggregate_port_limit_admits_and_retires_the_original_groups(self):
        limit = len(self.all_candidates())
        with patch("chameleon.qemu_dns_environment.MAX_MACHINES", limit), self.open_groups(scope=None) as runtimes:
            self.assertEqual(sum(len(runtime.ports) for runtime in runtimes), limit)
            self.assertEqual(self.prove.call_count, limit)
            self.assertEqual(self.activate.call_count, limit)
        for item in self.all_candidates():
            item.broker.close.assert_called_once_with()

    def test_duplicate_domain_pid_or_descriptor_in_different_groups_fails_before_proof(self):
        left, _ = self.left_ports
        right, right_peer = self.right_ports
        duplicate_domain = replace(
            right, enrollment=replace(right.enrollment, domain_uuid=left.enrollment.domain_uuid),
            profile=replace(right.profile, binding=replace(right.profile.binding, domain_uuid=left.enrollment.domain_uuid)),
        )
        for candidate_port in (duplicate_domain, replace(right, pid=left.pid)):
            with self.assertRaises(QemuFrameStreamError), self.open_groups(self.with_right(self.right, (candidate_port, right_peer))):
                self.fail("Shared domain or process exposed a runtime")
        right.broker.fileno.return_value = left.broker.fileno.return_value
        with self.assertRaises(QemuFrameStreamError), self.open_groups():
            self.fail("Shared file descriptor exposed a runtime")
        self.prove.assert_not_called()
        self.assert_no_activation_or_owned_brokers()

    def test_cross_group_cookie_reuse_keeps_all_brokers_caller_owned(self):
        earlier = self.receipts[self.right_ports[0].broker].pair
        broker = self.left_ports[-1].broker
        record = self.receipts[broker]
        reused = replace(record.pair.broker, cookie=earlier.peer.cookie)
        self.receipts[broker] = replace(record, pair=replace(record.pair, broker=reused))
        with self.assertRaises(QemuFrameStreamError), self.open_groups():
            self.fail("Cross-group endpoint reuse exposed a runtime")
        self.assertEqual(self.prove.call_count, len(self.all_candidates()))
        self.assert_no_activation_or_owned_brokers()

    def test_later_group_shaping_refuses_narrow_scopes_before_touching_any_broker(self):
        shaped_left = with_machine_world(self.left, GHOST, "slow-internet")
        settings = shaped_left.plan.settings()
        source = next(machine for machine in settings["machines"] if machine["id"] == GHOST)
        source["world"]["network"]["latency_ms"] = 0
        shaped_left = replace(shaped_left, plan=validate_network_environment(settings))
        groups = ((self.right, self.right_ports), (shaped_left, self.left_ports))
        for options in ({"groups": groups}, {"groups": groups, "scope": "tcp-peer-qualification-v1"}, {"scope": "udp"}):
            with self.subTest(options=options), self.assertRaises(QemuFrameStreamError), self.open_groups(**options):
                self.fail("Unsupported group exposed a runtime")
        self.prove.assert_not_called()
        self.assert_no_activation_or_owned_brokers()
        for item in self.all_candidates():
            item.broker.fileno.assert_not_called()

    def test_default_group_admission_applies_loss_to_only_the_selected_source(self):
        shaped_left = with_machine_world(self.left, GHOST, "slow-internet")
        settings = shaped_left.plan.settings()
        source = next(machine for machine in settings["machines"] if machine["id"] == GHOST)
        source["world"]["network"].update(latency_ms=0, packet_loss_percent=100)
        shaped_left = replace(shaped_left, plan=validate_network_environment(settings))
        groups = ((self.right, self.right_ports), (shaped_left, self.left_ports))
        left, right = self.left_ports[0], self.right_ports[0]
        left_port = left.enrollment.port
        raw = udp_query(source=source["address"], target=DNS_FRONTEND, source_mac=left_port.guest_mac,
                        dest_mac=left_port.frontend_mac, question=QUESTION)
        self.incoming(left, raw)
        self.incoming(right, raw)
        with self.open_groups(groups, scope=None) as (right_runtime, left_runtime):
            missed = left_runtime.observe_frame(left_port, deadline=self.budget.deadline)
            self.assertIsNone(missed.delivery)
            self.assertEqual((missed.ingress_frame, missed.impairment.outcome, missed.impairment.egress),
                             (raw, "loss", left_port))
            self.assertEqual(unpack_from("!H", missed.impairment.frame, 44)[0], 0x8400)
            left.broker.send.assert_not_called()
            self.assert_dns_reply(right_runtime, right, 0x8403)

    def test_later_group_proof_failure_leaves_earlier_group_brokers_caller_owned(self):
        last = self.left_ports[-1].broker
        failure = QemuStreamAttachmentError("scripted final peer refused")

        def fail_last(broker, **kwargs):
            if broker is last:
                raise failure
            return self.prove_broker(broker, **kwargs)

        self.prove.side_effect = fail_last
        with self.assertRaises(QemuStreamAttachmentError) as raised, self.open_groups():
            self.fail("A partial proof exposed a runtime")
        self.assertIs(raised.exception, failure)
        self.assertEqual(self.prove.call_count, len(self.all_candidates()))
        self.assert_no_activation_or_owned_brokers()


@unittest.skipUnless(sys.platform == "linux" and hasattr(socket, "AF_UNIX"), "Requires Linux private Unix stream sockets")
class NativeQemuEthernetGroupTests(unittest.TestCase):
    def owned_groups(self, stack, pinned, left, right):
        peers = {}
        fixtures = {}

        def owned_ports(binding, first_identity):
            ports = []
            for item in group_candidates(binding, first_identity):
                broker, guest = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                stack.enter_context(broker)
                stack.enter_context(guest)
                guest.settimeout(2)
                current = replace(item, broker=broker)
                ports.append(current)
                peers[broker] = guest
                fixtures[broker] = current
            return tuple(ports)

        def prove_owned_fixture(*, broker, namespace, pid, start_ticks, profile, **_kwargs):
            item = fixtures[broker]
            self.assertIs(namespace, pinned)
            self.assertEqual((pid, start_ticks, profile), (item.pid, item.start_ticks, item.profile))
            # Membership comes from socketpair creation. Only QEMU's process and slot are scripted.
            a, b = _observe_stream(broker), _observe_stream(peers[broker])
            self.assertEqual(a.namespace_cookie, b.namespace_cookie)
            self.assertNotEqual(a.identity, b.identity)
            observed = UnixStreamPair(pinned.identity, a.namespace_cookie, a.identity, b.identity)
            return replace(receipt(item, item.pid), pair=observed)

        groups = ((left, owned_ports(left, 32)), (right, owned_ports(right, 42)))
        stack.enter_context(patch("chameleon.qemu_dns_session.inspect_pinned_qemu_stream", side_effect=prove_owned_fixture))
        return groups, peers

    def test_independent_environments_over_private_socketpairs(self):
        left, right = group_environments()
        with ExitStack() as stack:
            pinned = stack.enter_context(pin_network_namespace())
            groups, peers = self.owned_groups(stack, pinned, left, right)
            left_ports, right_ports = (candidates for _, candidates in groups)
            left_source, left_target = left_ports
            right_source, right_target = right_ports
            left_port, right_port = left_source.enrollment.port, right_source.enrollment.port
            left_guest, right_guest = peers[left_source.broker], peers[right_source.broker]
            left_peer, right_peer = peers[left_target.broker], peers[right_target.broker]
            address = machine_settings(left, GHOST)["address"]
            peer_address = machine_settings(left, BROKEN)["address"]
            self.assertEqual((address, peer_address), tuple(machine_settings(right, name)["address"] for name in (GHOST, BROKEN)))
            self.assertEqual((left_port.guest_mac, left_port.frontend_mac), (right_port.guest_mac, right_port.frontend_mac))
            ethernet = {"source": address, "source_mac": left_port.guest_mac, "dest_mac": left_port.frontend_mac}
            datagram = frame_with_length(udp_query(**ethernet, target=peer_address, port=UDP_PORT, question=b"local fixture"))
            query = frame_with_length(udp_query(**ethernet, target=DNS_FRONTEND, question=QUESTION))
            budget = Budget("native-group-fixture", monotonic() + 10)
            with open_enrolled_qemu_ethernet_environments(
                groups, namespace=pinned, budget=budget, operator_authorized=True, scope=UDP_SCOPE,
            ) as (a, b):
                left_guest.sendall(datagram + query)
                right_guest.sendall(datagram + query)
                with self.assertRaises(QemuFrameStreamError):
                    b.serve_frame(left_port, deadline=monotonic() + 2)
                routed = a.serve_frame(left_port, deadline=monotonic() + 2)
                self.assertIsNotNone(routed)
                self.assertEqual((routed.kind, routed.egress), ("udp", left_target.enrollment.port))
                self.assertEqual((routed.decision.source.network_id, routed.egress.attachment.network_id),
                                 ("engineering", "finance"))
                self.assertEqual(recv_exact(left_peer, 4 + len(routed.frame)), frame_with_length(routed.frame))
                self.assertIsNone(b.serve_frame(right_port, deadline=monotonic() + 2))
                self.assertEqual(select.select([right_guest, right_peer], [], [], 0)[0], [])

                ghost = a.serve_frame(left_port, deadline=monotonic() + 2)
                self.assertIsNotNone(ghost)
                self.assertEqual((ghost.kind, unpack_from("!H", ghost.frame, 44)[0]), ("dns", 0x8400))
                self.assertEqual(recv_exact(left_guest, 4 + len(ghost.frame)), frame_with_length(ghost.frame))
                a.close()
                self.assertEqual(left_guest.recv(1), b"")
                self.assertGreaterEqual(right_source.broker.fileno(), 0)
                broken = b.serve_frame(right_port, deadline=monotonic() + 2)
                self.assertIsNotNone(broken)
                self.assertEqual((broken.kind, unpack_from("!H", broken.frame, 44)[0]), ("dns", 0x8403))
                self.assertEqual(recv_exact(right_guest, 4 + len(broken.frame)), frame_with_length(broken.frame))
            self.assertEqual(right_guest.recv(1), b"")

    def test_final_tcp_ack_and_fin_retry_cross_private_streams_after_both_close_acks(self):
        left, right = group_environments()
        plan = left.plan.settings()
        plan["allow"] = [grant(GHOST, BROKEN, "tcp", SERVER_PORT)]
        left = replace(left, plan=validate_network_environment(plan))
        addresses = tuple(machine_settings(left, machine)["address"] for machine in (GHOST, BROKEN))
        self.assertEqual(addresses, tuple(machine_settings(right, machine)["address"] for machine in (GHOST, BROKEN)))
        cancelled = Event()
        budget = Budget("native-group-tcp-close", monotonic() + 10, cancelled)

        with ExitStack() as stack:
            pinned = stack.enter_context(pin_network_namespace())
            groups, peers = self.owned_groups(stack, pinned, left, right)
            left_ports, right_ports = (tuple(candidate.enrollment.port for candidate in items) for _, items in groups)
            sockets = {candidate.enrollment.port: peers[candidate.broker] for _, items in groups for candidate in items}
            self.assertEqual(tuple((port.guest_mac, port.frontend_mac) for port in left_ports),
                             tuple((port.guest_mac, port.frontend_mac) for port in right_ports))
            expected = {port: [] for port in sockets}

            def transfer(sender, sequence, acknowledgment, flags, payload=b"", *, permitted=True):
                recipient = 1 - sender
                ingress, egress = left_ports[sender], left_ports[recipient]
                source_port, destination_port = (CLIENT_PORT, SERVER_PORT) if sender == 0 else (SERVER_PORT, CLIENT_PORT)
                fields = dict(source=addresses[sender], target=addresses[recipient], source_port=source_port,
                              destination_port=destination_port, sequence=sequence, acknowledgment=acknowledgment,
                              flags=flags, payload=payload)
                original = tcp_peer_frame(**fields, source_mac=ingress.guest_mac, destination_mac=ingress.frontend_mac, ttl=46)
                sockets[ingress].sendall(frame_with_length(original))
                if permitted:
                    wire = tcp_peer_frame(**fields, source_mac=egress.frontend_mac, destination_mac=egress.guest_mac, ttl=45)
                    packet = frame_with_length(wire)
                    self.assertEqual(recv_exact(sockets[egress], len(packet)), packet)
                    expected[ingress].append((original, egress, wire))
                else:
                    expected[ingress].append((original, None, None))
                return original

            runtimes = stack.enter_context(open_enrolled_qemu_ethernet_environments(
                groups, namespace=pinned, budget=budget, operator_authorized=True, scope="tcp-peer-qualification-v1",
            ))
            with ThreadPoolExecutor(max_workers=1) as supervisor:
                serving = supervisor.submit(serve_qemu_ethernet_environments, runtimes, budget=budget,
                                            max_ports=4, max_frames_per_port=16)
                try:
                    client, server = CLIENT_ISN + 1, SERVER_ISN + 1
                    transfer(0, CLIENT_ISN, 0, TCP_SYN)
                    transfer(1, SERVER_ISN, client, TCP_SYN | TCP_ACK)
                    transfer(0, client, server, TCP_ACK)
                    request, response = b"fixture data", b"fixture reply"
                    transfer(0, client, server, TCP_PSH | TCP_ACK, request)
                    client += len(request)
                    transfer(1, server, client, TCP_PSH | TCP_ACK, response)
                    server += len(response)

                    transfer(0, client, server, TCP_FIN | TCP_ACK)
                    transfer(1, server, client + 1, TCP_ACK)
                    final_fin = transfer(1, server, client + 1, TCP_FIN | TCP_ACK)
                    # Read the first final ACK from the wire and discard it at the fixture endpoint.
                    final_ack = transfer(0, client + 1, server + 1, TCP_ACK)
                    transfer(1, server + 1, client + 1, TCP_FIN | TCP_ACK, permitted=False)
                    sockets[right_ports[1]].sendall(frame_with_length(final_fin))
                    expected[right_ports[1]].append((final_fin, None, None))
                    self.assertEqual(transfer(1, server, client + 1, TCP_FIN | TCP_ACK), final_fin)
                    self.assertEqual(transfer(0, client + 1, server + 1, TCP_ACK), final_ack)

                    for guest in sockets.values():
                        guest.shutdown(socket.SHUT_WR)
                    results = serving.result(timeout=5)
                    self.assertEqual(tuple(result.reason for result in results), ("ports-closed", "ports-closed"))
                    for guest in sockets.values():
                        self.assertEqual(guest.recv(1), b"")
                finally:
                    cancelled.set()

            observed = {capture.port: capture for result in results for capture in result.captures}
            self.assertEqual(observed.keys(), expected.keys())
            for port, records in expected.items():
                capture = observed[port]
                self.assertIs(capture.eof, True)
                self.assertEqual(len(capture.exchanges), len(records))
                for exchange, (original, egress, wire) in zip(capture.exchanges, records, strict=True):
                    self.assertEqual(exchange.ingress_frame, original)
                    if egress is None:
                        self.assertIsNone(exchange.delivery)
                    else:
                        self.assertIsNotNone(exchange.delivery)
                        self.assertEqual((exchange.delivery.kind, exchange.delivery.egress, exchange.delivery.frame),
                                         ("tcp", egress, wire))


if __name__ == "__main__":
    unittest.main()
