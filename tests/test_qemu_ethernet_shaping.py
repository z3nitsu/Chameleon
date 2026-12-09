# SPDX-License-Identifier: GPL-3.0-or-later
"""Private QEMU Ethernet shaping with scripted streams and no networking."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
import errno
import socket
from threading import Event
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon.network_attribution import NetworkEnvironmentBindings
from chameleon.network_dns_port import DnsEthernetSession
from chameleon.network_environment import validate_network_environment
from chameleon.network_frames import route_udp_frame
from chameleon.network_policy import NetworkImpairment, NetworkPolicy
from chameleon.qemu_dns_environment import QemuDnsPortCandidate
from chameleon.qemu_ethernet_environment import _QemuEthernetEnvironment
from chameleon.qemu_stream_network import QemuFrameStream, QemuFrameStreamError
from chameleon.simulation import HTTP_PORT
from test_network_dns_port import frame_with_length, udp_query
from test_network_environment import grant
from test_network_peer_port import PAYLOAD, ROUTER_MACS, UDP_PORT
from test_network_policy import FINANCE, GHOST, HTTP_FRONTEND, machine_settings, policy_fixture
from test_network_tcp_peer import CLIENT_ISN, CLIENT_PORT, SYN, tcp_peer_frame
from test_qemu_dns_environment import candidate, receipt, without_shaping


@dataclass(frozen=True)
class ScriptedPorts:
    binding: NetworkEnvironmentBindings
    runtime: _QemuEthernetEnvironment
    endpoints: dict[str, QemuDnsPortCandidate]

    def port(self, machine):
        return self.endpoints[machine].enrollment.port

    def broker(self, machine):
        return self.endpoints[machine].broker

    def packet(self, *, source=GHOST, target=FINANCE, **overrides):
        port = self.port(source)
        settings = dict(source=machine_settings(self.binding, source)["address"],
                        target=machine_settings(self.binding, target)["address"], source_mac=port.guest_mac,
                        dest_mac=port.frontend_mac, port=UDP_PORT, question=PAYLOAD)
        return udp_query(**(settings | overrides))

    def offer(self, machine, *frames):
        self.broker(machine).recv.side_effect = [part for raw in frames for part in (frame_with_length(raw)[:4], raw)]


class QemuEthernetShapingTests(unittest.TestCase):
    def setUp(self):
        _, self.left, self.right = policy_fixture()
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        self.enterContext(patch.object(QemuFrameStream, "_wait_ready", autospec=True))
        self.deadline = monotonic() + 10

    def open_group(self, binding, *, identity_base, delay_ms=0, loss=0, seed=None):
        base = without_shaping(binding)
        document = base.plan.settings()
        document["allow"] = [grant(GHOST, FINANCE, "udp", UDP_PORT), grant(FINANCE, GHOST, "udp", UDP_PORT)]
        if delay_ms or loss:
            source = next(machine for machine in document["machines"] if machine["id"] == GHOST)
            source["world"]["name"] = "slow-internet"
            specification = source["world"]["network"]
            specification.update(latency_ms=delay_ms, packet_loss_percent=loss)
            if loss:
                specification["loss_seed"] = seed
        enrollment = replace(base, plan=validate_network_environment(document))
        policy = NetworkPolicy((enrollment,))
        endpoints = {}
        admitted = []
        for identity, attachment in enumerate(enrollment.attachments, identity_base):
            item = candidate(enrollment, attachment.machine_id, identity)
            port = replace(item.enrollment.port, frontend_mac=ROUTER_MACS[attachment.network_id])
            item = replace(item, enrollment=replace(item.enrollment, port=port))
            item.broker.recv.side_effect = AssertionError("Read a port without scripted frames")
            item.broker.send.side_effect = len
            stream = self.enterContext(QemuFrameStream(item.broker, duplex=True))
            admitted.append((DnsEthernetSession(policy, port, stream), receipt(item, identity)))
            endpoints[attachment.machine_id] = item
        runtime = _QemuEthernetEnvironment(enrollment, tuple(admitted), tcp_services=True, shaping=True)
        self.addCleanup(runtime.close)
        return ScriptedPorts(enrollment, runtime, endpoints)

    def expected_egress(self, group, original, machine):
        target = group.port(machine)
        return route_udp_frame(original, router_mac=target.frontend_mac, guest_mac=target.guest_mac)

    def assert_writes(self, group, **expected):
        for machine in group.endpoints:
            payloads = [bytes(write.args[0]) for write in group.broker(machine).send.call_args_list]
            self.assertEqual(payloads, [frame_with_length(frame) for frame in expected.get(machine, ())], machine)

    def test_deliberate_loss_keeps_intended_raw_output_and_uses_only_source_profile(self):
        group = self.open_group(self.left, identity_base=30, delay_ms=125, loss=100, seed=9)
        denied = group.packet(port=UDP_PORT + 1)
        approved = group.packet()
        unshaped = group.packet(source=FINANCE, target=GHOST)
        group.offer(GHOST, denied, approved)
        group.offer(FINANCE, unshaped)
        with patch.object(group.runtime._revoked, "wait", side_effect=AssertionError("Loss must precede any delay")):
            rejected = group.runtime.observe_frame(group.port(GHOST), deadline=self.deadline)
            self.assertEqual((rejected.ingress_frame, rejected.delivery, rejected.impairment), (denied, None, None))
            exchange = group.runtime.observe_frame(group.port(GHOST), deadline=self.deadline)
            self.assertEqual((exchange.ingress_frame, exchange.delivery), (approved, None))
            loss = exchange.impairment
            self.assertIsNotNone(loss)
            self.assertEqual((loss.profile, loss.attempt, loss.outcome, loss.wait_ns),
                             (NetworkImpairment(125, 100, 9), 1, "loss", 0))
            self.assertEqual((loss.egress, loss.frame), (group.port(FINANCE), self.expected_egress(group, approved, FINANCE)))
            self.assert_writes(group)

            reverse = group.runtime.observe_frame(group.port(FINANCE), deadline=self.deadline)
            self.assertIsNone(reverse.impairment)
            self.assertEqual((reverse.delivery.egress, reverse.delivery.frame),
                             (group.port(GHOST), self.expected_egress(group, unshaped, GHOST)))
            self.assert_writes(group, **{GHOST: (reverse.delivery.frame,)})

    def test_seeded_loss_is_reproducible_but_counters_are_independent_across_groups(self):
        seed, percent = 763, 43
        left = self.open_group(self.left, identity_base=30, loss=percent, seed=seed)
        right = self.open_group(self.right, identity_base=50, loss=percent, seed=seed)
        # Version 1 golden vector for dev-client, seed=763, loss=43%.
        reference = ("written", "loss", "written", "written", "loss", "written",
                     "loss", "written", "written", "written", "loss", "loss")
        for group in (left, right):
            group.offer(GHOST, *((group.packet(),) * len(reference)))
        for group, begin in ((left, 0), (right, 0), (left, 6), (right, 6)):
            for index, expected in enumerate(reference[begin:begin + 6], begin + 1):
                exchange = group.runtime.observe_frame(group.port(GHOST), deadline=self.deadline)
                observed = exchange.impairment
                self.assertEqual((observed.attempt, observed.outcome), (index, expected))
                self.assertEqual(observed.egress, group.port(FINANCE))
                self.assertEqual(exchange.delivery is None, observed.outcome == "loss")
                if exchange.delivery is not None:
                    self.assertEqual(exchange.delivery.frame, observed.frame)
        for group in (left, right):
            expected_frame = self.expected_egress(group, group.packet(), FINANCE)
            self.assert_writes(group, **{FINANCE: (expected_frame,) * reference.count("written")})

    def test_delay_does_not_hold_up_an_unrelated_ingress_or_environment(self):
        wait_ns = 125_000_000
        left = self.open_group(self.left, identity_base=30, delay_ms=125)
        right = self.open_group(self.right, identity_base=50)
        inputs = left.packet(), left.packet(source=FINANCE, target=GHOST), right.packet()
        left.offer(GHOST, inputs[0])
        left.offer(FINANCE, inputs[1])
        right.offer(GHOST, inputs[2])
        waiting, release = Event(), Event()
        clock = int(monotonic() * 1_000_000_000)

        def advance_after_release(seconds):
            nonlocal clock
            self.assertAlmostEqual(seconds, wait_ns / 1_000_000_000, places=5)
            waiting.set()
            if not release.wait(4):
                raise AssertionError("Test did not release the shaped write")
            clock += wait_ns
            return False

        with patch("chameleon.network_ethernet_shaping.monotonic", side_effect=lambda: clock / 1_000_000_000), patch(
            "chameleon.network_ethernet_shaping.monotonic_ns", side_effect=lambda: clock,
        ), patch.object(left.runtime._revoked, "wait", side_effect=advance_after_release), ThreadPoolExecutor(max_workers=3) as workers:
            slow = workers.submit(left.runtime.observe_frame, left.port(GHOST), deadline=self.deadline)
            try:
                self.assertTrue(waiting.wait(2))
                fast = workers.submit(left.runtime.observe_frame, left.port(FINANCE), deadline=self.deadline)
                sibling = workers.submit(right.runtime.observe_frame, right.port(GHOST), deadline=self.deadline)
                for future, target in ((fast, left.port(GHOST)), (sibling, right.port(FINANCE))):
                    result = future.result(timeout=2)
                    self.assertIsNone(result.impairment)
                    self.assertEqual(result.delivery.egress, target)
                self.assertFalse(slow.done())
                left.broker(FINANCE).send.assert_not_called()
            finally:
                release.set()
            completed = slow.result(timeout=2)
            result = completed.impairment
            self.assertEqual((result.profile, result.attempt, result.outcome, result.wait_ns),
                             (NetworkImpairment(125, 0, None), 1, "written", wait_ns))
            self.assertEqual((result.egress, result.frame), (completed.delivery.egress, completed.delivery.frame))
        self.assert_writes(left, **{FINANCE: (self.expected_egress(left, inputs[0], FINANCE),),
                                    GHOST: (self.expected_egress(left, inputs[1], GHOST),)})
        self.assert_writes(right, **{FINANCE: (self.expected_egress(right, inputs[2], FINANCE),)})

    def test_revocation_during_delay_produces_no_write_or_completed_exchange(self):
        group = self.open_group(self.left, identity_base=30, delay_ms=125)
        group.offer(GHOST, group.packet())
        waiting = Event()
        original_wait = group.runtime._revoked.wait

        def wait_for_revocation(_seconds):
            waiting.set()
            return original_wait(4)

        with patch.object(group.runtime._revoked, "wait", side_effect=wait_for_revocation), ThreadPoolExecutor(max_workers=1) as workers:
            pending = workers.submit(group.runtime.observe_frame, group.port(GHOST), deadline=self.deadline)
            try:
                self.assertTrue(waiting.wait(2))
            finally:
                group.runtime.close()
            with self.assertRaises(QemuFrameStreamError):
                pending.result(timeout=2)
        self.assert_writes(group)
        for endpoint in group.endpoints.values():
            endpoint.broker.close.assert_called_once_with()

    def test_actual_egress_error_is_not_reported_as_planned_loss(self):
        group = self.open_group(self.left, identity_base=30, delay_ms=1)
        group.offer(GHOST, group.packet())
        failure = OSError(errno.EPIPE, "scripted destination write failed")
        group.broker(FINANCE).send.side_effect = failure
        with self.assertRaises(QemuFrameStreamError) as caught:
            group.runtime.observe_frame(group.port(GHOST), deadline=self.deadline)
        self.assertIs(caught.exception.__cause__, failure)
        group.broker(FINANCE).send.assert_called_once()
        group.broker(FINANCE).close.assert_called_once_with()
        group.broker(GHOST).send.assert_not_called()

    def test_lost_local_tcp_service_reply_can_retry_exactly_on_its_source_port(self):
        group = self.open_group(self.left, identity_base=30, loss=50, seed=4)
        guest = group.port(GHOST)
        request = tcp_peer_frame(source=machine_settings(group.binding, GHOST)["address"], target=HTTP_FRONTEND,
                                 source_mac=guest.guest_mac, destination_mac=guest.frontend_mac,
                                 source_port=CLIENT_PORT, destination_port=HTTP_PORT, sequence=CLIENT_ISN,
                                 acknowledgment=0, flags=SYN)
        group.offer(GHOST, request, request)
        with patch("chameleon.network_tcp_service.randbits", side_effect=(7001, 7002)) as random_isn:
            first = group.runtime.observe_frame(guest, deadline=self.deadline)
            loss = first.impairment
            self.assertIsNone(first.delivery)
            self.assertEqual((loss.attempt, loss.egress, loss.outcome), (1, guest, "loss"))
            self.assert_writes(group)

            second = group.runtime.observe_frame(guest, deadline=self.deadline)
            self.assertEqual((second.delivery.kind, second.delivery.egress, second.delivery.frame),
                             ("tcp-service", guest, loss.frame))
            self.assertEqual((second.impairment.attempt, second.impairment.outcome), (2, "written"))
        random_isn.assert_called_once_with(32)
        self.assert_writes(group, **{GHOST: (loss.frame,)})


if __name__ == "__main__":
    unittest.main()
