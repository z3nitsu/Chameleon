# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded concurrent Ethernet service on private frame channels."""

import errno
import socket
import sys
import unittest
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from struct import unpack
from threading import Event
from time import monotonic
from unittest.mock import patch

from chameleon.controller import Budget
from chameleon.network_dns_port import DnsEthernetSession
from chameleon.network_policy import NetworkPolicy
from chameleon.qemu_ethernet_environment import _QemuEthernetEnvironment
from chameleon.qemu_ethernet_service import serve_qemu_ethernet_environments
from chameleon.qemu_stream_network import QemuFrameStream, QemuFrameStreamError
from test_network_dns_port import QUESTION, frame_with_length, recv_exact, udp_query
from test_network_peer_port import UDP_PORT
from test_network_policy import BROKEN, DNS_FRONTEND, GHOST, machine_settings
from test_qemu_dns_environment import receipt
from test_qemu_ethernet_groups import group_candidates, group_environments


class QemuEthernetServiceTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        self.step = self.enterContext(patch.object(QemuFrameStream, "_wait_ready", autospec=True, side_effect=self.ready))
        self.batch = object()
        self.cancellation = Event()
        self.budget = Budget("bounded-ethernet-fixture", monotonic() + 8, self.cancellation)
        self.left, self.right = group_environments()
        self.ports = {}
        self.channels = {}
        self.buffers = {}
        self.blocked = {}
        self.closed = {}
        self.gates = {}
        self.by_group = {}
        for index, environment in enumerate((self.left, self.right), 1):
            policy = NetworkPolicy((environment,))
            admitted = []
            for offset, item in enumerate(group_candidates(environment, index * 30), 1):
                channel = item.broker
                pending, parked, retired = deque(), Event(), Event()
                self.buffers[channel] = pending
                self.blocked[channel] = parked
                self.closed[channel] = retired

                def recv(extent, pending=pending):
                    value = pending.popleft()
                    if isinstance(value, BaseException):
                        raise value
                    self.assertLessEqual(len(value), extent)
                    return value

                channel.recv.side_effect = recv
                channel.shutdown.side_effect = lambda _how, retired=retired: retired.set()
                stream = self.enterContext(QemuFrameStream(channel, duplex=True))
                port = item.enrollment.port
                self.ports[environment.instance_id, port.attachment.machine_id] = port
                self.channels[port] = channel
                admitted.append((DnsEthernetSession(policy, port, stream), receipt(item, index * 10 + offset)))
            self.by_group[environment.instance_id] = tuple(admitted)
        self.runtimes = tuple(_QemuEthernetEnvironment(env, self.by_group[env.instance_id], service_batch=self.batch)
                              for env in (self.left, self.right))

    def ready(self, _stream, channel, deadline, *, writing=False):
        if writing:
            return
        if channel in self.gates and not self.gates[channel].wait(timeout=4):
            raise AssertionError("The related environment did not retire as expected")
        if not self.buffers[channel]:
            self.blocked[channel].set()
            remaining = max(0.0, deadline - monotonic())
            if not self.closed[channel].wait(min(remaining, 5.0)):
                raise TimeoutError("Scripted frame deadline")

    def port(self, environment, machine=GHOST):
        return self.ports[environment.instance_id, machine]

    def dns_packet(self, environment):
        port = self.port(environment)
        return udp_query(source=machine_settings(environment, GHOST)["address"], target=DNS_FRONTEND,
                         source_mac=port.guest_mac, dest_mac=port.frontend_mac, question=QUESTION)

    def denied_packet(self):
        port = self.port(self.right)
        return udp_query(source=machine_settings(self.right, GHOST)["address"],
                         target=machine_settings(self.right, BROKEN)["address"], source_mac=port.guest_mac,
                         dest_mac=port.frontend_mac, port=UDP_PORT, question=b"bounded fixture")

    def feed(self, port, *frames, ending=None):
        pending = self.buffers[self.channels[port]]
        for frame in frames:
            pending.extend((frame_with_length(frame)[:4], frame))
        if ending is not None:
            pending.append(ending)

    def serve(self, runtimes=None, **changes):
        options = {"budget": self.budget, "max_ports": 4, "max_frames_per_port": 3} | changes
        return serve_qemu_ethernet_environments(self.runtimes if runtimes is None else runtimes, **options)

    def assert_result_order(self, results):
        self.assertEqual(tuple(item.instance_id for item in results), tuple(runtime.instance_id for runtime in self.runtimes))
        for result, runtime in zip(results, self.runtimes, strict=True):
            self.assertEqual(tuple(capture.port for capture in result.captures), runtime.ports)

    def assert_sockets_closed(self):
        for channel in self.channels.values():
            channel.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            channel.close.assert_called_once_with()

    def test_clean_eof_retains_consumed_drops_and_completed_deliveries_per_port(self):
        left_query, right_query, denied = self.dns_packet(self.left), self.dns_packet(self.right), self.denied_packet()
        self.feed(self.port(self.left), left_query, ending=b"")
        self.feed(self.port(self.right), denied, right_query, ending=b"")
        for environment in (self.left, self.right):
            self.feed(self.port(environment, BROKEN), ending=b"")
        results = self.serve()
        self.assert_result_order(results)
        self.assertEqual([result.reason for result in results], ["ports-closed", "ports-closed"])
        left, right = results
        left_only, = left.captures[0].exchanges
        rejected, allowed = right.captures[0].exchanges
        self.assertEqual((left_only.ingress_frame, rejected.ingress_frame, allowed.ingress_frame), (left_query, denied, right_query))
        self.assertEqual(left_only.delivery.kind, "dns")
        self.assertIsNone(rejected.delivery)
        self.assertEqual(allowed.delivery.egress, self.port(self.right))
        for result in results:
            self.assertIsNone(result.trigger_port)
            self.assertFalse(result.cleanup_failed)
            self.assertTrue(all(capture.eof for capture in result.captures))
            self.assertEqual(result.captures[1].exchanges, ())
        self.assert_sockets_closed()

    def test_per_port_limit_stops_only_its_own_environment_without_reading_another_frame(self):
        affected_port = self.port(self.left)
        affected = self.channels[affected_port]
        independent = self.channels[self.port(self.right)]
        self.gates[independent] = self.closed[affected]
        frame = self.dns_packet(self.left)
        self.feed(affected_port, frame, frame, frame, ending=b"")
        self.feed(self.port(self.right), self.dns_packet(self.right), ending=b"")
        self.feed(self.port(self.right, BROKEN), ending=b"")
        results = self.serve(max_frames_per_port=2)
        self.assert_result_order(results)
        stopped, completed = results
        self.assertEqual((stopped.reason, stopped.trigger_port), ("capture-limit", affected_port))
        self.assertEqual([exchange.ingress_frame for exchange in stopped.captures[0].exchanges], [frame, frame])
        self.assertEqual(affected.recv.call_count, 4)
        self.assertFalse(stopped.captures[0].eof)
        self.assertEqual((completed.reason, completed.trigger_port), ("ports-closed", None))
        self.assertEqual(len(completed.captures[0].exchanges), 1)
        self.assertTrue(all(capture.eof for capture in completed.captures))
        self.assert_sockets_closed()

    def test_io_failure_retains_prior_frames_and_reports_cleanup_only_for_affected_environment(self):
        affected_port = self.port(self.left)
        affected = self.channels[affected_port]
        self.gates[self.channels[self.port(self.right)]] = self.closed[affected]
        good_before_failure = self.dns_packet(self.left)
        self.feed(affected_port, good_before_failure, ending=OSError(errno.EIO, "scripted ingress failure"))
        self.channels[self.port(self.left, BROKEN)].close.side_effect = OSError(errno.EIO, "scripted cleanup failure")
        self.feed(self.port(self.right), self.dns_packet(self.right), ending=b"")
        self.feed(self.port(self.right, BROKEN), ending=b"")
        results = self.serve()
        self.assert_result_order(results)
        failed, completed = results
        self.assertEqual((failed.reason, failed.trigger_port), ("io-failure", affected_port))
        retained, = failed.captures[0].exchanges
        self.assertEqual(retained.ingress_frame, good_before_failure)
        self.assertFalse(failed.captures[0].eof)
        self.assertTrue(failed.cleanup_failed)
        self.assertEqual((completed.reason, completed.cleanup_failed), ("ports-closed", False))
        self.assertEqual(len(completed.captures[0].exchanges), 1)
        self.assert_sockets_closed()

    def test_running_cancellation_retires_every_group_after_already_captured_frames(self):
        for environment in (self.left, self.right):
            self.feed(self.port(environment), self.dns_packet(environment))
        with ThreadPoolExecutor(max_workers=1) as worker:
            pending = worker.submit(self.serve)
            try:
                for channel in self.channels.values():
                    self.assertTrue(self.blocked[channel].wait(2))
                self.assertFalse(pending.done())
            finally:
                self.cancellation.set()
            results = pending.result(timeout=4)
        self.assert_result_order(results)
        for environment, result in zip((self.left, self.right), results, strict=True):
            self.assertEqual((result.reason, result.trigger_port, result.cleanup_failed), ("cancelled", None, False))
            self.assertEqual([item.ingress_frame for item in result.captures[0].exchanges], [self.dns_packet(environment)])
            self.assertFalse(any(capture.eof for capture in result.captures))
        self.assert_sockets_closed()

    def test_stage_deadline_retires_waiting_ports_without_discarding_exchanges(self):
        frames = tuple(self.dns_packet(environment) for environment in (self.left, self.right))
        for environment, frame in zip((self.left, self.right), frames, strict=True):
            self.feed(self.port(environment), frame)
        with patch("chameleon.qemu_ethernet_service.monotonic", return_value=monotonic()) as service_clock:
            with ThreadPoolExecutor(max_workers=1) as worker:
                pending = worker.submit(self.serve)
                try:
                    for channel in self.channels.values():
                        self.assertTrue(self.blocked[channel].wait(2))
                    self.assertFalse(pending.done())
                finally:
                    service_clock.return_value = self.budget.deadline
                results = pending.result(timeout=4)
        self.assert_result_order(results)
        for frame, result in zip(frames, results, strict=True):
            self.assertEqual((result.reason, result.trigger_port, result.cleanup_failed), ("deadline", None, False))
            self.assertEqual([item.ingress_frame for item in result.captures[0].exchanges], [frame])
            self.assertFalse(any(capture.eof for capture in result.captures))
        self.assert_sockets_closed()

    def test_invalid_bounds_repeated_runtime_and_different_batches_refuse_before_reads(self):
        left, right = self.runtimes
        unrelated = _QemuEthernetEnvironment(self.right, self.by_group[self.right.instance_id], service_batch=object())
        for changes in (
            {"max_ports": 3}, {"max_ports": 129}, {"max_frames_per_port": 0}, {"max_frames_per_port": True},
            {"max_frames_per_port": 257}, {"runtimes": (left, left)}, {"runtimes": (left, unrelated)},
        ):
            with self.subTest(changes=changes), self.assertRaises(QemuFrameStreamError):
                self.serve(**changes)
        for channel in self.channels.values():
            channel.recv.assert_not_called()
            channel.shutdown.assert_not_called()
        right.close()
        with self.assertRaises(QemuFrameStreamError):
            self.serve()
        for channel in self.channels.values():
            channel.recv.assert_not_called()
        self.channels[left.ports[0]].shutdown.assert_not_called()
        for port in left.ports:
            self.feed(port, ending=b"")
        result, = self.serve(runtimes=(left,))
        self.assertEqual((result.instance_id, result.reason), (left.instance_id, "ports-closed"))

    def test_a_pre_cancelled_valid_batch_closes_without_starting_any_workers(self):
        self.cancellation.set()
        with patch("chameleon.qemu_ethernet_service.ThreadPoolExecutor") as pool:
            results = self.serve()
        pool.assert_not_called()
        self.assert_result_order(results)
        for result in results:
            self.assertEqual((result.reason, result.trigger_port, result.cleanup_failed), ("cancelled", None, False))
            self.assertTrue(all(not capture.exchanges and not capture.eof for capture in result.captures))
        self.step.assert_not_called()
        self.assert_sockets_closed()

    def test_second_submit_failure_retires_every_channel_before_executor_shutdown(self):
        submit, shutdown = ThreadPoolExecutor.submit, ThreadPoolExecutor.shutdown
        attempts = []
        failure = RuntimeError("scripted thread creation failure")

        def fail_second(executor, task, *args, **kwargs):
            attempts.append(task)
            if len(attempts) == 2:
                raise failure
            return submit(executor, task, *args, **kwargs)

        def shutdown_after_retiring(executor, *args, **kwargs):
            self.assert_sockets_closed()
            return shutdown(executor, *args, **kwargs)

        with (
            patch("chameleon.qemu_ethernet_service.ThreadPoolExecutor.submit", autospec=True, side_effect=fail_second),
            patch("chameleon.qemu_ethernet_service.ThreadPoolExecutor.shutdown", autospec=True, side_effect=shutdown_after_retiring) as join,
            self.assertRaises(RuntimeError) as raised,
        ):
            self.serve()
        self.assertIs(raised.exception, failure)
        self.assertEqual(len(attempts), 2)
        join.assert_called()
        self.step.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and hasattr(socket, "AF_UNIX"), "Requires Linux private Unix stream sockets")
class NativeQemuEthernetServiceTests(unittest.TestCase):
    def test_partial_frame_does_not_block_other_ingresses_and_cancellation_wakes_them(self):
        left, right = group_environments()
        with ExitStack() as stack:
            brokers = []
            peers = {}
            runtimes = []
            batch = object()
            for index, environment in enumerate((left, right), 1):
                policy = NetworkPolicy((environment,))
                admitted = []
                for candidate in group_candidates(environment, index * 30):
                    broker, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                    stack.enter_context(broker)
                    stack.enter_context(peer)
                    brokers.append(broker)
                    peer.settimeout(3)
                    port = candidate.enrollment.port
                    peers[port] = peer
                    stream = stack.enter_context(QemuFrameStream(broker, duplex=True))
                    admitted.append((DnsEthernetSession(policy, port, stream), receipt(candidate, candidate.pid)))
                runtimes.append(_QemuEthernetEnvironment(environment, tuple(admitted), service_batch=batch))

            left_source, left_idle = runtimes[0].ports
            right_source, _ = runtimes[1].ports
            self.assertEqual(left_source.guest_mac, right_source.guest_mac)
            query = frame_with_length(udp_query(source=machine_settings(left, GHOST)["address"], target=DNS_FRONTEND,
                                                source_mac=left_source.guest_mac, dest_mac=left_source.frontend_mac,
                                                question=QUESTION))
            peers[left_idle].sendall(query[:2])
            cancellation = Event()
            budget = Budget("owned-private-streams", monotonic() + 12, cancellation)
            with ThreadPoolExecutor(max_workers=1) as supervisor:
                running = supervisor.submit(serve_qemu_ethernet_environments, tuple(runtimes), budget=budget,
                                            max_ports=4, max_frames_per_port=4)
                try:
                    for port, expected_flags in ((left_source, 0x8400), (right_source, 0x8403)):
                        peers[port].sendall(query)
                        size, = unpack("!I", recv_exact(peers[port], 4))
                        reply = recv_exact(peers[port], size)
                        self.assertEqual(unpack("!H", reply[44:46]), (expected_flags,))
                    self.assertFalse(running.done())
                finally:
                    cancellation.set()
                results = running.result(timeout=4)
            for result in results:
                self.assertEqual((result.reason, result.cleanup_failed), ("cancelled", False))
                self.assertEqual(len(result.captures[0].exchanges), 1)
                self.assertEqual(result.captures[1].exchanges, ())
            self.assertTrue(all(broker.fileno() == -1 for broker in brokers))
            self.assertEqual(peers[left_source].recv(1), b"")
            self.assertEqual(peers[right_source].recv(1), b"")


if __name__ == "__main__":
    unittest.main()
