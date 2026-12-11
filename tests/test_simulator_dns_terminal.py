# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
import socket
import stat
from struct import pack
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import simulator_dns_terminal as terminal, simulator_netem as netem
from chameleon.controller import Budget, RunCancelled
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_frames import UdpFrame, _checksum, _encode_udp_frame
from chameleon.network_smoke_enrollment import AnalysisPeerEnrollment
from chameleon.paired_dns_measurement_protocol import (
    ATTEMPT_COUNT, TERMINAL_CLIENT_PORT, TERMINAL_TRANSACTION_ID, attempt_identity, build_query,
)
from chameleon.route_netlink import LinkIdentity
from chameleon.simulation import ANALYSIS_ADDRESS, DNS_PORT, SIMULATOR_ADDRESS
from chameleon.simulator_peer_enrollment import SimulatorPeerEnrollment


ANALYSIS = AnalysisPeerEnrollment("02:00:00:00:00:21", "a" * 64)
SIMULATOR = SimulatorPeerEnrollment("02:00:00:00:00:31", "a" * 64, "b" * 64)
ANALYSIS_MAC = bytes.fromhex("020000000021")
SIMULATOR_MAC = bytes.fromhex("020000000031")
SOURCE = UdpFrame(ANALYSIS_MAC, SIMULATOR_MAC, ANALYSIS_ADDRESS, SIMULATOR_ADDRESS,
                  TERMINAL_CLIENT_PORT, DNS_PORT, build_query(TERMINAL_TRANSACTION_ID))
FRAME = _encode_udp_frame(SOURCE)
# The folded IPv4 pseudo-header sum for 192.0.2.1 to 192.0.2.2, UDP, length 38.
PARTIAL = FRAME[:40] + b"\x84\x3b" + FRAME[42:]
NAMESPACE = NetworkNamespaceIdentity(boot_id="11111111-2222-4333-8444-555555555555", device=12, inode=80)


def scheduled_query(index):
    port, transaction = attempt_identity(index)
    return replace(SOURCE, source_port=port, payload=build_query(transaction))


def partial_form(frame):
    return frame[:40] + b"\x84\x3b" + frame[42:]


def metadata(frame, *, status=1, original=None, vlan=0):
    return [(263, 8, pack("=III4H", status, len(frame) if original is None else original, len(frame), 0, 14, vlan, 0))]


class SimulatorDnsTerminalFrameTests(unittest.TestCase):
    def test_exact_full_and_linux_partial_forms_share_only_the_udp_checksum_identity(self):
        self.assertEqual(len(FRAME), terminal.MAX_TERMINAL_FRAME_BYTES)
        self.assertEqual(terminal.MAX_TERMINAL_FRAME_BYTES, 72)
        self.assertNotEqual(FRAME[40:42], PARTIAL[40:42])
        expected = sha256(FRAME[:40] + b"\x00\x00" + FRAME[42:]).hexdigest()
        for wire in (FRAME, PARTIAL):
            with self.subTest(wire=wire):
                self.assertIsNone(terminal.require_terminal_dns_query(wire, analysis=ANALYSIS, peer=SIMULATOR))
                self.assertEqual(terminal.terminal_dns_frame_identity(wire, analysis=ANALYSIS, peer=SIMULATOR), expected)

        ip_header = bytearray(FRAME[14:34])
        ip_header[8] -= 1  # Preserve even a valid change to the IPv4 TTL in the identity.
        ip_header[10:12] = b"\x00\x00"
        ip_header[10:12] = _checksum(bytes(ip_header)).to_bytes(2, "big")
        changed = FRAME[:14] + bytes(ip_header) + FRAME[34:]
        self.assertNotEqual(terminal.terminal_dns_frame_identity(changed, analysis=ANALYSIS, peer=SIMULATOR), expected)

    def test_wrong_peer_query_payload_and_frame_extents_are_rejected(self):
        alternatives = (
            replace(SOURCE, source_mac=bytes.fromhex("020000000022")),
            replace(SOURCE, destination_mac=ANALYSIS_MAC),
            replace(SOURCE, source_address="192.0.2.3"), replace(SOURCE, destination_address="192.0.2.3"),
            replace(SOURCE, source_port=TERMINAL_CLIENT_PORT - 1), replace(SOURCE, destination_port=54),
            replace(SOURCE, payload=build_query(TERMINAL_TRANSACTION_ID - 1)),
        )
        for wire in (
            *(_encode_udp_frame(item) for item in alternatives),
            FRAME + b"\x00", FRAME[:-1], FRAME[:14] + b"\x46" + FRAME[15:], FRAME[:20] + b"\x20\x00" + FRAME[22:],
            FRAME[:40] + b"\x00\x00" + FRAME[42:], PARTIAL[:41] + b"\x3a" + PARTIAL[42:],
            PARTIAL[:-1] + bytes((PARTIAL[-1] ^ 1,)),
        ):
            with self.subTest(frame=wire), self.assertRaises(terminal.SimulatorDnsTerminalError):
                terminal.require_terminal_dns_query(wire, analysis=ANALYSIS, peer=SIMULATOR)
        for analysis in (replace(ANALYSIS, link_policy_sha256="c" * 64), replace(ANALYSIS, analysis_mac=SIMULATOR.simulator_mac)):
            with self.subTest(analysis=analysis), self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "both enrolled peers"):
                terminal.require_terminal_dns_query(FRAME, analysis=analysis, peer=SIMULATOR)

    def test_scheduled_identity_requires_exact_port_payload_and_peer_for_every_index(self):
        for index in range(ATTEMPT_COUNT):
            wire = _encode_udp_frame(scheduled_query(index))
            expected = sha256(wire[:40] + b"\0\0" + wire[42:]).hexdigest()
            for form in (wire, partial_form(wire)):
                with self.subTest(index=index, form=form):
                    self.assertNotEqual(wire[40:42], partial_form(wire)[40:42])
                    self.assertEqual(terminal.scheduled_dns_frame_identity(
                        form, index=index, analysis=ANALYSIS, peer=SIMULATOR,
                    ), expected)
                    with self.assertRaises(terminal.SimulatorDnsTerminalError):
                        terminal.scheduled_dns_frame_identity(
                            form, index=(index + 1) % ATTEMPT_COUNT, analysis=ANALYSIS, peer=SIMULATOR,
                        )
                    with self.assertRaises(terminal.SimulatorDnsTerminalError):
                        terminal.require_terminal_dns_query(form, analysis=ANALYSIS, peer=SIMULATOR)

        attempt = scheduled_query(0)
        for wire in (
            FRAME,
            _encode_udp_frame(replace(attempt, payload=scheduled_query(1).payload)),
            _encode_udp_frame(replace(attempt, source_port=scheduled_query(1).source_port)),
            _encode_udp_frame(replace(attempt, source_mac=bytes.fromhex("020000000022"))),
            _encode_udp_frame(replace(attempt, destination_address="192.0.2.3")),
            _encode_udp_frame(attempt) + b"\0",
        ):
            with self.subTest(wire=wire), self.assertRaises(terminal.SimulatorDnsTerminalError):
                terminal.scheduled_dns_frame_identity(wire, index=0, analysis=ANALYSIS, peer=SIMULATOR)
        for index in (True, -1, ATTEMPT_COUNT, 0.0):
            with self.subTest(index=index), self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "schedule"):
                terminal.scheduled_dns_frame_identity(FRAME, index=index, analysis=ANALYSIS, peer=SIMULATOR)

    def test_socket_factory_starts_with_protocol_zero_and_cloexec(self):
        transport = SimpleNamespace(AF_PACKET=17, SOCK_RAW=3, SOCK_NONBLOCK=2048, SOCK_CLOEXEC=524288, socket=Mock())
        with patch.object(terminal, "socket", transport):
            self.assertIs(terminal._open_transport(), transport.socket.return_value)
        transport.socket.assert_called_once_with(17, 3 | 2048 | 524288, 0)


class SimulatorDnsTerminalObserverTests(unittest.TestCase):
    def setUp(self):
        self.budget = Budget("a" * 32, monotonic() + 30, Event())
        self.link = LinkIdentity(9, "eth0", True, None, "virtio_net", None, None, num_tx_queues=1)
        self.pin = SimpleNamespace(identity=NAMESPACE, recheck=Mock())
        self.channel = Mock()
        self.channel.fileno.return_value = 31
        self.channel.getsockname.return_value = ("eth0", 2048, 0, 1, SIMULATOR_MAC)
        self.channel.getblocking.return_value = False
        self.channel.get_inheritable.return_value = False
        self.channel.getsockopt.side_effect = lambda level, key: 32768 if level == socket.SOL_SOCKET else 1
        self.address = ("eth0", 2048, 0, 1, ANALYSIS_MAC)
        self.channel.recvmsg.return_value = (FRAME, metadata(FRAME), 0, self.address)
        self.open = self.enterContext(patch.object(terminal, "_open_transport", return_value=nullcontext(self.channel)))
        self.enterContext(patch.object(netem, "_require_paired_init", return_value="7.0.0-44-generic"))
        self.inspect = self.enterContext(patch.object(netem, "_inspect_egress", return_value=self.link))
        self.namespace = self.enterContext(patch.object(terminal, "pin_network_namespace", return_value=nullcontext(self.pin)))
        self.descriptor = self.enterContext(patch.object(terminal.os, "fstat", return_value=SimpleNamespace(
            st_mode=stat.S_IFSOCK | 0o600, st_uid=0, st_dev=1, st_ino=321,
        )))
        self.enterContext(patch.object(terminal.socket, "CMSG_SPACE", return_value=40, create=True))
        self.enterContext(patch.object(terminal, "monotonic_ns", return_value=123456))

    def observer(self, *, ifindex=9, **kwargs):
        return terminal.open_simulator_dns_terminal(
            SIMULATOR, analysis=ANALYSIS, namespace=NAMESPACE, ifindex=ifindex, budget=self.budget, **kwargs,
        )

    def test_scheduled_capture_retains_positive_ordered_frames_with_gaps_on_same_socket(self):
        first = _encode_udp_frame(scheduled_query(2))
        last = partial_form(_encode_udp_frame(scheduled_query(6)))
        self.channel.recvmsg.side_effect = (
            (first, metadata(first), 0, self.address), BlockingIOError(),
            (last, metadata(last, status=1 << 3), 0, self.address), self.channel.recvmsg.return_value,
        )
        with self.observer(collect_attempts=True) as observer, patch.object(
            terminal, "monotonic_ns", side_effect=(100, 110, 120),
        ):
            self.assertEqual(observer.attempts, ())
            self.assertIsNone(observer.poll(budget=self.budget))
            snapshot = observer.attempts
            self.assertIsNone(observer.poll(budget=self.budget))
            self.assertIsNone(observer.poll(budget=self.budget))
            self.assertEqual(observer.poll(budget=self.budget), terminal.SimulatorDnsTerminalObservation(FRAME, 120))
        self.assertEqual(snapshot, (terminal.SimulatorDnsAttemptIngress(2, first, 100),))
        self.assertEqual(observer.attempts, (*snapshot, terminal.SimulatorDnsAttemptIngress(6, last, 110)))
        self.open.assert_called_once_with()
        self.assertEqual(self.channel.recvmsg.call_args_list, [call(72, 40)] * 4)

    def test_default_ignores_scheduled_frames_and_opt_in_rejects_invalid_selection(self):
        frame = _encode_udp_frame(scheduled_query(0))
        self.channel.recvmsg.side_effect = (
            (frame, metadata(frame), 0, self.address), self.channel.recvmsg.return_value,
        )
        with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "Boolean"), self.observer(collect_attempts=1):
            self.fail("Invalid attempt collection was opened")
        self.open.assert_not_called()
        with self.observer() as observer:
            self.assertIsNone(observer.poll(budget=self.budget))
            self.assertEqual(observer.attempts, ())
            self.assertEqual(observer.poll(budget=self.budget).frame, FRAME)

    def test_scheduled_capture_refuses_duplicate_or_reordered_indices_and_cannot_complete(self):
        for next_index in (1, 0):
            first = _encode_udp_frame(scheduled_query(1))
            second = _encode_udp_frame(scheduled_query(next_index))
            self.channel.recvmsg.side_effect = (
                (first, metadata(first), 0, self.address), (second, metadata(second), 0, self.address),
                self.channel.recvmsg.return_value,
            )
            with self.subTest(next_index=next_index), self.observer(collect_attempts=True) as observer:
                self.assertIsNone(observer.poll(budget=self.budget))
                with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "unique and increasing"):
                    observer.poll(budget=self.budget)
                self.assertEqual(observer.attempts, (terminal.SimulatorDnsAttemptIngress(1, first, 123456),))
                with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "no longer active"):
                    observer.poll(budget=self.budget)

    def test_scheduled_capture_requires_same_enrolled_wire_and_auxiliary_profile(self):
        attempt = scheduled_query(3)
        frame = _encode_udp_frame(attempt)
        wrong_query = _encode_udp_frame(replace(attempt, payload=scheduled_query(4).payload))
        partial = partial_form(frame)
        outgoing = self.address[:2] + (4,) + self.address[3:]
        self.channel.recvmsg.side_effect = (
            (wrong_query, metadata(wrong_query), 0, self.address), (partial, metadata(partial), 0, self.address),
            (frame, metadata(frame), 0, outgoing), (frame, metadata(frame), 32, self.address),
            self.channel.recvmsg.return_value,
        )
        with self.observer(collect_attempts=True) as observer:
            for _ in range(4):
                self.assertIsNone(observer.poll(budget=self.budget))
            self.assertEqual(observer.poll(budget=self.budget).frame, FRAME)
        self.assertEqual(observer.attempts, ())

    def test_scoped_socket_accepts_one_exact_frame_without_waiting_for_background(self):
        other = _encode_udp_frame(replace(SOURCE, source_port=TERMINAL_CLIENT_PORT - 1))
        self.channel.recvmsg.side_effect = (
            BlockingIOError(), (other, metadata(other), 0, self.address), self.channel.recvmsg.return_value,
        )
        with self.observer() as observer:
            self.assertIsNone(observer.poll(budget=self.budget))
            self.assertIsNone(observer.poll(budget=self.budget))
            self.assertEqual(observer.poll(budget=self.budget), terminal.SimulatorDnsTerminalObservation(FRAME, 123456))
            with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "no longer active"):
                observer.poll(budget=self.budget)
        self.namespace.assert_called_once_with(expected=NAMESPACE)
        self.channel.bind.assert_called_once_with(("eth0", 2048))
        self.assertEqual(self.channel.setsockopt.call_args_list, [
            call(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768), call(263, 23, 1), call(263, 8, 1),
        ])
        self.assertEqual(self.channel.recvmsg.call_args_list, [call(72, 40)] * 3)

    def test_only_agreeing_linux_offload_status_can_establish_partial_observation(self):
        self.channel.recvmsg.side_effect = (
            (PARTIAL, metadata(PARTIAL), 0, self.address),
            (FRAME, metadata(FRAME, status=1 << 3), 0, self.address),
            (PARTIAL, metadata(PARTIAL, status=(1 << 3) | (1 << 7)), 0, self.address),
            (PARTIAL, metadata(PARTIAL, status=1 << 3), 0, self.address),
        )
        with self.observer() as observer:
            for _ in range(3):
                self.assertIsNone(observer.poll(budget=self.budget))
            observed = observer.poll(budget=self.budget)
        self.assertEqual(observed, terminal.SimulatorDnsTerminalObservation(PARTIAL, 123456))

    def test_outgoing_vlan_truncated_or_unattributed_bytes_never_complete(self):
        captures = (
            (FRAME, metadata(FRAME), 0, ("eth0", 2048, 4, 1, ANALYSIS_MAC)),
            (FRAME, metadata(FRAME), 0, ("eth9", 2048, 0, 1, ANALYSIS_MAC)),
            (FRAME, metadata(FRAME), 0, ("eth0", 2048, 0, 1, SIMULATOR_MAC)),
            (FRAME, metadata(FRAME, status=1 << 4, vlan=1), 0, self.address),
            (FRAME, metadata(FRAME, original=73), 0, self.address),
            (FRAME, metadata(FRAME), 32, self.address),
            (FRAME, [], 0, self.address),
        )
        self.channel.recvmsg.side_effect = captures
        with self.observer() as observer:
            for packet in captures:
                with self.subTest(packet=packet):
                    self.assertIsNone(observer.poll(budget=self.budget))
        self.assertEqual(self.channel.recvmsg.call_count, len(captures))

    def test_background_bound_and_cancellation_stop_further_reads(self):
        self.channel.recvmsg.return_value = (FRAME, [], 0, self.address)
        with patch.object(terminal, "_MAX_OTHER_FRAMES", 2), self.observer() as observer:
            self.assertIsNone(observer.poll(budget=self.budget))
            with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "background frame bound"):
                observer.poll(budget=self.budget)
            with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "no longer active"):
                observer.poll(budget=self.budget)
        self.assertEqual(self.channel.recvmsg.call_count, 2)
        with self.observer() as observer:
            self.budget.cancellation.set()
            with self.assertRaises(RunCancelled):
                observer.poll(budget=self.budget)
        self.assertEqual(self.channel.recvmsg.call_count, 2)

    def test_wrong_ifindex_wrong_budget_and_live_link_drift_refuse_completion(self):
        with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "configured link"):
            with self.observer(ifindex=10):
                self.fail("Wrong interface admitted")
        self.open.assert_not_called()
        with self.observer() as observer:
            with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "different run"):
                observer.poll(budget=replace(self.budget, run_id="b" * 32))
            self.channel.recvmsg.assert_not_called()

            def arrive(*_):
                self.inspect.return_value = replace(self.link, ifindex=10)
                return self.channel.recvmsg.return_value

            self.channel.recvmsg.side_effect = arrive
            with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "link changed"):
                observer.poll(budget=self.budget)
        with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "no longer active"):
            observer.poll(budget=self.budget)

    def test_descriptor_cannot_drift_or_become_inheritable(self):
        with self.observer() as observer:
            self.channel.get_inheritable.return_value = True
            with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "ingress binding"):
                observer.poll(budget=self.budget)
        self.channel.get_inheritable.return_value = False
        with self.observer() as observer:
            self.descriptor.return_value.st_ino += 1
            with self.assertRaisesRegex(terminal.SimulatorDnsTerminalError, "descriptor changed"):
                observer.poll(budget=self.budget)
        self.channel.recvmsg.assert_not_called()
