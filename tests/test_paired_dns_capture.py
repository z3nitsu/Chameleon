# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the real filter and PCAP writer through a synthetic Linux socket ABI."""

from collections import deque
from contextlib import nullcontext
import ctypes
from dataclasses import replace
import stat
from struct import pack
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import paired_dns_capture as capture
from chameleon.controller import RunCancelled
from chameleon.packet_capture_pcap import MAX_MANAGED_PCAP_BYTES, MAX_MANAGED_PCAP_RECORDS, iter_managed_pcap
from chameleon.packet_socket_observation import (
    PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity, PacketSocketObservationError,
)
from chameleon.paired_dns_filter import PAIRED_DNS_CAPTURE_BYTES, compile_paired_dns_filter
from chameleon.pcap import PcapIssue, PcapStatus, normalize_pcap
import test_paired_admission as pair_fixture
from test_paired_dns_filter import execute
import test_paired_startup as startup_fixture
from test_paired_tcp_filter import execute as execute_transport, tcp_packet
from test_pcap import A_RECORD, dns, frame


_AF_PACKET, _SOL_SOCKET, _SOL_PACKET = 17, 1, 263
_SO_RCVBUF, _SO_ATTACH_FILTER, _SO_LOCK_FILTER, _SO_TIMESTAMPNS_NEW = 8, 26, 44, 64
_SOCK_RAW, _SOCK_NONBLOCK, _SOCK_CLOEXEC = 3, 0x800, 0x80000
_PACKET_STATISTICS, _PACKET_AUXDATA = 6, 8
_USER, _CSUM_NOT_READY, _CSUM_VALID = 1, 1 << 3, 1 << 7
_ETH_P_ALL, _ETH_P_IP = 0x0003, 0x0800
_TIMESTAMPS = ((1_780_537_621, 456_123_001), (1_780_537_621, 456_123_007))


def _auxdata(envelope):
    raw, = (payload for level, kind, payload in envelope[1] if (level, kind) == (_SOL_PACKET, _PACKET_AUXDATA))
    return raw


class _Filter(ctypes.Structure):
    _fields_ = (("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32))


class _FilterProgram(ctypes.Structure):
    _fields_ = (("length", ctypes.c_ushort), ("instructions", ctypes.POINTER(_Filter)))


class _PacketSocket:
    def __init__(self, case):
        self.case = case
        self.calls = []
        self.frames = deque()
        self.bound = None
        self.closed = False
        self.lock_succeeds = True
        self.locked = False
        self.filter_confirmed = False
        self.instructions = ()
        self.statistics = pack("=II", 3, 1)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if not self.closed:
            self.close()

    def setsockopt(self, level, option, value):
        self.case.assertIsNone(self.bound)
        self.case.assertFalse(self.closed)
        if (level, option) == (_SOL_SOCKET, _SO_ATTACH_FILTER):
            # The pointer is only valid during this syscall. Decode it before
            # returning, using the Linux UAPI field layout independently.
            fprog = _FilterProgram.from_buffer_copy(value)
            expected = compile_paired_dns_filter(self.case.policy, include_tcp=self.case.include_tcp)
            self.case.assertEqual(fprog.length, len(expected))
            self.case.assertTrue(fprog.instructions)
            self.instructions = tuple((i.code, i.jt, i.jf, i.k) for i in fprog.instructions[:fprog.length])
            self.calls.append("attach")
        elif (level, option) == (_SOL_SOCKET, _SO_LOCK_FILTER):
            self.case.assertTrue(self.instructions)
            self.case.assertEqual(value, 1)
            self.locked = self.lock_succeeds
            self.calls.append("lock")
        else:
            self.case.assertTrue(self.filter_confirmed)
            self.calls.append((level, option, value))

    def getsockopt(self, level, option, ext=0):
        self.case.assertFalse(self.closed)
        if (level, option) == (_SOL_SOCKET, _SO_LOCK_FILTER):
            self.filter_confirmed = self.locked
            self.calls.append("check-lock")
            return int(self.locked)
        if (level, option) == (_SOL_SOCKET, _SO_RCVBUF):
            return 512 * 1024
        self.case.assertEqual((level, option, ext), (_SOL_PACKET, _PACKET_STATISTICS, 8))
        self.calls.append("statistics")
        return self.statistics

    def bind(self, address):
        self.case.assertTrue(self.filter_confirmed)
        self.case.assertEqual(address, (self.case.tap, _ETH_P_ALL))
        self.bound = address
        self.calls.append(("bind", address))

    def getsockname(self):
        return (*self.bound, 0, 1, b"\0" * 6)

    def fileno(self):
        return 81

    def getblocking(self):
        return False

    def get_inheritable(self):
        return False

    def recvmsg(self, length, control):
        self.case.assertFalse(self.closed)
        self.case.assertEqual(self.bound, (self.case.tap, _ETH_P_ALL))
        self.case.assertEqual((length, control), (576, 72))
        if not self.frames:
            raise BlockingIOError
        self.calls.append("receive")
        return self.frames.popleft()

    def deliver_to_filter(self, envelope):
        self.case.assertTrue(self.locked)
        if execute_transport(self.instructions, envelope[0]) == 0:
            return False
        self.frames.append(envelope)
        return True

    def close(self):
        self.case.assertFalse(self.closed)
        self.closed = True
        self.calls.append("close")


class PairedDnsCaptureTests(unittest.TestCase):
    def setUp(self):
        startup_case = startup_fixture.PairedStartupTests()
        self.addCleanup(startup_case.doCleanups)
        startup_case.setUp()
        self.startup = startup_case.observe()
        self.budget = startup_case.pair.budget
        self.policy = self.startup.paused.analysis.enrollment.topology
        self.tap = self.policy.link.analysis.tap_name
        self.include_tcp = False
        self.transport = _PacketSocket(self)
        self.identity = PacketSocketIdentity(self.policy.analysis_ifindex, 12345, 0)
        self.before = PacketSocketExclusivity(self.policy.namespace, 240, 241, self.identity)
        self.after = replace(self.before, before_ns=290, after_ns=291)
        self.closed = PacketSocketAbsence(self.policy.namespace, 300, 301)
        self.pin = Mock(identity=self.policy.namespace)
        self.open_socket = Mock(side_effect=self.make_socket)
        self.lookup = Mock(side_effect=self.lookup_interface)
        socket_api = SimpleNamespace(
            socket=self.open_socket, if_nametoindex=self.lookup, AF_PACKET=_AF_PACKET, SOCK_RAW=_SOCK_RAW,
            SOCK_NONBLOCK=_SOCK_NONBLOCK, SOCK_CLOEXEC=_SOCK_CLOEXEC, SOL_SOCKET=_SOL_SOCKET,
            SO_RCVBUF=_SO_RCVBUF, CMSG_SPACE=lambda size: 16 + ((size + 7) & ~7),
        )
        self.fstat = Mock(return_value=SimpleNamespace(st_ino=self.identity.inode, st_uid=self.identity.uid, st_mode=stat.S_IFSOCK | 0o600))
        self.watch = Mock(side_effect=self.watch_socket)
        self.absence = Mock(side_effect=self.verify_closed)
        self.enterContext(patch("platform.machine", return_value="x86_64"))
        for name, value in (
            ("sys", SimpleNamespace(platform="linux")), ("socket", socket_api), ("os", SimpleNamespace(fstat=self.fstat)),
            ("pin_network_namespace", Mock(return_value=nullcontext(self.pin))), ("inspect_packet_socket_exclusive", self.watch),
            ("inspect_packet_socket_absence", self.absence),
            ("inspect_connected_link_before_capture", Mock(return_value=pair_fixture.host_facts(210, 230))),
        ):
            self.enterContext(patch.object(capture, name, value))

    def make_socket(self, family, kind, protocol):
        self.assertEqual((family, kind, protocol), (_AF_PACKET, _SOCK_RAW | _SOCK_NONBLOCK | _SOCK_CLOEXEC, 0))
        return self.transport

    def lookup_interface(self, name):
        self.assertEqual(name, self.tap)
        return self.policy.analysis_ifindex

    def watch_socket(self, pin, *, expected, identity):
        self.assertEqual((pin, expected, identity), (self.pin, self.policy.namespace, self.identity))
        self.assertTrue(self.transport.filter_confirmed)
        self.assertFalse(self.transport.closed)
        self.assertEqual(self.transport.bound, (self.tap, _ETH_P_ALL))
        return self.before if self.watch.call_count == 1 else self.after

    def verify_closed(self, pin, *, expected):
        self.assertEqual((pin, expected), (self.pin, self.policy.namespace))
        self.assertTrue(self.transport.closed)
        return self.closed

    def envelope(self, *, reply=False, stamp=None, flags=0, packet_type=None, full_frame=None, status=_USER):
        link = self.policy.link
        source, destination = (link.simulator, link.analysis) if reply else (link.analysis, link.simulator)
        source_mac = bytes.fromhex(source.mac_address.replace(":", ""))
        destination_mac = bytes.fromhex(destination.mac_address.replace(":", ""))
        message = dns(flags=0x8400, answers=(A_RECORD,)) if reply else dns()
        transport = frame(message, response=reply) if full_frame is None else full_frame
        ethernet = destination_mac + source_mac + transport[12:]
        ancillary = [(_SOL_SOCKET, _SO_TIMESTAMPNS_NEW, pack("=qq", *(stamp or _TIMESTAMPS[reply]))),
                     (_SOL_PACKET, _PACKET_AUXDATA, pack("=III4H", status, len(ethernet), len(ethernet), 0, 14, 0, 0))]
        if packet_type is None:
            packet_type = 4 if reply else 3
        return ethernet, ancillary, flags, (self.tap, _ETH_P_IP, packet_type, 1, source_mac)

    def capture(self, *, include_tcp=False):
        self.include_tcp = include_tcp
        return capture.open_paired_dns_capture(self.startup, self.budget, operator_authorized=True, include_tcp=include_tcp)

    def test_filter_is_locked_before_tap_only_bind_and_pcap_preserves_both_directions(self):
        query = self.envelope(status=_USER | _CSUM_VALID)
        response = self.envelope(reply=True, status=_USER | _CSUM_NOT_READY)
        response[1].reverse()
        self.transport.frames.extend((query, response))
        with self.capture() as opened:
            observed = opened.finish(self.budget)
            self.assertTrue(self.transport.closed)
        self.open_socket.assert_called_once()
        self.assertIs(capture.inspect_connected_link_before_capture.call_args.kwargs["taps_attached"], True)
        self.assertEqual(self.transport.calls[:7], [
            "attach", "lock", "check-lock", (_SOL_SOCKET, _SO_RCVBUF, 256 * 1024),
            (_SOL_SOCKET, _SO_TIMESTAMPNS_NEW, 1), (_SOL_PACKET, _PACKET_AUXDATA, 1), ("bind", (self.tap, _ETH_P_ALL)),
        ])
        self.assertTrue(self.lookup.call_args_list)
        self.assertTrue(all(item == call(self.tap) for item in self.lookup.call_args_list))
        self.assertEqual(self.transport.calls.count("close"), 1)
        self.assertEqual(self.transport.calls.count("statistics"), 1)
        self.assertEqual(self.transport.instructions, compile_paired_dns_filter(self.policy))
        self.assertEqual([execute(self.transport.instructions, item[0]) for item in (query, response)],
                         [PAIRED_DNS_CAPTURE_BYTES, PAIRED_DNS_CAPTURE_BYTES])
        self.assertEqual((observed.run_id, observed.packet_records, observed.kernel_packets, observed.kernel_drops, observed.limit),
                         (self.budget.run_id, 2, 3, 1, None))
        self.assertEqual((observed.before, observed.after, observed.closed), (self.before, self.after, self.closed))
        self.assertEqual(observed.packet_auxdata, (_auxdata(query), _auxdata(response)))
        records = tuple(pack("<4I", *stamp, len(item[0]), len(item[0])) + item[0]
                        for item, stamp in zip((query, response), _TIMESTAMPS, strict=True))
        self.assertEqual(observed.pcap, pack("<IHH4I", 0xA1B23C4D, 2, 4, 0, 0, 576, 1) + b"".join(records))
        decoded = normalize_pcap(observed.pcap, experiment_id=self.budget.run_id, artifact_id="analysis-tap-dns")
        self.assertEqual((decoded.health.status, decoded.health.submicrosecond_timestamps, len(decoded.matches)),
                         (PcapStatus.PARSED, 2, 1))

    def test_empty_capture_reports_an_empty_auxiliary_tuple(self):
        self.transport.statistics = pack("=II", 0, 0)
        with self.capture() as opened:
            result = opened.finish(self.budget)
            self.assertIsNone(opened.checkpoint)
        self.assertEqual((result.packet_records, result.packet_auxdata), (0, ()))

    def test_later_batches_cannot_change_the_original_checkpoint(self):
        # Identical frames can have different ancillary observations.
        first = self.envelope(status=_USER | _CSUM_VALID)
        second = self.envelope()
        batch = capture._DRAIN_BATCH
        self.transport.frames.extend([first] * batch + [second])
        self.transport.statistics = pack("=II", batch + 1, 0)
        with self.capture() as opened:
            self.assertTrue(opened.drain(self.budget))
            checkpoint = opened.checkpoint
            self.assertEqual(checkpoint.packet_records, batch)
            result = opened.finish(self.budget)
            self.assertEqual(opened.checkpoint.packet_auxdata, result.packet_auxdata)
        self.assertEqual(checkpoint.packet_auxdata, (_auxdata(first),) * batch)
        self.assertEqual(result.packet_auxdata, checkpoint.packet_auxdata + (_auxdata(second),))
        self.assertTrue(result.pcap.startswith(checkpoint.pcap))

    def test_cancelled_batch_does_not_extend_the_last_bracketed_prefix(self):
        self._interrupt_batch(RunCancelled)

    def test_expired_batch_cannot_be_finished_with_a_fresh_cleanup_budget(self):
        self._interrupt_batch(TimeoutError)

    def _interrupt_batch(self, interruption):
        first = self.envelope()
        self.transport.frames.append(first)
        cancellation = Event()
        receive = self.transport.recvmsg

        def interrupt_after_read(*args):
            packet = receive(*args)
            if interruption is RunCancelled:
                cancellation.set()
            else:
                clock.return_value = self.budget.deadline
            return packet

        with self.capture() as opened:
            self.assertFalse(opened.drain(self.budget))
            prior = opened.checkpoint
            self.transport.frames.append(self.envelope(reply=True))
            with (
                patch("chameleon.controller.monotonic", return_value=self.budget.deadline - 1) as clock,
                patch.object(self.transport, "recvmsg", side_effect=interrupt_after_read),
                self.assertRaises(interruption),
            ):
                opened.drain(replace(self.budget, cancellation=cancellation))
            with self.assertRaises(capture.PairedDnsCaptureError):
                opened.finish(self.budget)
            self.assertTrue(self.transport.closed)
            self.absence.assert_not_called()
            self.assertIs(opened.checkpoint, prior)
            self.assertEqual(prior.packet_auxdata, (_auxdata(first),))
            self.assertEqual(prior.pcap[40:], first[0])
        self.assertEqual(self.transport.calls.count("receive"), 2)
        self.assertEqual(self.transport.calls.count("close"), 1)

    def test_packet_and_byte_limits_omit_auxiliary_data_for_the_first_unretained_frame(self):
        for reason, packet in ((PcapIssue.RECORD_LIMIT, frame(dns())), (PcapIssue.CAPTURE_LIMIT, frame(bytes(512)))):
            with self.subTest(reason=reason):
                self.transport = _PacketSocket(self)
                self.watch.reset_mock()
                retained = self.envelope(full_frame=packet)
                omitted = self.envelope(full_frame=packet, status=_USER | _CSUM_VALID)
                count = min(MAX_MANAGED_PCAP_RECORDS, (MAX_MANAGED_PCAP_BYTES - 24) // (16 + len(packet)))
                self.transport.frames.extend([retained] * count + [omitted])
                self.transport.statistics = pack("=II", count + 1, 0)
                with self.capture() as opened:
                    result = opened.finish(self.budget)
                    checkpoint = opened.checkpoint
                self.assertEqual(self.transport.calls.count("receive"), count + 1)
                for sample in (checkpoint, result):
                    self.assertEqual((sample.limit, sample.packet_records), (reason, count))
                    self.assertEqual(len(tuple(iter_managed_pcap(sample.pcap))), count)
                    self.assertEqual(sample.packet_auxdata, (_auxdata(retained),) * count)

    def test_failed_filter_lock_closes_without_binding_or_observing_a_socket(self):
        self.transport.lock_succeeds = False
        with self.assertRaises(capture.PairedDnsCaptureError), self.capture():
            self.fail("a socket with an unlocked filter was yielded")
        self.assertIsNone(self.transport.bound)
        self.assertEqual(self.transport.calls, ["attach", "lock", "check-lock", "close"])
        self.watch.assert_not_called()

    def test_combined_attached_filter_delivers_controls_but_drops_tcp_data_before_receive(self):
        query = self.envelope()
        control = self.envelope(reply=True, full_frame=tcp_packet(reply=True, flags=0x12))
        data = self.envelope(full_frame=tcp_packet(payload=b"application bytes"))
        self.transport.statistics = pack("=II", 2, 0)
        with self.capture(include_tcp=True) as opened:
            self.assertEqual(self.transport.instructions, compile_paired_dns_filter(self.policy, include_tcp=True))
            self.assertTrue(self.transport.deliver_to_filter(query))
            self.assertFalse(self.transport.deliver_to_filter(data))
            self.assertTrue(self.transport.deliver_to_filter(control))
            observed = opened.finish(self.budget)
        self.assertEqual(self.transport.calls.count("receive"), 2)
        self.assertEqual(self.transport.calls.count("close"), 1)
        records = [pack("<4I", *stamp, len(item[0]), len(item[0])) + item[0]
                   for stamp, item in zip(_TIMESTAMPS, (query, control), strict=True)]
        self.assertEqual(observed.pcap[24:], b"".join(records))
        self.assertEqual(observed.packet_auxdata, (_auxdata(query), _auxdata(control)))
        self.assertEqual((observed.packet_records, observed.kernel_packets, observed.kernel_drops), (2, 2, 0))

    def test_out_of_scope_frame_direction_and_kernel_metadata_close_the_socket(self):
        ethernet, ancillary, _, address = self.envelope()
        stamp, aux = ancillary
        extent = len(ethernet)
        short_snapshot = (*aux[:2], pack("=III4H", 1, extent + 1, extent, 0, 14, 0, 0))
        vlan_metadata = (*aux[:2], pack("=III4H", 17, extent, extent, 0, 14, 0, 0))
        cases = {
            "foreign frame": (b"\xff" * 6 + ethernet[6:], ancillary, 0, address),
            "truncation flag": (ethernet, ancillary, 0x20, address),
            "control truncation flag": (ethernet, ancillary, 0x08, address),
            "wrong query direction": self.envelope(packet_type=4),
            "wrong reply direction": self.envelope(reply=True, packet_type=3),
            "foreign interface": (ethernet, ancillary, 0, (self.policy.link.simulator.tap_name, *address[1:])),
            "foreign sender metadata": (ethernet, ancillary, 0, (*address[:4], b"\xff" * 6)),
            "duplicate timestamp": (ethernet, [stamp, stamp], 0, address),
            "malformed timestamp": (ethernet, [(*stamp[:2], b"short"), aux], 0, address),
            "short ancillary data": (ethernet, [stamp, (*aux[:2], aux[2][:-1])], 0, address),
            "missing user flag": self.envelope(status=_CSUM_VALID),
            "contradictory checksum status": self.envelope(status=_USER | _CSUM_NOT_READY | _CSUM_VALID),
            "unrepresentable nanoseconds": self.envelope(stamp=(1_780_537_621, 1_000_000_000)),
            "short native snapshot": (ethernet, [stamp, short_snapshot], 0, address),
            "accelerated VLAN": (ethernet, [stamp, vlan_metadata], 0, address),
        }
        for name, supplied in cases.items():
            with self.subTest(name=name):
                self.transport = _PacketSocket(self)
                self.watch.reset_mock()
                self.transport.frames.append(supplied)
                with self.capture() as opened:
                    with self.assertRaises(capture.PairedDnsCaptureError):
                        opened.drain(self.budget)
                    self.assertTrue(self.transport.closed)
                self.assertEqual(self.transport.calls.count("close"), 1)
                self.assertNotIn("statistics", self.transport.calls)

    def test_exclusivity_drift_after_read_closes_without_publishing_a_capture(self):
        query = self.envelope()
        self.transport.frames.append(query)
        with self.capture() as opened:
            self.assertFalse(opened.drain(self.budget))
            checkpoint = opened.checkpoint
            self.assertEqual((checkpoint.packet_records, checkpoint.before, checkpoint.after), (1, self.before, self.after))
            self.assertEqual(checkpoint.pcap[40:], query[0])
            self.watch.side_effect = (self.after, PacketSocketObservationError("another socket appeared"))
            self.transport.frames.append(self.envelope(reply=True))
            with self.assertRaises(capture.PairedDnsCaptureError) as caught:
                opened.finish(self.budget)
            self.assertIs(opened.checkpoint, checkpoint)
            self.assertEqual(checkpoint.packet_auxdata, (_auxdata(query),))
        self.assertIsInstance(caught.exception.__cause__, PacketSocketObservationError)
        self.assertEqual(self.transport.calls.count("receive"), 2)
        self.assertEqual(self.transport.calls.count("close"), 1)
        self.absence.assert_not_called()

    def test_missing_authorization_and_readiness_refuse_before_socket_creation(self):
        no_readiness = replace(self.startup, simulator=replace(self.startup.simulator, ready=None))
        for startup, allowed in ((self.startup, False), (no_readiness, True)):
            with self.subTest(allowed=allowed), self.assertRaises(capture.PairedDnsCaptureError):
                with capture.open_paired_dns_capture(startup, self.budget, operator_authorized=allowed):
                    self.fail("an unauthorized capture was yielded")
        self.open_socket.assert_not_called()

    def test_descriptor_identity_drift_is_rejected_before_receiving(self):
        with self.capture() as opened:
            self.fstat.return_value.st_ino += 1
            self.transport.frames.append(self.envelope())
            with self.assertRaises(capture.PairedDnsCaptureError):
                opened.drain(self.budget)
            self.assertEqual(len(self.transport.frames), 1)
            self.assertTrue(self.transport.closed)
        self.assertEqual(self.transport.calls.count("close"), 1)

    def test_unrepresentable_drop_counters_close_without_reporting_results(self):
        self.transport.frames.append(self.envelope())
        self.transport.statistics = pack("=II", 1, 1)
        with self.capture() as opened:
            with self.assertRaises(capture.PairedDnsCaptureError):
                opened.finish(self.budget)
            self.assertTrue(self.transport.closed)
        self.absence.assert_not_called()
