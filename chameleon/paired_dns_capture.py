# SPDX-License-Identifier: GPL-3.0-or-later
"""Read scoped DNS and optional TCP control frames from one enrolled Linux analysis TAP."""

from collections.abc import Iterator
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from math import isfinite
import os
import platform
import socket
import stat
import struct
import sys

from .connected_link_observation import inspect_connected_link_before_capture
from .controller import Budget, RunCancelled
from .host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from .link_topology import LinkTopologyError, LinkTopologyPolicy
from .packet_auxdata import PACKET_AUXDATA_BYTES, validate_packet_auxdata
from .packet_capture_pcap import PacketCapturePcap, PacketCapturePcapError, PacketCapturePcapLimit
from .packet_socket_observation import (
    PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity, inspect_packet_socket_absence, inspect_packet_socket_exclusive,
)
from .paired_admission import _require_host_continuity, _require_host_scope
from .paired_dns_filter import PAIRED_DNS_CAPTURE_BYTES, compile_paired_dns_filter, matches_paired_dns_frame
from .paired_startup import PairedStartupObservation
from .pcap import PcapIssue


_ETH_P_ALL = 0x0003
_ETH_P_IP = 0x0800
_ARPHRD_ETHER = 1
_PACKET_HOST = 0
_PACKET_OTHERHOST = 3
_PACKET_OUTGOING = 4
_SOL_PACKET = 263
_PACKET_STATISTICS = 6
_PACKET_AUXDATA = 8
_SO_ATTACH_FILTER = 26
_SO_LOCK_FILTER = 44
_SO_TIMESTAMPNS_NEW = 64
_TIMESTAMP = struct.Struct("=qq")
_STATISTICS = struct.Struct("=II")
_RECEIVE_BUFFER = 256 * 1024
_DRAIN_BATCH = 64


class PairedDnsCaptureError(LinkTopologyError):
    """The passive collector could not establish or retain its enrolled scope."""


class _SockFilter(ctypes.Structure):
    _fields_ = (("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32))


class _SockFprog(ctypes.Structure):
    _fields_ = (("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_SockFilter)))


@dataclass(frozen=True, slots=True)
class PairedDnsCaptureResult:
    """Original packets, per-record kernel metadata and counters from one attributed socket window."""

    run_id: str
    before: PacketSocketExclusivity
    after: PacketSocketExclusivity
    closed: PacketSocketAbsence
    pcap: bytes
    packet_records: int
    kernel_packets: int
    kernel_drops: int
    limit: PcapIssue | None
    packet_auxdata: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class PairedDnsCaptureCheckpoint:
    """The last bracketed prefix available after an interrupted capture."""

    run_id: str
    before: PacketSocketExclusivity
    after: PacketSocketExclusivity
    pcap: bytes
    packet_records: int
    limit: PcapIssue | None
    packet_auxdata: tuple[bytes, ...]


def _attach_filter(transport: socket.socket, policy: LinkTopologyPolicy, *, include_tcp: bool) -> None:
    instructions = compile_paired_dns_filter(policy, include_tcp=include_tcp)
    program = (_SockFilter * len(instructions))(*(_SockFilter(*item) for item in instructions))
    header = _SockFprog(len(instructions), program)
    transport.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER, bytes(header))
    transport.setsockopt(socket.SOL_SOCKET, _SO_LOCK_FILTER, 1)
    if transport.getsockopt(socket.SOL_SOCKET, _SO_LOCK_FILTER) != 1:
        raise PairedDnsCaptureError("The DNS packet socket filter could not be locked")


def _open_socket() -> socket.socket:
    if sys.platform != "linux" or platform.machine() != "x86_64" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise PairedDnsCaptureError("The paired DNS packet transport requires x86-64 Linux")
    return socket.socket(socket.AF_PACKET, socket.SOCK_RAW | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC, 0)


def _require_tap(policy: LinkTopologyPolicy) -> str:
    name = policy.link.analysis.tap_name
    if socket.if_nametoindex(name) != policy.analysis_ifindex:
        raise PairedDnsCaptureError("The analysis TAP name no longer selects its enrolled index")
    return name


def _bound_identity(transport: socket.socket, policy: LinkTopologyPolicy) -> PacketSocketIdentity:
    name = _require_tap(policy)
    identity = os.fstat(transport.fileno())
    address = transport.getsockname()
    if (
        type(address) is not tuple or len(address) != 5 or address[:2] != (name, _ETH_P_ALL)
        or address[3] != _ARPHRD_ETHER or not stat.S_ISSOCK(identity.st_mode)
        or transport.getblocking() or transport.get_inheritable()
        or transport.getsockopt(socket.SOL_SOCKET, _SO_LOCK_FILTER) != 1
    ):
        raise PairedDnsCaptureError("The collector descriptor differs from the locked analysis TAP packet socket")
    return PacketSocketIdentity(policy.analysis_ifindex, identity.st_ino, identity.st_uid)


def _configure_socket(transport: socket.socket, policy: LinkTopologyPolicy, *, include_tcp: bool) -> PacketSocketIdentity:
    name = _require_tap(policy)
    # Protocol zero queues no packets. Lock the exact filter before enabling
    # the device tap for both ingress and egress at the analysis interface.
    _attach_filter(transport, policy, include_tcp=include_tcp)
    transport.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _RECEIVE_BUFFER)
    if not 0 < transport.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) <= 2 * _RECEIVE_BUFFER:
        raise PairedDnsCaptureError("The DNS packet receive buffer exceeds its bound")
    transport.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMPNS_NEW, 1)
    transport.setsockopt(_SOL_PACKET, _PACKET_AUXDATA, 1)
    transport.bind((name, _ETH_P_ALL))
    return _bound_identity(transport, policy)


def _packet_metadata(
    frame: bytes, metadata: list[tuple[int, int, bytes]], flags: int, address: tuple, policy: LinkTopologyPolicy,
    *, include_tcp: bool,
) -> tuple[int, int, bytes]:
    if flags or not matches_paired_dns_frame(policy, frame, include_tcp=include_tcp):
        raise PairedDnsCaptureError("The packet socket returned a truncated or out-of-scope DNS frame")
    simulator_mac = bytes.fromhex(policy.link.simulator.mac_address.replace(":", ""))
    expected_types = (_PACKET_OUTGOING,) if frame[6:12] == simulator_mac else (_PACKET_HOST, _PACKET_OTHERHOST)
    if (
        len(address) != 5 or address[:2] != (policy.link.analysis.tap_name, _ETH_P_IP)
        or address[2] not in expected_types or address[3] != _ARPHRD_ETHER or address[4] != frame[6:12]
    ):
        raise PairedDnsCaptureError("The DNS packet's interface or direction differs from its frame")
    fields = {(level, kind): raw for level, kind, raw in metadata}
    keys = (socket.SOL_SOCKET, _SO_TIMESTAMPNS_NEW), (_SOL_PACKET, _PACKET_AUXDATA)
    if len(metadata) != 2 or fields.keys() != set(keys) or len(fields[keys[0]]) != _TIMESTAMP.size:
        raise PairedDnsCaptureError("The DNS packet lacks unambiguous kernel timestamp and framing metadata")
    auxdata = fields[keys[1]]
    try:
        validate_packet_auxdata(auxdata, frame)
    except ValueError as exc:
        raise PairedDnsCaptureError("The DNS packet has invalid kernel auxiliary data") from exc
    seconds, nanoseconds = _TIMESTAMP.unpack(fields[keys[0]])
    return seconds, nanoseconds, auxdata


class PairedDnsCapture:
    """A run-local receive-only interface to the collector's private descriptor."""

    def __init__(
        self, transport: socket.socket, policy: LinkTopologyPolicy, pin: PinnedNetworkNamespace,
        before: PacketSocketExclusivity, run_id: str, *, include_tcp: bool,
    ) -> None:
        self._transport = transport
        self._policy = policy
        self._pin = pin
        self._before = before
        self._run_id = run_id
        self._include_tcp = include_tcp
        self._pcap = PacketCapturePcap()
        self._packet_auxdata: list[bytes] = []
        self._checkpoint: PairedDnsCaptureCheckpoint | None = None
        self._closed = False

    @property
    def checkpoint(self) -> PairedDnsCaptureCheckpoint | None:
        """Return the last verified packet prefix, including after socket failure."""
        return self._checkpoint

    def _check(self, budget: Budget) -> None:
        if self._closed or type(budget) is not Budget or not isfinite(budget.deadline) or budget.run_id != self._run_id:
            raise PairedDnsCaptureError("DNS collection requires its open socket and same-run finite budget")
        budget.check()

    def _observe(self) -> PacketSocketExclusivity:
        self._pin.recheck()
        identity = _bound_identity(self._transport, self._policy)
        if identity != self._before.identity:
            raise PairedDnsCaptureError("The attributed packet socket descriptor changed")
        return inspect_packet_socket_exclusive(self._pin, expected=self._policy.namespace, identity=identity)

    def _close(self) -> None:
        if not self._closed:
            self._closed = True
            self._transport.close()

    def verify_socket(self, budget: Budget) -> PacketSocketExclusivity:
        """Verify the exact live descriptor for the controller's host recheck."""
        self._check(budget)
        observed = self._observe()
        budget.check()
        return observed

    def drain(self, budget: Budget) -> bool:
        """Read one bounded nonblocking batch. Return true when more may be queued."""
        self._check(budget)
        if self._pcap.limit is not None:
            return False
        try:
            self._observe()
            pending = self._receive(budget)
            after = self._observe()
        except (RunCancelled, TimeoutError):
            # A later cleanup budget cannot supply the missing post-read check.
            self._close()
            raise
        except (LinkTopologyError, OSError, PacketCapturePcapError) as exc:
            self._close()
            raise PairedDnsCaptureError("Could not obtain an attributed DNS packet batch") from exc
        records, limit = self._pcap.record_count, self._pcap.limit
        if records and (self._checkpoint is None or (self._checkpoint.packet_records, self._checkpoint.limit) != (records, limit)):
            self._checkpoint = PairedDnsCaptureCheckpoint(
                self._run_id, self._before, after, self._pcap.to_bytes(), records, limit,
                packet_auxdata=tuple(self._packet_auxdata),
            )
        budget.check()
        return pending

    def _receive(self, budget: Budget) -> bool:
        ancillary_bytes = socket.CMSG_SPACE(_TIMESTAMP.size) + socket.CMSG_SPACE(PACKET_AUXDATA_BYTES)
        for _ in range(_DRAIN_BATCH):
            budget.check()
            try:
                frame, metadata, flags, address = self._transport.recvmsg(PAIRED_DNS_CAPTURE_BYTES, ancillary_bytes)
            except BlockingIOError:
                return False
            seconds, nanoseconds, auxdata = _packet_metadata(
                frame, metadata, flags, address, self._policy, include_tcp=self._include_tcp,
            )
            try:
                self._pcap.append(frame, seconds=seconds, nanoseconds=nanoseconds)
            except PacketCapturePcapLimit:
                return False
            # A frame omitted at a capture limit has no PCAP ordinal.
            self._packet_auxdata.append(auxdata)
        return True

    def finish(self, budget: Budget) -> PairedDnsCaptureResult:
        """Close the capture, retaining bounded bytes and the socket's drop counters."""
        self._check(budget)
        try:
            while self.drain(budget):
                pass
            self._observe()
            raw = self._transport.getsockopt(_SOL_PACKET, _PACKET_STATISTICS, _STATISTICS.size)
            if len(raw) != _STATISTICS.size:
                raise PairedDnsCaptureError("The packet socket returned invalid capture statistics")
            packets, drops = _STATISTICS.unpack(raw)
            if drops > packets or packets - drops < self._pcap.record_count:
                raise PairedDnsCaptureError("Packet socket counters disagree with the retained frames")
            after = self._observe()
        finally:
            self._close()
        closed = inspect_packet_socket_absence(self._pin, expected=self._policy.namespace)
        budget.check()
        return PairedDnsCaptureResult(
            self._run_id, self._before, after, closed, self._pcap.to_bytes(), self._pcap.record_count, packets, drops, self._pcap.limit,
            packet_auxdata=tuple(self._packet_auxdata),
        )


@contextmanager
def open_paired_dns_capture(
    startup: PairedStartupObservation, budget: Budget, *, operator_authorized: bool, include_tcp: bool = False,
) -> Iterator[PairedDnsCapture]:
    """Open the socket after paired readiness while analysis is still paused.

    The caller holds the pair lease and excludes concurrent provider, network
    and socket changes. Verify the paused guest and running simulator again
    before execution. The result supplies no coverage or authority to resume.
    """
    if (
        operator_authorized is not True or type(include_tcp) is not bool
        or type(startup) is not PairedStartupObservation or type(budget) is not Budget
        or not isfinite(budget.deadline) or startup.paused.run_id != budget.run_id or startup.simulator.ready is None
    ):
        raise PairedDnsCaptureError("DNS collection requires authorized same-run paired startup and a finite budget")
    budget.check()
    policy = startup.paused.analysis.enrollment.topology
    view = startup.link.view
    _require_host_scope(startup.link, policy, view, budget, taps_attached=True)
    with pin_network_namespace(expected=policy.namespace) as pin:
        host = inspect_connected_link_before_capture(
            policy, view, budget, taps_attached=True, operator_authorized=True,
        )
        _require_host_scope(host, policy, view, budget, taps_attached=True)
        _require_host_continuity(startup.link, host)
        pin.recheck()
        budget.check()
        with _open_socket() as transport:
            identity = _configure_socket(transport, policy, include_tcp=include_tcp)
            exclusive = inspect_packet_socket_exclusive(pin, expected=policy.namespace, identity=identity)
            budget.check()
            capture = PairedDnsCapture(transport, policy, pin, exclusive, budget.run_id, include_tcp=include_tcp)
            try:
                yield capture
            finally:
                capture._close()
