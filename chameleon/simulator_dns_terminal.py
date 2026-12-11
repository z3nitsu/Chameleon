# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe reviewed paired DNS queries at simulator ingress."""

from __future__ import annotations

import os
import socket
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from hashlib import sha256
from ipaddress import IPv4Address
from math import isfinite
from struct import Struct, pack
from time import monotonic_ns
from typing import Literal

from . import simulator_netem as netem
from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity, _ifindex
from .network_frames import ETHERNET_HEADER_BYTES, UdpFrame, _checksum, decode_network_frame
from .network_smoke_enrollment import AnalysisPeerEnrollment
from .paired_dns_measurement_protocol import (
    ATTEMPT_COUNT, TERMINAL_CLIENT_PORT, TERMINAL_TRANSACTION_ID, attempt_identity, build_query,
)
from .route_netlink import LinkIdentity
from .simulation import ANALYSIS_ADDRESS, DNS_PORT, SIMULATOR_ADDRESS
from .simulator_peer_enrollment import SimulatorPeerEnrollment


_INTERFACE = "eth0"
_ETH_P_IP = 0x0800
_PACKET_HOST = 0
_ARPHRD_ETHER = 1
_SOL_PACKET = 263
_PACKET_AUXDATA = 8
_PACKET_IGNORE_OUTGOING = 23
_AUXDATA = Struct("=III4H")
_CSUM_NOT_READY = 1 << 3
_VLAN_STATUS = (1 << 4) | (1 << 6)
_CSUM_VALID = 1 << 7
_RECEIVE_BUFFER = 32 * 1024
_MAX_OTHER_FRAMES = 128
_MAX_CLOCK_NS = 2**63 - 1
_QUERY = build_query(TERMINAL_TRANSACTION_ID)
_UDP_START = ETHERNET_HEADER_BYTES + 20
_CHECKSUM_START = _UDP_START + 6
_CHECKSUM_END = _CHECKSUM_START + 2
_UDP_LENGTH = 8 + len(_QUERY)
_UDP_PSEUDO_HEADER = pack("!4s4sBBH", IPv4Address(ANALYSIS_ADDRESS).packed, IPv4Address(SIMULATOR_ADDRESS).packed,
                         0, 17, _UDP_LENGTH)
_PARTIAL_CHECKSUM = (_checksum(_UDP_PSEUDO_HEADER) ^ 0xFFFF).to_bytes(2, "big")
MAX_TERMINAL_FRAME_BYTES = _UDP_START + _UDP_LENGTH


class SimulatorDnsTerminalError(RuntimeError):
    """The simulator could not establish the reviewed terminal query observation."""


@dataclass(frozen=True, slots=True)
class SimulatorDnsTerminalObservation:
    """Original ingress frame and guest monotonic time at userspace readback."""

    frame: bytes = field(repr=False)
    observed_ns: int

    def __post_init__(self) -> None:
        if (
            type(self.frame) is not bytes or len(self.frame) != MAX_TERMINAL_FRAME_BYTES
            or type(self.observed_ns) is not int or not 0 <= self.observed_ns <= _MAX_CLOCK_NS
        ):
            raise SimulatorDnsTerminalError("The terminal DNS observation differs from its frame or clock bounds")


@dataclass(frozen=True, slots=True)
class SimulatorDnsAttemptIngress:
    """Original scheduled query frame and guest monotonic time at userspace readback."""

    index: int
    frame: bytes = field(repr=False)
    observed_ns: int

    def __post_init__(self) -> None:
        if (
            type(self.index) is not int or not 0 <= self.index < ATTEMPT_COUNT
            or type(self.frame) is not bytes or len(self.frame) != MAX_TERMINAL_FRAME_BYTES
            or type(self.observed_ns) is not int or not 0 <= self.observed_ns <= _MAX_CLOCK_NS
        ):
            raise SimulatorDnsTerminalError("The scheduled DNS observation differs from its index, frame or clock bounds")


def _expected_terminal(analysis: AnalysisPeerEnrollment, peer: SimulatorPeerEnrollment) -> UdpFrame:
    if (
        type(analysis) is not AnalysisPeerEnrollment or type(peer) is not SimulatorPeerEnrollment
        or analysis.link_policy_sha256 != peer.link_policy_sha256 or analysis.analysis_mac == peer.simulator_mac
    ):
        raise SimulatorDnsTerminalError("Terminal DNS requires both enrolled peers on the original paired link")
    return UdpFrame(
        bytes.fromhex(analysis.analysis_mac.replace(":", "")), bytes.fromhex(peer.simulator_mac.replace(":", "")),
        ANALYSIS_ADDRESS, SIMULATOR_ADDRESS, TERMINAL_CLIENT_PORT, DNS_PORT, _QUERY,
    )


def _expected_attempt(terminal: UdpFrame, index: int) -> UdpFrame:
    try:
        port, transaction = attempt_identity(index)
    except ValueError as exc:
        raise SimulatorDnsTerminalError("The DNS attempt is outside the reviewed schedule") from exc
    return replace(terminal, source_port=port, payload=build_query(transaction))


def _without_udp_checksum(frame: bytes) -> bytes:
    return frame[:_CHECKSUM_START] + b"\0\0" + frame[_CHECKSUM_END:]


def _query_wire_form(frame: bytes, expected: UdpFrame) -> Literal["full", "partial"] | None:
    if type(frame) is not bytes or len(frame) != MAX_TERMINAL_FRAME_BYTES:
        return None
    if decode_network_frame(frame) == expected:
        return "full"
    if frame[_CHECKSUM_START:_CHECKSUM_END] != _PARTIAL_CHECKSUM:
        return None
    # Linux transmit offload stores the folded pseudo-header sum in uh->check.
    # Validate the same immutable frame with the checksum completed on a copy.
    udp = _without_udp_checksum(frame)[_UDP_START:]
    full = (_checksum(_UDP_PSEUDO_HEADER + udp) or 0xFFFF).to_bytes(2, "big")
    checked = frame[:_CHECKSUM_START] + full + frame[_CHECKSUM_END:]
    return "partial" if decode_network_frame(checked) == expected else None


def require_terminal_dns_query(frame: bytes, *, analysis: AnalysisPeerEnrollment, peer: SimulatorPeerEnrollment) -> None:
    """Verify the enrolled DNS query with its full or exact partial checksum."""
    if _query_wire_form(frame, _expected_terminal(analysis, peer)) is None:
        raise SimulatorDnsTerminalError("The retained ingress frame differs from the reviewed terminal DNS query")


def terminal_dns_frame_identity(frame: bytes, *, analysis: AnalysisPeerEnrollment, peer: SimulatorPeerEnrollment) -> str:
    """Hash the validated frame after zeroing just the UDP checksum field."""
    require_terminal_dns_query(frame, analysis=analysis, peer=peer)
    return sha256(_without_udp_checksum(frame)).hexdigest()


def scheduled_dns_frame_identity(
    frame: bytes, *, index: int, analysis: AnalysisPeerEnrollment, peer: SimulatorPeerEnrollment,
) -> str:
    """Verify a scheduled query and hash its original bytes with only the UDP checksum zeroed."""
    expected = _expected_attempt(_expected_terminal(analysis, peer), index)
    if _query_wire_form(frame, expected) is None:
        raise SimulatorDnsTerminalError("The retained ingress frame differs from the reviewed scheduled DNS query")
    return sha256(_without_udp_checksum(frame)).hexdigest()


def _require_budget(budget: Budget) -> None:
    try:
        valid = type(budget) is Budget and type(budget.deadline) in (float, int) and isfinite(budget.deadline)
    except OverflowError:
        valid = False
    if not valid:
        raise SimulatorDnsTerminalError("Terminal DNS ingress requires a finite guest budget")
    budget.check()


def _open_transport() -> socket.socket:
    return socket.socket(socket.AF_PACKET, socket.SOCK_RAW | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC, 0)


def _bound_identity(channel: socket.socket, simulator_mac: bytes) -> tuple[int, int]:
    info = os.fstat(channel.fileno())
    bound = channel.getsockname()
    if (
        type(bound) is not tuple or len(bound) != 5 or bound[:2] != (_INTERFACE, _ETH_P_IP)
        or bound[3:] != (_ARPHRD_ETHER, simulator_mac) or not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0
        or channel.getblocking() or channel.get_inheritable()
        or channel.getsockopt(_SOL_PACKET, _PACKET_IGNORE_OUTGOING) != 1
    ):
        raise SimulatorDnsTerminalError("The owned socket differs from the simulator ingress binding")
    return info.st_dev, info.st_ino


def _ingress_checksum_form(metadata: list[tuple[int, int, bytes]]) -> Literal["full", "partial"] | None:
    if len(metadata) != 1:
        return None
    level, kind, raw = metadata[0]
    if (level, kind) != (_SOL_PACKET, _PACKET_AUXDATA) or len(raw) != _AUXDATA.size:
        return None
    status, original, captured, mac, _network, vlan, tpid = _AUXDATA.unpack(raw)
    if (status & _VLAN_STATUS or mac or vlan or tpid or original != MAX_TERMINAL_FRAME_BYTES or captured != original
            or (status & _CSUM_NOT_READY and status & _CSUM_VALID)):
        return None
    return "partial" if status & _CSUM_NOT_READY else "full"


class _SimulatorDnsTerminal:
    def __init__(
        self, channel: socket.socket, pinned: PinnedNetworkNamespace, link: LinkIdentity, identity: tuple[int, int],
        kernel: str, terminal: UdpFrame, run_id: str, *, collect_attempts: bool,
    ) -> None:
        self._channel = channel
        self._pinned = pinned
        self._link = link
        self._identity = identity
        self._kernel = kernel
        self._terminal = terminal
        self._run_id = run_id
        self._active = True
        self._other_frames = 0
        self._scheduled = {}
        if collect_attempts:
            for index in range(ATTEMPT_COUNT):
                query = _expected_attempt(terminal, index)
                self._scheduled[query.source_port] = (index, query)
        self._attempts: list[SimulatorDnsAttemptIngress] = []

    @property
    def attempts(self) -> tuple[SimulatorDnsAttemptIngress, ...]:
        """Retain the positively observed scheduled queries in their receive order."""
        return tuple(self._attempts)

    def _require_bound(self) -> None:
        self._pinned.recheck()
        if _bound_identity(self._channel, self._terminal.destination_mac) != self._identity:
            raise SimulatorDnsTerminalError("The simulator ingress descriptor changed during observation")

    def poll(self, *, budget: Budget) -> SimulatorDnsTerminalObservation | None:
        """Consume at most one available frame, with no wait for packet arrival."""
        if not self._active:
            raise SimulatorDnsTerminalError("The terminal DNS ingress context is no longer active")
        _require_budget(budget)
        if budget.run_id != self._run_id:
            raise SimulatorDnsTerminalError("The terminal DNS ingress budget belongs to a different run")
        reusable = False
        try:
            self._require_bound()
            budget.check()
            try:
                frame, metadata, flags, address = self._channel.recvmsg(
                    MAX_TERMINAL_FRAME_BYTES, socket.CMSG_SPACE(_AUXDATA.size),
                )
            except BlockingIOError:
                budget.check()
                reusable = True
                return None
            observed_ns = monotonic_ns()
            expected_address = (_INTERFACE, _ETH_P_IP, _PACKET_HOST, _ARPHRD_ETHER, self._terminal.source_mac)
            form = _ingress_checksum_form(metadata)
            if not flags and address == expected_address and form is not None:
                attempt = None
                if self._scheduled and len(frame) == MAX_TERMINAL_FRAME_BYTES:
                    attempt = self._scheduled.get(int.from_bytes(frame[_UDP_START:_UDP_START + 2], "big"))
                expected = self._terminal if attempt is None else attempt[1]
                if _query_wire_form(frame, expected) == form:
                    if netem._require_paired_init() != self._kernel or netem._inspect_egress() != self._link:
                        raise SimulatorDnsTerminalError("The paired simulator kernel or ingress link changed")
                    self._require_bound()
                    budget.check()
                    if attempt is None:
                        return SimulatorDnsTerminalObservation(frame, observed_ns)
                    index, _ = attempt
                    if self._attempts and index <= self._attempts[-1].index:
                        raise SimulatorDnsTerminalError("Scheduled DNS ingress indices must be unique and increasing")
                    self._attempts.append(SimulatorDnsAttemptIngress(index, frame, observed_ns))
                    reusable = True
                    return None
            self._other_frames += 1
            if self._other_frames >= _MAX_OTHER_FRAMES:
                raise SimulatorDnsTerminalError("The simulator terminal DNS background frame bound was reached")
            budget.check()
            reusable = True
            return None
        except (InterruptedError, TimeoutError):
            raise
        except (OSError, LinkTopologyError, netem.SimulatorNetemError) as exc:
            raise SimulatorDnsTerminalError("The enrolled simulator terminal DNS socket could not be observed") from exc
        finally:
            if not reusable:
                self._active = False


@contextmanager
def open_simulator_dns_terminal(
    peer: SimulatorPeerEnrollment, *, analysis: AnalysisPeerEnrollment, namespace: NetworkNamespaceIdentity,
    ifindex: int, budget: Budget, collect_attempts: bool = False,
) -> Iterator[_SimulatorDnsTerminal]:
    """Open one scoped passive socket before the simulator service child starts."""
    if type(collect_attempts) is not bool:
        raise SimulatorDnsTerminalError("Scheduled DNS ingress selection requires a Boolean")
    terminal = _expected_terminal(analysis, peer)
    _require_budget(budget)
    if type(namespace) is not NetworkNamespaceIdentity or not _ifindex(ifindex):
        raise SimulatorDnsTerminalError("Terminal DNS requires the enrolled simulator namespace and interface index")
    with ExitStack() as owners:
        try:
            kernel = netem._require_paired_init()
            pinned = owners.enter_context(pin_network_namespace(expected=namespace))
            link = netem._inspect_egress()
            if link.ifindex != ifindex:
                raise SimulatorDnsTerminalError("The simulator terminal interface differs from the configured link")
            budget.check()
            channel = owners.enter_context(_open_transport())
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _RECEIVE_BUFFER)
            if not 0 < channel.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) <= 2 * _RECEIVE_BUFFER:
                raise SimulatorDnsTerminalError("The simulator terminal receive buffer exceeds its bound")
            channel.setsockopt(_SOL_PACKET, _PACKET_IGNORE_OUTGOING, 1)
            channel.setsockopt(_SOL_PACKET, _PACKET_AUXDATA, 1)
            channel.bind((_INTERFACE, _ETH_P_IP))
            identity = _bound_identity(channel, terminal.destination_mac)
            if netem._require_paired_init() != kernel or netem._inspect_egress() != link:
                raise SimulatorDnsTerminalError("The paired simulator kernel or ingress link changed while binding")
            pinned.recheck()
            budget.check()
        except (InterruptedError, TimeoutError):
            raise
        except (OSError, LinkTopologyError, netem.SimulatorNetemError) as exc:
            raise SimulatorDnsTerminalError("Could not open the enrolled simulator terminal DNS ingress") from exc
        observer = _SimulatorDnsTerminal(
            channel, pinned, link, identity, kernel, terminal, budget.run_id, collect_attempts=collect_attempts,
        )
        try:
            yield observer
        finally:
            observer._active = False
