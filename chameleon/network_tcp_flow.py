# SPDX-License-Identifier: GPL-3.0-or-later
"""State transitions for one already authenticated, enrolled TCP peer flow."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from .network_frames import (
    MAX_ETHERNET_FRAME_BYTES, TCP_ACK, TCP_CWR, TCP_ECE, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpFrame,
)


_SEQUENCE_MASK = 2**32 - 1
_HALF_SEQUENCE_SPACE = 2**31
_ECN_FLAGS = TCP_ECE | TCP_CWR
_SYN_ECN = TCP_SYN | _ECN_FLAGS
_SYN_ACK = TCP_SYN | TCP_ACK
_SYN_ACK_ECN = _SYN_ACK | TCP_ECE
_RST_ACK = TCP_RST | TCP_ACK
_DATA_FLAGS = TCP_ACK | TCP_PSH | TCP_FIN


@dataclass(frozen=True, slots=True)
class _Fin:
    end: int
    acknowledgment: int
    payload: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class _Direction:
    acknowledgment: int
    fin: _Fin | None = None
    fin_acknowledged: bool = False

    @property
    def fin_end(self) -> int | None:
        return None if self.fin is None else self.fin.end


@dataclass(frozen=True, slots=True)
class TcpPeerFlow:
    """Immutable flow progress for the caller's exact directed endpoint tuple."""

    initiator_isn: int
    responder_isn: int | None = None
    _ecn_offered: bool = False
    _ecn_seen: bool = False
    _initiator: _Direction | None = None
    _responder: _Direction | None = None

    @property
    def established(self) -> bool:
        """The admitted three-way exchange completed, including while closing."""
        return self._initiator is not None

    @property
    def closed(self) -> bool:
        """Both directions have forwarded a FIN and its acknowledgment."""
        sender, responder = self._initiator, self._responder
        return (sender is not None and responder is not None and sender.fin_acknowledged and responder.fin_acknowledged)


@dataclass(frozen=True, slots=True)
class TcpFlowTransition:
    """Forward this frame, then retain the supplied state or retire on None."""

    flow: TcpPeerFlow | None


def _valid(frame: TcpFrame) -> bool:
    return (
        type(frame) is TcpFrame and type(frame.flags) is int and 0 <= frame.flags <= 0xff
        and type(frame.payload) is bytes and len(frame.payload) <= MAX_ETHERNET_FRAME_BYTES
        and all(type(number) is int and 0 <= number <= _SEQUENCE_MASK for number in (frame.sequence, frame.acknowledgment))
    )


def _plus(sequence: int, length: int = 1) -> int:
    return (sequence + length) & _SEQUENCE_MASK


def _after(left: int, right: int) -> bool:
    distance = (left - right) & _SEQUENCE_MASK
    return 0 < distance < _HALF_SEQUENCE_SPACE


def _is_initial_syn(frame: TcpFrame) -> bool:
    return frame.flags in (TCP_SYN, _SYN_ECN) and frame.acknowledgment == 0 and not frame.payload


def start_tcp_flow(frame: TcpFrame) -> TcpPeerFlow | None:
    """Start only on an authorized initiating SYN without early data."""
    if not _valid(frame) or not _is_initial_syn(frame):
        return None
    return TcpPeerFlow(initiator_isn=frame.sequence, _ecn_offered=frame.flags == _SYN_ECN)


def _matches_syn_ack(flow: TcpPeerFlow, frame: TcpFrame) -> bool:
    return (
        (frame.flags == _SYN_ACK or (flow._ecn_offered and frame.flags == _SYN_ACK_ECN))
        and not frame.payload and frame.acknowledgment == _plus(flow.initiator_isn)
        and (flow.responder_isn is None or frame.sequence == flow.responder_isn)
    )


def _reset_shape(frame: TcpFrame) -> bool:
    return not frame.payload and (frame.flags == _RST_ACK or (frame.flags == TCP_RST and frame.acknowledgment == 0))


def _handshake(flow: TcpPeerFlow, frame: TcpFrame, *, reverse: bool) -> TcpFlowTransition | None:
    initiator_next = _plus(flow.initiator_isn)
    if reverse:
        if _matches_syn_ack(flow, frame):
            return TcpFlowTransition(replace(
                flow, responder_isn=frame.sequence, _ecn_seen=flow._ecn_seen or frame.flags == _SYN_ACK_ECN,
            ))
        if (
            frame.flags == _RST_ACK and not frame.payload and frame.acknowledgment == initiator_next
            and (frame.sequence == 0 or (flow.responder_isn is not None and frame.sequence == _plus(flow.responder_isn)))
        ):
            return TcpFlowTransition(None)
        return None

    if _is_initial_syn(frame) and frame.sequence == flow.initiator_isn and (frame.flags == TCP_SYN or flow._ecn_offered):
        return TcpFlowTransition(flow)
    if flow.responder_isn is None or frame.sequence != initiator_next:
        return None
    responder_next = _plus(flow.responder_isn)
    if _reset_shape(frame) and (frame.flags == TCP_RST or frame.acknowledgment == responder_next):
        return TcpFlowTransition(None)
    if frame.acknowledgment != responder_next:
        return None
    completed = replace(flow, _initiator=_Direction(responder_next), _responder=_Direction(initiator_next))
    return _established(completed, frame, reverse=False)


def _matches_close_retry(frame: TcpFrame, own: _Fin, peer: _Fin, *, ecn: bool) -> bool:
    flags = frame.flags & ~_ECN_FLAGS if ecn else frame.flags
    if flags == TCP_ACK:
        return not frame.payload and frame.sequence == own.end and frame.acknowledgment == peer.end
    if flags not in (TCP_FIN | TCP_ACK, TCP_FIN | TCP_ACK | TCP_PSH) or frame.acknowledgment not in (
        own.acknowledgment, peer.end,
    ):
        return False
    if not frame.payload:
        return flags == TCP_FIN | TCP_ACK and frame.sequence == _plus(own.end, -1)
    return frame.payload == own.payload and frame.sequence == _plus(own.end, -len(own.payload) - 1)


def _established(flow: TcpPeerFlow, frame: TcpFrame, *, reverse: bool) -> TcpFlowTransition | None:
    own, peer = (flow._responder, flow._initiator) if reverse else (flow._initiator, flow._responder)
    if own is None or peer is None:
        return None
    if flow.closed:
        if own.fin is not None and peer.fin is not None and _matches_close_retry(frame, own.fin, peer.fin, ecn=flow._ecn_seen):
            return TcpFlowTransition(flow)
        return None
    if reverse and own.fin_end is None and peer.fin_end is None and _matches_syn_ack(flow, frame):
        return TcpFlowTransition(flow)
    if _reset_shape(frame):
        return TcpFlowTransition(None) if frame.sequence == peer.acknowledgment else None
    allowed_flags = _DATA_FLAGS | (_ECN_FLAGS if flow._ecn_seen else 0)
    if not frame.flags & TCP_ACK or frame.flags & ~allowed_flags:
        return None

    payload_end = _plus(frame.sequence, len(frame.payload))
    fin_end = own.fin_end
    if frame.flags & TCP_FIN:
        proposed = _plus(payload_end)
        if fin_end is not None and fin_end != proposed:
            return None
        fin_end = proposed
        if own.fin is None:
            own = replace(own, fin=_Fin(fin_end, frame.acknowledgment, frame.payload))
    elif fin_end is not None and frame.payload:
        distance_to_fin = (fin_end - 1 - payload_end) & _SEQUENCE_MASK
        if distance_to_fin >= _HALF_SEQUENCE_SPACE:
            return None

    acknowledgment = frame.acknowledgment
    if _after(acknowledgment, own.acknowledgment):
        own = replace(own, acknowledgment=acknowledgment)
    if peer.fin_end is not None and acknowledgment == peer.fin_end and (
        fin_end is None or frame.sequence == fin_end or frame.flags & TCP_FIN or bool(frame.payload)
    ):
        peer = replace(peer, fin_acknowledged=True)
    initiator, responder = (peer, own) if reverse else (own, peer)
    return TcpFlowTransition(replace(flow, _initiator=initiator, _responder=responder))


def advance_tcp_flow(flow: TcpPeerFlow, frame: TcpFrame, *, reverse: bool) -> TcpFlowTransition | None:
    """Gate one frame in the caller's authenticated tuple and direction.

    The caller commits a transition after forwarding. Established peers
    remain responsible for TCP receive windows and data reassembly.
    """
    if type(flow) is not TcpPeerFlow or type(reverse) is not bool or not _valid(frame):
        return None
    if flow.established:
        return _established(flow, frame, reverse=reverse)
    return _handshake(flow, frame, reverse=reverse)
