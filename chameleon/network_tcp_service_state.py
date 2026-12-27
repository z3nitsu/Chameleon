# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure TCP state for one request to an enrolled local IPv4 service."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Literal

from .network_frames import (
    TCP_ACK, TCP_CWR, TCP_ECE, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpFrame,
)


MAX_TCP_SERVICE_REQUEST_BYTES = 1024
MAX_TCP_SERVICE_REPLY_BYTES = 1460  # IPv4 and TCP without options at MTU 1500.
_DEFAULT_IPV4_MSS = 536
_MASK = 2**32 - 1
_SYN_ECN = TCP_SYN | TCP_ECE | TCP_CWR
_SYN_ACK = TCP_SYN | TCP_ACK
_RST_ACK = TCP_RST | TCP_ACK
_REQUEST_FLAGS = TCP_ACK | TCP_PSH | TCP_FIN
_RequestClassifier = Callable[[bytes], tuple[Literal["more", "complete", "invalid"], bytes | None]]


@dataclass(frozen=True, slots=True)
class TcpServiceReply:
    sequence: int
    acknowledgment: int
    flags: int
    payload: bytes = b""


@dataclass(frozen=True, slots=True)
class _SentResponse:
    reply: TcpServiceReply
    request: bytes
    acknowledged: int = 0

    @property
    def extent(self) -> int:
        return len(self.reply.payload) + 1  # FIN occupies one sequence number.


@dataclass(frozen=True, slots=True)
class _ClientFin:
    sequence: int
    acknowledgment: int
    flags: int

    def matches(self, frame: TcpFrame) -> bool:
        return not frame.payload and (frame.sequence, frame.acknowledgment, frame.flags) == (
            self.sequence, self.acknowledgment, self.flags,
        )


@dataclass(frozen=True, slots=True)
class TcpServiceSession:
    """Immutable state tied to the caller's existing authenticated TCP tuple."""

    client_isn: int
    server_isn: int
    client_next: int
    _offered_mss: int | None
    _offered_ecn: bool
    established: bool = False
    _request: bytes = b""
    _response: _SentResponse | None = None
    _client_finished: bool = False
    _separate_fin: _ClientFin | None = None
    _closing_ack: TcpServiceReply | None = None

    @property
    def closed(self) -> bool:
        """Retained terminal ACK for the caller's bounded close grace."""
        return self._closing_ack is not None

    @property
    def _server_next(self) -> int:
        if self._closing_ack is not None:
            return self._closing_ack.sequence
        extent = 0 if self._response is None else self._response.extent
        return _add(self.server_isn, 1 + extent)


@dataclass(frozen=True, slots=True)
class TcpServiceTransition:
    """Send any reply before committing the new session or retiring it."""

    session: TcpServiceSession | None
    reply: TcpServiceReply | None

    def starts_response(self, previous: TcpServiceSession | None) -> bool:
        """A retry carries cached bytes and never consumes another request ordinal."""
        return previous is not None and previous._response is None and self.reply is not None and bool(self.reply.payload)


def _add(sequence: int, count: int) -> int:
    return (sequence + count) & _MASK


def _valid(frame: TcpFrame) -> bool:
    if type(frame) is not TcpFrame:
        return False
    mss = frame.maximum_segment_size
    return (
        type(frame.flags) is int and 0 <= frame.flags <= 0xff
        and type(frame.window) is int and 0 <= frame.window <= 0xffff
        and type(frame.payload) is bytes and len(frame.payload) <= MAX_TCP_SERVICE_REPLY_BYTES
        and all(type(value) is int and 0 <= value <= _MASK for value in (frame.sequence, frame.acknowledgment))
        and (mss is None or (frame.flags & TCP_SYN != 0 and type(mss) is int and 0 < mss <= 0xffff))
    )


def _initial_syn(frame: TcpFrame) -> bool:
    return frame.flags in (TCP_SYN, _SYN_ECN) and not frame.payload and frame.acknowledgment == 0


def _syn_reply(session: TcpServiceSession) -> TcpServiceTransition:
    reply = TcpServiceReply(session.server_isn, session.client_next, _SYN_ACK)
    return TcpServiceTransition(session, reply)


def start_service_tcp(frame: TcpFrame, *, server_isn: int) -> TcpServiceTransition | None:
    """Accept only an authorized initiating SYN and reply without TCP options."""
    if type(server_isn) is not int or not 0 <= server_isn <= _MASK or not _valid(frame) or not _initial_syn(frame):
        return None
    return _syn_reply(TcpServiceSession(
        frame.sequence, server_isn, _add(frame.sequence, 1), frame.maximum_segment_size, frame.flags == _SYN_ECN,
    ))


def _ack(session: TcpServiceSession) -> TcpServiceReply:
    return TcpServiceReply(session._server_next, session.client_next, TCP_ACK)


def _reset(session: TcpServiceSession) -> TcpServiceTransition:
    return TcpServiceTransition(None, TcpServiceReply(session._server_next, session.client_next, _RST_ACK))


def _accept_reset(session: TcpServiceSession, frame: TcpFrame) -> TcpServiceTransition | None:
    base = _add(session.server_isn, 1)
    acknowledged = (frame.acknowledgment - base) & _MASK
    sent = (session._server_next - base) & _MASK
    if (
        frame.sequence != session.client_next or frame.payload
        or (frame.flags == TCP_RST and frame.acknowledgment != 0)
        or (frame.flags == _RST_ACK and acknowledged > sent)
    ):
        return None
    return TcpServiceTransition(None, None)


def _begin_response(session: TcpServiceSession, frame: TcpFrame, payload: bytes) -> TcpServiceTransition:
    mss = session._offered_mss if session._offered_mss is not None else _DEFAULT_IPV4_MSS
    if len(payload) > min(mss, MAX_TCP_SERVICE_REPLY_BYTES) or len(payload) + 1 > frame.window:
        return _reset(session)
    flags = TCP_ACK | TCP_FIN | (TCP_PSH if payload else 0)
    reply = TcpServiceReply(session._server_next, session.client_next, flags, payload)
    sent = _SentResponse(reply, session._request)
    return TcpServiceTransition(replace(session, _request=b"", _response=sent), reply)


def _receive_request(
    session: TcpServiceSession, frame: TcpFrame, classify_request: _RequestClassifier, request_limit: int,
) -> TcpServiceTransition | None:
    if frame.acknowledgment != session._server_next:
        return None
    if frame.sequence != session.client_next:
        return TcpServiceTransition(session, _ack(session))
    finished = bool(frame.flags & TCP_FIN)
    if not frame.payload and not finished:
        return TcpServiceTransition(session, None)
    if len(session._request) + len(frame.payload) > request_limit:
        return _reset(session)

    next_client = _add(session.client_next, len(frame.payload) + int(finished))
    request = session._request + frame.payload
    consumed = replace(session, client_next=next_client, _request=request, _client_finished=finished)
    if not frame.payload:
        return _begin_response(consumed, frame, b"")
    classification = classify_request(request)
    if type(classification) is not tuple or len(classification) != 2:
        return _reset(consumed)
    disposition, payload = classification
    if type(disposition) is not str:
        return _reset(consumed)
    if disposition == "more" and payload is None:
        if finished:
            return _begin_response(consumed, frame, b"")
        return TcpServiceTransition(consumed, _ack(consumed))
    if disposition == "complete" and type(payload) is bytes and payload:
        return _begin_response(consumed, frame, payload)
    return _reset(consumed)


def _matches_request_retry(session: TcpServiceSession, frame: TcpFrame, sent: _SentResponse) -> bool:
    request_start = _add(session.client_isn, 1)
    request_end = _add(request_start, len(sent.request))
    offset = (frame.sequence - request_start) & _MASK
    end = offset + len(frame.payload)
    if end > len(sent.request) or frame.payload != sent.request[offset:end]:
        return False
    if frame.flags & TCP_FIN:
        return end == len(sent.request) and sent.reply.acknowledgment == _add(request_end, 1)
    return bool(frame.payload)


def _retry_response(
    session: TcpServiceSession, sent: _SentResponse, *, acknowledged: int, window: int,
) -> TcpServiceReply | None:
    progress = max(acknowledged, sent.acknowledged)
    if progress == sent.extent:
        return _ack(session)
    # The retry's window starts at its own ACK, which may trail the best ACK we've seen.
    if sent.extent - acknowledged > window:
        return None
    payload = sent.reply.payload[progress:]
    flags = TCP_ACK | TCP_FIN | (TCP_PSH if payload else 0)
    return TcpServiceReply(_add(sent.reply.sequence, progress), session.client_next, flags, payload)


def _finish_exchange(session: TcpServiceSession, frame: TcpFrame, sent: _SentResponse) -> TcpServiceTransition | None:
    response = sent.reply
    acknowledged = (frame.acknowledgment - response.sequence) & _MASK
    if acknowledged > sent.extent:
        return None

    reply = None
    if frame.sequence != session.client_next:
        if not frame.payload and not frame.flags & TCP_FIN:
            return TcpServiceTransition(session, _ack(session))
        if _matches_request_retry(session, frame, sent):
            reply = _retry_response(session, sent, acknowledged=acknowledged, window=frame.window)
        elif session._separate_fin is None or not session._separate_fin.matches(frame):
            return None
        else:
            reply = _ack(session)
    elif frame.payload:
        return None if session._client_finished else _reset(session)

    updated = session
    if acknowledged > sent.acknowledged:
        updated = replace(updated, _response=replace(sent, acknowledged=acknowledged))
    if frame.sequence == session.client_next and frame.flags & TCP_FIN:
        if session._client_finished:
            return None
        fin = _ClientFin(frame.sequence, frame.acknowledgment, frame.flags)
        updated = replace(updated, client_next=_add(updated.client_next, 1), _client_finished=True, _separate_fin=fin)
        reply = _ack(updated)
    if updated._client_finished and max(acknowledged, sent.acknowledged) == sent.extent:
        if updated._separate_fin is None:
            return TcpServiceTransition(None, reply)
        terminal = replace(updated, _response=None, _closing_ack=_ack(updated))
        return TcpServiceTransition(terminal, reply)
    return TcpServiceTransition(updated, reply)


def advance_service_tcp(
    session: TcpServiceSession, frame: TcpFrame, *, classify_request: _RequestClassifier, request_limit: int,
) -> TcpServiceTransition | None:
    """Advance a single in-order exchange without generating a timer or doing I/O."""
    if (
        type(session) is not TcpServiceSession or not _valid(frame) or not callable(classify_request)
        or type(request_limit) is not int or not 1 <= request_limit <= MAX_TCP_SERVICE_REQUEST_BYTES
    ):
        return None
    if session.closed:
        if session._separate_fin is not None and session._separate_fin.matches(frame):
            return TcpServiceTransition(session, session._closing_ack)
        return None
    if frame.flags in (TCP_RST, _RST_ACK):
        return _accept_reset(session, frame)
    if not session.established and _initial_syn(frame):
        if (
            frame.sequence == session.client_isn and frame.maximum_segment_size == session._offered_mss
            and (frame.flags == TCP_SYN or session._offered_ecn)
        ):
            return _syn_reply(session)
        return None
    if not frame.flags & TCP_ACK or frame.flags & ~_REQUEST_FLAGS:
        return None
    if not session.established:
        if (frame.sequence, frame.acknowledgment) != (session.client_next, session._server_next):
            return None
        session = replace(session, established=True)
    if session._response is None:
        return _receive_request(session, frame, classify_request, request_limit)
    return _finish_exchange(session, frame, session._response)
