# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
import unittest
from unittest.mock import Mock

from chameleon.network_frames import (
    TCP_ACK, TCP_CWR, TCP_ECE, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG, TcpFrame,
)
from chameleon.network_tcp_service_state import (
    MAX_TCP_SERVICE_REQUEST_BYTES, TcpServiceReply, TcpServiceTransition,
    advance_service_tcp, start_service_tcp,
)


_CLIENT_ISN = 20
_SERVER_ISN = 80
_CLIENT_START = _CLIENT_ISN + 1
_SERVER_START = _SERVER_ISN + 1
_REQUEST = b"get endpoint"
_RESPONSE = b"fixed reply"
_SERVER_END = _SERVER_START + len(_RESPONSE) + 1
_ACK_FIN = TCP_ACK | TCP_FIN
_RST_ACK = TCP_RST | TCP_ACK


def _frame(
    sequence: int = _CLIENT_START, acknowledgment: int = _SERVER_START, flags: int = TCP_ACK,
    payload: bytes = b"", *, window: int = 65535, mss: int | None = None,
) -> TcpFrame:
    return TcpFrame(
        bytes.fromhex("020000000001"), bytes.fromhex("020000000002"), "192.0.2.10", "192.0.2.2",
        40531, 8080, sequence, acknowledgment, flags, payload, window=window, maximum_segment_size=mss,
    )


class TcpServiceStateTests(unittest.TestCase):
    def setUp(self):
        self.classify = Mock(return_value=("complete", _RESPONSE))

    def _start(self, *, mss=None):
        transition = start_service_tcp(_frame(_CLIENT_ISN, 0, TCP_SYN, mss=mss), server_isn=_SERVER_ISN)
        self.assertIsNotNone(transition)
        self.assertIsNotNone(transition.session)
        return transition.session

    def _advance(self, session, frame, *, limit=MAX_TCP_SERVICE_REQUEST_BYTES):
        return advance_service_tcp(session, frame, classify_request=self.classify, request_limit=limit)

    def test_requires_exact_handshake_and_replies_to_classic_ecn_without_options(self):
        syn = _frame(_CLIENT_ISN, 0, TCP_SYN | TCP_ECE | TCP_CWR, mss=536)
        started = start_service_tcp(syn, server_isn=_SERVER_ISN)
        self.assertEqual(started.reply, TcpServiceReply(_SERVER_ISN, _CLIENT_START, TCP_SYN | TCP_ACK))
        self.assertFalse(started.session.established)
        self.assertEqual(self._advance(started.session, syn), started)
        self.assertEqual(self._advance(started.session, replace(syn, flags=TCP_SYN)), started)
        self.assertIsNone(self._advance(started.session, replace(syn, maximum_segment_size=537)))
        self.assertIsNone(self._advance(started.session, replace(syn, sequence=_CLIENT_ISN + 1)))
        self.assertIsNone(self._advance(started.session, _frame(sequence=_CLIENT_START + 1, payload=_REQUEST)))
        self.assertIsNone(self._advance(started.session, _frame(acknowledgment=_SERVER_ISN, payload=_REQUEST)))
        self.classify.assert_not_called()
        established = self._advance(started.session, _frame())
        self.assertTrue(established.session.established)
        self.assertIsNone(established.reply)
        self.assertIsNone(self._advance(established.session, syn))
        self.classify.assert_not_called()

    def test_refuses_syn_data_and_unsupported_flags_or_inputs(self):
        syn = _frame(_CLIENT_ISN, 0, TCP_SYN)
        for invalid in (
            replace(syn, payload=b"early"), replace(syn, flags=TCP_SYN | TCP_ECE),
            replace(syn, flags=TCP_SYN | TCP_ACK), replace(syn, acknowledgment=4),
            replace(syn, maximum_segment_size=True), replace(syn, window=True),
            replace(syn, sequence=2**32),
        ):
            with self.subTest(invalid=invalid):
                self.assertIsNone(start_service_tcp(invalid, server_isn=_SERVER_ISN))
        self.assertIsNone(start_service_tcp(syn, server_isn=False))
        session = self._start()
        self.assertIsNone(self._advance(session, _frame(flags=TCP_ACK | TCP_URG, payload=_REQUEST)))
        self.assertIsNone(self._advance(session, _frame(payload=_REQUEST), limit=True))
        self.assertIsNone(self._advance(session, _frame(payload=_REQUEST), limit=MAX_TCP_SERVICE_REQUEST_BYTES + 1))
        self.classify.assert_not_called()

    def test_accumulates_in_order_and_only_cumulatively_acks_duplicates_and_future_data(self):
        self.classify.side_effect = [("more", None), ("complete", _RESPONSE)]
        first = _frame(payload=_REQUEST[:4])
        middle = self._advance(self._start(), first)
        self.assertTrue(middle.session.established)
        self.assertEqual(middle.reply, TcpServiceReply(_SERVER_START, _CLIENT_START + 4, TCP_ACK))
        self.assertEqual(self._advance(middle.session, first), middle)
        future = _frame(sequence=_CLIENT_START + 5, payload=_REQUEST[4:])
        self.assertEqual(self._advance(middle.session, future), middle)
        self.classify.assert_called_once_with(_REQUEST[:4])

        last = _frame(sequence=_CLIENT_START + 4, flags=TCP_ACK | TCP_PSH, payload=_REQUEST[4:])
        complete = self._advance(middle.session, last)
        self.assertEqual(complete.reply, TcpServiceReply(
            _SERVER_START, _CLIENT_START + len(_REQUEST), _ACK_FIN | TCP_PSH, _RESPONSE,
        ))
        self.classify.assert_called_with(_REQUEST)
        self.assertEqual(self.classify.call_count, 2)
        coalesced = replace(first, payload=_REQUEST)
        self.assertEqual(self._advance(complete.session, coalesced), complete)
        self.assertEqual(self.classify.call_count, 2)

    def test_retries_matching_request_bytes_at_original_offsets(self):
        request = _frame(payload=_REQUEST)
        complete = self._advance(self._start(), request)
        for retry in (
            request, replace(request, flags=TCP_ACK | TCP_PSH), replace(request, payload=_REQUEST[:4]),
            replace(request, sequence=_CLIENT_START + 4, payload=_REQUEST[4:]),
        ):
            with self.subTest(retry=retry):
                self.assertEqual(self._advance(complete.session, retry), complete)
        for invalid in (
            replace(request, payload=b"different"), replace(request, sequence=_CLIENT_START + 1),
            replace(request, flags=_ACK_FIN), replace(request, payload=_REQUEST + b"more"),
        ):
            with self.subTest(invalid=invalid):
                self.assertIsNone(self._advance(complete.session, invalid))
        self.classify.assert_called_once_with(_REQUEST)

    def test_retries_only_witnessed_unacknowledged_suffix_within_latest_observed_window(self):
        request = _frame(payload=_REQUEST)
        complete = self._advance(self._start(), request)
        next_client = _CLIENT_START + len(_REQUEST)
        short = replace(request, window=len(_RESPONSE))
        pending = self._advance(complete.session, short)
        self.assertEqual(pending, TcpServiceTransition(complete.session, None))
        self.assertEqual(self._advance(pending.session, request), complete)

        reply_progress = 2
        partial_ack = self._advance(complete.session, _frame(next_client, _SERVER_START + reply_progress))
        self.assertIsNone(partial_ack.reply)
        expected = TcpServiceReply(_SERVER_START + reply_progress, next_client, _ACK_FIN | TCP_PSH, _RESPONSE[reply_progress:])
        self.assertEqual(self._advance(partial_ack.session, request), TcpServiceTransition(partial_ack.session, expected))
        pending = self._advance(partial_ack.session, short)
        self.assertEqual(pending, TcpServiceTransition(partial_ack.session, None))
        remaining = len(_RESPONSE) - reply_progress + 1
        retry = replace(request, acknowledgment=_SERVER_START + reply_progress, window=remaining)
        self.assertEqual(self._advance(pending.session, retry), TcpServiceTransition(partial_ack.session, expected))
        fin_only = replace(request, acknowledgment=_SERVER_END - 1, window=1)
        self.assertEqual(self._advance(partial_ack.session, fin_only).reply,
                         TcpServiceReply(_SERVER_END - 1, next_client, _ACK_FIN))
        full_ack = replace(request, acknowledgment=_SERVER_END, window=0)
        self.assertEqual(self._advance(partial_ack.session, full_ack).reply,
                         TcpServiceReply(_SERVER_END, next_client, TCP_ACK))
        self.classify.assert_called_once_with(_REQUEST)

    def test_bounds_reply_by_window_and_advertised_or_default_mss(self):
        for mss, window, payload in (
            (len(_RESPONSE) - 1, 65535, _RESPONSE),
            (None, 65535, b"x" * 537),
            (None, len(_RESPONSE), _RESPONSE),
            (1460, 0, _RESPONSE),
        ):
            with self.subTest(mss=mss, window=window, length=len(payload)):
                self.classify.return_value = "complete", payload
                refused = self._advance(self._start(mss=mss), _frame(payload=_REQUEST, window=window))
                self.assertIsNone(refused.session)
                self.assertEqual(refused.reply, TcpServiceReply(_SERVER_START, _CLIENT_START + len(_REQUEST), _RST_ACK))

        self.classify.return_value = "complete", _RESPONSE
        accepted = self._advance(
            self._start(mss=len(_RESPONSE)), _frame(payload=_REQUEST, window=len(_RESPONSE) + 1),
        )
        self.assertEqual(accepted.reply.payload, _RESPONSE)

    def test_overrun_invalid_request_and_second_request_do_not_emit_a_response_body(self):
        limit = 4
        refused = self._advance(self._start(), _frame(payload=_REQUEST), limit=limit)
        self.assertEqual(refused, TcpServiceTransition(None, TcpServiceReply(_SERVER_START, _CLIENT_START, _RST_ACK)))
        self.classify.assert_not_called()

        self.classify.return_value = "invalid", None
        refused = self._advance(self._start(), _frame(payload=_REQUEST))
        self.assertEqual(refused, TcpServiceTransition(
            None, TcpServiceReply(_SERVER_START, _CLIENT_START + len(_REQUEST), _RST_ACK),
        ))

        self.classify.return_value = "complete", _RESPONSE
        complete = self._advance(self._start(), _frame(payload=_REQUEST))
        refused = self._advance(complete.session, _frame(_CLIENT_START + len(_REQUEST), _SERVER_END, payload=b"another"))
        self.assertEqual(refused, TcpServiceTransition(
            None, TcpServiceReply(_SERVER_END, _CLIENT_START + len(_REQUEST), _RST_ACK),
        ))
        self.assertEqual(self.classify.call_count, 2)

    def test_client_half_close_and_wrap_in_both_sequence_spaces(self):
        maximum = 2**32 - 1
        started = start_service_tcp(_frame(maximum - 1, 0, TCP_SYN), server_isn=maximum)
        self.assertEqual(started.reply, TcpServiceReply(maximum, maximum, TCP_SYN | TCP_ACK))
        self.classify.return_value = "complete", b"ok"
        request = _frame(maximum, 0, _ACK_FIN, b"ab")
        sent = self._advance(started.session, request)
        self.assertEqual(sent.reply, TcpServiceReply(0, 2, _ACK_FIN | TCP_PSH, b"ok"))
        self.assertEqual(self._advance(sent.session, replace(request, sequence=0, payload=b"b")), sent)
        self.assertIsNone(self._advance(sent.session, _frame(2, 4)))
        self.assertEqual(self._advance(sent.session, _frame(2, 3)), TcpServiceTransition(None, None))

    def test_premature_fin_and_exact_reset_close_without_synthesizing_data(self):
        waiting = self._advance(self._start(), _frame(flags=_ACK_FIN))
        self.assertEqual(waiting.reply, TcpServiceReply(_SERVER_START, _CLIENT_START + 1, _ACK_FIN))
        self.assertEqual(self._advance(waiting.session, _frame(flags=_ACK_FIN)), waiting)
        self.assertEqual(self._advance(waiting.session, _frame(_CLIENT_START + 1, _SERVER_START + 1)),
                         TcpServiceTransition(None, None))
        self.classify.assert_not_called()

        established = self._advance(self._start(), _frame())
        self.assertIsNone(self._advance(established.session, _frame(_CLIENT_START + 1, 0, TCP_RST)))
        self.assertIsNone(self._advance(established.session, _frame(acknowledgment=_SERVER_START + 1, flags=_RST_ACK)))
        self.assertEqual(self._advance(established.session, _frame(flags=_RST_ACK)), TcpServiceTransition(None, None))

    def test_separate_client_fin_gets_exact_final_ack_and_bounded_retry_state(self):
        sent = self._advance(self._start(), _frame(payload=_REQUEST))
        client_next = _CLIENT_START + len(_REQUEST)
        waiting = self._advance(sent.session, _frame(client_next, _SERVER_END))
        self.assertIsNotNone(waiting.session)
        self.assertIsNone(waiting.reply)
        fin = _frame(client_next, _SERVER_END, _ACK_FIN)
        completed = self._advance(waiting.session, fin)
        self.assertTrue(completed.session.closed)
        self.assertEqual(completed.reply, TcpServiceReply(_SERVER_END, client_next + 1, TCP_ACK))
        self.assertEqual(self._advance(completed.session, fin), completed)
        for invalid in (
            replace(fin, sequence=client_next + 1), replace(fin, acknowledgment=_SERVER_END - 1),
            replace(fin, payload=b"new"), _frame(payload=_REQUEST), _frame(_CLIENT_ISN, 0, TCP_SYN),
        ):
            with self.subTest(invalid=invalid):
                self.assertIsNone(self._advance(completed.session, invalid))
        self.classify.assert_called_once_with(_REQUEST)

    def test_separate_client_fin_before_complete_reply_ack_retains_final_ack_after_pure_ack(self):
        sent = self._advance(self._start(), _frame(payload=_REQUEST))
        client_next = _CLIENT_START + len(_REQUEST)
        fin = _frame(client_next, _SERVER_END - 2, _ACK_FIN)
        pending = self._advance(sent.session, fin)
        self.assertFalse(pending.session.closed)
        final_ack = TcpServiceReply(_SERVER_END, client_next + 1, TCP_ACK)
        self.assertEqual(pending.reply, final_ack)
        self.assertEqual(self._advance(pending.session, fin), pending)
        completed = self._advance(pending.session, _frame(client_next + 1, _SERVER_END))
        self.assertTrue(completed.session.closed)
        self.assertIsNone(completed.reply)
        self.assertEqual(self._advance(completed.session, fin), TcpServiceTransition(completed.session, final_ack))
        self.classify.assert_called_once_with(_REQUEST)


if __name__ == "__main__":
    unittest.main()
