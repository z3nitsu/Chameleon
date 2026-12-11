# SPDX-License-Identifier: GPL-3.0-or-later
"""TCP peer state tests over decoded frame values only."""

import unittest
from dataclasses import replace

from chameleon.network_frames import (
    TCP_ACK, TCP_CWR, TCP_ECE, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG, TcpFrame,
)
from chameleon.network_tcp_flow import TcpFlowTransition, advance_tcp_flow, start_tcp_flow

CLIENT, SERVER = 1000, 7000
MASK = 2**32 - 1


def tcp(sequence, flags, acknowledgment=0, payload=b""):
    return TcpFrame(
        source_mac=bytes.fromhex("020000000001"), destination_mac=bytes.fromhex("020000000002"),
        source_address="192.0.2.1", destination_address="198.51.100.2", source_port=40531, destination_port=40532,
        sequence=sequence, acknowledgment=acknowledgment, flags=flags, payload=payload,
    )


class TcpPeerFlowTests(unittest.TestCase):
    def step(self, flow, frame, *, reverse=False):
        result = advance_tcp_flow(flow, frame, reverse=reverse)
        self.assertIsInstance(result, TcpFlowTransition)
        return result.flow

    def handshake(self, *, client=CLIENT, server=SERVER, ecn=False):
        syn = TCP_SYN | (TCP_ECE | TCP_CWR if ecn else 0)
        syn_ack = TCP_SYN | TCP_ACK | (TCP_ECE if ecn else 0)
        flow = start_tcp_flow(tcp(client, syn))
        self.assertIsNotNone(flow)
        self.assertFalse(flow.established)
        waiting = self.step(flow, tcp(server, syn_ack, (client + 1) & MASK), reverse=True)
        self.assertFalse(waiting.established)
        established = self.step(waiting, tcp((client + 1) & MASK, TCP_ACK, (server + 1) & MASK))
        self.assertTrue(established.established)
        return established

    def test_only_plain_or_classic_ecn_empty_syn_can_open(self):
        for invalid in (
            tcp(CLIENT, TCP_ACK), tcp(CLIENT, TCP_SYN | TCP_ACK), tcp(CLIENT, TCP_SYN | TCP_ECE),
            tcp(CLIENT, TCP_SYN | TCP_FIN), tcp(CLIENT, TCP_SYN, 1), tcp(CLIENT, TCP_SYN, payload=b"early"),
            tcp(-1, TCP_SYN), tcp(MASK + 1, TCP_SYN), tcp(True, TCP_SYN), tcp(CLIENT, True),
            tcp(CLIENT, TCP_SYN, payload=bytearray()),
        ):
            with self.subTest(invalid=invalid):
                self.assertIsNone(start_tcp_flow(invalid))
        self.assertFalse(start_tcp_flow(tcp(CLIENT, TCP_SYN)).established)
        self.assertFalse(start_tcp_flow(tcp(CLIENT, TCP_SYN | TCP_ECE | TCP_CWR)).established)

    def test_handshake_requires_exact_direction_sequences_and_acknowledgments(self):
        opening = start_tcp_flow(tcp(CLIENT, TCP_SYN))
        for frame, reverse in (
            (tcp(SERVER, TCP_SYN | TCP_ACK, CLIENT + 1), False),
            (tcp(SERVER, TCP_SYN, 0), True),
            (tcp(SERVER, TCP_SYN | TCP_ACK, CLIENT), True),
            (tcp(SERVER, TCP_SYN | TCP_ACK, CLIENT + 1, b"early"), True),
            (tcp(SERVER, TCP_ACK, CLIENT + 1), True),
        ):
            with self.subTest(frame=frame, reverse=reverse):
                self.assertIsNone(advance_tcp_flow(opening, frame, reverse=reverse))
        waiting = self.step(opening, tcp(SERVER, TCP_SYN | TCP_ACK, CLIENT + 1), reverse=True)
        for seq, ack, reverse in ((CLIENT + 2, SERVER + 1, False), (CLIENT + 1, SERVER, False), (CLIENT + 1, SERVER + 1, True)):
            self.assertIsNone(advance_tcp_flow(waiting, tcp(seq, TCP_ACK, ack), reverse=reverse))
        self.assertTrue(self.step(waiting, tcp(CLIENT + 1, TCP_ACK | TCP_PSH, SERVER + 1, b"first")).established)
        self.assertFalse(waiting.established)
        self.assertFalse(opening.established)

    def test_retransmissions_match_original_sequences_and_refuse_simultaneous_open(self):
        opening = start_tcp_flow(tcp(CLIENT, TCP_SYN))
        self.assertEqual(self.step(opening, tcp(CLIENT, TCP_SYN)), opening)
        self.assertIsNone(advance_tcp_flow(opening, tcp(CLIENT + 1, TCP_SYN), reverse=False))
        self.assertIsNone(advance_tcp_flow(opening, tcp(SERVER, TCP_SYN), reverse=True))
        reply = tcp(SERVER, TCP_SYN | TCP_ACK, CLIENT + 1)
        waiting = self.step(opening, reply, reverse=True)
        self.assertEqual(self.step(waiting, reply, reverse=True), waiting)
        self.assertEqual(self.step(waiting, tcp(CLIENT, TCP_SYN)), waiting)
        self.assertIsNone(advance_tcp_flow(waiting, replace(reply, sequence=SERVER + 1), reverse=True))
        established = self.step(waiting, tcp(CLIENT + 1, TCP_ACK, SERVER + 1))
        self.assertEqual(self.step(established, reply, reverse=True), established)
        self.assertIsNone(advance_tcp_flow(established, tcp(CLIENT, TCP_SYN), reverse=False))
        closing = self.step(established, tcp(CLIENT + 1, TCP_ACK | TCP_FIN, SERVER + 1))
        self.assertIsNone(advance_tcp_flow(closing, reply, reverse=True))

    def test_classic_ecn_can_be_negotiated_or_fall_back_to_plain(self):
        opening = start_tcp_flow(tcp(CLIENT, TCP_SYN | TCP_ECE | TCP_CWR))
        self.assertEqual(self.step(opening, tcp(CLIENT, TCP_SYN)), opening)
        unsolicited = start_tcp_flow(tcp(CLIENT, TCP_SYN))
        self.assertIsNone(advance_tcp_flow(unsolicited, tcp(SERVER, TCP_SYN | TCP_ACK | TCP_ECE, CLIENT + 1), reverse=True))
        waiting = self.step(opening, tcp(SERVER, TCP_SYN | TCP_ACK, CLIENT + 1), reverse=True)
        ordinary = self.step(waiting, tcp(CLIENT + 1, TCP_ACK, SERVER + 1))
        ecn_ack = tcp(SERVER + 1, TCP_ACK | TCP_ECE, CLIENT + 1)
        self.assertIsNone(advance_tcp_flow(ordinary, ecn_ack, reverse=True))
        self.assertTrue(self.step(self.handshake(ecn=True), ecn_ack, reverse=True).established)

    def test_reset_can_retire_only_matching_setup(self):
        opening = start_tcp_flow(tcp(CLIENT, TCP_SYN))
        for wrong in (tcp(0, TCP_RST), tcp(0, TCP_RST | TCP_ACK, CLIENT), tcp(1, TCP_RST | TCP_ACK, CLIENT + 1),
                      tcp(0, TCP_RST | TCP_ACK, CLIENT + 1, b"unexpected")):
            self.assertIsNone(advance_tcp_flow(opening, wrong, reverse=True))
        self.assertIsNone(self.step(opening, tcp(0, TCP_RST | TCP_ACK, CLIENT + 1), reverse=True))
        waiting = self.step(opening, tcp(SERVER, TCP_SYN | TCP_ACK, CLIENT + 1), reverse=True)
        self.assertIsNone(advance_tcp_flow(waiting, tcp(CLIENT, TCP_RST), reverse=False))
        self.assertIsNone(self.step(waiting, tcp(CLIENT + 1, TCP_RST)))

    def test_established_traffic_allows_both_directions_and_guards_reset_sequence(self):
        flow = self.handshake()
        sent = self.step(flow, tcp(CLIENT + 1, TCP_ACK | TCP_PSH, SERVER + 1, b"message"))
        seen = self.step(sent, tcp(SERVER + 1, TCP_ACK | TCP_PSH, CLIENT + 8, b"reply"), reverse=True)
        older = self.step(seen, tcp(SERVER + 1, TCP_ACK, CLIENT + 1), reverse=True)
        self.assertEqual(older, seen)
        for wrong in (tcp(CLIENT + 1, TCP_RST), tcp(CLIENT + 8, TCP_RST | TCP_FIN),
                      tcp(CLIENT + 8, TCP_RST, payload=b"unexpected")):
            self.assertIsNone(advance_tcp_flow(seen, wrong, reverse=False))
        self.assertIsNone(self.step(seen, tcp(CLIENT + 8, TCP_RST)))
        self.assertIsNone(self.step(seen, tcp(SERVER + 1, TCP_RST | TCP_ACK, CLIENT + 8), reverse=True))

    def test_half_close_preserves_open_direction_and_closes_after_both_fin_acks(self):
        established = self.handshake()
        fin = tcp(CLIENT + 1, TCP_FIN | TCP_ACK | TCP_PSH, SERVER + 1, b"tail")
        first = self.step(established, fin)
        self.assertTrue(first.established)
        self.assertEqual(self.step(first, fin), first)
        self.assertIsNone(advance_tcp_flow(first, replace(fin, sequence=CLIENT + 2), reverse=False))
        self.assertIsNone(advance_tcp_flow(first, tcp(CLIENT + 6, TCP_ACK, SERVER + 1, b"late"), reverse=False))
        ambiguous = tcp(CLIENT + 4 + 2**31, TCP_ACK, SERVER + 1, b"x")
        self.assertIsNone(advance_tcp_flow(first, ambiguous, reverse=False))
        self.assertTrue(self.step(first, tcp(CLIENT + 2, TCP_ACK, SERVER + 1, b"ail")).established)
        other_data = tcp(SERVER + 1, TCP_ACK | TCP_PSH, CLIENT + 6, b"still open")
        half_closed = self.step(first, other_data, reverse=True)
        self.assertTrue(half_closed.established)
        other_fin = tcp(SERVER + 1 + len(other_data.payload), TCP_ACK | TCP_FIN, CLIENT + 6)
        closing = self.step(half_closed, other_fin, reverse=True)
        self.assertTrue(closing.established)
        self.assertFalse(closing.closed)
        self.assertFalse(self.step(closing, tcp(CLIENT + 7, TCP_ACK, other_fin.sequence + 1)).closed)
        self.assertFalse(self.step(closing, tcp(CLIENT + 6, TCP_ACK, other_fin.sequence + 2)).closed)
        closed = self.step(closing, tcp(CLIENT + 6, TCP_ACK, other_fin.sequence + 1))
        self.assertTrue(closed.closed)
        self.assertTrue(closed.established)

    def test_closed_flow_accepts_only_exact_close_retries_in_both_directions(self):
        flow = self.handshake()
        retained_fin = tcp(CLIENT + 1, TCP_FIN | TCP_ACK | TCP_PSH, SERVER + 1, b"cat")
        first = self.step(flow, retained_fin)
        empty_fin = tcp(CLIENT + 4, TCP_FIN | TCP_ACK, SERVER + 1)
        after_empty = self.step(first, empty_fin)
        self.assertEqual(after_empty, first)
        other_fin = tcp(SERVER + 1, TCP_FIN | TCP_ACK, CLIENT + 5, b"tip")
        closing = self.step(after_empty, other_fin, reverse=True)
        final_ack = tcp(CLIENT + 5, TCP_ACK, SERVER + 5)
        closed = self.step(closing, final_ack)
        self.assertTrue(closed.closed)
        self.assertNotIn("b'cat'", repr(closed))
        self.assertNotIn("b'tip'", repr(closed))

        for frame, reverse in (
            (final_ack, False), (tcp(SERVER + 5, TCP_ACK, CLIENT + 5), True),
            (retained_fin, False), (replace(retained_fin, acknowledgment=SERVER + 5), False),
            (other_fin, True), (replace(other_fin, flags=TCP_FIN | TCP_ACK | TCP_PSH), True),
            (empty_fin, False), (replace(empty_fin, acknowledgment=SERVER + 5), False),
            (tcp(SERVER + 4, TCP_FIN | TCP_ACK, CLIENT + 5), True),
        ):
            with self.subTest(frame=frame, reverse=reverse):
                self.assertIs(self.step(closed, frame, reverse=reverse), closed)

        for frame, reverse in (
            (replace(retained_fin, sequence=CLIENT + 2, payload=b"at"), False), (replace(retained_fin, payload=b"cax"), False),
            (replace(retained_fin, sequence=CLIENT + 3), False), (replace(retained_fin, acknowledgment=SERVER + 2), False),
            (replace(other_fin, payload=b"TIP"), True), (replace(other_fin, acknowledgment=CLIENT + 4), True),
            (tcp(CLIENT + 5, TCP_FIN | TCP_ACK, SERVER + 5), False),
            (tcp(CLIENT + 4, TCP_FIN | TCP_ACK | TCP_PSH, SERVER + 5), False),
            (replace(final_ack, payload=b"unexpected"), False), (replace(final_ack, flags=TCP_ACK | TCP_ECE), False),
            (replace(final_ack, sequence=True), False), (replace(final_ack, flags=TCP_RST | TCP_ACK), False),
            (tcp(CLIENT, TCP_SYN), False), (tcp(SERVER, TCP_RST), True),
            (replace(other_fin, flags=TCP_FIN), True),
        ):
            with self.subTest(frame=frame, reverse=reverse):
                self.assertIsNone(advance_tcp_flow(closed, frame, reverse=reverse))

    def test_handshake_fin_and_acknowledgment_work_across_sequence_wrap(self):
        flow = self.handshake(client=MASK - 1, server=MASK, ecn=True)
        fin = tcp(MASK, TCP_ACK | TCP_FIN, 0, b"x")
        first = self.step(flow, fin)
        opposing_fin = tcp(0, TCP_ACK | TCP_FIN, 1, b"y")
        closing = self.step(first, opposing_fin, reverse=True)
        self.assertTrue(closing.established)
        final_ack = tcp(1, TCP_ACK | TCP_ECE, 2)
        closed = self.step(closing, final_ack)
        self.assertTrue(closed.closed)
        self.assertIs(self.step(closed, final_ack), closed)
        self.assertIs(self.step(closed, replace(fin, acknowledgment=2, flags=TCP_ACK | TCP_FIN | TCP_CWR)), closed)
        self.assertIs(self.step(closed, tcp(0, TCP_ACK | TCP_FIN, 2)), closed)
        self.assertIs(self.step(closed, opposing_fin, reverse=True), closed)

    def test_unsupported_established_control_flags_fail_closed(self):
        flow = self.handshake()
        for flags in (0, TCP_FIN, TCP_PSH, TCP_ACK | TCP_URG, TCP_ACK | 0x100, TCP_ACK | TCP_SYN | TCP_RST):
            with self.subTest(flags=flags):
                self.assertIsNone(advance_tcp_flow(flow, tcp(CLIENT + 1, flags, SERVER + 1), reverse=False))
        self.assertIsNone(advance_tcp_flow(flow, tcp(CLIENT + 1, TCP_ACK, SERVER + 1), reverse=1))
