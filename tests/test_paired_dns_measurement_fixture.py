# SPDX-License-Identifier: GPL-3.0-or-later

from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from errno import EMSGSIZE
from io import BytesIO
from itertools import count
import json
import select
import socket
from time import monotonic_ns
import unittest
from unittest.mock import MagicMock, patch

from chameleon.network_service_wire import dns_reply
from fixtures import paired_dns_measurement as fixture


_ORIGIN = 9_000_000_000_000
_PEER = (fixture.SIMULATOR_ADDRESS, fixture.DNS_PORT)


def _bound_client(index):
    port, transaction = fixture.attempt_identity(index)
    channel = MagicMock()
    channel.__enter__.return_value = channel
    channel.getsockname.return_value = (fixture.ANALYSIS_ADDRESS, port)
    channel.getpeername.return_value = _PEER
    channel.send.side_effect = len
    channel.recvfrom.return_value = (b"", _PEER)
    return channel, port, transaction


class LiveLoopbackProbeTests(unittest.TestCase):
    @staticmethod
    def owned_udp_pair(stack):
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        server = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.bind(("127.0.0.1", 0))
        server.bind(("127.0.0.1", 0))
        server.settimeout(2.0)
        client.connect(server.getsockname())
        return client, server

    def test_actual_local_reply_records_exact_bytes_and_monotonic_brackets(self):
        _, transaction = fixture.attempt_identity(0)
        expected_query = fixture.build_query(transaction)
        reply = dns_reply(expected_query, response="address", answer_address=fixture.SIMULATOR_ADDRESS)
        with ExitStack() as stack:
            client, server = self.owned_udp_pair(stack)
            local, peer = client.getsockname(), server.getsockname()

            def echo():
                query, source = server.recvfrom(512)
                self.assertEqual((query, source), (expected_query, local))
                self.assertEqual(server.sendto(reply, source), len(reply))

            worker = stack.enter_context(ThreadPoolExecutor(max_workers=1))
            replied = worker.submit(echo)
            row = fixture._observe_attempt(client, index=0, client_port=local[1], transaction_id=transaction,
                                           peer=peer, origin_ns=monotonic_ns())
            replied.result(timeout=2.0)
            server.setblocking(False)
            with self.assertRaises(BlockingIOError):
                server.recvfrom(512)
        self.assertEqual(row[:3], [0, local[1], transaction])
        sent, written, cutoff, waited, observed = row[3:8]
        self.assertTrue(0 <= sent <= written <= waited <= observed < cutoff)
        self.assertEqual(cutoff - sent, fixture.ATTEMPT_WINDOW_NS)
        self.assertEqual(row[8:], ["datagram", b64encode(reply).decode("ascii")])

    def test_elapsed_retry_polls_the_real_queue_after_an_early_timeout(self):
        cutoff = fixture.ATTEMPT_WINDOW_NS
        for queued in (True, False):
            for expired_before_rearm in (True, False):
                with self.subTest(queued=queued, before_rearm=expired_before_rearm), ExitStack() as stack:
                    client, server = self.owned_udp_pair(stack)
                    channel = MagicMock(wraps=client)
                    clock = [0]

                    def receive(limit):
                        if channel.recvfrom.call_count == 1:
                            if queued:
                                server.sendto(b"late", client.getsockname())
                                self.assertTrue(select.select([client], [], [], 2)[0])
                            clock[:] = [cutoff - 2, cutoff if expired_before_rearm else cutoff - 1, cutoff]
                            raise TimeoutError
                        self.assertEqual(client.gettimeout(), 0)
                        return client.recvfrom(limit)

                    def now():
                        return _ORIGIN + (clock.pop(0) if len(clock) > 1 else clock[0])

                    channel.recvfrom.side_effect = receive
                    with patch.object(fixture, "monotonic_ns", side_effect=now):
                        result = fixture._receive(channel, server.getsockname(), _ORIGIN, cutoff)
                    self.assertEqual(channel.recvfrom.call_count, 2)
                    self.assertEqual(result, (0, cutoff, "late", "bGF0ZQ==") if queued else (0, cutoff, "deadline", None))

    def test_actual_silence_requires_elapsed_receive_cutoff_and_sends_once(self):
        _, transaction = fixture.attempt_identity(1)
        with ExitStack() as stack:
            client, server = self.owned_udp_pair(stack)
            local, peer = client.getsockname(), server.getsockname()
            row = fixture._observe_attempt(client, index=1, client_port=local[1], transaction_id=transaction,
                                           peer=peer, origin_ns=monotonic_ns())
            self.assertEqual(server.recvfrom(512), (fixture.build_query(transaction), local))
            server.setblocking(False)
            with self.assertRaises(BlockingIOError):
                server.recvfrom(512)
        self.assertLess(row[6], row[5])
        self.assertGreaterEqual(row[7], row[5])
        self.assertEqual(row[8:], ["deadline", None])


class PairedDnsMeasurementFixtureTests(unittest.TestCase):
    def test_writes_the_fixed_ordered_roster_using_fresh_connected_sockets(self):
        output = BytesIO()
        clients = [_bound_client(index) for index in range(fixture.ATTEMPT_COUNT)]
        with (
            patch.object(fixture, "monotonic_ns", side_effect=count(_ORIGIN).__next__),
            patch.object(fixture.socket, "socket", side_effect=[client for client, _, _ in clients]) as create,
        ):
            self.assertEqual(fixture.main([], output=output), 0)
        self.assertEqual(create.call_count, fixture.ATTEMPT_COUNT)
        raw_lines = output.getvalue().splitlines(keepends=True)
        header, *rows, terminal = (json.loads(raw) for raw in raw_lines)
        self.assertEqual(header, {"profile": fixture.PROFILE, "origin_ns": _ORIGIN})
        self.assertEqual(len(rows), fixture.ATTEMPT_COUNT)
        self.assertEqual(len({port for _, port, _ in clients}), fixture.ATTEMPT_COUNT)
        self.assertEqual(len({transaction for _, _, transaction in clients}), fixture.ATTEMPT_COUNT)
        for index, (row, (client, port, transaction)) in enumerate(zip(rows, clients, strict=True)):
            self.assertEqual(row[:3], [index, port, transaction])
            self.assertEqual(row[8:], ["datagram", ""])
            self.assertEqual(row[5] - row[3], fixture.ATTEMPT_WINDOW_NS)
            client.bind.assert_called_once_with((fixture.ANALYSIS_ADDRESS, port))
            client.connect.assert_called_once_with(_PEER)
            client.send.assert_called_once_with(fixture.build_query(transaction))
            client.recvfrom.assert_called_once_with(fixture.MAX_REPLY_BYTES + 1)
            client.__exit__.assert_called_once()
        self.assertEqual(terminal, {"attempts": fixture.ATTEMPT_COUNT, "end_ns": terminal["end_ns"],
                                    "error": None, "exit_code": 0})
        self.assertGreaterEqual(terminal["end_ns"], rows[-1][7])
        self.assertEqual(output.getvalue(), b"".join(fixture.encode_line(value) for value in [header, *rows, terminal]))

    def test_missing_first_receive_window_or_socket_error_is_not_silence(self):
        channel, _, _ = _bound_client(0)
        with patch.object(fixture, "monotonic_ns", return_value=_ORIGIN + 10):
            with self.assertRaisesRegex(fixture._MeasurementFailure, "receive"):
                fixture._receive(channel, _PEER, _ORIGIN, 10)
        channel.recvfrom.assert_not_called()
        channel.recvfrom.side_effect = [TimeoutError(), ConnectionRefusedError()]
        ticks = [_ORIGIN + n for n in (0, 0, 9, 10, 10)]
        with patch.object(fixture, "monotonic_ns", side_effect=ticks):
            with self.assertRaisesRegex(fixture._MeasurementFailure, "receive"):
                fixture._receive(channel, _PEER, _ORIGIN, 10)
        self.assertEqual(channel.recvfrom.call_count, 2)

    def test_early_socket_timeout_does_not_end_the_absolute_receive_window(self):
        self._clock_case(first_timeout=True, return_late=False)

    def test_reply_observed_at_cutoff_keeps_its_bytes_and_is_marked_late(self):
        self._clock_case(first_timeout=False, return_late=True)

    def _clock_case(self, *, first_timeout, return_late):
        channel, port, transaction = _bound_client(0)
        observed = _ORIGIN
        reads = 0

        def receive(maximum):
            nonlocal observed, reads
            self.assertEqual(maximum, fixture.MAX_REPLY_BYTES + 1)
            reads += 1
            if first_timeout and reads == 1:
                observed += 10
                raise TimeoutError
            observed = _ORIGIN + fixture.ATTEMPT_WINDOW_NS
            if return_late:
                return b"original", _PEER
            raise TimeoutError

        channel.recvfrom.side_effect = receive
        with patch.object(fixture, "monotonic_ns", side_effect=lambda: observed):
            row = fixture._observe_attempt(channel, index=0, client_port=port, transaction_id=transaction,
                                           peer=_PEER, origin_ns=_ORIGIN)
        expected = ["late", "b3JpZ2luYWw="] if return_late else ["deadline", None]
        self.assertEqual(row[8:], expected)
        self.assertEqual((row[7], reads), (row[5], 2 if first_timeout else 1))
        channel.send.assert_called_once_with(fixture.build_query(transaction))

    def test_invalid_socket_observations_end_the_fixture_without_an_attempt_row(self):
        cases = (
            ("setup", "bind", OSError("bind failed")),
            ("send", "send", lambda _: 0),
            ("receive", "recvfrom", ConnectionRefusedError("unobserved")),
            ("receive", "recvfrom", lambda _: (b"foreign", (_PEER[0], _PEER[1] + 1))),
            ("reply-size", "recvfrom", OSError(EMSGSIZE, "oversized datagram")),
            ("reply-size", "recvfrom", lambda _: (b"x" * (fixture.MAX_REPLY_BYTES + 1), _PEER)),
        )
        for reason, operation, observation in cases:
            with self.subTest(reason=reason, operation=operation, observation=observation):
                output = BytesIO()
                channel, _, _ = _bound_client(0)
                getattr(channel, operation).side_effect = observation
                with (
                    patch.object(fixture, "monotonic_ns", side_effect=count(_ORIGIN).__next__),
                    patch.object(fixture.socket, "socket", return_value=channel) as create,
                ):
                    self.assertEqual(fixture.main([], output=output), 1)
                create.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)
                _, terminal = (json.loads(line) for line in output.getvalue().splitlines())
                self.assertEqual((terminal["error"], terminal["attempts"], terminal["exit_code"]), (reason, 0, 1))
                channel.__exit__.assert_called_once()

    def test_unreviewed_arguments_and_exhausted_workload_never_send_a_query(self):
        with patch.object(fixture.socket, "socket") as create:
            output = BytesIO()
            self.assertEqual(fixture.main(["127.0.0.1"], output=output), 1)
        _, terminal = (json.loads(line) for line in output.getvalue().splitlines())
        self.assertEqual((terminal["error"], terminal["attempts"]), ("arguments", 0))
        create.assert_not_called()

        channel, port, transaction = _bound_client(0)
        almost_expired = _ORIGIN + fixture.WORKLOAD_LIMIT_NS - fixture.ATTEMPT_WINDOW_NS + 1
        with patch.object(fixture, "monotonic_ns", return_value=almost_expired):
            with self.assertRaisesRegex(fixture._MeasurementFailure, "workload-deadline"):
                fixture._observe_attempt(channel, index=0, client_port=port, transaction_id=transaction,
                                         peer=_PEER, origin_ns=_ORIGIN)
        channel.send.assert_not_called()
        channel.recvfrom.assert_not_called()
