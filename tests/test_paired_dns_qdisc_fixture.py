# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import ExitStack
from io import BytesIO
from itertools import count
import socket
import sys
from types import ModuleType
import unittest
from unittest.mock import MagicMock, Mock, patch

from chameleon import paired_dns_measurement_receipts as receipts
from fixtures import paired_dns_measurement as legacy, paired_dns_qdisc_measurement as fixture
from test_paired_dns_measurement_fixture import _bound_client


_WORKLOAD_MODULE = "chameleon.paired_dns_guest_workload"
_LOCAL = (fixture.ANALYSIS_ADDRESS, fixture.TERMINAL_CLIENT_PORT)
_PEER = (fixture.SIMULATOR_ADDRESS, fixture.DNS_PORT)
_STDOUT = b"retained workload stdout\n"


def _client():
    client = MagicMock()
    client.__enter__.return_value = client
    client.getsockname.return_value = _LOCAL
    client.getpeername.return_value = _PEER
    client.send.side_effect = len
    return client


def _workload(result=0):
    def run(arguments, *, output):
        output.write(_STDOUT)
        return result

    module = ModuleType(_WORKLOAD_MODULE)
    module.main = Mock(side_effect=run)
    return module


class PairedDnsQdiscFixtureTests(unittest.TestCase):
    def test_runs_original_eight_attempts_and_preserves_stdout_before_terminal_send(self):
        baseline_output = BytesIO()
        with (
            patch.object(legacy, "monotonic_ns", side_effect=count(10_000).__next__),
            patch.object(socket, "socket", side_effect=[_bound_client(index)[0] for index in range(legacy.ATTEMPT_COUNT)]),
        ):
            self.assertEqual(legacy.main([], output=baseline_output), 0)

        output = BytesIO()
        clients = [_bound_client(index)[0] for index in range(legacy.ATTEMPT_COUNT)]
        terminal = _client()

        def create(*_):
            if clients:
                return clients.pop(0)
            self.assertEqual(output.getvalue(), baseline_output.getvalue())
            return terminal

        with (
            patch.dict(sys.modules, {_WORKLOAD_MODULE: legacy}),
            patch.object(legacy, "monotonic_ns", side_effect=count(10_000).__next__),
            patch.object(fixture, "monotonic_ns", side_effect=count(20_000).__next__),
            patch.object(socket, "socket", side_effect=create) as opened,
        ):
            self.assertEqual(fixture.main([], output=output), 0)
        self.assertEqual(opened.call_count, legacy.ATTEMPT_COUNT + 1)
        self.assertEqual(output.getvalue(), baseline_output.getvalue())
        terminal.bind.assert_called_once_with(_LOCAL)
        terminal.connect.assert_called_once_with(_PEER)
        terminal.send.assert_called_once_with(fixture.build_query(fixture.TERMINAL_TRANSACTION_ID))
        terminal.recv.assert_not_called()
        terminal.recvfrom.assert_not_called()
        terminal.listen.assert_not_called()
        terminal.__exit__.assert_called_once()

    def test_failed_legacy_workload_or_unreviewed_arguments_never_create_terminal_socket(self):
        for status, arguments in ((1, []), (False, []), (0, ["unexpected"])):
            with self.subTest(status=status, arguments=arguments):
                module, output = _workload(status), BytesIO()
                with patch.dict(sys.modules, {_WORKLOAD_MODULE: module}), patch.object(socket, "socket") as opened:
                    self.assertEqual(fixture.main(arguments, output=output), 1)
                self.assertEqual(output.getvalue(), _STDOUT)
                module.main.assert_called_once_with(arguments, output=output)
                opened.assert_not_called()

    def test_transport_errors_and_endpoint_mismatch_keep_the_original_stdout(self):
        for method, observed, expected_sends in (
            ("bind", PermissionError("unavailable"), 0), ("connect", ConnectionRefusedError("unavailable"), 0),
            ("getsockname", lambda: (_LOCAL[0], _LOCAL[1] + 1), 0),
            ("getpeername", lambda: (_PEER[0], _PEER[1] + 1), 0),
            ("send", TimeoutError("send deadline"), 1), ("send", lambda data: len(data) - 1, 1),
        ):
            with self.subTest(method=method, observed=observed):
                output, client = BytesIO(), _client()
                getattr(client, method).side_effect = observed
                with (
                    patch.dict(sys.modules, {_WORKLOAD_MODULE: _workload()}),
                    patch.object(socket, "socket", return_value=client) as opened,
                ):
                    self.assertEqual(fixture.main([], output=output), 1)
                opened.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)
                self.assertEqual(client.send.call_count, expected_sends)
                self.assertEqual(output.getvalue(), _STDOUT)
                client.__exit__.assert_called_once()

    def test_one_absolute_budget_rejects_expiry_before_or_after_the_only_send(self):
        window = fixture._TERMINAL_WINDOW_NS
        for times, expected_sends in (((0, 1, 2, window), 0), ((0, 1, 2, 3, window), 1)):
            with self.subTest(times=times):
                output, client = BytesIO(), _client()
                with (
                    patch.dict(sys.modules, {_WORKLOAD_MODULE: _workload()}),
                    patch.object(socket, "socket", return_value=client),
                    patch.object(fixture, "monotonic_ns", side_effect=times),
                ):
                    self.assertEqual(fixture.main([], output=output), 1)
                self.assertEqual(output.getvalue(), _STDOUT)
                self.assertEqual(client.send.call_count, expected_sends)
                budgets = [call.args[0] for call in client.settimeout.call_args_list]
                self.assertTrue(0 < min(budgets) <= max(budgets) < 0.5)
                self.assertEqual(budgets, sorted(budgets, reverse=True))
                client.__exit__.assert_called_once()

    def test_sends_exactly_one_datagram_between_owned_loopback_ports(self):
        address = "127.0.0.1"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind((address, 0))
            receiver.settimeout(1.0)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as port_probe:
                port_probe.bind((address, 0))
                source = port_probe.getsockname()
            with (
                patch.dict(sys.modules, {_WORKLOAD_MODULE: _workload()}),
                patch.multiple(fixture, ANALYSIS_ADDRESS=address, SIMULATOR_ADDRESS=address,
                               TERMINAL_CLIENT_PORT=source[1], DNS_PORT=receiver.getsockname()[1]),
            ):
                self.assertEqual(fixture.main([], output=BytesIO()), 0)
            self.assertEqual(receiver.recvfrom(512), (fixture.build_query(fixture.TERMINAL_TRANSACTION_ID), source))
            receiver.setblocking(False)
            with self.assertRaises(BlockingIOError):
                receiver.recvfrom(512)

    def test_real_workload_sends_all_eight_cutoff_queries_before_the_terminal_query(self):
        address = "127.0.0.1"
        output = BytesIO()
        with ExitStack() as sockets:
            receiver = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            receiver.bind((address, 0))
            receiver.settimeout(1.0)
            receiver_port = receiver.getsockname()[1]
            clients = []
            sources = []
            for _ in range(legacy.ATTEMPT_COUNT + 1):
                channel = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                channel.bind((address, 0))
                source = channel.getsockname()
                # Keep the port reserved throughout. The fixture's expected bind must match it.
                client = MagicMock(wraps=channel)
                client.bind.side_effect = lambda requested, source=source: self.assertEqual(requested, source)
                client.__enter__.return_value = client
                client.__exit__.side_effect = channel.__exit__
                clients.append(client)
                sources.append(source)
            schedule = tuple((source[1], legacy.attempt_identity(index)[1]) for index, source in enumerate(sources[:-1]))

            # The listener stays bound and queues the nine sends without replying.
            with (
                patch.dict(sys.modules, {_WORKLOAD_MODULE: legacy}),
                patch.multiple(legacy, ANALYSIS_ADDRESS=address, SIMULATOR_ADDRESS=address, DNS_PORT=receiver_port),
                patch.object(legacy, "attempt_identity", side_effect=schedule.__getitem__),
                patch.multiple(fixture, ANALYSIS_ADDRESS=address, SIMULATOR_ADDRESS=address, DNS_PORT=receiver_port,
                               TERMINAL_CLIENT_PORT=sources[-1][1]),
                patch.object(socket, "socket", side_effect=clients) as opened,
            ):
                self.assertEqual(fixture.main([], output=output), 0)
            self.assertEqual(opened.call_count, len(sources))
            transactions = [txid for _, txid in schedule] + [fixture.TERMINAL_TRANSACTION_ID]
            received = [receiver.recvfrom(512) for _ in sources]
            self.assertEqual(received, [(fixture.build_query(txid), source) for txid, source in zip(transactions, sources, strict=True)])
            receiver.setblocking(False)
            with self.assertRaises(BlockingIOError):
                receiver.recvfrom(512)

        # Validate canonical original rows against the test's actual ephemeral source ports.
        with patch.object(receipts, "attempt_identity", side_effect=schedule.__getitem__):
            decoded = receipts.decode_paired_dns_measurement_receipts(output.getvalue())
        self.assertEqual((decoded.terminal.attempts, decoded.reported_exit_code, decoded.terminal.error), (8, 0, None))
        for index, (attempt, (port, txid)) in enumerate(zip(decoded.attempts, schedule, strict=True)):
            self.assertEqual((attempt.index, attempt.client_port, attempt.transaction_id), (index, port, txid))
            self.assertEqual((attempt.outcome, attempt.reply), ("deadline", None))
            self.assertEqual(attempt.receive_cutoff_ns - attempt.send_started_ns, legacy.ATTEMPT_WINDOW_NS)
            self.assertGreaterEqual(attempt.observed_ns, attempt.receive_cutoff_ns)
