# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise fixed DNS probe enrollment, guest I/O and console bytes offline."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import socket
from struct import unpack
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from chameleon import dns_frontend_probe as worker
from chameleon.config import read_json_object
from chameleon.dns_frontend_probe_console import (
    DNS_FRONTEND_RESULT_PREFIX, DnsFrontendProbeConsoleError, encode_dns_frontend_result, verify_dns_frontend_console,
)
from chameleon.dns_frontend_probe_enrollment import (
    MAX_DNS_FRONTEND_PROBE_BYTES, DnsFrontendProbeEnrollmentError, compile_dns_frontend_probe, decode_dns_frontend_probe,
    require_dns_probe_routes,
)
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_environment import validate_network_environment
from chameleon.scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES, expected_scoped_route_readiness


_MAC = "02:00:00:00:00:01"
_DNS_REQUEST_QUESTION = b"\x07fixture\x04test\x00\x00\x01\x00\x01"
_EXAMPLE = Path(__file__).resolve().parents[1] / "examples/networks/udp-peer.json"


class DnsFrontendProbeTests(unittest.TestCase):
    def setUp(self):
        self.settings = read_json_object(_EXAMPLE)
        self.settings["allow"] = []
        self.settings["machines"][1]["world"]["network"]["dns"]["response"] = "nxdomain"
        self.plan = validate_network_environment(self.settings)
        self.probe = self.compile()
        self.routes = compile_scoped_guest_routes(self.plan, "sender", _MAC)

    def compile(self, plan=None, machine="sender", instance="alpha"):
        return compile_dns_frontend_probe(self.plan if plan is None else plan, machine, _MAC, instance_id=instance)

    def test_fixed_question_and_exact_address_or_nxdomain_from_selected_frontend(self):
        address = self.probe
        nxdomain = self.compile(machine="receiver", instance="beta")
        for probe, endpoint, reply_flags, answer in (
            (address, "192.0.2.53", 0x8400, bytes.fromhex("c00c000100010000001e0004c0000235")),
            (nxdomain, "198.51.100.53", 0x8403, b""),
        ):
            with self.subTest(response=probe.response):
                self.assertEqual(probe.frontend_address, endpoint)
                self.assertEqual(unpack("!6H", probe.query[:12]), (probe.transaction_id, 0, 1, 0, 0, 0))
                self.assertEqual(probe.query[12:], _DNS_REQUEST_QUESTION)
                self.assertEqual(unpack("!6H", probe.expected_reply[:12]), (probe.transaction_id, reply_flags, 1, int(bool(answer)), 0, 0))
                self.assertEqual(probe.expected_reply[12:], _DNS_REQUEST_QUESTION + answer)
                self.assertTrue(49152 <= probe.source_port <= 65535)
                self.assertEqual(decode_dns_frontend_probe(probe.canonical_json), probe)
                self.assertEqual(probe.sha256, sha256(probe.canonical_json).hexdigest())

    def test_identical_addresses_can_have_distinct_instance_and_route_derived_udp_tuples(self):
        alpha, beta = self.probe, self.compile(instance="beta")
        alternate_mac = compile_dns_frontend_probe(self.plan, "sender", "02:00:00:00:00:02", instance_id="alpha")
        self.assertEqual(alpha, self.compile())
        self.assertEqual((alpha.local_address, alpha.frontend_address), (beta.local_address, beta.frontend_address))
        self.assertEqual(alpha.routes_sha256, beta.routes_sha256)
        self.assertNotEqual(alpha.routes_sha256, alternate_mac.routes_sha256)
        self.assertEqual(len({(item.source_port, item.transaction_id) for item in (alpha, beta, alternate_mac)}), 3)
        self.assertEqual(alpha.query[2:], beta.query[2:])

    def test_sidecar_refuses_rebound_tuple_fields_or_noncanonical_envelope(self):
        canonical = self.probe.canonical_json
        original = json.loads(canonical)
        for changes in (dict(version=True), dict(source_port=1), dict(transaction_id=True),
                        dict(frontend_address="1.1.1.1"), dict(extra="hidden"), dict(instance_id="Upper")):
            raw = json.dumps(original | changes, sort_keys=True, separators=(",", ":")).encode()
            with self.subTest(changes=changes), self.assertRaises(DnsFrontendProbeEnrollmentError):
                decode_dns_frontend_probe(raw)
        for raw in (canonical + b"\n", b'{"version":1,' + canonical[1:], b" " * (MAX_DNS_FRONTEND_PROBE_BYTES + 1), bytearray(canonical)):
            with self.subTest(extent=len(raw)), self.assertRaises(DnsFrontendProbeEnrollmentError):
                decode_dns_frontend_probe(raw)

    def test_only_dns_target_allowed_even_if_other_route_sidecar_digest_is_correct(self):
        require_dns_probe_routes(self.probe, self.routes)
        extra = replace(self.routes, destinations=(*self.routes.destinations, "198.51.100.10"))
        with self.assertRaisesRegex(DnsFrontendProbeEnrollmentError, "only its frontend"):
            require_dns_probe_routes(replace(self.probe, routes_sha256=extra.sha256), extra)
        wrong_route = replace(self.routes, machine_id="foreign")
        with self.assertRaises(DnsFrontendProbeEnrollmentError):
            require_dns_probe_routes(replace(self.probe, routes_sha256=wrong_route.sha256), wrong_route)

    def test_compile_refuses_shaping_http_and_incoming_or_outgoing_peer_grants(self):
        shaped = deepcopy(self.settings)
        shaped["machines"][0]["world"]["network"]["latency_ms"] = 1
        http = deepcopy(self.settings)
        http["machines"][0]["world"]["network"]["http"] = {"enabled": True, "status_code": 200}
        http["machines"][0]["http"] = "fixture-http"
        http["services"].append({"id": "fixture-http", "kind": "http", "frontends": [
            {"network": "sender-segment", "address": "192.0.2.80"},
        ]})
        for source, destination in (("sender", "receiver"), ("receiver", "sender")):
            grants = deepcopy(self.settings)
            grants["allow"] = [{"source": source, "destination": destination, "protocol": "udp", "port": 40532}]
            with self.subTest(source=source), self.assertRaisesRegex(DnsFrontendProbeEnrollmentError, "without peer grants"):
                self.compile(validate_network_environment(grants))
        capped = deepcopy(self.settings)
        capped["version"] = 2
        for machine in capped["machines"]:
            machine["rate_bps"] = 32_000 if machine["id"] == "sender" else None
        for settings in (shaped, http, capped):
            with self.subTest(settings=settings), self.assertRaisesRegex(DnsFrontendProbeEnrollmentError, "unshaped DNS-only"):
                self.compile(validate_network_environment(settings))

    def test_console_retains_original_ranges_even_with_crlf_and_unrelated_bytes(self):
        probe = self.probe
        route = expected_scoped_route_readiness(self.routes).replace(b"\n", b"\r\n")
        row = encode_dns_frontend_result(probe, probe.expected_reply).replace(b"\n", b"\r\n")
        raw = b"\xff boot record\n" + route + b"worker start\r\n" + row + b"poweroff\n"
        observed = verify_dns_frontend_console(raw, routes=self.routes, probe=probe)
        self.assertEqual((observed.probe_sha256, observed.instance_id, observed.machine_id), (probe.sha256, "alpha", "sender"))
        self.assertEqual((observed.query, observed.reply), (probe.query, probe.expected_reply))
        self.assertEqual(observed.route.console_sha256, sha256(raw).hexdigest())
        self.assertEqual(raw[observed.route.offset:observed.route.offset + observed.route.length], route)
        self.assertEqual(raw[observed.result.offset:observed.result.offset + observed.result.length], row)
        recorded = json.loads(row[len(DNS_FRONTEND_RESULT_PREFIX):])
        self.assertEqual((recorded["query_hex"], recorded["reply_hex"]), (probe.query.hex(), probe.expected_reply.hex()))

    def test_console_refuses_forged_reply_wrong_instance_and_contradictory_records(self):
        probe, foreign = self.probe, self.compile(instance="beta")
        route = expected_scoped_route_readiness(self.routes)
        row = encode_dns_frontend_result(probe, probe.expected_reply)
        foreign_row = encode_dns_frontend_result(foreign, foreign.expected_reply)
        for raw in (route + foreign_row, route + row[:-1], row + route, route + row * 2,
                    route + row + b"CHAMELEON_SCOPED_PROBE BOOT_FAILURE\n", route + b"unrelated " + row,
                    route + row + DNS_FRONTEND_RESULT_PREFIX[:5], route + row + b"x" * MAX_ROUTE_PROBE_CONSOLE_BYTES):
            with self.subTest(extent=len(raw)), self.assertRaises(DnsFrontendProbeConsoleError):
                verify_dns_frontend_console(raw, routes=self.routes, probe=probe)
        with self.assertRaisesRegex(DnsFrontendProbeConsoleError, "enrolled frontend reply"):
            encode_dns_frontend_result(probe, probe.expected_reply + b"\0")

    def test_worker_sends_one_exact_datagram_and_emits_only_the_returned_reply(self):
        channel = MagicMock()
        channel.__enter__.return_value = channel
        channel.__exit__.return_value = False
        endpoint = (self.probe.frontend_address, 53)
        channel.sendto.return_value = len(self.probe.query)
        channel.recvfrom.return_value = (self.probe.expected_reply, endpoint)
        output = BytesIO()
        with patch("chameleon.udp_peer_probe.socket.socket", return_value=channel) as factory:
            worker.run_dns_frontend_probe(self.probe, output=output, deadline=monotonic() + 4)
        factory.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)
        channel.bind.assert_called_once_with((self.probe.local_address, self.probe.source_port))
        channel.sendto.assert_called_once_with(self.probe.query, endpoint)
        channel.recvfrom.assert_called_once_with(len(self.probe.expected_reply) + 1)
        channel.__exit__.assert_called_once()
        self.assertEqual(output.getvalue(), encode_dns_frontend_result(self.probe, self.probe.expected_reply))

    def test_worker_rejects_wrong_source_oversized_or_missing_reply_without_retry(self):
        endpoint = (self.probe.frontend_address, 53)
        for received, error in (
            ((self.probe.expected_reply, (endpoint[0], 54)), worker.DnsFrontendProbeError),
            ((self.probe.expected_reply + b"\0", endpoint), worker.DnsFrontendProbeError),
            (TimeoutError("fixture deadline"), TimeoutError),
        ):
            channel = MagicMock()
            channel.__enter__.return_value = channel
            channel.__exit__.return_value = False
            channel.sendto.return_value = len(self.probe.query)
            if isinstance(received, BaseException):
                channel.recvfrom.side_effect = received
            else:
                channel.recvfrom.return_value = received
            output = BytesIO()
            with self.subTest(error=error), patch("chameleon.udp_peer_probe.socket.socket", return_value=channel), self.assertRaises(error):
                worker.run_dns_frontend_probe(self.probe, output=output, deadline=monotonic() + 4)
            channel.sendto.assert_called_once_with(self.probe.query, endpoint)
            channel.recvfrom.assert_called_once()
            channel.__exit__.assert_called_once()
            self.assertEqual(output.getvalue(), b"")

    def test_main_requires_guest_parent_unprivileged_credentials_and_no_new_privileges(self):
        stdin, stdout = Mock(), BytesIO()
        stdin.read.return_value = self.probe.canonical_json
        runtime = SimpleNamespace(platform="linux", executable="/usr/bin/python3.14", argv=["probe"],
                                  flags=SimpleNamespace(isolated=True, no_site=True, dont_write_bytecode=True),
                                  stdin=SimpleNamespace(buffer=stdin), stdout=SimpleNamespace(buffer=stdout))
        account = SimpleNamespace(getppid=Mock(return_value=42), geteuid=Mock(return_value=65534),
                                  getegid=Mock(return_value=65534), getgroups=Mock(return_value=[]))
        with (patch.object(worker, "os", account), patch.object(worker, "sys", runtime),
              patch.object(worker, "_require_no_new_privileges") as confine, patch.object(worker, "run_dns_frontend_probe") as run):
            self.assertEqual(worker.main(), 2)
            account.getppid.return_value = 1
            account.getgroups.return_value = [5]
            self.assertEqual(worker.main(), 2)
            stdin.read.assert_not_called()
            confine.assert_not_called()
            run.assert_not_called()

            account.getgroups.return_value = []
            confine.side_effect = OSError("denied")
            self.assertEqual(worker.main(), 2)
            run.assert_not_called()
            confine.side_effect = None
            self.assertEqual(worker.main(), 0)
        self.assertEqual(stdin.read.call_args.args, (MAX_DNS_FRONTEND_PROBE_BYTES + 1,))
        self.assertEqual(confine.call_count, 2)
        self.assertEqual(run.call_args.args, (self.probe,))
        self.assertIs(run.call_args.kwargs["output"], stdout)


if __name__ == "__main__":
    unittest.main()
