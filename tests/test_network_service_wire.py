# SPDX-License-Identifier: GPL-3.0-or-later

import http.client
import struct
import unittest
from unittest.mock import patch

from chameleon.network_service_wire import (
    MAX_DNS_REQUEST_BYTES,
    MAX_HTTP_REQUEST_BYTES,
    dns_reply,
    http_reply,
)
from chameleon.simulator_dns import build_dns_readiness_query, verify_dns_readiness_reply
from chameleon.simulator_http import build_http_readiness_request, verify_http_readiness_reply


_HEADER = struct.Struct("!6H")
_QUESTION = b"\x07fixture\x04test\0\0\x01\0\x01"
_TRANSACTION = 0xB428
_ADDRESS = "198.51.100.22"


def _query(flags=0, counts=(1, 0, 0, 0), question=_QUESTION):
    return _HEADER.pack(_TRANSACTION, flags, *counts) + question


def _http(host=b"fixture.test", *, target=b"/fixture", extra=b"", suffix=b""):
    return b"GET " + target + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + extra + b"\r\n" + suffix


class FixtureDnsWireTests(unittest.TestCase):
    def test_a_reply_preserves_transaction_and_question_and_echoes_rd(self):
        question = b"\x07fIXTURE\x04TeSt\0\0\x01\0\x01"
        request = _query(flags=0x0100, question=question)
        self.assertEqual(len(request), MAX_DNS_REQUEST_BYTES)
        result = dns_reply(request, response="address", answer_address=_ADDRESS)
        expected = (
            _HEADER.pack(_TRANSACTION, 0x8500, 1, 1, 0, 0) + question
            + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\xc6\x33\x64\x16"
        )
        self.assertEqual(result, expected)

    def test_reviewed_dns_replies_are_accepted_by_current_readiness_decoder(self):
        query = build_dns_readiness_query(_TRANSACTION)
        address = dns_reply(query, response="address", answer_address="192.0.2.2")
        verify_dns_readiness_reply(address, transaction=_TRANSACTION, expected="address")
        absent = dns_reply(query, response="nxdomain", answer_address=None)
        self.assertEqual(absent, _HEADER.pack(_TRANSACTION, 0x8403, 1, 0, 0, 0) + _QUESTION)
        verify_dns_readiness_reply(absent, transaction=_TRANSACTION, expected="nxdomain")
        self.assertEqual(
            dns_reply(_query(flags=0x0100), response="nxdomain", answer_address=None),
            _HEADER.pack(_TRANSACTION, 0x8503, 1, 0, 0, 0) + _QUESTION,
        )

    def test_rejects_unenrolled_questions_and_invalid_framing(self):
        requests = (
            bytearray(_query()), b"", _query()[:-1], _query() + b"\x00", _query(flags=0x80),
            _query(flags=0x8000), _query(flags=0x200), _query(flags=0x02), _query(flags=0x0800),
            _query(counts=(2, 0, 0, 0)), _query(counts=(1, 0, 0, 1)), _query(counts=(1, 1, 0, 0)),
            _query(question=b"\xc0\x00" + _QUESTION[2:]),
            _query(question=_QUESTION.replace(b"fixture", b"unknown")),
            _query(question=_QUESTION[:-3] + b"\x1c\x00\x01"),
            _query(question=_QUESTION[:-1] + b"\x03"),
        )
        for request in requests:
            with self.subTest(request=request):
                self.assertIsNone(dns_reply(request, response="address", answer_address=_ADDRESS))

    def test_rejects_inconsistent_or_invalid_dns_policy(self):
        for mode, address in (
            ("address", None), ("nxdomain", _ADDRESS), ("forward", _ADDRESS), (True, _ADDRESS),
            ("address", 0xC0000202), ("address", "2001:db8::1"), ("address", "192.000.2.2"),
        ):
            with self.subTest(mode=mode, address=address):
                self.assertIsNone(dns_reply(_query(), response=mode, answer_address=address))


class FixtureHttpWireTests(unittest.TestCase):
    def test_reviewed_stdlib_client_request_receives_exact_body_and_status(self):
        client = http.client.HTTPConnection(_ADDRESS, 8080)
        with patch.object(client, "connect", side_effect=AssertionError("unexpected socket")), patch.object(client, "send") as send:
            client.request("GET", "/fixture", headers={"Host": "fixture.test", "Connection": "close"})
        send.assert_called_once()
        request = send.call_args.args[0]
        self.assertIn(b"\r\nAccept-Encoding: identity\r\n", request)
        for code, reason in ((200, b"OK"), (503, b"Service Unavailable")):
            with self.subTest(code=code):
                result = http_reply(request, status_code=code, frontend_address=_ADDRESS)
                head, marker, body = result.partition(b"\r\n\r\n")
                self.assertEqual(head.split(b"\r\n", 1)[0], b"HTTP/1.1 " + str(code).encode() + b" " + reason)
                self.assertIn(b"\r\nConnection: close", head)
                self.assertIn(b"\r\nContent-Length: 18", head)
                self.assertEqual(marker + body, b"\r\n\r\nChameleon fixture\n")
                verify_http_readiness_reply(result, expected_status=code)

    def test_accepts_only_reviewed_host_aliases_and_expected_port(self):
        for host in (b"fixture.test", b"Fixture.Test:8080", b"198.51.100.22", b"198.51.100.22:8080"):
            with self.subTest(host=host):
                self.assertIsNotNone(http_reply(_http(host), status_code=200, frontend_address=_ADDRESS))
        self.assertIsNotNone(http_reply(build_http_readiness_request(), status_code=200, frontend_address=_ADDRESS))
        for host in (b"fixture.test:80", b"fixture.test:08080", b"fixture.test.", b"192.0.2.2:8080", b"fixture.test@evil"):
            with self.subTest(host=host):
                self.assertIsNone(http_reply(_http(host), status_code=200, frontend_address=_ADDRESS))

    def test_rejects_body_pipelining_and_alternate_framing(self):
        requests = (
            b"GET /fixture HTTP/1.1\nHost: fixture.test\n\n", _http()[:-1], bytearray(_http()),
            b"GET /fixture HTTP/1.1\r\n\r\n", _http(extra=b"hOSt: fixture.test\r\n"),
            _http(extra=b" Host: fixture.test\r\n"), _http(extra=b"\tcontinued\r\n"),
            _http(extra=b"Transfer-Encoding: chunked\r\n"), _http(extra=b"Content-Length: 0\r\n"),
            _http(extra=b"Upgrade: websocket\r\n"), _http(extra=b"Connection: close, Upgrade\r\n"),
            _http(extra=b"Connection : close\r\n"), _http(extra=b"Accept-Encoding: identity\x00\r\n"),
            _http(extra=b"Accept-Encoding: gzip\r\n"), _http(suffix=b"body"), _http(suffix=_http()),
            _http(target=b"http://fixture.test/fixture"), _http(target=b"/fixture?extra"),
            _http(target=b"/%66ixture"), _http().replace(b"GET ", b"POST "),
        )
        for request in requests:
            with self.subTest(request=request):
                self.assertIsNone(http_reply(request, status_code=200, frontend_address=_ADDRESS))

    def test_http_length_and_reply_policy_are_bounded(self):
        request = _http(b"fixture.test" + b" " * (MAX_HTTP_REQUEST_BYTES - len(_http())))
        self.assertEqual(len(request), MAX_HTTP_REQUEST_BYTES)
        self.assertIsNotNone(http_reply(request, status_code=200, frontend_address=_ADDRESS))
        self.assertIsNone(http_reply(request.replace(b"test ", b"test  ", 1), status_code=200, frontend_address=_ADDRESS))
        for status, address in ((200.0, _ADDRESS), (404, _ADDRESS), (200, "fixture.test"), (200, "192.0.2.2\r\n")):
            with self.subTest(status=status, address=address):
                self.assertIsNone(http_reply(request, status_code=status, frontend_address=address))
