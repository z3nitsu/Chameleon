# SPDX-License-Identifier: GPL-3.0-or-later

import unittest

from chameleon.simulator_http import (
    HTTP_REPLY_LIMIT,
    SimulatorHttpError,
    build_http_readiness_request,
    verify_http_readiness_reply,
)


_BODY = b"Chameleon fixture\n"
_LENGTH_FIELD = b"Content-Length: 18"


def reply(
    status: bytes = b"HTTP/1.1 200 OK",
    fields: tuple[bytes, ...] = (_LENGTH_FIELD,),
    body: bytes = _BODY,
) -> bytes:
    return b"\r\n".join((status, *fields, b"", body))


class SimulatorHttpTests(unittest.TestCase):
    def test_request_uses_only_the_enrolled_fixture_host_and_target(self) -> None:
        self.assertEqual(
            build_http_readiness_request(),
            b"GET /fixture HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n",
        )

    def test_verifies_simulated_200_and_503_with_ordinary_nginx_fields(self) -> None:
        for status, status_line in (
            (200, b"HTTP/1.1 200 OK"),
            (503, b"HTTP/1.0 503 Service Temporarily Unavailable"),
        ):
            with self.subTest(status=status):
                raw = reply(status_line, (
                    b"Server: nginx", b"Date: Wed, 09 Dec 2026 12:00:00 GMT", b"Content-Type: text/plain",
                    b"cOnTeNt-LeNgTh:\t0018 \t", b"Connection: close",
                ))
                self.assertIsNone(verify_http_readiness_reply(raw, expected_status=status))

    def test_reason_phrase_can_be_empty_or_use_valid_nonstandard_text(self) -> None:
        for suffix in (b" ", b" READY \t ordinary \xa0 text"):
            with self.subTest(suffix=suffix):
                verify_http_readiness_reply(reply(b"HTTP/1.1 200" + suffix), expected_status=200)

    def test_rejects_mismatched_and_malformed_status_lines(self) -> None:
        for status_line in (
            b"HTTP/1.1 503 Unavailable", b"HTTP/1.1 301 Redirect", b"HTTP/2.0 200 OK", b"HTTP/1.1 2000 OK",
            b"HTTP/1.1 200", b"HTTP/1.1\t200 OK", b"HTTP/1.1  200 OK", b"HTTP/1.1 200 O\x00K",
            b"HTTP/1.1 200 OK\nNext: invalid", b"HTTP/1.1 200 OK\x7f",
        ):
            with self.subTest(status_line=status_line), self.assertRaises(SimulatorHttpError):
                verify_http_readiness_reply(reply(status_line), expected_status=200)

    def test_rejects_other_status_expectations_and_non_bytes(self) -> None:
        for status in (True, "200", 200.0, 201):
            with self.subTest(status=status), self.assertRaises(SimulatorHttpError):
                verify_http_readiness_reply(reply(), expected_status=status)
        for raw in (bytearray(reply()), memoryview(reply()), reply().decode("ascii")):
            with self.subTest(input_type=type(raw)), self.assertRaises(SimulatorHttpError):
                verify_http_readiness_reply(raw, expected_status=200)

    def test_rejects_missing_invalid_or_duplicate_content_length(self) -> None:
        for fields in (
            (), (b"Content-Length: 17",), (b"Content-Length: +18",), (b"Content-Length: 1 8",),
            (b"Content-Length: 18, 18",), (_LENGTH_FIELD, _LENGTH_FIELD),
            (_LENGTH_FIELD, b"CONTENT-LENGTH: 17"), (b"Content-Length:",),
        ):
            with self.subTest(fields=fields), self.assertRaises(SimulatorHttpError):
                verify_http_readiness_reply(reply(fields=fields), expected_status=200)

    def test_rejects_transfer_and_content_encodings_and_alternate_framing(self) -> None:
        for field in (
            b"Transfer-Encoding: chunked", b"TRANSFER-ENCODING: identity", b"content-encoding:",
            b"Content-Encoding: gzip", b"Trailer: X-Check", b"Upgrade: h2c",
        ):
            with self.subTest(field=field), self.assertRaises(SimulatorHttpError):
                verify_http_readiness_reply(reply(fields=(_LENGTH_FIELD, field)), expected_status=200)

    def test_rejects_malformed_or_folded_headers(self) -> None:
        for field in (
            b"X-Test : value", b" X-Test: value", b"\tfold", b"X-Test", b": value",
            b"X-Te(st: value", b"X-Test: value\nOther: invalid", b"X-Test: value\r", b"X-Test: \x00",
        ):
            with self.subTest(field=field), self.assertRaises(SimulatorHttpError):
                verify_http_readiness_reply(reply(fields=(_LENGTH_FIELD, field)), expected_status=200)

    def test_rejects_truncation_incorrect_body_and_trailing_bytes(self) -> None:
        for raw in (
            b"", reply().replace(b"\r\n", b"\n"), reply()[:-1], reply(body=_BODY.lower()),
            reply() + b"\r\n", reply() + reply(), b"HTTP/1.1 100 Continue\r\n\r\n" + reply(),
        ):
            with self.subTest(raw=raw), self.assertRaises(SimulatorHttpError):
                verify_http_readiness_reply(raw, expected_status=200)

    def test_enforces_inclusive_whole_reply_limit(self) -> None:
        padding_field = b"X-Padding: "
        size = len(reply(fields=(_LENGTH_FIELD, padding_field)))
        padding = b"a" * (HTTP_REPLY_LIMIT - size)
        verify_http_readiness_reply(reply(fields=(_LENGTH_FIELD, padding_field + padding)), expected_status=200)
        with self.assertRaises(SimulatorHttpError):
            verify_http_readiness_reply(
                reply(fields=(_LENGTH_FIELD, padding_field + padding + b"a")), expected_status=200,
            )
