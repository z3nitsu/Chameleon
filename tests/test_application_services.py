# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise shared service policies without any network listeners."""

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import shutil
import ssl
import subprocess
from sys import platform
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.application_services import (
    ServicePolicy, ServicePort, SharedInternet, _tls_context, check_certificate, validate_attempts,
)

DNS = bytes.fromhex("123401000001000000000000") + b"\x07fixture\x04test\0\0\1\0\1"
HTTP = b"GET /fixture HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n"
BASE = ServicePolicy("team", "alpha", "a" * 64, 0, 0, 1, False)
API = "api.fixture.test"
HEALTH = HTTP.replace(b"/fixture", b"/health").replace(b"fixture.test", API.encode())


class ServiceTests(unittest.TestCase):
    def test_api_origin_has_a_closed_dns_question(self):
        query = DNS[:12] + b"\x03api" + DNS[12:]
        port = ServicePort(BASE, ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        self.assertEqual(port.exchange(b"D", query)[1][-4:], b"\x7f\0\0\1")
        self.assertEqual(port.attempts[0]["host"], API)
        for malformed in (query.replace(b"api", b"www"), query + b"\0", query.replace(b"test", b"host")):
            with self.assertRaises(ValueError):
                port.exchange(b"D", malformed)

    def test_boundaries_and_environment_isolation(self):
        for changes in ({"delay_ms": 251}, {"delay_ms": True}, {"seed": 2}, {"loss_percent": -1},
                        {"seed": 0}, {"machine": "../other"}, {"environment": ""}, {"broken": 0}):
            with self.assertRaises(ValueError):
                replace(BASE, **changes)
        for other in (BASE, replace(BASE, machine="b", environment="different"),
                      replace(BASE, machine="b", certificate_sha256="c" * 64)):
            with self.assertRaises(ValueError):
                SharedInternet((BASE, other), b"", b"")
        mixed = b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n"
        with self.assertRaises(ValueError):
            check_certificate(mixed, sha256(mixed).hexdigest())

    def test_response_shaping_is_per_machine_and_reproducible(self):
        shaped = replace(BASE, delay_ms=5, loss_percent=35, seed=217)
        self.assertEqual(shaped.world().settings()["name"], "slow-internet")
        self.assertEqual([shaped.drops(i) for i in range(1, 101)],
                         [replace(shaped).drops(i) for i in range(1, 101)])
        self.assertNotEqual([shaped.drops(i) for i in range(1, 101)],
                            [replace(shaped, machine="beta").drops(i) for i in range(1, 101)])
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        delayed = ServicePort(replace(BASE, delay_ms=4), ctx)
        lost = ServicePort(replace(BASE, machine="beta", loss_percent=100), ctx)
        self.assertEqual(lost.exchange(b"D", DNS), (b"X", b""))
        self.assertEqual(delayed.exchange(b"D", DNS)[1][-4:], b"\x7f\0\0\1")
        event = delayed.attempts[0]
        self.assertGreaterEqual(event["ready_ns"] - event["started_ns"], 4_000_000)
        self.assertEqual(lost.attempts[0]["outcome"], "dropped")
        self.assertIsNone(lost.attempts[0]["code"])

    def test_no_proxy_or_arbitrary_destination(self):
        port = ServicePort(BASE, ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        for frame in ((b"H", HTTP.replace(b"fixture.test", b"other.test")), (b"H", HTTP + HTTP),
                      (b"H", HEALTH), (b"H", HTTP.replace(b"/fixture", b"/version")),
                      (b"D", DNS.replace(b"fixture", b"outside")), (b"R", b"x"), (b"H", b"x" * 1025),
                      (b"X", DNS), (b"T", b"")):
            with self.assertRaises(ValueError):
                port.exchange(*frame)
        self.assertEqual(port.attempts, [])
        for _ in range(8):
            self.assertIn(b"200 OK", port.exchange(b"H", HTTP)[1])
        with self.assertRaises(ValueError):
            port.exchange(b"D", DNS)


    def test_independent_controls_reject_ambiguous_or_incomplete_policies(self):
        policy = replace(BASE, broken=None, dns_response="address", http_status=200, https_status=200)
        self.assertEqual(ServicePolicy(**policy.settings()), policy)
        for change in ({"broken": False}, {"broken": True}, {"http_outage": {"first": 1, "count": 1}},
                       {"dns_response": None}, {"dns_response": "external"}, {"http_status": False},
                       {"http_status": 200.0}, {"https_status": None}, {"https_status": 503.0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(policy, **change)

    def test_response_loss_never_supplies_an_observed_status(self):
        policy = replace(BASE, broken=None, dns_response="nxdomain", http_status=503,
                         https_status=200, loss_percent=100, seed=5)
        port = ServicePort(policy, ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        for kind, query in ((b"D", DNS), (b"H", HTTP)):
            self.assertEqual(port.exchange(kind, query), (b"X", b""))
            attempt = port.attempts[-1]
            self.assertIsNone(attempt["code"])
            attempt["finished_ns"] = attempt["ready_ns"]
        journal = dict(complete=True, attempts=port.attempts)
        validate_attempts(policy, journal)
        port.attempts[1]["code"] = 503
        with self.assertRaises(ValueError):
            validate_attempts(policy, journal)

    def test_route_metadata_validation(self):
        policy = replace(BASE, loss_percent=100)
        port = ServicePort(policy, ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        port.exchange(b"H", HTTP)
        item = dict(port.attempts[0], finished_ns=port.attempts[0]["ready_ns"])
        journal = {"complete": True, "attempts": [item]}
        validate_attempts(policy, journal)
        item.update(host=API, target="/health")
        with self.assertRaises(ValueError):
            validate_attempts(policy, journal)
        item.update(protocol="https")
        validate_attempts(policy, journal)
        for name, invalid in (("host", "other.test"), ("host", API + ":443"), ("host", API.upper()),
                              ("target", "/fixture"), ("target", "/health?x"), ("target", [])):
            with self.assertRaises(ValueError):
                validate_attempts(policy, dict(journal, attempts=[dict(item, **{name: invalid})]))
            with self.assertRaises(ValueError):
                validate_attempts(policy, dict(journal, attempts=[{k: v for k, v in item.items() if k != name}]))


def create_origin_files(root):
    cert, key = root / "public.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "1", "-subj", "/CN=fixture.test", "-addext",
                    "subjectAltName=DNS:fixture.test,DNS:api.fixture.test",
                    "-keyout", str(key), "-out", str(cert)], capture_output=True, check=True, timeout=30)
    cert.chmod(0o600)
    key.chmod(0o600)
    return cert, key


def tls_request(case, exchange, context, host, request):
    """Use the same client over a service port or a framed private channel."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = context.wrap_bio(incoming, outgoing, server_hostname=host)

    def send():
        while outgoing.pending:
            op, data = exchange(b"T", outgoing.read(512))
            case.assertIn(op, (b"T", b"F"))
            incoming.write(data)

    for _ in range(8):
        try:
            peer.do_handshake()
            break
        except ssl.SSLWantReadError:
            send()
    case.assertEqual(peer.version(), "TLSv1.3")
    peer.write(request)
    send()
    result = peer.read(1024)
    case.assertEqual(peer.read(1), b"")
    return result


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
class TLSTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        cert, key = create_origin_files(root)
        pem = cert.read_bytes()
        a = replace(BASE, certificate_sha256=sha256(pem).hexdigest())
        b = replace(a, machine="beta", broken=True)
        if platform != "linux":
            # Use the temporary files directly where Linux memfd is unavailable.
            context = _tls_context()
            context.load_cert_chain(cert, key)
            self.enterContext(patch("chameleon.application_services.server_context", return_value=context))
        self.pem, self.key = pem, key.read_bytes()
        self.service = SharedInternet((a, b), self.pem, self.key)
        self.trusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.trusted.load_verify_locations(cadata=pem.decode("ascii"))

    def exchange(self, machine, host="fixture.test", trusted=True, request=HTTP):
        context = self.trusted if trusted else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        return tls_request(self, self.service.ports[machine].exchange, context, host, request)

    def test_verified_https_sessions_are_distinct(self):
        self.assertIn(b"200 OK", self.exchange("alpha"))
        self.assertIn(b"503 Service Unavailable", self.exchange("beta"))
        for port in self.service.ports.values():
            self.assertIsNone(port.tls)
            self.assertEqual(len(port.attempts), 1)
            self.assertEqual(port.attempts[0]["protocol"], "https")
            self.assertNotIn("host", port.attempts[0])
            self.assertNotIn("target", port.attempts[0])

    def test_dns_http_and_tls_are_independent_on_the_same_origin(self):
        baseline = replace(self.service.ports["alpha"].policy, broken=None, dns_response="address",
                           http_status=200, https_status=200)
        peer = replace(baseline, machine="beta")
        for changes, expected in (({}, (0, 200, 200)), ({"dns_response": "nxdomain"}, (3, 200, 200)),
                                  ({"http_status": 503}, (0, 503, 200)), ({"https_status": 503}, (0, 200, 503))):
            self.service = SharedInternet((replace(baseline, **changes), peer), self.pem, self.key)
            for machine, port in self.service.ports.items():
                dns, plain, secure = expected if machine == "alpha" else (0, 200, 200)
                with self.subTest(changes=changes, machine=machine):
                    for query in (DNS, DNS[:12] + b"\x03api" + DNS[12:]):
                        reply = port.exchange(b"D", query)[1]
                        self.assertEqual(reply[3] & 15, dns)
                        self.assertEqual(int.from_bytes(reply[6:8]), int(dns == 0))
                    self.assertTrue(port.exchange(b"H", HTTP)[1].startswith(b"HTTP/1.1 %d " % plain))
                    self.assertTrue(self.exchange(machine).startswith(b"HTTP/1.1 %d " % secure))
                    for path, body in ((b"/health", b'{"status":"healthy"}'), (b"/version", b'{"version":1}')):
                        reply = self.exchange(machine, API, request=HEALTH.replace(b"/health", path))
                        self.assertTrue(reply.startswith(b"HTTP/1.1 %d " % secure))
                        self.assertEqual(reply.split(b"\r\n\r\n")[1].strip(),
                                         body if secure == 200 else b'{"status":"unavailable"}')
                    self.assertEqual([a["code"] for a in port.attempts], [dns, dns, plain, secure, secure, secure])
                    for item in port.attempts:
                        item.update(finished_ns=item["ready_ns"], outcome="written")
                    journal = dict(complete=True, attempts=port.attempts)
                    validate_attempts(port.policy, journal)
                    port.attempts[2]["response_sha256"] = "0" * 64
                    with self.assertRaises(ValueError):
                        validate_attempts(port.policy, journal)

    def test_static_json_routes_and_journal(self):
        for machine, port in self.service.ports.items():
            for host in ("fixture.test", API):
                for target, body in (("/health", b'{"status":"healthy"}\n'), ("/version", b'{"version":1}\n')):
                    request = HEALTH.replace(b"/health", target.encode()).replace(
                        API.encode(), host.upper().encode() + b":443")
                    status = b"200 OK"
                    if machine == "beta":
                        status, body = b"503 Service Unavailable", b'{"status":"unavailable"}\n'
                    expected = (b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\n"
                                + b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
                    self.assertEqual(self.exchange(machine, host, request=request), expected)
                    event = port.attempts[-1]
                    self.assertEqual((event["host"], event["target"]), (host, target))
                    self.assertEqual(event["request_sha256"], sha256(request).hexdigest())
                    event.update(finished_ns=event["ready_ns"], outcome="written")
            validate_attempts(port.policy, {"complete": True, "attempts": port.attempts})

    def test_reject_mismatched_origins_and_invalid_routes(self):
        port = self.service.ports["alpha"]
        for host, request in (("fixture.test", HEALTH), (API, HTTP), (API, HTTP.replace(b"fixture.test", API.encode())),
                              (API, HEALTH.replace(b"/health", b"/health?test")), (API, HEALTH + HTTP),
                              (API, HEALTH.replace(b"GET", b"POST")), (API, HEALTH.replace(b"test", b"test:80")),
                              (API, HEALTH.replace(b"Connection:", b"Host: api.fixture.test\r\nConnection:"))):
            with self.subTest(request=request), self.assertRaises(ValueError):
                self.exchange("alpha", host, request=request)
            port.exchange(b"R", b"")
        self.assertEqual(port.attempts, [])

    def test_reject_other_sni_and_untrusted_certificates(self):
        with self.assertRaises(ssl.SSLError):
            self.exchange("alpha", host="other.test")
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.exchange("beta", trusted=False)
        for port in self.service.ports.values():
            self.assertEqual(port.attempts, [])
