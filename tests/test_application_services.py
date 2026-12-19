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

from chameleon.application_services import ServicePolicy, ServicePort, SharedInternet, check_certificate

DNS = bytes.fromhex("123401000001000000000000") + b"\x07fixture\x04test\0\0\1\0\1"
HTTP = b"GET /fixture HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n"
BASE = ServicePolicy("team", "alpha", "a" * 64, 0, 0, 1, False)


class ServiceTests(unittest.TestCase):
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
                      (b"D", DNS.replace(b"fixture", b"outside")), (b"R", b"x"), (b"H", b"x" * 1025),
                      (b"X", DNS), (b"T", b"")):
            with self.assertRaises(ValueError):
                port.exchange(*frame)
        self.assertEqual(port.attempts, [])
        for _ in range(8):
            self.assertIn(b"200 OK", port.exchange(b"H", HTTP)[1])
        with self.assertRaises(ValueError):
            port.exchange(b"D", DNS)


@unittest.skipUnless(platform == "linux" and shutil.which("openssl"), "Linux memfd and OpenSSL")
class TLSTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        cert, key = root / "public.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "1", "-subj", "/CN=fixture.test", "-addext", "subjectAltName=DNS:fixture.test",
                        "-keyout", str(key), "-out", str(cert)], capture_output=True, check=True)
        pem = cert.read_bytes()
        a = replace(BASE, certificate_sha256=sha256(pem).hexdigest())
        b = replace(a, machine="beta", broken=True)
        self.service = SharedInternet((a, b), pem, key.read_bytes())
        self.trusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.trusted.load_verify_locations(cadata=pem.decode("ascii"))

    def exchange(self, machine, host="fixture.test", trusted=True):
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        context = self.trusted if trusted else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        peer = context.wrap_bio(incoming, outgoing, server_hostname=host)
        port = self.service.ports[machine]

        def send():
            while outgoing.pending:
                op, data = port.exchange(b"T", outgoing.read(512))
                self.assertIn(op, (b"T", b"F"))
                incoming.write(data)

        for _ in range(8):
            try:
                peer.do_handshake()
                break
            except ssl.SSLWantReadError:
                send()
        self.assertEqual(peer.version(), "TLSv1.3")
        peer.write(HTTP)
        send()
        result = peer.read(1024)
        self.assertEqual(peer.read(1), b"")
        return result

    def test_verified_https_sessions_are_distinct(self):
        self.assertIn(b"200 OK", self.exchange("alpha"))
        self.assertIn(b"503 Service Unavailable", self.exchange("beta"))
        for port in self.service.ports.values():
            self.assertIsNone(port.tls)
            self.assertEqual(len(port.attempts), 1)
            self.assertEqual(port.attempts[0]["protocol"], "https")

    def test_reject_other_sni_and_untrusted_certificates(self):
        with self.assertRaises(ssl.SSLError):
            self.exchange("alpha", host="other.test")
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.exchange("beta", trusted=False)
        for port in self.service.ports.values():
            self.assertEqual(port.attempts, [])
