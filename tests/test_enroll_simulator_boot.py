# SPDX-License-Identifier: GPL-3.0-or-later

import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from chameleon.evidence_manifest import canonical_json
from chameleon.simulator_boot import decode_simulator_boot
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import load_world


REPO = Path(__file__).resolve().parents[1]
EXAMPLES = REPO / "examples"
GHOST = EXAMPLES / "ghost-internet.v1.json"
HTTP_ONLY = EXAMPLES / "custom.v1.json"
DNS_PIN, HTTP_PIN = "a" * 64, "b" * 64


class EnrollSimulatorBootTests(unittest.TestCase):
    def invoke(self, world, *args):
        return subprocess.run(
            [sys.executable, "-B", "-m", "tools.enroll_simulator_boot", "--world", str(world), *args],
            cwd=REPO, capture_output=True, timeout=10,
        )

    def test_emits_exact_consumer_ready_bytes(self):
        with TemporaryDirectory() as directory:
            dns_only = Path(directory) / "dns-only.json"
            settings = load_world(HTTP_ONLY).settings()
            settings["network"].update(dns={"mode": "simulated", "response": "address"}, http={"enabled": False})
            dns_only.write_bytes(canonical_json(settings))
            for world, pins, args in (
                (GHOST, SimulatorProviderPins(DNS_PIN, HTTP_PIN), ("--dns-sha256", DNS_PIN, "--http-sha256", HTTP_PIN)),
                (HTTP_ONLY, SimulatorProviderPins(http_sha256=HTTP_PIN), ("--http-sha256", HTTP_PIN)),
                (dns_only, SimulatorProviderPins(dns_sha256=DNS_PIN), ("--dns-sha256", DNS_PIN)),
            ):
                with self.subTest(world=world.name):
                    result = self.invoke(world, *args)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, b"")
                    boot = decode_simulator_boot(result.stdout)
                    self.assertEqual(boot.world, load_world(world))
                    self.assertEqual(boot.pins, pins)
                    self.assertEqual(result.stdout, boot.canonical_json)

    def test_refusals_write_no_enrollment_bytes(self):
        with TemporaryDirectory() as directory:
            malformed = Path(directory) / "bad.json"
            malformed.write_bytes(b'{"name":"custom","name":"custom"}')
            for world, args, reason in (
                (GHOST, ("--dns-sha256", DNS_PIN), b"enabled simulator http role"),
                (GHOST, ("--dns-sha256", DNS_PIN.upper(), "--http-sha256", HTTP_PIN), b"lowercase SHA-256"),
                (HTTP_ONLY, ("--dns-sha256", DNS_PIN, "--http-sha256", HTTP_PIN), b"disabled simulator dns role"),
                (GHOST, ("--dns-sha256", DNS_PIN, "--dns-sha256", DNS_PIN, "--http-sha256", HTTP_PIN),
                 b"at most one digest"),
                (EXAMPLES / "blackout.v1.json", (), b"canonical connected world"),
                (malformed, (), b"duplicate"),
            ):
                with self.subTest(world=world.name, reason=reason):
                    result = self.invoke(world, *args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, b"")
                    self.assertIn(reason.lower(), result.stderr.lower())
