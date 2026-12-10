# SPDX-License-Identifier: GPL-3.0-or-later
"""The offline UDP probe command verifies independently enrolled retained bytes."""

import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from hashlib import sha256
from os import fstat
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from chameleon.udp_peer_probe import encode_udp_peer_probe_record
from chameleon.udp_peer_probe_files import udp_peer_probe_capture_enrollment
from chameleon.udp_peer_probe_trace import MAX_UDP_PEER_TRACE_BYTES
import test_udp_peer_probe_evidence as evidence_fixture


REPOSITORY = Path(__file__).resolve().parents[1]


def port_record(port):
    return {"instance_id": port.instance_id, "attachment": asdict(port.attachment),
            "guest_mac": port.guest_mac.hex(), "frontend_mac": port.frontend_mac.hex()}


class UdpPeerProbeCliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.fixture = evidence_fixture.UdpPeerProbeEvidenceTests()
        self.fixture.setUp()
        self.paths = {
            "config": self.root / "environment.json", "enrollment": self.root / "enrollment.json",
            "sender_console": self.root / "sender.log", "receiver_console": self.root / "receiver.log",
            "broker_trace": self.root / "broker.jsonl",
        }
        self.paths["config"].write_bytes(self.fixture.environment.plan.canonical_json)
        self.paths["sender_console"].write_bytes(self.fixture.sender_console)
        self.paths["receiver_console"].write_bytes(self.fixture.receiver_console)
        self.paths["broker_trace"].write_bytes(self.fixture.trace)
        self.enrollment = {
            "version": 1, "environment_sha256": self.fixture.environment.plan.sha256,
            "sender": port_record(self.fixture.sender), "receiver": port_record(self.fixture.receiver),
        }
        self.write_enrollment(self.enrollment)

    def write_enrollment(self, value):
        self.paths["enrollment"].write_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))

    def command(self, *, process=False, **overrides):
        paths = self.paths | overrides
        args = ["network", "verify-udp-probe", str(paths["config"])]
        for field in ("enrollment", "sender_console", "receiver_console", "broker_trace"):
            args.extend(("--" + field.replace("_", "-"), str(paths[field])))
        if process:
            result = subprocess.run(
                [sys.executable, "-B", "-m", "chameleon", *args], cwd=REPOSITORY, encoding="utf-8",
                capture_output=True, timeout=15, check=False,
            )
            return result.returncode, result.stdout, result.stderr
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def assert_refused(self, **kwargs):
        code, stdout, stderr = self.command(**kwargs)
        self.assertEqual((code, stdout), (1, ""))
        error = json.loads(stderr)
        self.assertIs(error["ok"], False)
        self.assertIsInstance(error["error"], str)
        return error["error"]

    def snapshot(self):
        return {item.name: (item.stat().st_mtime_ns, item.read_bytes()) for item in self.root.iterdir()}

    def test_executable_reports_exact_raw_locators_and_hashes_without_writing_inputs(self):
        self.assertEqual(udp_peer_probe_capture_enrollment(
            self.fixture.environment, sender=self.fixture.sender, receiver=self.fixture.receiver,
        ), self.enrollment)
        before = self.snapshot()
        code, stdout, stderr = self.command(process=True)
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(self.snapshot(), before)
        result = json.loads(stdout)
        self.assertEqual(set(result), {"ok", "version", "scope", "environment_sha256", "instance_id", "sender", "receiver",
                                       "broker_sha256", "exchanges"})
        self.assertIs(result["ok"], True)
        self.assertIs(type(result["version"]), int)
        self.assertEqual((result["version"], result["scope"]), (1, "retained-udp-peer-probe"))
        self.assertEqual((result["environment_sha256"], result["instance_id"]),
                         (self.fixture.environment.plan.sha256, self.fixture.environment.instance_id))
        self.assertEqual(result["broker_sha256"], sha256(self.fixture.trace).hexdigest())
        expected = ("probe-forwarded", "reply-denied", "control-forwarded")
        self.assertEqual(tuple(item["outcome"] for item in result["exchanges"]), expected)
        offset = 0
        for exchange, row, record in zip(result["exchanges"], self.fixture.trace.splitlines(keepends=True),
                                         self.fixture.records, strict=True):
            self.assertEqual((exchange["offset"], exchange["length"]), (offset, len(row)))
            self.assertEqual(self.fixture.trace[exchange["offset"]:exchange["offset"] + exchange["length"]], row)
            egress = sha256(record.egress_frame).hexdigest() if record.egress_frame is not None else None
            self.assertEqual((exchange["ingress_sha256"], exchange["egress_sha256"]),
                             (sha256(record.ingress_frame).hexdigest(), egress))
            offset += len(row)
        for role, probe, raw in (("sender", self.fixture.sender_probe, self.fixture.sender_console),
                                 ("receiver", self.fixture.receiver_probe, self.fixture.receiver_console)):
            with self.subTest(role=role):
                observed = result[role]
                self.assertEqual((observed["role"], observed["probe_sha256"]), (role, probe.sha256))
                route = observed["route"]
                self.assertEqual((route["console_sha256"], route["routes_sha256"]), (sha256(raw).hexdigest(), probe.routes_sha256))
                route_start = raw.index(b"CHAMELEON_SCOPED_ROUTES READY ")
                self.assertEqual((route["offset"], route["length"]), (route_start, raw.index(b"\n", route_start) + 1 - route_start))
                for phase in ("started", "success"):
                    marker = encode_udp_peer_probe_record(probe, phase=phase)
                    span = observed[phase]
                    self.assertEqual((span["offset"], span["length"]), (raw.index(marker), len(marker)))
                    self.assertEqual(raw[span["offset"]:span["offset"] + span["length"]], marker)

    def test_executable_verifies_tagged_bytes_using_the_retained_enrollment_version(self):
        self.fixture.prepare_fixture(tagged=True)
        self.paths["sender_console"].write_bytes(self.fixture.sender_console)
        self.paths["receiver_console"].write_bytes(self.fixture.receiver_console)
        self.paths["broker_trace"].write_bytes(self.fixture.trace)
        enrollment = udp_peer_probe_capture_enrollment(
            self.fixture.environment, sender=self.fixture.sender, receiver=self.fixture.receiver, tagged=True,
        )
        self.assertEqual(enrollment["version"], 2)
        self.write_enrollment(enrollment)
        before = self.snapshot()
        code, stdout, stderr = self.command(process=True)
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["traffic_tag_sha256"], self.fixture.sender_probe.traffic_tag_sha256)
        self.assertEqual(self.snapshot(), before)
        self.write_enrollment(enrollment | {"version": 1})
        self.assert_refused(process=True)

    def test_executable_requires_the_separately_recorded_current_port_generation(self):
        stale = self.enrollment["sender"] | {"attachment": self.enrollment["sender"]["attachment"] | {"generation": "earlier"}}
        self.write_enrollment(self.enrollment | {"sender": stale})
        before = self.snapshot()
        self.assert_refused(process=True)
        self.assertEqual(self.snapshot(), before)

    def test_rejects_digest_mismatch_and_malformed_enrollment(self):
        sender = self.enrollment["sender"]
        for changed in (
            {"environment_sha256": "0" * 64}, {"version": True}, {"version": 1.0}, {"source": "console"},
            {"sender": sender | {"guest_mac": "0200000000AF"}}, {"sender": sender | {"frontend_mac": "02:00:00:00:01:01"}},
            {"sender": sender | {"attachment": sender["attachment"] | {"device": "eth0"}}},
        ):
            with self.subTest(changed=changed):
                self.write_enrollment(self.enrollment | changed)
                self.assert_refused()
        self.write_enrollment(self.enrollment)
        raw = self.paths["enrollment"].read_bytes()
        self.paths["enrollment"].write_bytes(raw.replace(b'"version":1', b'"version":1,"version":1'))
        self.assert_refused()

    def test_rejects_noncanonical_trace_or_wrong_console_even_with_valid_enrollment(self):
        self.paths["broker_trace"].write_bytes(self.fixture.trace.replace(b'"version":1', b'"version": 1', 1))
        self.assert_refused()
        self.paths["broker_trace"].write_bytes(self.fixture.trace)
        self.paths["sender_console"].write_bytes(self.fixture.receiver_console)
        self.assert_refused()

    def test_rejects_missing_nonregular_and_overbound_evidence_files(self):
        another = self.root / "not-a-file"
        self.assert_refused(sender_console=another)
        another.mkdir()
        self.assert_refused(sender_console=another)
        for name, data, limit in (
            ("sender_console", self.fixture.sender_console, MAX_ROUTE_PROBE_CONSOLE_BYTES),
            ("broker_trace", self.fixture.trace, MAX_UDP_PEER_TRACE_BYTES),
        ):
            with self.subTest(name=name):
                self.paths[name].write_bytes(data.ljust(limit + 1, b"x"))
                self.assert_refused()
                self.paths[name].write_bytes(data)

    def test_refuses_when_a_file_changes_during_reading(self):
        fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_nlink", "st_mtime_ns", "st_ctime_ns", "st_file_attributes")
        with self.paths["config"].open("rb") as stream:
            fstat_descriptor = fstat(stream.fileno())
        changed = SimpleNamespace(**{field: getattr(fstat_descriptor, field, 0) for field in fields})
        changed.st_mtime_ns += 1
        with patch("chameleon.udp_peer_probe_files.fstat", side_effect=(fstat_descriptor, changed)):
            self.assertIn("changed during reading", self.assert_refused())


if __name__ == "__main__":
    unittest.main()
