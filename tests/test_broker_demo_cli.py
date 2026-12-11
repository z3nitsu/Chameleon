# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise actual Linux demo sockets and portable packet verification."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon.broker_demo import DEMO_INSTANCES, _demo_pairs
from chameleon.config import read_json_object
from chameleon.controller import Budget
from chameleon.local_ethernet import open_local_ethernet_environments, serve_local_ethernet_environments
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_ethernet_service import serve_qemu_ethernet_environments
from chameleon.qemu_stream_network import QemuFrameStreamError


_ROOT = Path(__file__).resolve().parents[1]
_TOPOLOGY = _ROOT / "examples" / "networks" / "udp-peer.json"
_SCOPE = "local-udp-broker-demo"
_OUTCOMES = ["probe-forwarded", "reply-denied", "control-forwarded"]


def _cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", "-m", "chameleon", "network", *args], cwd=_ROOT,
                          capture_output=True, timeout=25, check=False)


class BrokerDemoSelectorTests(unittest.TestCase):
    def test_requires_both_selectors_before_reading_the_packet(self):
        for selector in (["--instance", "beta"], ["--outcome", "reply-denied"],
                         ["--instance", "foreign", "--outcome", "reply-denied"]):
            with self.subTest(selector=selector):
                result = _cli("verify-broker-demo", "unused-packet.json", *selector)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertIn("Select both", json.loads(result.stderr)["error"])


@unittest.skipUnless(sys.platform == "linux", "requires the Linux anonymous socket adapter")
class BrokerDemoLinuxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.capture = _cli("demo-broker", str(_TOPOLOGY))
        if cls.capture.returncode != 0 or cls.capture.stderr:
            raise AssertionError(cls.capture.stderr.decode())
        cls.packet = json.loads(cls.capture.stdout)

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.root / "packet.json"
        self.path.write_bytes(self.capture.stdout)

    def _verify(self, *args):
        result = _cli("verify-broker-demo", str(self.path), *args)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return json.loads(result.stdout)

    def test_actual_socket_streams_reproduce_broker_rows_and_peer_reads(self):
        again = _cli("demo-broker", str(_TOPOLOGY))
        self.assertEqual(again.returncode, 0, again.stderr.decode())
        report = self._verify()
        self.assertEqual((report["scope"], self.packet["scope"]), (_SCOPE, _SCOPE))
        self.assertEqual(report["packet_sha256"], sha256(self.capture.stdout).hexdigest())
        self.assertEqual([pair["instance_id"] for pair in report["pairs"]], list(DEMO_INSTANCES))
        self.assertEqual(len({pair["traffic_tag_sha256"] for pair in report["pairs"]}), 2)
        self.assertEqual(len({pair["broker_sha256"] for pair in report["pairs"]}), 2)
        for record, verified, repeated in zip(self.packet["pairs"], report["pairs"], json.loads(again.stdout)["pairs"], strict=True):
            self.assertEqual([row["outcome"] for row in verified["exchanges"]], _OUTCOMES)
            self.assertEqual(len(record["completed_ns"]), 3)
            self.assertTrue(all(report["window_start_ns"] <= ns < report["window_end_ns"] for ns in record["completed_ns"]))
            self.assertEqual((record["broker_jsonl"], record["received"]), (repeated["broker_jsonl"], repeated["received"]))
            trace = list(map(json.loads, record["broker_jsonl"].splitlines()))
            self.assertEqual(record["received"], [trace[0]["egress_frame"], trace[2]["egress_frame"]])
            self.assertIsNone(trace[1]["egress"])
            self.assertIsNone(trace[1]["egress_frame"])
            self.assertTrue(all(row["ingress"]["instance_id"] == record["instance_id"] for row in trace))
        left, right = self.packet["pairs"]
        self.assertNotEqual(left["received"], right["received"])
        left_send, right_send = (json.loads(pair["broker_jsonl"].splitlines()[0]) for pair in (left, right))
        self.assertEqual(left_send["ingress"]["guest_mac"], right_send["ingress"]["guest_mac"])

    def test_inspects_the_selected_original_row_as_bytes(self):
        chosen = self._verify("--instance", "beta", "--outcome", "reply-denied")["raw"]
        trace = self.packet["pairs"][1]["broker_jsonl"].encode("ascii")
        offset = chosen["offset"]
        self.assertEqual(chosen["text"].encode("ascii"), trace[offset:offset + chosen["length"]])
        self.assertEqual((chosen["instance_id"], chosen["outcome"], chosen["broker_sha256"]),
                         ("beta", "reply-denied", sha256(trace).hexdigest()))
        self.assertIsNone(chosen["egress_sha256"])

    def test_refuses_cross_instance_tampering_even_when_inspecting_the_other_pair(self):
        for field in ("broker_jsonl", "received"):
            with self.subTest(field=field):
                changed = deepcopy(self.packet)
                changed["pairs"][0][field] = self.packet["pairs"][1][field]
                self.path.write_text(json.dumps(changed), encoding="utf-8")
                result = _cli("verify-broker-demo", str(self.path), "--instance", "beta", "--outcome", "reply-denied")
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertIs(json.loads(result.stderr)["ok"], False)

    def test_rejects_unenrolled_policy(self):
        topology = read_json_object(_TOPOLOGY)
        topology["allow"] = []
        altered = self.root / "altered.json"
        altered.write_text(json.dumps(topology), encoding="utf-8")
        result = _cli("demo-broker", str(altered))
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertIn("both positive grants", json.loads(result.stderr)["error"])

    def test_anonymous_adapter_refuses_native_service_and_closes_both_ends(self):
        groups = tuple((pair.environment, (pair.sender, pair.receiver)) for pair in
                       _demo_pairs(validate_network_environment(read_json_object(_TOPOLOGY))))
        budget = Budget("demo-boundary-test", monotonic() + 5)
        options = {"budget": budget, "max_ports": 4, "max_frames_per_port": 8}
        with open_local_ethernet_environments(groups) as (runtimes, peers):
            sockets = [channel for _, channel in peers.values()]
            self.assertEqual(len(sockets), 4)
            self.assertTrue(all(channel.family == socket.AF_UNIX and channel.getsockname() == "" for channel in sockets))
            with self.assertRaises(QemuFrameStreamError):
                serve_qemu_ethernet_environments(runtimes, **options)
            with self.assertRaises(QemuFrameStreamError):
                serve_local_ethernet_environments(runtimes[:1], **options)
        self.assertTrue(all(channel.fileno() == -1 for channel in sockets))

    def test_socket_setup_failure_retires_the_already_owned_pair(self):
        groups = tuple((pair.environment, (pair.sender, pair.receiver)) for pair in
                       _demo_pairs(validate_network_environment(read_json_object(_TOPOLOGY))))
        broker, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with broker, peer, patch("chameleon.local_ethernet.socket.socketpair", side_effect=[(broker, peer), OSError("allocation failed")]):
            with self.assertRaisesRegex(OSError, "allocation failed"), open_local_ethernet_environments(groups):
                self.fail("Partially opened group was exposed")
            self.assertEqual((broker.fileno(), peer.fileno()), (-1, -1))
