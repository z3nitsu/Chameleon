# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise actual Linux demo sockets and portable packet verification."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.broker_demo import DEMO_INSTANCES, _demo_pairs
from chameleon.config import read_json_object
from chameleon.controller import Budget
from chameleon.ethernet_broker_service import _ServiceEnvironment
from chameleon.ethernet_stream import EthernetFrameStreamError
from chameleon.local_ethernet import open_local_ethernet_environments, serve_local_ethernet_environments
from chameleon.network_environment import validate_network_environment
from chameleon.network_frames import route_udp_frame
from chameleon.qemu_ethernet_service import serve_qemu_ethernet_environments


_ROOT = Path(__file__).resolve().parents[1]
_TOPOLOGY = _ROOT / "examples" / "networks" / "udp-peer.json"
_SCOPE = "local-udp-broker-demo"
_OUTCOMES = ["probe-forwarded", "reply-denied", "control-forwarded"]


def _cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", "-m", "chameleon", "network", *args], cwd=_ROOT,
                          capture_output=True, timeout=25, check=False)


class BrokerDemoSelectorTests(unittest.TestCase):
    def test_local_broker_and_evidence_can_run_without_importing_a_provider(self):
        script = """
from importlib.abc import MetaPathFinder
from pathlib import Path
import sys

class ProviderGuard(MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.startswith('chameleon.qemu_') or fullname == 'chameleon.libvirt_control':
            raise AssertionError(f'Local broker imported {fullname}')

sys.meta_path.insert(0, ProviderGuard())
from chameleon.broker_demo import run_broker_demo
from chameleon.broker_isolation import run_broker_isolation
from chameleon.enterprise_demo import run_enterprise_demo
from chameleon.ethernet_broker_inventory import verify_ethernet_broker_observations

assert callable(verify_ethernet_broker_observations)
if sys.platform == 'linux':
    assert run_broker_demo(Path('examples/networks/udp-peer.json'))['scope'] == 'local-udp-broker-demo'
    assert len(run_broker_isolation()['environments']) == 2
    assert run_enterprise_demo(Path('examples/enterprise-network.v1.json'))['instance_count'] == 2
"""
        result = subprocess.run([sys.executable, "-B", "-S", "-c", script], cwd=_ROOT, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_requires_both_selectors_before_reading_the_packet(self):
        for selector in (["--instance", "beta"], ["--outcome", "reply-denied"],
                         ["--instance", "foreign", "--outcome", "reply-denied"]):
            with self.subTest(selector=selector):
                result = _cli("verify-broker-demo", "unused-packet.json", *selector)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertIn("Select both", json.loads(result.stderr)["error"])

    def test_rejects_out_of_range_roster_before_loading_topology_or_opening_sockets(self):
        for count in (1, 33):
            with (
                self.subTest(count=count),
                patch("chameleon.broker_demo.read_json_object") as load,
                patch("chameleon.local_ethernet.socket.socketpair") as socketpair,
                redirect_stdout(StringIO()) as stdout,
                redirect_stderr(StringIO()) as stderr,
            ):
                code = main(["network", "demo-broker", str(_TOPOLOGY), "--instances", str(count)])
                self.assertEqual((code, stdout.getvalue()), (1, ""))
                result = json.loads(stderr.getvalue())
                self.assertIs(result["ok"], False)
                self.assertIn("32", result["error"])
                load.assert_not_called()
                socketpair.assert_not_called()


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
        self.assertEqual((report["version"], self.packet["version"]), (1, 1))
        self.assertNotIn("instance_count", self.packet)
        self.assertNotIn("instance_count", report)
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
        absent = _cli("verify-broker-demo", str(self.path), "--instance", "instance-03", "--outcome", "reply-denied")
        self.assertEqual((absent.returncode, absent.stdout), (1, b""))
        self.assertIn("absent", json.loads(absent.stderr)["error"])

    def test_maximum_roster_preserves_all_original_exchanges_and_rejects_drift(self):
        expected_ids = ("alpha", "beta", *(f"instance-{number:02}" for number in range(3, 33)))
        captured = _cli("demo-broker", str(_TOPOLOGY), "--instances", "32")
        self.assertEqual((captured.returncode, captured.stderr), (0, b""))
        packet = json.loads(captured.stdout)
        self.assertEqual(packet.keys(), {"version", "scope", "instance_count", "topology", "window_start_ns", "window_end_ns", "pairs"})
        self.assertEqual((packet["version"], packet["scope"], packet["instance_count"]), (2, _SCOPE, 32))
        self.assertEqual(tuple(pair["instance_id"] for pair in packet["pairs"]), expected_ids)
        self.path.write_bytes(captured.stdout)
        report = self._verify("--instance", "instance-32", "--outcome", "control-forwarded")
        self.assertEqual((report["version"], report["scope"], report["instance_count"]), (2, _SCOPE, 32))
        self.assertEqual(report["packet_sha256"], sha256(captured.stdout).hexdigest())
        self.assertEqual(tuple(pair["instance_id"] for pair in report["pairs"]), expected_ids)
        self.assertEqual(len({pair["traffic_tag_sha256"] for pair in report["pairs"]}), 32)
        self.assertEqual(len({pair["broker_sha256"] for pair in report["pairs"]}), 32)
        self.assertEqual(len({tuple(pair["received"]) for pair in packet["pairs"]}), 32)
        for record, verified in zip(packet["pairs"], report["pairs"], strict=True):
            instance = record["instance_id"]
            with self.subTest(instance=instance):
                raw = record["broker_jsonl"].encode("ascii")
                forward, denied, control = map(json.loads, raw.splitlines())
                self.assertEqual(record["received"], [forward["egress_frame"], control["egress_frame"]])
                self.assertEqual((denied["egress"], denied["egress_frame"]), (None, None))
                self.assertEqual([row["outcome"] for row in verified["exchanges"]], _OUTCOMES)
                self.assertEqual(verified["broker_sha256"], sha256(raw).hexdigest())
                self.assertEqual(len(record["completed_ns"]), 3)
                self.assertTrue(all(packet["window_start_ns"] <= ns < packet["window_end_ns"] for ns in record["completed_ns"]))
                for row, expected, source, destination in zip(
                    (forward, denied, control), verified["exchanges"],
                    ("sender", "receiver", "receiver"), ("receiver", None, "sender"), strict=True,
                ):
                    ingress, egress = row["ingress"], row["egress"]
                    self.assertEqual((ingress["instance_id"], ingress["attachment"]["machine_id"]), (instance, source))
                    self.assertEqual(expected["ingress_sha256"], sha256(bytes.fromhex(row["ingress_frame"])).hexdigest())
                    if destination is not None:
                        self.assertEqual((egress["instance_id"], egress["attachment"]["machine_id"]), (instance, destination))
                        self.assertEqual(expected["egress_sha256"], sha256(bytes.fromhex(row["egress_frame"])).hexdigest())

        selected = report["raw"]
        original = packet["pairs"][-1]["broker_jsonl"].encode("ascii")
        offset = selected["offset"]
        self.assertEqual((selected["instance_id"], selected["outcome"]), ("instance-32", "control-forwarded"))
        self.assertEqual(selected["text"].encode("ascii"), original[offset:offset + selected["length"]])

        pairs = packet["pairs"]
        variants = {
            "wrong declared count": {"instance_count": 31},
            "legacy count under v2": {"instance_count": 2, "pairs": pairs[:2]},
            "short roster": {"pairs": pairs[:-1]},
            "reordered roster": {"pairs": [pairs[1], pairs[0], *pairs[2:]]},
            "crossed trace": {"pairs": [pairs[0] | {"broker_jsonl": pairs[1]["broker_jsonl"]}, *pairs[1:]]},
        }
        for label, change in variants.items():
            with self.subTest(label=label):
                self.path.write_text(json.dumps(packet | change), encoding="utf-8")
                selector = ("--instance", "instance-32", "--outcome", "control-forwarded") if label == "crossed trace" else ()
                refused = _cli("verify-broker-demo", str(self.path), *selector)
                self.assertEqual((refused.returncode, refused.stdout), (1, b""))
                self.assertIs(json.loads(refused.stderr)["ok"], False)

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
            with self.assertRaises(EthernetFrameStreamError):
                serve_qemu_ethernet_environments(runtimes, **options)
            with self.assertRaises(EthernetFrameStreamError):
                serve_local_ethernet_environments(runtimes[:1], **options)
        self.assertTrue(all(channel.fileno() == -1 for channel in sockets))

    def test_half_closed_receivers_still_get_their_own_environment_frames(self):
        pairs = _demo_pairs(validate_network_environment(read_json_object(_TOPOLOGY)))
        groups = tuple((pair.environment, (pair.sender, pair.receiver)) for pair in pairs)
        receiver_eof = {pair.environment.instance_id: Event() for pair in pairs}
        saw_eof = _ServiceEnvironment.saw_eof

        def observe_eof(environment):
            saw_eof(environment)
            receiver_eof[environment.runtime.instance_id].set()

        cancellation = Event()
        budget = Budget("demo-receiver-half-close", monotonic() + 6, cancellation)
        with (
            open_local_ethernet_environments(groups) as (runtimes, peers),
            patch.object(_ServiceEnvironment, "saw_eof", observe_eof),
            ThreadPoolExecutor(max_workers=1) as worker,
        ):
            service = worker.submit(serve_local_ethernet_environments, runtimes, budget=budget,
                                    max_ports=4, max_frames_per_port=8)
            try:
                for pair in pairs:
                    peers[pair.receiver][1].shutdown(socket.SHUT_WR)
                # The only ports able to report EOF so far are the receivers.
                for observed in receiver_eof.values():
                    self.assertTrue(observed.wait(2))
                for pair in pairs:
                    peers[pair.sender][0].write_frame(pair.forward, deadline=budget.deadline)
                for pair in pairs:
                    expected = route_udp_frame(pair.forward, router_mac=pair.receiver.frontend_mac,
                                               guest_mac=pair.receiver.guest_mac)
                    self.assertIsNotNone(expected)
                    self.assertEqual(peers[pair.receiver][0].read_frame(deadline=budget.deadline), expected)
                    peers[pair.sender][1].shutdown(socket.SHUT_WR)

                for result in service.result(timeout=3):
                    self.assertEqual((result.reason, result.cleanup_failed), ("ports-closed", False))
                    self.assertTrue(all(capture.eof for capture in result.captures))
                    self.assertEqual(tuple(len(capture.exchanges) for capture in result.captures), (1, 0))
                for stream, _ in peers.values():
                    self.assertIsNone(stream.read_frame(deadline=budget.deadline))
            finally:
                cancellation.set()

    def test_socket_setup_failure_retires_the_already_owned_pair(self):
        groups = tuple((pair.environment, (pair.sender, pair.receiver)) for pair in
                       _demo_pairs(validate_network_environment(read_json_object(_TOPOLOGY))))
        broker, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with broker, peer, patch("chameleon.local_ethernet.socket.socketpair", side_effect=[(broker, peer), OSError("allocation failed")]):
            with self.assertRaisesRegex(OSError, "allocation failed"), open_local_ethernet_environments(groups):
                self.fail("Partially opened group was exposed")
            self.assertEqual((broker.fileno(), peer.fileno()), (-1, -1))
