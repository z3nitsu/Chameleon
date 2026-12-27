# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the retained broker-isolation controls and original receive bytes."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.broker_isolation import verify_broker_isolation_bytes, verify_broker_isolation_packet
from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.network_frames import UdpFrame, decode_network_frame
from chameleon.network_peer_port import EthernetPeerRouter
from test_broker_demo_cli import _cli


_SCOPE = "local-udp-broker-isolation"
_PORT_CASES = {
    "sender": ("peer-before", "ungranted-peer", "other-environment", "outside-topology", "peer-after"),
    "receiver": ("return-control", "witness-control"),
    "witness": (),
}
_EGRESS = {"peer-before": "receiver", "peer-after": "receiver", "return-control": "sender", "witness-control": "witness"}


def _lines(port):
    return [json.loads(line) for line in port["broker_jsonl"].splitlines()]


def _set_lines(port, rows):
    port["broker_jsonl"] = b"".join(canonical_json(row) + b"\n" for row in rows).decode("ascii")


def _port(environment, machine):
    return next(port for port in environment["ports"] if port["machine_id"] == machine)


def _verify(path, *args):
    stdout, stderr = StringIO(), StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(["network", "verify-broker-isolation", str(path), *args])
    return code, stdout.getvalue(), stderr.getvalue()


def _packet():
    environments = []
    for env in isolation_fixture():
        router = EthernetPeerRouter(env.binding, env.ports)
        ports = {port.attachment.machine_id: {"machine_id": port.attachment.machine_id, "eof": True,
                                             "receive_eof": True, "broker_jsonl": "", "received": []} for port in env.ports}
        rows = {machine: [] for machine in ports}
        for completed_ns, case in enumerate(env.cases, 20):
            delivery = router.route(case.ingress, case.frame)
            write = None
            if delivery is not None:
                target = delivery.egress.attachment.machine_id
                write = {"machine_id": target, "frame": delivery.frame.hex()}
                ports[target]["received"].append(write["frame"])
            rows[case.ingress.attachment.machine_id].append({
                "case": case.name, "completed_ns": completed_ns, "ingress_frame": case.frame.hex(), "write": write,
            })
        for machine, port in ports.items():
            _set_lines(port, rows[machine])
        environments.append({
            "instance_id": env.binding.instance_id, "topology": env.binding.plan.settings(),
            "topology_sha256": env.binding.plan.sha256, "ports": list(ports.values()),
        })
    return {"version": 1, "scope": _SCOPE, "window_start_ns": 10, "window_end_ns": 100, "environments": environments}


def _assert_report(test, raw, report):
    packet = json.loads(raw)
    test.assertEqual((packet["version"], packet["scope"]), (1, _SCOPE))
    test.assertIs(report["ok"], True)
    test.assertEqual((report["version"], report["scope"]), (1, _SCOPE))
    test.assertEqual(report["packet_sha256"], sha256(raw).hexdigest())
    test.assertEqual([item["instance_id"] for item in packet["environments"]], ["alpha", "beta"])
    test.assertEqual([item["instance_id"] for item in report["environments"]], ["alpha", "beta"])
    start, end = packet["window_start_ns"], packet["window_end_ns"]
    test.assertLess(start, end)
    for stored, verified in zip(packet["environments"], report["environments"], strict=True):
        with test.subTest(instance=stored["instance_id"]):
            test.assertEqual(verified["topology_sha256"], sha256(canonical_json(stored["topology"])).hexdigest())
            test.assertEqual(verified["topology_sha256"], stored["topology_sha256"])
            test.assertEqual({port["machine_id"] for port in stored["ports"]}, set(_PORT_CASES))
            controls = {}
            delivered = {machine: [] for machine in _PORT_CASES}
            for port in stored["ports"]:
                machine = port["machine_id"]
                test.assertIs(port["eof"], True)
                test.assertIs(port["receive_eof"], True)
                raw_port = port["broker_jsonl"].encode("ascii")
                offset = 0
                previous = start
                cases = []
                for line in raw_port.splitlines(keepends=True):
                    row = json.loads(line)
                    case = row["case"]
                    cases.append(case)
                    test.assertEqual(line, canonical_json(row) + b"\n")
                    test.assertNotIn(case, controls)
                    test.assertTrue(previous <= row["completed_ns"] < end)
                    previous = row["completed_ns"]
                    test.assertTrue(bytes.fromhex(row["ingress_frame"]))
                    target = _EGRESS.get(case)
                    if target is None:
                        test.assertIsNone(row["write"])
                    else:
                        test.assertEqual(row["write"]["machine_id"], target)
                        delivered[target].append(row["write"]["frame"])
                    controls[case] = (machine, target, offset, len(line))
                    offset += len(line)
                test.assertEqual(tuple(cases), _PORT_CASES[machine])
            test.assertEqual(len(verified["controls"]), len(controls))
            for control in verified["controls"]:
                test.assertEqual((control["ingress_machine"], control["egress_machine"], control["offset"], control["length"]),
                                 controls.pop(control["case"]))
            for port in stored["ports"]:
                test.assertEqual(port["received"], delivered[port["machine_id"]])


class BrokerIsolationVerificationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.root / "broker-isolation.json"
        self.packet = _packet()

    def write(self, packet):
        raw = canonical_json(packet) + b"\n"
        self.path.write_bytes(raw)
        return raw

    def assert_refused(self, packet):
        self.write(packet)
        code, stdout, stderr = _verify(self.path)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)

    def assert_pin_refused(self, raw, pin):
        with self.assertRaises(ConfigurationError):
            verify_broker_isolation_bytes(raw, expected_packet_sha256=pin)
        with self.assertRaises(ConfigurationError):
            verify_broker_isolation_packet(self.path, expected_packet_sha256=pin)
        if isinstance(pin, str):
            code, stdout, stderr = _verify(self.path, "--packet-sha256", pin)
            self.assertEqual((code, stdout), (1, ""))
            self.assertIs(json.loads(stderr)["ok"], False)

    def test_optional_pin_binds_exact_packet_bytes_across_both_apis_and_cli(self):
        raw = self.write(self.packet)
        pin = sha256(raw).hexdigest()
        report = verify_broker_isolation_bytes(raw)
        self.assertEqual(report["packet_sha256"], pin)
        self.assertEqual(verify_broker_isolation_packet(self.path), report)
        self.assertEqual(verify_broker_isolation_bytes(raw, expected_packet_sha256=pin), report)
        self.assertEqual(verify_broker_isolation_packet(self.path, expected_packet_sha256=pin), report)
        code, stdout, stderr = _verify(self.path, "--packet-sha256", pin)
        self.assertEqual((code, stderr), (0, ""), stderr)
        self.assertEqual(json.loads(stdout), report)
        self.assert_pin_refused(raw, "0" * 64)

        changed = raw + b" "
        self.path.write_bytes(changed)
        changed_report = {**report, "packet_sha256": sha256(changed).hexdigest()}
        self.assertEqual(verify_broker_isolation_packet(self.path), changed_report)
        self.assert_pin_refused(changed, pin)

    def test_malformed_pin_is_rejected_before_reading_the_packet(self):
        raw = canonical_json(self.packet) + b"\n"
        pin = sha256(raw).hexdigest()
        with patch("chameleon.broker_isolation._read_file") as read:
            for invalid in ("", pin[:-1], pin + "0", pin.upper(), "g" * 64, pin + "\n", " " + pin, pin.encode(), False):
                with self.subTest(pin=invalid):
                    self.assert_pin_refused(raw, invalid)
                    read.assert_not_called()

    def test_repeated_pin_and_wrong_bytes_fail_before_replay(self):
        raw = self.write(self.packet)
        pin = sha256(raw).hexdigest()
        with patch("chameleon.broker_isolation.decode_json_object") as parse:
            code, stdout, stderr = _verify(self.path, "--packet-sha256", "0" * 64, "--packet-sha256", pin)
            self.assertEqual((code, stdout), (1, ""))
            self.assertIn("only once", json.loads(stderr)["error"])
            self.assert_pin_refused(raw, "0" * 64)
            parse.assert_not_called()

    def test_portable_verifier_checks_each_exact_control_and_receive_transcript(self):
        raw = self.write(self.packet)
        code, stdout, stderr = _verify(self.path)
        self.assertEqual((code, stderr), (0, ""), stderr)
        _assert_report(self, raw, json.loads(stdout))

        alpha, beta = (
            {row["case"]: decode_network_frame(bytes.fromhex(row["ingress_frame"]))
             for port in environment["ports"] for row in _lines(port)}
            for environment in self.packet["environments"]
        )
        self.assertTrue(all(isinstance(frame, UdpFrame) for frame in (*alpha.values(), *beta.values())))
        for own, other in ((alpha, beta), (beta, alpha)):
            denied = own["other-environment"]
            positive = other["witness-control"]
            self.assertEqual((denied.destination_address, denied.destination_port),
                             (positive.destination_address, positive.destination_port))
            self.assertNotEqual(denied.destination_address, own["witness-control"].destination_address)
        for case in ("peer-before", "return-control"):
            left, right = alpha[case], beta[case]
            self.assertEqual((left.source_address, left.destination_address, left.source_mac, left.destination_mac),
                             (right.source_address, right.destination_address, right.source_mac, right.destination_mac))

    def test_refuses_omitted_duplicate_or_falsely_forwarded_denied_ingress(self):
        for alteration in ("omitted", "duplicate", "fake-write"):
            with self.subTest(alteration=alteration):
                packet = deepcopy(self.packet)
                sender = _port(packet["environments"][0], "sender")
                rows = _lines(sender)
                denied = next(i for i, row in enumerate(rows) if row["case"] == "ungranted-peer")
                if alteration == "omitted":
                    rows.pop(denied)
                elif alteration == "duplicate":
                    rows.insert(denied, rows[denied].copy())
                else:
                    rows[denied]["write"] = rows[0]["write"]
                _set_lines(sender, rows)
                self.assert_refused(packet)

    def test_refuses_missing_or_extra_peer_reads_and_incomplete_closure(self):
        for alteration in ("missing-read", "extra-read", "eof", "receive_eof"):
            with self.subTest(alteration=alteration):
                packet = deepcopy(self.packet)
                environment = packet["environments"][0]
                receiver = _port(environment, "receiver")
                if alteration == "missing-read":
                    receiver["received"].pop()
                elif alteration == "extra-read":
                    receiver["received"].append(receiver["received"][0])
                else:
                    _port(environment, "witness")[alteration] = False
                self.assert_refused(packet)

    def test_refuses_reordered_environments_and_crossed_frame_bytes(self):
        packet = deepcopy(self.packet)
        packet["environments"].reverse()
        self.assert_refused(packet)
        for field in ("broker_jsonl", "received"):
            with self.subTest(field=field):
                packet = deepcopy(self.packet)
                alpha, beta = packet["environments"]
                left, right = _port(alpha, "sender"), _port(beta, "sender")
                self.assertNotEqual(left[field], right[field])
                left[field] = right[field]
                self.assert_refused(packet)


@unittest.skipUnless(sys.platform == "linux" and hasattr(socket, "AF_UNIX"), "Requires the Linux anonymous-stream broker")
class BrokerIsolationLinuxTests(unittest.TestCase):
    def test_fixed_demo_retains_actual_peer_reads_and_clean_eof(self):
        result = _cli("demo-broker-isolation")
        self.assertEqual((result.returncode, result.stderr), (0, b""), result.stderr)
        packet = json.loads(result.stdout)
        self.assertEqual(result.stdout, canonical_json(packet) + b"\n")
        with TemporaryDirectory() as directory:
            path = Path(directory) / "broker-isolation.json"
            path.write_bytes(result.stdout)
            verified = _cli("verify-broker-isolation", str(path))
        self.assertEqual((verified.returncode, verified.stderr), (0, b""), verified.stderr)
        _assert_report(self, result.stdout, json.loads(verified.stdout))


if __name__ == "__main__":
    unittest.main()
