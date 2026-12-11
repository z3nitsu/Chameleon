# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the route probe's offline image and readiness boundary."""

from contextlib import redirect_stdout
from dataclasses import asdict
import gzip
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from io import BytesIO, StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import scoped_route_probe_init as entry
from chameleon.dns_frontend_probe_enrollment import (
    MAX_DNS_FRONTEND_PROBE_BYTES, DnsFrontendProbeEnrollmentError, compile_dns_frontend_probe, decode_dns_frontend_probe,
)
from chameleon.guest_route_enrollment import GuestRouteEnrollmentError, compile_scoped_guest_routes, decode_scoped_guest_routes
from chameleon.isolation_probe_enrollment import IsolationProbeEnrollmentError
from chameleon.network_environment import validate_network_environment
from chameleon.udp_peer_probe_enrollment import (
    CONTROL_PORT, RECEIVER_PORT, UdpPeerProbeEnrollmentError, compile_udp_peer_probe, decode_udp_peer_probe,
)
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LIBC, LOADER, PYTHON, runtime_elf, sha256
from test_guest_scoped_network import isolation_role
from test_network_environment import enterprise, grant
from tools import build_scoped_route_probe as builder


MAC = "02:00:00:00:00:15"
MACHINE = "dev-client"
GUEST_PACKAGE = "usr/lib/python3.14/chameleon"
SIDECAR = "etc/chameleon/scoped-guest-routes.v1.json"
UDP_SIDECAR = "etc/chameleon/udp-peer-probe.v1.json"
DNS_SIDECAR = "etc/chameleon/dns-frontend-probe.v1.json"
IP = "usr/sbin/ip"
PEER = "fin-client"
PEER_MAC = "02:00:00:00:00:16"


def scoped_environment():
    settings = enterprise()
    settings["allow"].append(grant(MACHINE, "fin-client", "udp", 45450))
    return validate_network_environment(settings)


def udp_environment():
    settings = scoped_environment().settings()
    settings["allow"].extend((grant(MACHINE, PEER, "udp", RECEIVER_PORT), grant(PEER, MACHINE, "udp", CONTROL_PORT)))
    return validate_network_environment(settings)


def dns_environment():
    return validate_network_environment({
        "version": 1, "name": "dns-probe",
        "networks": [{"id": "engineering", "subnet": "10.60.1.0/24"}],
        "machines": [{
            "id": MACHINE, "network": "engineering", "address": "10.60.1.10", "dns": "fixture-dns", "http": None,
            "world": {"version": 1, "name": "custom", "network": {"external_access": False,
                       "dns": {"mode": "simulated", "response": "address"}, "http": {"enabled": False}},
                      "experiment": {"restore_snapshot": True}},
        }],
        "services": [{"id": "fixture-dns", "kind": "dns", "frontends": [{"network": "engineering", "address": "10.60.1.53"}]}],
        "allow": [],
    })


class GuestRouteEnrollmentTests(unittest.TestCase):
    def test_compiler_keeps_only_outgoing_peers_and_selected_frontends(self):
        plan = scoped_environment()
        routes = compile_scoped_guest_routes(plan, MACHINE, MAC)
        self.assertEqual((routes.environment_sha256, routes.machine_id, routes.address), (plan.sha256, MACHINE, "10.60.1.10"))
        self.assertEqual(routes.destinations, ("10.60.1.11", "10.60.1.53", "10.60.1.80", "10.60.2.10"))
        peer = compile_scoped_guest_routes(plan, "fin-client", MAC)
        self.assertEqual(peer.destinations, ("10.60.1.11", "10.60.2.53", "10.60.2.80"))
        self.assertEqual(decode_scoped_guest_routes(routes.canonical_json), routes)
        self.assertEqual(routes.sha256, sha256(routes.canonical_json))
        with self.assertRaises(GuestRouteEnrollmentError):
            compile_scoped_guest_routes(plan, "vault", MAC)

    def test_decoder_rejects_noncanonical_or_unsafe_targets(self):
        expected = compile_scoped_guest_routes(scoped_environment(), MACHINE, MAC)
        for payload in (
            expected.canonical_json + b"\n",
            expected.canonical_json.replace(b'"version":1', b'"version":true'),
            expected.canonical_json.replace(b'"10.60.1.11"', b'"10.60.1.11/24"'),
            expected.canonical_json.replace(b'"10.60.1.11"', b'"8.8.8.8"'),
            expected.canonical_json.replace(b'"10.60.1.11"', b'"10.60.1.10"'),
        ):
            with self.subTest(payload=payload), self.assertRaises(GuestRouteEnrollmentError):
                decode_scoped_guest_routes(payload)

    def test_incoming_tcp_grants_add_only_the_selected_peer_return_routes(self):
        settings = scoped_environment().settings()
        settings["allow"].append(grant(MACHINE, PEER, "tcp", 8443))
        settings["allow"].append(grant("inspector", PEER, "udp", 8443))
        plan = validate_network_environment(settings)
        original = compile_scoped_guest_routes(plan, PEER, PEER_MAC)
        selected = compile_scoped_guest_routes(plan, PEER, PEER_MAC, tcp_peer_returns=True)
        self.assertEqual(set(selected.destinations) - set(original.destinations), {"10.60.1.10"})
        self.assertEqual(set(original.destinations) - set(selected.destinations), set())
        self.assertNotEqual(selected.sha256, original.sha256)
        self.assertEqual(selected.environment_sha256, original.environment_sha256)
        self.assertEqual(decode_scoped_guest_routes(selected.canonical_json), selected)


class ScopedRouteProbeBuildTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stage = self.root / "runtime"
        self.busybox = self.root / "busybox"
        self.busybox.write_bytes(synthetic_elf())
        self.manifest = self.root / "runtime.json"
        self.output = self.root / "guest-route-probe.cpio.gz"
        interpreter = b"/" + LOADER.encode("ascii") + b"\0"
        self.files = {
            PYTHON: runtime_elf(interpreter), IP: runtime_elf(interpreter), LOADER: runtime_elf(),
            LIBC: runtime_elf(), ENCODINGS: b"# Inert encoding fixture.\n",
        }

    def build(self, *, output=None, environment=None, machine_id=MACHINE, guest_mac=MAC, **options):
        for name, data in self.files.items():
            path = self.stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        manifest = json.dumps({
            "schema_version": 1, "files": {name: sha256(data) for name, data in self.files.items()},
        }).encode()
        self.manifest.write_bytes(manifest)
        image = self.output if output is None else output
        return builder.build_scoped_route_probe(
            self.busybox, sha256(self.busybox.read_bytes()), self.stage, self.manifest, sha256(manifest), image,
            environment=environment if environment is not None else scoped_environment(),
            machine_id=machine_id, guest_mac=guest_mac, **options,
        )

    def test_archive_contains_only_route_probe_artifacts_and_pin_matches(self):
        receipt = self.build()
        raw = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(raw))
        routes = decode_scoped_guest_routes(entries[SIDECAR][1])
        self.assertEqual((receipt.routes_sha256, receipt.environment_sha256), (routes.sha256, routes.environment_sha256))
        self.assertEqual((receipt.archive_sha256, receipt.archive_bytes), (sha256(raw), len(raw)))
        self.assertTrue(receipt.kernel_command_line.endswith(" net.ifnames=0 chameleon.analysis=scoped-routes-v1"))
        self.assertEqual(entries[SIDECAR][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
        self.assertEqual(entries[IP][0][1:4], (stat.S_IFREG | 0o755, 0, 0))
        self.assertNotIn("usr/bin/strace", entries)
        self.assertNotIn(f"{GUEST_PACKAGE}/network_smoke_supervisor.py", entries)
        self.assertNotIn("etc/chameleon/analysis-peer.v1.json", entries)
        self.assertNotIn("etc/chameleon/udp-peer-probe.v1.json", entries)
        self.assertNotIn(DNS_SIDECAR, entries)
        self.assertNotIn("dns_probe_sha256", receipt.to_dict())
        self.assertNotIn(f"{GUEST_PACKAGE}/udp_peer_probe.py", entries)
        self.assertNotIn("fixture/network_smoke.py", entries)
        second = self.root / "repeat.cpio.gz"
        self.assertEqual(self.build(output=second), receipt)
        self.assertEqual(second.read_bytes(), raw)

    def test_udp_image_pins_the_qualified_role_and_exact_route_sidecar(self):
        plan = udp_environment()
        expected, _ = compile_udp_peer_probe(plan, sender=MACHINE, receiver=PEER, sender_mac=MAC, receiver_mac=PEER_MAC)
        receipt = self.build(environment=plan, udp_role="sender", peer_machine_id=PEER, peer_mac=PEER_MAC)
        entries = archive_entries(gzip.decompress(self.output.read_bytes()))
        sidecar = entries[UDP_SIDECAR][1]
        actual = decode_udp_peer_probe(sidecar)
        self.assertEqual(actual, expected)
        expected_v1 = json.dumps({
            "version": 1, "role": "sender", "local_address": "10.60.1.10", "peer_address": "10.60.2.10",
            "routes_sha256": receipt.routes_sha256,
        }, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.assertEqual(sidecar, expected_v1)
        self.assertEqual((receipt.udp_probe_sha256, receipt.routes_sha256), (actual.sha256, actual.routes_sha256))
        self.assertEqual(entries[UDP_SIDECAR][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
        self.assertIn(f"{GUEST_PACKAGE}/udp_peer_probe.py", entries)
        self.assertTrue(receipt.kernel_command_line.endswith(" net.ifnames=0 chameleon.analysis=scoped-udp-v1"))
        repeat = self.root / "explicit-default.cpio.gz"
        self.assertEqual(self.build(
            output=repeat, environment=plan, udp_role="sender", peer_machine_id=PEER, peer_mac=PEER_MAC, udp_instance_id=None,
        ), receipt)
        self.assertEqual(repeat.read_bytes(), self.output.read_bytes())

    def test_tagged_udp_flag_binds_instance_to_both_roles_and_receipts(self):
        plan = udp_environment()
        first, second = "fixture-one", "fixture-two"
        paired = dict(environment=plan, udp_role="sender", peer_machine_id=PEER, peer_mac=PEER_MAC)
        receipt = self.build(**paired, udp_instance_id=first)
        expected_sender, expected_receiver = compile_udp_peer_probe(
            plan, sender=MACHINE, receiver=PEER, sender_mac=MAC, receiver_mac=PEER_MAC, instance_id=first,
        )
        image = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(image))
        sidecar = entries[UDP_SIDECAR][1]
        self.assertEqual(entries[UDP_SIDECAR][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
        self.assertEqual(sidecar, expected_sender.canonical_json)
        self.assertEqual(json.loads(sidecar)["version"], 2)
        self.assertEqual(json.loads(sidecar)["traffic_tag_sha256"], expected_sender.traffic_tag_sha256)
        self.assertEqual((receipt.archive_sha256, receipt.archive_bytes), (sha256(image), len(image)))
        self.assertEqual(receipt.udp_probe_sha256, sha256(sidecar))
        self.assertEqual(receipt.routes_sha256, sha256(entries[SIDECAR][1]))

        other = self.root / "other-instance.cpio.gz"
        second_receipt = self.build(output=other, **paired, udp_instance_id=second)
        second_entries = archive_entries(gzip.decompress(other.read_bytes()))
        self.assertEqual(second_entries[SIDECAR], entries[SIDECAR])
        self.assertNotEqual(second_entries[UDP_SIDECAR][1], sidecar)
        self.assertNotEqual(second_receipt.udp_probe_sha256, receipt.udp_probe_sha256)
        self.assertNotEqual(second_receipt.archive_sha256, receipt.archive_sha256)

        output = self.root / "receiver.cpio.gz"
        environment = self.root / "networks.json"
        environment.write_bytes(plan.canonical_json)
        argv = [
            "--busybox", str(self.busybox), "--busybox-sha256", sha256(self.busybox.read_bytes()),
            "--runtime-root", str(self.stage), "--runtime-manifest", str(self.manifest),
            "--runtime-manifest-sha256", sha256(self.manifest.read_bytes()),
            "--output", str(output), "--environment", str(environment),
            "--machine-id", PEER, "--guest-mac", PEER_MAC,
            "--udp-role", "receiver", "--peer-machine-id", MACHINE, "--peer-mac", MAC, "--udp-instance-id", first,
        ]
        with redirect_stdout(StringIO()) as stdout:
            self.assertEqual(builder.main(argv), 0)
        receiver_image = output.read_bytes()
        receiver_entries = archive_entries(gzip.decompress(receiver_image))
        self.assertEqual(receiver_entries[UDP_SIDECAR][1], expected_receiver.canonical_json)
        self.assertEqual(expected_receiver.traffic_tag_sha256, expected_sender.traffic_tag_sha256)
        self.assertEqual(json.loads(stdout.getvalue()), asdict(builder.ScopedRouteProbeReceipt(
            receipt.kernel_command_line, PEER, receipt.environment_sha256, expected_receiver.routes_sha256,
            receipt.busybox_sha256, receipt.runtime_manifest_sha256, receipt.init_sha256,
            sha256(receiver_image), len(receiver_image), expected_receiver.sha256,
        )))

    def test_udp_instance_flag_requires_the_udp_role_and_valid_instance(self):
        with self.assertRaisesRegex(builder.ScopedRouteProbeBuildError, "--udp-instance-id requires --udp-role"):
            self.build(udp_instance_id="fixture-one")
        with self.assertRaises(builder.ScopedRouteProbeBuildError):
            self.build(
                environment=udp_environment(), udp_role="sender", peer_machine_id=PEER, peer_mac=PEER_MAC,
                udp_instance_id="../outside",
            )
        self.assertFalse(self.output.exists())

    def test_udp_image_requires_a_complete_authorized_pair(self):
        for options in (
            {"udp_role": "sender"},
            {"udp_role": "sender", "peer_machine_id": PEER, "peer_mac": PEER_MAC},
        ):
            with self.subTest(options=options), self.assertRaises(builder.ScopedRouteProbeBuildError):
                self.build(**options)
        self.assertFalse(self.output.exists())

    def test_image_pins_tcp_return_routes_and_rejects_the_udp_probe_combination(self):
        settings = udp_environment().settings()
        settings["allow"].append(grant("inspector", MACHINE, "tcp", 8443))
        plan = validate_network_environment(settings)
        with self.assertRaisesRegex(builder.ScopedRouteProbeBuildError, "original route scope"):
            self.build(environment=plan, tcp_peer_returns=True, udp_role="sender", peer_machine_id=PEER, peer_mac=PEER_MAC)
        self.assertFalse(self.output.exists())
        receipt = self.build(environment=plan, tcp_peer_returns=True)
        raw = archive_entries(gzip.decompress(self.output.read_bytes()))[SIDECAR][1]
        routes = decode_scoped_guest_routes(raw)
        self.assertIn("192.0.2.10", routes.destinations)
        self.assertEqual(receipt.routes_sha256, routes.sha256)

    def test_probe_refuses_a_missing_ip_program_without_writing_an_image(self):
        self.files.pop(IP)
        with self.assertRaisesRegex(builder.ScopedRouteProbeBuildError, "omits a required executable"):
            self.build()
        self.assertFalse(self.output.exists())

    def test_dns_image_contains_the_exact_read_only_sidecar_and_guest_import_closure(self):
        plan = dns_environment()
        receipt = self.build(environment=plan, dns_instance_id="qualified-dns")
        self.assertIs(type(receipt), builder.ScopedDnsFrontendProbeReceipt)
        self.assertEqual(receipt.kernel_command_line, builder.SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE)
        expected = compile_dns_frontend_probe(plan, MACHINE, MAC, instance_id="qualified-dns")
        raw = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(raw))
        self.assertEqual((receipt.archive_sha256, receipt.archive_bytes), (sha256(raw), len(raw)))
        self.assertEqual(receipt.dns_probe_sha256, expected.sha256)
        self.assertEqual(receipt.to_dict(), asdict(receipt))
        self.assertNotIn("udp_probe_sha256", receipt.to_dict())
        self.assertNotIn(UDP_SIDECAR, entries)
        self.assertEqual(entries[DNS_SIDECAR][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
        self.assertEqual(decode_dns_frontend_probe(entries[DNS_SIDECAR][1]), expected)
        self.assertEqual(decode_scoped_guest_routes(entries[SIDECAR][1]).destinations, ("10.60.1.53",))

        guest = self._extract_package(entries)
        sidecar = self.root / "dns.json"
        sidecar.write_bytes(entries[DNS_SIDECAR][1])
        script = (
            "from pathlib import Path; import sys; sys.path.insert(0, sys.argv[1]); "
            "from chameleon import dns_frontend_probe, scoped_route_probe_init; "
            "from chameleon.dns_frontend_probe_enrollment import decode_dns_frontend_probe; "
            "print(decode_dns_frontend_probe(Path(sys.argv[2]).read_bytes()).sha256)"
        )
        observed = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", script, str(guest), str(sidecar)],
            cwd=guest, check=True, capture_output=True, timeout=10,
        ).stdout
        self.assertEqual(observed.strip(), expected.sha256.encode("ascii"))

    def test_dns_rejects_udp_peer_and_tcp_return_options_before_writing(self):
        for options in (
            {"udp_role": "sender"}, {"udp_instance_id": "peer"}, {"peer_machine_id": PEER},
            {"peer_mac": PEER_MAC}, {"tcp_peer_returns": True},
        ):
            with self.subTest(options=options), self.assertRaisesRegex(builder.ScopedRouteProbeBuildError, "cannot include"):
                self.build(environment=dns_environment(), dns_instance_id="qualified-dns", **options)
            self.assertFalse(self.output.exists())

    def _extract_package(self, entries):
        guest = self.root / "guest-import"
        for name, (_, data) in entries.items():
            if name.startswith(f"{GUEST_PACKAGE}/") and name.endswith(".py"):
                path = guest / "chameleon" / name.removeprefix(f"{GUEST_PACKAGE}/")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        return guest

    def test_staged_guest_package_imports_and_decodes_with_archive_modules(self):
        self.build()
        entries = archive_entries(gzip.decompress(self.output.read_bytes()))
        guest = self._extract_package(entries)
        route_path = self.root / "sidecar.json"
        route_path.write_bytes(entries[SIDECAR][1])
        script = (
            "from pathlib import Path; import sys; sys.path.insert(0, sys.argv[1]); "
            "from chameleon.scoped_route_probe_init import decode_scoped_guest_routes, expected_scoped_route_readiness; "
            "routes = decode_scoped_guest_routes(Path(sys.argv[2]).read_bytes()); "
            "sys.stdout.buffer.write(expected_scoped_route_readiness(routes))"
        )
        observed = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script, str(guest), str(route_path)],
            cwd=guest, check=True, capture_output=True, timeout=10,
        ).stdout
        routes = decode_scoped_guest_routes(route_path.read_bytes())
        self.assertEqual(observed, entry.expected_scoped_route_readiness(routes))


class ScopedRouteProbeEntryTests(unittest.TestCase):
    def setUp(self):
        self.routes = compile_scoped_guest_routes(scoped_environment(), MACHINE, MAC)
        self.effects = Mock()
        self.effects.reviewed.return_value = True
        self.effects.profile.return_value = entry._ROUTE_MARKER
        self.effects.read.return_value = self.routes.canonical_json
        self.console = BytesIO()
        for patcher in (
            patch.object(entry, "_reviewed_invocation", self.effects.reviewed),
            patch.object(entry, "_boot_profile", self.effects.profile),
            patch.object(entry, "_verify_console", self.effects.console),
            patch.object(entry, "_read_sidecar", self.effects.read),
            patch.object(entry, "configure_scoped_guest_routes", self.effects.configure),
            patch.object(entry, "_poweroff", self.effects.poweroff),
            patch.object(entry.subprocess, "run", self.effects.run),
            patch.object(entry, "monotonic", return_value=100.0),
            patch.object(entry.os.path, "lexists", return_value=False),
            patch.object(entry, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=self.console))),
        ):
            self.enterContext(patcher)

    def test_readiness_follows_verified_setup_and_the_guest_powers_off(self):
        self.assertEqual(entry.main(), 0)
        self.assertEqual(self.effects.mock_calls, [
            call.reviewed(), call.console(), call.profile(allowed=frozenset({
                entry._ROUTE_MARKER, entry._UDP_MARKER, entry._DNS_MARKER, entry._ISOLATION_PROBE_MARKER,
            })),
            call.read(entry.SCOPED_ROUTE_FILE, entry.MAX_GUEST_ROUTE_BYTES, "The guest route record"),
            call.configure(self.routes, deadline=110.0, udp_probe=False), call.poweroff(),
        ])
        expected = entry.expected_scoped_route_readiness(self.routes)
        self.assertEqual(self.console.getvalue(), expected)
        payload = json.loads(expected.removeprefix(b"CHAMELEON_SCOPED_ROUTES READY "))
        self.assertEqual((payload["routes_sha256"], payload["destination_count"]), (self.routes.sha256, 4))

    def test_setup_failure_records_the_stage_and_powers_off_without_readiness(self):
        self.effects.configure.side_effect = ValueError("guest routing drift")
        with self.assertRaisesRegex(ValueError, "routing drift"):
            entry.main()
        raw = self.console.getvalue()
        prefix = b"CHAMELEON_SCOPED_PROBE FAILURE "
        self.assertTrue(raw.startswith(prefix))
        self.assertEqual(json.loads(raw.removeprefix(prefix)), {
            "version": 1, "stage": "route-setup", "error": "ValueError", "detail": "guest routing drift",
        })
        self.effects.poweroff.assert_called_once_with()

    def test_udp_profile_hands_only_the_checked_sidecar_to_an_unprivileged_worker(self):
        plan = udp_environment()
        expected, _ = compile_udp_peer_probe(plan, sender=MACHINE, receiver=PEER, sender_mac=MAC, receiver_mac=PEER_MAC)
        routes = compile_scoped_guest_routes(plan, MACHINE, MAC)
        self.effects.profile.return_value = entry._UDP_MARKER
        self.effects.read.side_effect = (routes.canonical_json, expected.canonical_json)
        self.assertEqual(entry.main(), 0)
        self.effects.configure.assert_called_once_with(routes, deadline=110.0, udp_probe=True)
        self.effects.run.assert_called_once_with(
            (entry._PYTHON, "-I", "-S", "-B", "-m", "chameleon.udp_peer_probe"), input=expected.canonical_json,
            cwd="/", env={}, user=65534, group=65534, extra_groups=(), umask=0o077, close_fds=True,
            stderr=subprocess.DEVNULL, check=True, timeout=20,
        )
        self.assertEqual(self.console.getvalue(), entry.expected_scoped_route_readiness(routes))
        self.effects.poweroff.assert_called_once_with()

    def test_udp_profile_refuses_a_foreign_sidecar_before_applying_routes(self):
        expected, _ = compile_udp_peer_probe(
            udp_environment(), sender=MACHINE, receiver=PEER, sender_mac=MAC, receiver_mac=PEER_MAC,
        )
        self.effects.profile.return_value = entry._UDP_MARKER
        self.effects.read.side_effect = (self.routes.canonical_json, expected.canonical_json)
        with self.assertRaises(UdpPeerProbeEnrollmentError):
            entry.main()
        self.effects.configure.assert_not_called()
        self.effects.run.assert_not_called()
        self.effects.poweroff.assert_called_once_with()

    def test_dns_profile_launches_the_fixed_worker_after_route_readiness(self):
        plan = dns_environment()
        probe = compile_dns_frontend_probe(plan, MACHINE, MAC, instance_id="qualified-dns")
        routes = compile_scoped_guest_routes(plan, MACHINE, MAC)
        self.effects.profile.return_value = entry._DNS_MARKER
        self.effects.read.side_effect = (routes.canonical_json, probe.canonical_json)
        self.effects.run.side_effect = lambda *args, **kwargs: self.assertEqual(
            self.console.getvalue(), entry.expected_scoped_route_readiness(routes),
        )
        self.assertEqual(entry.main(), 0)
        self.assertEqual(self.effects.read.call_args_list, [
            call(entry.SCOPED_ROUTE_FILE, entry.MAX_GUEST_ROUTE_BYTES, "The guest route record"),
            call(entry.DNS_FRONTEND_PROBE_FILE, MAX_DNS_FRONTEND_PROBE_BYTES, "The DNS frontend probe record"),
        ])
        self.effects.configure.assert_called_once_with(routes, deadline=110.0, udp_probe=True, dns_probe=True)
        self.effects.run.assert_called_once_with(
            (entry._PYTHON, "-I", "-S", "-B", "-m", "chameleon.dns_frontend_probe"), input=probe.canonical_json,
            cwd="/", env={}, user=65534, group=65534, extra_groups=(), umask=0o077, close_fds=True,
            stderr=subprocess.DEVNULL, check=True, timeout=20,
        )
        self.effects.poweroff.assert_called_once_with()

    def test_dns_sidecar_requires_its_exact_scope_and_route_binding(self):
        for marker, foreign in ((entry._ROUTE_MARKER, entry.DNS_FRONTEND_PROBE_FILE),
                                (entry._UDP_MARKER, entry.DNS_FRONTEND_PROBE_FILE),
                                (entry._DNS_MARKER, entry.UDP_PEER_PROBE_FILE)):
            with self.subTest(marker=marker), patch.object(entry.os.path, "lexists", side_effect=lambda path: path.endswith(foreign)):
                self.effects.profile.return_value = marker
                with self.assertRaisesRegex(ValueError, "cannot contain"):
                    entry.main()
        self.effects.profile.return_value = entry._DNS_MARKER
        probe = compile_dns_frontend_probe(dns_environment(), MACHINE, MAC, instance_id="qualified-dns")
        self.effects.read.side_effect = (self.routes.canonical_json, probe.canonical_json)
        with self.assertRaises(DnsFrontendProbeEnrollmentError):
            entry.main()
        self.effects.configure.assert_not_called()
        self.effects.run.assert_not_called()
        self.assertEqual(self.effects.poweroff.call_count, 4)

    def test_rejects_unreviewed_invocation_before_reading_or_powering_off(self):
        self.effects.reviewed.return_value = False
        self.assertEqual(entry.main(), 2)
        self.assertEqual(self.effects.mock_calls, [call.reviewed()])
        self.assertEqual(self.console.getvalue(), b"")

    def test_isolation_profile_uses_only_the_pinned_worker_and_checks_the_routes_first(self):
        routes, probe = isolation_role("sender")
        self.effects.profile.return_value = entry._ISOLATION_PROBE_MARKER
        self.effects.read.side_effect = (routes.canonical_json, probe.canonical_json)
        self.effects.run.side_effect = lambda *args, **kwargs: self.assertEqual(
            self.console.getvalue(), entry.expected_scoped_route_readiness(routes),
        )
        self.assertEqual(entry.main(), 0)
        self.effects.configure.assert_called_once_with(routes, deadline=110.0, isolation_probe=probe)
        self.effects.run.assert_called_once_with(
            (entry._PYTHON, "-I", "-S", "-B", "-m", "chameleon.isolation_probe"), input=probe.canonical_json,
            cwd="/", env={}, user=65534, group=65534, extra_groups=(), umask=0o077, close_fds=True,
            stderr=subprocess.DEVNULL, check=True, timeout=20,
        )
        self.effects.poweroff.assert_called_once_with()

    def test_isolation_sidecar_refuses_the_wrong_profile_or_role_before_setup(self):
        with patch.object(entry.os.path, "lexists", side_effect=lambda path: path.endswith(entry.ISOLATION_PROBE_FILE)):
            with self.assertRaisesRegex(ValueError, "cannot contain an isolation probe"):
                entry.main()
        routes, probe = isolation_role("witness")
        sender_routes, _ = isolation_role("sender")
        self.effects.profile.return_value = entry._ISOLATION_PROBE_MARKER
        self.effects.read.side_effect = (sender_routes.canonical_json, probe.canonical_json)
        self.assertNotEqual(routes.sha256, sender_routes.sha256)
        with self.assertRaises(IsolationProbeEnrollmentError):
            entry.main()
        self.effects.configure.assert_not_called()
        self.effects.run.assert_not_called()
        self.assertEqual(self.effects.poweroff.call_count, 2)


if __name__ == "__main__":
    unittest.main()
