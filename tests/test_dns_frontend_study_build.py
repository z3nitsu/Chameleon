# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and independently inspect the four images of a shared DNS study."""

from copy import deepcopy
from dataclasses import asdict
import gzip
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.config import ConfigurationError, read_json_object
from chameleon.controller import ContainmentRejected
from chameleon.dns_frontend_probe_enrollment import (
    MAX_DNS_FRONTEND_PROBE_BYTES, compile_dns_frontend_probe, decode_dns_frontend_probe,
)
from chameleon.dns_frontend_study_images import decode_dns_frontend_study_images
from chameleon.evidence_manifest import canonical_json
from chameleon.guest_route_enrollment import compile_scoped_guest_routes, decode_scoped_guest_routes
from chameleon.network_environment import validate_network_environment
from chameleon.probe_profile import SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_dns_frontend_config import _configuration
from chameleon.scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LIBC, LOADER, PYTHON, runtime_elf, sha256
from test_qemu_dns_frontend_config import _TOPOLOGY as _ENROLLED_TOPOLOGY, dns_study_document
from test_scoped_route_probe import DNS_SIDECAR, SIDECAR
from tools import build_blackout_probe, build_dns_frontend_study as builder
from tools.build_blackout_probe import ProbeBuildError


_REPOSITORY = Path(__file__).resolve().parents[1]
_INSTANCES = ("north", "south")
_CLIENTS = (("address-client", "02:00:00:00:00:01"), ("nxdomain-client", "02:00:00:00:00:02"))
_ENDPOINTS = {
    "address-client": ("staff", "192.0.2.10", "192.0.2.53", "address"),
    "nxdomain-client": ("applications", "198.51.100.11", "198.51.100.53", "nxdomain"),
}
_MARKER = "complete.json"
_TOPOLOGY = "topology.json"


class DnsFrontendStudyBuildTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve(strict=True)
        self.topology = read_json_object(_REPOSITORY / "examples/networks/shared-dns-segments.json")
        self.plan = validate_network_environment(self.topology)
        self.busybox = self.root / "busybox"
        self.busybox.write_bytes(synthetic_elf())
        self.busybox_digest = sha256(self.busybox.read_bytes())
        self.runtime = self.root / "runtime"
        interpreter = b"/" + LOADER.encode("ascii") + b"\0"
        files = {
            PYTHON: runtime_elf(interpreter), "usr/sbin/ip": runtime_elf(interpreter), LOADER: runtime_elf(),
            LIBC: runtime_elf(), ENCODINGS: b"# Inert encoding fixture.\n",
        }
        for name, raw in files.items():
            path = self.runtime / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        self.manifest = self.root / "runtime.json"
        manifest = canonical_json({"schema_version": 1, "files": {name: sha256(raw) for name, raw in files.items()}})
        self.manifest.write_bytes(manifest)
        self.manifest_digest = sha256(manifest)

    def build(self, output, *, instances=_INSTANCES, clients=_CLIENTS):
        return builder.build_dns_frontend_study(
            self.busybox, self.busybox_digest, self.runtime, self.manifest, self.manifest_digest, output,
            environment=self.plan, instances=instances, clients=clients,
        )

    def rebuild_using_cli(self, topology, output):
        command = (
            sys.executable, "-B", "-m", "tools.build_dns_frontend_study",
            "--busybox", str(self.busybox), "--busybox-sha256", self.busybox_digest,
            "--runtime-root", str(self.runtime), "--runtime-manifest", str(self.manifest),
            "--runtime-manifest-sha256", self.manifest_digest, "--output", str(output), "--environment", str(topology),
            "--instance", _INSTANCES[1], "--instance", _INSTANCES[0],
            "--client", "=".join(_CLIENTS[1]), "--client", "=".join(_CLIENTS[0]),
        )
        result = subprocess.run(command, cwd=_REPOSITORY, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_builds_reproducible_images_and_hands_off_exact_pins_to_native_enrollment(self):
        first, repeated = self.root / "first", self.root / "repeated"
        with patch.object(build_blackout_probe, "_read_source", wraps=build_blackout_probe._read_source) as read:
            report = self.build(first)
        source_names = [call.args[0].name for call in read.call_args_list]
        for name in ("network_smoke_init.sh", "dns_frontend_probe.py"):
            self.assertEqual(source_names.count(name), 1, name)
        marker = (first / _MARKER).read_bytes()
        self.assertEqual(marker, canonical_json(report) + b"\n")
        self.assertEqual((first / _TOPOLOGY).read_bytes(), self.plan.canonical_json)
        self.assertEqual(self.rebuild_using_cli(first / _TOPOLOGY, repeated), marker)
        names = {_MARKER, _TOPOLOGY} | {f"dns-{instance}.{machine}.cpio.gz" for instance in _INSTANCES for machine, _ in _CLIENTS}
        for directory in (first, repeated):
            self.assertEqual({item.name for item in directory.iterdir()}, names)
        for name in names:
            with self.subTest(name=name):
                self.assertEqual((first / name).read_bytes(), (repeated / name).read_bytes())
        self.assertEqual(report, {
            "version": 1, "scope": "dns-frontend-study-images", "topology": _TOPOLOGY,
            "topology_sha256": self.plan.sha256, "environments": report["environments"],
        })
        self.assertEqual(tuple(group["instance_id"] for group in report["environments"]), _INSTANCES)
        image_set = decode_dns_frontend_study_images(marker, expected_sha256=sha256(marker))
        environments = image_set.environments
        self.assertEqual(image_set.topology_sha256, sha256((first / _TOPOLOGY).read_bytes()))
        self.assertEqual(tuple(environments), _INSTANCES)

        document = dns_study_document(self.topology)
        archive_digests, probe_digests, wire_tuples = set(), set(), set()
        for group, enrollment in zip(report["environments"], document["environments"], strict=True):
            instance = group["instance_id"]
            self.assertEqual(set(group), {"instance_id", "clients"})
            configs = {row["port"]["attachment"]["machine_id"]: row for row in enrollment["clients"]}
            self.assertEqual(tuple(row["image"]["machine_id"] for row in group["clients"]), tuple(machine for machine, _ in _CLIENTS))
            self.assertEqual(set(environments[instance]), set(configs))
            for client, (machine, mac) in zip(group["clients"], _CLIENTS, strict=True):
                with self.subTest(instance=instance, machine=machine):
                    sidecar = self.assert_client_image(first, instance, machine, mac, client, environments[instance][machine])
                    archive_digests.add(client["image"]["archive_sha256"])
                    probe_digests.add(client["image"]["dns_probe_sha256"])
                    wire_tuples.add((sidecar.local_address, sidecar.frontend_address, sidecar.source_port, sidecar.transaction_id))
                    self.pin_archive(configs[machine], client)
        self.assertEqual((len(archive_digests), len(probe_digests), len(wire_tuples)), (4, 4, 4))

        plans = {Path(_ENROLLED_TOPOLOGY): self.plan}
        enrolled = _configuration(document, plans)
        for group in enrolled.groups:
            for client, probe in zip(group.clients, group.probes, strict=True):
                original = environments[client.member.instance_id][client.member.machine_id]
                self.assertEqual((probe.sha256, client.image), (original.image.dns_probe_sha256, original.image))
                self.assertEqual((client.guest.boot_artifacts.initrd.sha256, client.guest.initrd_bytes),
                                 (original.image.archive_sha256, original.image.archive_bytes))
                self.assertEqual(client.guest.port.attachment.network_id, _ENDPOINTS[client.member.machine_id][0])

        swapped = deepcopy(document)
        # Both replacement boot pins match the entire original image receipt and use distinct paths.
        for config_group, other_group in zip(swapped["environments"], reversed(report["environments"]), strict=True):
            config_client = config_group["clients"][0]
            foreign = other_group["clients"][0]
            self.pin_archive(config_client, foreign)
        with self.assertRaisesRegex((ConfigurationError, ContainmentRejected), "exact enrolled client"):
            _configuration(swapped, plans)

    def test_roster_spans_three_clients_in_three_independent_environments(self):
        staff_client = next(row for row in self.topology["machines"] if row["id"] == "address-client")
        self.topology["machines"].append({**staff_client, "id": "second-staff-client", "address": "192.0.2.12"})
        self.plan = validate_network_environment(self.topology)
        instances = (*_INSTANCES, "west")
        clients = (*_CLIENTS, ("second-staff-client", "02:00:00:00:00:03"))
        output = self.root / "expanded"
        self.build(output, instances=instances, clients=clients)

        marker = (output / _MARKER).read_bytes()
        image_set = decode_dns_frontend_study_images(marker, expected_sha256=sha256(marker))
        expected = {machine: bytes.fromhex(mac.replace(":", "")) for machine, mac in clients}
        self.assertEqual(tuple(image_set.environments), instances)
        for rows in image_set.environments.values():
            self.assertEqual({name: row.guest_mac for name, row in rows.items()}, expected)
        self.assertEqual(len(tuple(output.glob("*.cpio.gz"))), 9)

    @staticmethod
    def pin_archive(client, image):
        client["image"] = image["image"]
        boot = client["boot_artifacts"]
        boot["initrd"].update(path=f"{boot['directory']}/{image['initrd']}", sha256=image["image"]["archive_sha256"])

    def assert_client_image(self, directory, instance, machine, mac, client, decoded):
        filename = f"dns-{instance}.{machine}.cpio.gz"
        archive = directory / filename
        raw = archive.read_bytes()
        self.assertLess(len(raw), MAX_BOOT_ARTIFACT_BYTES)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o444)
        members = archive_entries(gzip.decompress(raw))
        route_bytes, probe_bytes = (members[name][1] for name in (SIDECAR, DNS_SIDECAR))
        routes, probe = decode_scoped_guest_routes(route_bytes), decode_dns_frontend_probe(probe_bytes)
        _, local, frontend, response = _ENDPOINTS[machine]
        self.assertEqual((routes.address, routes.destinations, routes.guest_mac), (local, (frontend,), mac))
        self.assertEqual((probe.instance_id, probe.machine_id, probe.local_address, probe.frontend_address, probe.response),
                         (instance, machine, local, frontend, response))
        self.assertEqual(route_bytes, compile_scoped_guest_routes(self.plan, machine, mac).canonical_json)
        self.assertEqual(probe_bytes, compile_dns_frontend_probe(self.plan, machine, mac, instance_id=instance).canonical_json)
        self.assertLessEqual(len(probe_bytes), MAX_DNS_FRONTEND_PROBE_BYTES)
        self.assertNotIn("etc/chameleon/udp-peer-probe.v1.json", members)
        for sidecar in (SIDECAR, DNS_SIDECAR):
            self.assertEqual(members[sidecar][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
        init = (_REPOSITORY / "fixtures/network_smoke_init.sh").read_bytes()
        self.assertEqual(members["init"][1], init)
        receipt = ScopedDnsFrontendProbeReceipt(
            SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE, machine, self.plan.sha256, sha256(route_bytes), self.busybox_digest,
            self.manifest_digest, sha256(init), sha256(raw), len(raw), sha256(probe_bytes),
        )
        self.assertEqual(client, {"initrd": filename, "guest_mac": mac.replace(":", ""), "image": asdict(receipt)})
        self.assertEqual((decoded.guest_mac, decoded.image), (bytes.fromhex(client["guest_mac"]), receipt))
        return probe

    def test_decoder_rejects_wrong_digest_and_noncanonical_or_foreign_archive_names(self):
        output = self.root / "marker"
        document = self.build(output, instances=_INSTANCES[:1])
        marker = (output / _MARKER).read_bytes()
        with self.assertRaisesRegex(ConfigurationError, "differs from its recorded SHA-256"):
            decode_dns_frontend_study_images(marker[:-1], expected_sha256=sha256(marker))
        document["environments"][0]["clients"][0]["initrd"] = "dns-south.address-client.cpio.gz"
        for invalid, message in (
            (marker[:-1], "canonical JSON followed by LF"),
            (canonical_json(document) + b"\n", "archive name differs from its instance and client"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ConfigurationError, message):
                decode_dns_frontend_study_images(invalid, expected_sha256=sha256(invalid))

    def test_refuses_unreviewed_rosters_or_runtime_output_before_creating_a_directory(self):
        options = (
            {"instances": ()}, {"instances": ("north", "north")}, {"instances": ("../escape",)},
            {"clients": _CLIENTS[:1]}, {"clients": (_CLIENTS[0], _CLIENTS[0])},
            {"clients": (_CLIENTS[0], ("unknown-client", _CLIENTS[1][1]))},
        )
        for index, overrides in enumerate(options):
            output = self.root / f"invalid-{index}"
            with self.subTest(overrides=overrides), self.assertRaises(ProbeBuildError):
                self.build(output, **overrides)
            self.assertFalse(output.exists())
        output = self.runtime / "not-a-runtime-member"
        with self.assertRaises(ProbeBuildError):
            self.build(output)
        self.assertFalse(output.exists())

    def test_existing_destination_is_untouched_and_failure_does_not_publish_a_marker(self):
        output = self.root / "existing"
        output.mkdir()
        original = output / _MARKER
        original.write_bytes(b"original bytes\n")
        with self.assertRaises(ProbeBuildError):
            self.build(output)
        self.assertEqual(tuple(output.iterdir()), (original,))
        self.assertEqual(original.read_bytes(), b"original bytes\n")

        interrupted = self.root / "interrupted"
        build_image = builder.build_scoped_route_probe

        def fail_second_image(*args, **kwargs):
            if image.call_count == 2:
                raise ProbeBuildError("Injected second guest image failure")
            return build_image(*args, **kwargs)

        with patch.object(builder, "build_scoped_route_probe", side_effect=fail_second_image) as image:
            with self.assertRaises(ProbeBuildError):
                self.build(interrupted)
        self.assertEqual(image.call_count, 2)
        self.assertEqual(len(tuple(interrupted.glob("*.cpio.gz"))), 1)
        self.assertFalse((interrupted / _MARKER).exists())

    @unittest.skipUnless(os.name == "posix", "Requires POSIX directory ownership and permissions")
    def test_writable_ancestor_cannot_host_a_trusted_output_parent(self):
        ancestor = self.root / "writable"
        ancestor.mkdir()
        ancestor.chmod(0o777)
        parent = ancestor / "private"
        parent.mkdir(mode=0o700)
        output = parent / "images"
        with self.assertRaisesRegex(ProbeBuildError, "requires a protected parent and trusted ancestors"):
            self.build(output)
        self.assertFalse(output.exists())
