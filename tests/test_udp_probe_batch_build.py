# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and independently inspect a native UDP roster's four offline images."""

import gzip
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.evidence_manifest import canonical_json
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_environment import validate_network_environment
from chameleon.probe_profile import UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_udp_probe_batch_config import _batch_configuration
from chameleon.udp_peer_probe_enrollment import MAX_UDP_PEER_PROBE_BYTES, compile_udp_peer_probe
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LIBC, LOADER, PYTHON, runtime_elf, sha256
from test_qemu_udp_probe_batch_config import batch_document
from tools import build_blackout_probe, build_udp_probe_batch as builder


_ROLES = ("sender", "receiver")
_MACS = ("02:00:00:00:00:01", "02:00:00:00:00:02")
_INSTANCES = ("north", "south")
_MARKER = "complete.json"
_TOPOLOGY = "topology.json"
_ROUTE_SIDECAR = "etc/chameleon/scoped-guest-routes.v1.json"
_UDP_SIDECAR = "etc/chameleon/udp-peer-probe.v1.json"
_REPOSITORY = Path(__file__).resolve().parents[1]


class UdpProbeBatchBuildTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve(strict=True)
        topology, self.document = batch_document()
        self.plan = validate_network_environment(topology)
        self.busybox = self.root / "busybox"
        self.busybox.write_bytes(synthetic_elf())
        self.busybox_digest = sha256(self.busybox.read_bytes())
        self.runtime = self.root / "runtime"
        interpreter = b"/" + LOADER.encode("ascii") + b"\0"
        files = {
            PYTHON: runtime_elf(interpreter), "usr/sbin/ip": runtime_elf(interpreter),
            LOADER: runtime_elf(), LIBC: runtime_elf(), ENCODINGS: b"# Inert encoding fixture.\n",
        }
        for name, raw in files.items():
            path = self.runtime / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        self.manifest = self.root / "runtime.json"
        manifest = canonical_json({"schema_version": 1, "files": {name: sha256(raw) for name, raw in files.items()}})
        self.manifest.write_bytes(manifest)
        self.manifest_digest = sha256(manifest)

    def build(self, destination, *, instances=_INSTANCES, plan=None):
        return builder.build_udp_probe_batch(
            self.busybox, self.busybox_digest, self.runtime, self.manifest, self.manifest_digest, destination,
            environment=self.plan if plan is None else plan, instances=instances,
            sender=_ROLES[0], receiver=_ROLES[1], sender_mac=_MACS[0], receiver_mac=_MACS[1],
        )

    def test_four_actual_images_match_native_roles_and_repeat_independently_of_input_order(self):
        first, repeated = self.root / "first", self.root / "repeated"
        with patch.object(build_blackout_probe, "_read_source", wraps=build_blackout_probe._read_source) as read:
            result = self.build(first)
        source_names = [call.args[0].name for call in read.call_args_list]
        for name in ("network_smoke_init.sh", "udp_peer_probe.py"):
            self.assertEqual(source_names.count(name), 1, name)
        command = (
            sys.executable, "-B", "-m", "tools.build_udp_probe_batch",
            "--busybox", str(self.busybox), "--busybox-sha256", self.busybox_digest,
            "--runtime-root", str(self.runtime), "--runtime-manifest", str(self.manifest),
            "--runtime-manifest-sha256", self.manifest_digest, "--output", str(repeated),
            "--environment", str(first / _TOPOLOGY), "--instance", _INSTANCES[1], "--instance", _INSTANCES[0],
            "--sender", _ROLES[0], "--receiver", _ROLES[1], "--sender-mac", _MACS[0], "--receiver-mac", _MACS[1],
        )
        checked = subprocess.run(command, cwd=_REPOSITORY, capture_output=True, timeout=30)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertEqual(checked.stdout, canonical_json(result) + b"\n")
        expected_names = {_MARKER, _TOPOLOGY} | {
            f"udp-{instance}-{role}.cpio.gz" for instance in _INSTANCES for role in _ROLES
        }
        self.assertEqual({entry.name for entry in first.iterdir()}, expected_names)
        self.assertEqual({entry.name for entry in repeated.iterdir()}, expected_names)
        for name in expected_names:
            with self.subTest(name=name):
                self.assertEqual((first / name).read_bytes(), (repeated / name).read_bytes())
        self.assertEqual((first / _MARKER).read_bytes(), canonical_json(result) + b"\n")
        self.assertEqual((first / _TOPOLOGY).read_bytes(), self.plan.canonical_json)
        self.assertEqual(result, {
            "version": 1, "scope": "udp-peer-batch-images", "topology": _TOPOLOGY,
            "topology_sha256": self.plan.sha256, "pairs": result["pairs"],
        })
        self.assertEqual(tuple(pair["instance_id"] for pair in result["pairs"]), _INSTANCES)

        known_init = (_REPOSITORY / "fixtures" / "network_smoke_init.sh").read_bytes()
        archive_digests, probe_digests, tags = set(), set(), set()
        for pair, config_pair in zip(result["pairs"], self.document["pairs"], strict=True):
            instance = pair["instance_id"]
            self.assertEqual(set(pair), {"instance_id", "traffic_tag_sha256", *_ROLES})
            probes = compile_udp_peer_probe(
                self.plan, sender=_ROLES[0], receiver=_ROLES[1], sender_mac=_MACS[0], receiver_mac=_MACS[1],
                instance_id=instance,
            )
            self.assertEqual(pair["traffic_tag_sha256"], probes[0].traffic_tag_sha256)
            tags.add(pair["traffic_tag_sha256"])
            for role, mac, probe in zip(_ROLES, _MACS, probes, strict=True):
                with self.subTest(instance=instance, role=role):
                    name = f"udp-{instance}-{role}.cpio.gz"
                    path = first / name
                    image = path.read_bytes()
                    self.assertLess(len(image), MAX_BOOT_ARTIFACT_BYTES)
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
                    members = archive_entries(gzip.decompress(image))
                    routes = compile_scoped_guest_routes(self.plan, role, mac)
                    self.assertEqual(members[_ROUTE_SIDECAR][1], routes.canonical_json)
                    self.assertEqual(members[_UDP_SIDECAR][1], probe.canonical_json)
                    self.assertEqual(json.loads(members[_UDP_SIDECAR][1])["version"], 2)
                    self.assertLessEqual(len(members[_UDP_SIDECAR][1]), MAX_UDP_PEER_PROBE_BYTES)
                    self.assertEqual(probe.traffic_tag_sha256, pair["traffic_tag_sha256"])
                    for sidecar in (_ROUTE_SIDECAR, _UDP_SIDECAR):
                        self.assertEqual(members[sidecar][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
                    self.assertEqual(members["init"][1], known_init)

                    receipt = {
                        "archive_bytes": len(image), "archive_sha256": sha256(image),
                        "kernel_command_line": UDP_PEER_PROBE_KERNEL_COMMAND_LINE, "machine_id": role,
                        "environment_sha256": self.plan.sha256, "routes_sha256": sha256(members[_ROUTE_SIDECAR][1]),
                        "udp_probe_sha256": sha256(members[_UDP_SIDECAR][1]), "init_sha256": sha256(known_init),
                        "busybox_sha256": self.busybox_digest, "runtime_manifest_sha256": self.manifest_digest,
                    }
                    self.assertEqual(pair[role], {"initrd": name, "guest_mac": mac.replace(":", ""), "image": receipt})
                    config_pair[role]["image"] = pair[role]["image"]
                    config_pair[role]["boot_artifacts"]["initrd"]["sha256"] = receipt["archive_sha256"]
                    archive_digests.add(receipt["archive_sha256"])
                    probe_digests.add(receipt["udp_probe_sha256"])
        self.assertEqual((len(archive_digests), len(probe_digests), len(tags)), (4, 4, 2))
        topology_path = Path(self.document["pairs"][0]["topology"])
        enrolled = _batch_configuration(self.document, {topology_path: self.plan})
        self.assertEqual(tuple(pair.traffic_tag_sha256 for pair in enrolled.pairs),
                         tuple(pair["traffic_tag_sha256"] for pair in result["pairs"]))

    def test_invalid_roster_or_third_machine_is_rejected_before_any_output(self):
        invalid_rosters = (("north",), ("north", "north"), ("north", "../escape"), ("North", "south"))
        for number, instances in enumerate(invalid_rosters):
            output = self.root / f"invalid-{number}"
            with self.subTest(instances=instances), self.assertRaises(builder.UdpProbeBatchBuildError):
                self.build(output, instances=instances)
            self.assertFalse(output.exists())

        settings = self.plan.settings()
        blackout = json.loads((_REPOSITORY / "examples" / "blackout.v1.json").read_bytes())
        settings["machines"].append({"id": "detached", "network": None, "address": None,
                                     "world": blackout, "dns": None, "http": None})
        plan = validate_network_environment(settings)
        output = self.root / "third-machine"
        with self.assertRaises(builder.UdpProbeBatchBuildError):
            self.build(output, plan=plan)
        self.assertFalse(output.exists())

        output = self.runtime / "not-a-runtime-member"
        with self.assertRaises(builder.UdpProbeBatchBuildError):
            self.build(output)
        self.assertFalse(output.exists())

    def test_existing_destination_is_preserved(self):
        output = self.root / "existing"
        output.mkdir()
        existing = output / "original"
        existing.write_bytes(b"original bytes")
        with self.assertRaises(builder.UdpProbeBatchBuildError):
            self.build(output)
        self.assertEqual({entry.name for entry in output.iterdir()}, {existing.name})
        self.assertEqual(existing.read_bytes(), b"original bytes")

    def test_second_image_failure_cannot_leave_a_completion_marker(self):
        output = self.root / "interrupted"
        build_guest = builder.build_scoped_route_probe

        def build_then_interrupt(*args, **kwargs):
            if guest.call_count == 2:
                raise ValueError("injected second guest build failure")
            return build_guest(*args, **kwargs)

        with patch.object(builder, "build_scoped_route_probe", side_effect=build_then_interrupt) as guest:
            with self.assertRaises(builder.UdpProbeBatchBuildError):
                self.build(output)
        self.assertEqual(guest.call_count, 2)
        self.assertEqual(len(tuple(output.glob("*.cpio.gz"))), 1)
        self.assertFalse((output / _MARKER).exists())


if __name__ == "__main__":
    unittest.main()
