# SPDX-License-Identifier: GPL-3.0-or-later
"""Check strict offline enrollment of the fixed native UDP probe pair."""

import copy
from dataclasses import asdict
import json
import os
from pathlib import Path, PurePosixPath
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from chameleon import qemu_udp_probe_config as config
from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_attribution import NetworkAttachment
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.probe_profile import UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchMember
from chameleon.scoped_route_probe_receipt import ScopedRouteProbeReceipt
from chameleon.udp_peer_probe_enrollment import SENDER_PORT, compile_udp_peer_probe
from chameleon.udp_peer_probe_trace import udp_probe_port_document


def _firmware_document():
    return {
        "directory": "/private/qemu-firmware", "owner_uid": 0,
        "files": {"bios-256k.bin": "1" * 64, "linuxboot_dma.bin": "2" * 64, "kvmvapic.bin": "3" * 64},
    }


def _document():
    example = Path(__file__).resolve().parents[1] / "examples/networks/udp-peer.json"
    topology = json.loads(example.read_bytes())
    plan = validate_network_environment(topology)
    sender_mac, receiver_mac = "02:00:00:00:00:01", "02:00:00:00:00:02"
    probes = compile_udp_peer_probe(
        plan, sender="sender", receiver="receiver", sender_mac=sender_mac, receiver_mac=receiver_mac,
    )
    roles = {}
    for index, (probe, mac) in enumerate(zip(probes, (sender_mac, receiver_mac), strict=True), 1):
        role = probe.role
        attachment = NetworkAttachment(role, f"{role}-segment", "private", role, "vnic-1", f"enrolled-{index}")
        port = EthernetPort("udp-qualification", attachment, bytes.fromhex(mac.replace(":", "")),
                            bytes((2, 250, 0, 0, 0, index)))
        routes = compile_scoped_guest_routes(plan, role, mac)
        directory = f"/private/udp/{role}"
        archive_sha = f"{index:064x}"
        receipt = ScopedRouteProbeReceipt(
            UDP_PEER_PROBE_KERNEL_COMMAND_LINE, role, plan.sha256, routes.sha256, "c" * 64, "d" * 64,
            "e" * 64, archive_sha, 4096, probe.sha256,
        )
        roles[role] = {
            "domain_uuid": f"64ad45ce-66ee-4997-9c86-{index:012x}",
            "port": udp_probe_port_document(port),
            "boot_artifacts": {
                "directory": directory,
                "directory_owner_uid": 1000,
                "kernel": {"path": f"{directory}/kernel", "owner_uid": 1000, "sha256": "f" * 64},
                "initrd": {"path": f"{directory}/initramfs", "owner_uid": 1000, "sha256": archive_sha},
            },
            "image": asdict(receipt),
            "console": {
                "path": f"{directory}/console.log",
                "identity": {"device": 7, "inode": 40 + index},
                "directory_identity": {"device": 7, "inode": 50 + index},
            },
            "vcpus": 1,
            "memory_mib": 512,
            "pci_slot": 5,
        }
    return topology, {
        "version": 1,
        "topology_sha256": plan.sha256,
        "state": {
            "root": "/private/udp/state", "uid": 1000, "device": 7,
            "directory_inode": 10, "journal_inode": 11, "deployment_sha256": "a" * 64,
        },
        "policy": {
            "executable_sha256": "b" * 64, "uid": 1000, "apparmor_profile": "chameleon-qemu",
            "serial_limit_bytes": 128 * 1024, "max_vcpus": 2, "max_memory_mib": 1024, "qemu_version": [10, 2, 1],
        },
        "namespace": {"boot_id": "2c5246d2-1e01-46a2-a1f2-89033898385c", "device": 8, "inode": 25},
        **roles,
    }


class NativeUdpProbeConfigTests(unittest.TestCase):
    def setUp(self):
        self.topology, self.lab = _document()
        self.topology_path, self.lab_path = Path("test-topology.json"), Path("test-enrollment.json")
        self.enterContext(patch.object(config, "sys", SimpleNamespace(platform="linux")))
        self.reader = self.enterContext(patch.object(config, "_read_operator_file"))

    def load(self, *, topology_bytes=None, enrollment_bytes=None):
        self.reader.side_effect = [
            json.dumps(self.topology).encode() if topology_bytes is None else topology_bytes,
            json.dumps(self.lab).encode() if enrollment_bytes is None else enrollment_bytes,
        ]
        return config.load_native_udp_probe_config(self.topology_path, self.lab_path)

    def test_loads_typed_pair_with_matching_topology_policy_and_canonical_roster(self):
        self.topology["networks"].reverse()
        self.topology["machines"].reverse()
        self.topology["allow"].reverse()
        loaded = self.load()
        self.assertIsInstance(loaded, config.NativeUdpProbeConfiguration)
        self.assertEqual(self.reader.call_args_list, [
            call(self.topology_path, limit=MAX_CONFIG_BYTES, label="UDP probe topology"),
            call(self.lab_path, limit=MAX_CONFIG_BYTES, label="native UDP probe enrollment"),
        ])
        self.assertEqual(loaded.environment.plan.sha256, self.lab["topology_sha256"])
        self.assertEqual(loaded.environment.instance_id, "udp-qualification")
        self.assertEqual(tuple(port.machine_id for port in loaded.environment.attachments), ("sender", "receiver"))
        self.assertEqual(loaded.state.members, tuple(
            BatchMember("udp-qualification", role, self.lab[role]["domain_uuid"]) for role in ("receiver", "sender")
        ))
        self.assertEqual(loaded.state.root, PurePosixPath("/private/udp/state"))
        self.assertEqual(loaded.state.deployment_sha256, self.lab["state"]["deployment_sha256"])
        self.assertEqual(loaded.policy.qemu_version, (10, 2, 1))
        self.assertEqual(loaded.policy.executable_path, "/usr/bin/qemu-system-x86_64")
        self.assertIsNone(loaded.policy.firmware)
        self.assertEqual(asdict(loaded.namespace), self.lab["namespace"])
        for role in ("sender", "receiver"):
            guest = getattr(loaded, role)
            self.assertEqual(guest.guest.binding.domain_uuid, self.lab[role]["domain_uuid"])
            self.assertEqual(guest.guest.kernel_cmdline, UDP_PEER_PROBE_KERNEL_COMMAND_LINE)
            self.assertEqual(guest.console.path, PurePosixPath(self.lab[role]["console"]["path"]))
            self.assertEqual(asdict(guest.image), self.lab[role]["image"])

    def test_firmware_policy_round_trips_and_rejects_noncanonical_inputs(self):
        firm = _firmware_document()
        self.lab["policy"]["firmware"] = firm
        self.assertEqual(self.load().policy.firmware.to_dict(), firm)
        for invalid in (
            None, {**firm, "directory": "/private//firmware"}, {**firm, "owner_uid": False},
            {**firm, "files": {"bios-256k.bin": "1" * 64}},
            {**firm, "files": {**firm["files"], "efi-virtio.rom": "4" * 64}},
            {**firm, "files": {**firm["files"], "kvmvapic.bin": "F" * 64}},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigurationError):
                self.lab["policy"]["firmware"] = invalid
                self.load()

    def test_executable_path_allows_an_explicit_canonical_linux_path_with_firmware(self):
        self.lab["policy"]["firmware"] = _firmware_document()
        default = self.load().policy
        self.lab["policy"]["executable_path"] = "/usr/bin/qemu-system-x86_64"
        self.assertEqual(self.load().policy, default)
        self.lab["policy"]["executable_path"] = "/usr/libexec/qemu-kvm"
        self.assertEqual(self.load().policy.executable_path, "/usr/libexec/qemu-kvm")
        for invalid in (None, 123, "", "/", "usr/bin/qemu", "/usr//bin/qemu", "/usr/../bin/qemu", "C:\\qemu.exe"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ConfigurationError, "executable path"):
                self.lab["policy"]["executable_path"] = invalid
                self.load()

    def test_rejects_empty_wrong_and_duplicate_json_before_authority(self):
        with self.assertRaisesRegex(ConfigurationError, "Duplicate"):
            self.load(enrollment_bytes=b'{"version":1,"version":2}')
        for raw in (b"", b"{", b"[]", b'{"version":NaN}', b"\xff"):
            with self.subTest(raw=raw), self.assertRaises(ConfigurationError):
                self.load(enrollment_bytes=raw)
        with self.assertRaises(ConfigurationError):
            self.load(topology_bytes=b"[]")

    def test_exact_fields_and_no_operator_override_of_derived_values(self):
        for where, name, value in (
            ((), "version", True),
            ((), "uplink", {}),
            (("state",), "members", []),
            (("policy",), "qemu_version", "10.2.1"),
            (("policy",), "qemu_version", [10, 2, True]),
            (("policy",), "qemu_version", [10, 2, 2]),
            (("policy",), "executable", "/usr/libexec/qemu-kvm"),
            (("sender",), "kernel_cmdline", "custom"),
            (("sender", "image"), "udp_probe_sha256", None),
            (("receiver", "console", "identity"), "inode", 2**64),
            (("namespace",), "device", False),
        ):
            original = self.lab
            self.lab = copy.deepcopy(original)
            section = self.lab
            for key in where:
                section = section[key]
            section[name] = value
            with self.subTest(where=where, name=name, value=value), self.assertRaises(ConfigurationError):
                self.load()
            self.lab = original

    def test_requires_exact_plan_and_both_enrolled_directions(self):
        self.lab["topology_sha256"] = "f" * 64
        with self.assertRaisesRegex(ConfigurationError, "validated topology"):
            self.load()
        self.topology["allow"].append({
            "source": "receiver", "destination": "sender", "protocol": "udp", "port": SENDER_PORT,
        })
        self.lab["topology_sha256"] = validate_network_environment(self.topology).sha256
        with self.assertRaisesRegex(ConfigurationError, "denied reverse port"):
            self.load()

    def test_matches_both_tagged_image_receipts_to_the_independent_instance(self):
        fixture_ids = ("sender", "receiver")
        original = copy.deepcopy(self.lab)
        tagged = compile_udp_peer_probe(
            validate_network_environment(self.topology), sender="sender", receiver="receiver",
            sender_mac="02:00:00:00:00:01", receiver_mac="02:00:00:00:00:02",
            instance_id=self.lab["sender"]["port"]["instance_id"],
        )
        for role, probe in zip(fixture_ids, tagged, strict=True):
            self.lab[role]["image"]["udp_probe_sha256"] = probe.sha256
        loaded = self.load()
        self.assertEqual(loaded.receiver.image.udp_probe_sha256, tagged[1].sha256)
        right_instance = copy.deepcopy(self.lab)

        self.lab["receiver"]["image"]["udp_probe_sha256"] = original["receiver"]["image"]["udp_probe_sha256"]
        with self.assertRaisesRegex(ConfigurationError, "fixture version and environment instance"):
            self.load()
        self.lab = right_instance
        for role in fixture_ids:
            self.lab[role]["port"]["instance_id"] = "different-environment"
        with self.assertRaisesRegex(ConfigurationError, "fixture version and environment instance"):
            self.load()

    def test_rejects_foreign_ports_role_receipts_and_aliased_consoles(self):
        mutations = (
            (("receiver", "port"), "instance_id", "other-environment"),
            (("receiver", "port", "attachment"), "network_id", "sender-segment"),
            (("receiver",), "domain_uuid", self.lab["sender"]["domain_uuid"]),
            (("receiver",), "image", self.lab["sender"]["image"]),
            (("receiver", "console"), "identity", self.lab["sender"]["console"]["identity"]),
            (("receiver", "console"), "path", self.lab["sender"]["boot_artifacts"]["kernel"]["path"]),
            (("sender", "boot_artifacts", "initrd"), "sha256", "f" * 64),
        )
        original = self.lab
        for where, name, value in mutations:
            self.lab = copy.deepcopy(original)
            section = self.lab
            for key in where:
                section = section[key]
            section[name] = value
            with self.subTest(where=where, name=name), self.assertRaises(ConfigurationError):
                self.load()

    def test_rejects_state_identity_paths_and_resources_before_runtime(self):
        original = self.lab
        for where, name, value in (
            ("state", "root", "/private/udp/../state"),
            ("state", "root", "/private//udp/state"),
            ("state", "uid", 1001),
            ("state", "journal_inode", self.lab["state"]["directory_inode"]),
            ("state", "deployment_sha256", "A" * 64),
            ("policy", "max_vcpus", 1),
            ("policy", "max_memory_mib", 1023),
        ):
            self.lab = copy.deepcopy(original)
            self.lab[where][name] = value
            with self.subTest(where=where, name=name), self.assertRaises(ConfigurationError):
                self.load()

    def test_unsupported_platform_and_nonpaths_do_not_open_inputs(self):
        with patch.object(config.sys, "platform", "win32"):
            with self.assertRaisesRegex(ConfigurationError, "Linux"):
                self.load()
        with self.assertRaisesRegex(ConfigurationError, "requires paths"):
            config.load_native_udp_probe_config(self.topology_path, str(self.lab_path))
        self.reader.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "Requires anchored Linux operator file reads")
class NativeUdpProbeConfigFileTests(unittest.TestCase):
    def test_private_reads_reject_a_link_or_writable_file(self):
        topology, lab = _document()
        with tempfile.TemporaryDirectory(prefix="udp-probe-enrollment-") as temp:
            directory = Path(temp).resolve()
            plan, enrollment, link = (directory / name for name in ("topology.json", "enrollment.json", "link.json"))
            for path, document in ((plan, topology), (enrollment, lab)):
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as output:
                    json.dump(document, output)
            self.assertEqual(config.load_native_udp_probe_config(plan, enrollment).policy.uid, lab["policy"]["uid"])
            link.symlink_to(enrollment)
            with self.assertRaises(ConfigurationError):
                config.load_native_udp_probe_config(plan, link)
            enrollment.chmod(0o622)
            with self.assertRaises(ConfigurationError):
                config.load_native_udp_probe_config(plan, enrollment)
