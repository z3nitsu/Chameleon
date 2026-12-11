# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise protected zero-NIC enrollment without opening the lab provider."""

from contextlib import ExitStack
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import network_smoke_control as control, network_smoke_lab_config as config, smoke_cli
from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.direct_log_provider import DirectLogProviderPolicy, MonolithicDirectLogProviderPolicy
from chameleon.evidence_manifest import canonical_json
from chameleon.network_smoke_direct_logs import NetworkSmokeDirectLogPolicy, NetworkSmokeDirectProviderPolicy
from test_libvirt_control import POLICY
from test_network_smoke_control import IMAGE
from test_network_smoke_definition import PAIRED_IMAGE
from test_network_smoke_direct_logs import capacity
from test_qemu_console_attachment import EXECUTABLE
from test_smoke_admission import BINDING, BOOT_POLICY, ENROLLED
from test_virtualization import DOMAIN_XML


_LEGACY_DEPLOYMENT_DIGEST = "c1bca9d8ed12cf9ffec77665b791ce32c6b7e9a22850121e16b4d26f2f4af121"
_MONOLITHIC_URI = "qemu+unix:///system?mode=legacy&socket=/run/libvirt/libvirt-sock"


class NetworkSmokeLabConfigTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.prefix = "/private/network-smoke"
        logs = NetworkSmokeDirectLogPolicy(
            capacity(BOOT_POLICY.directory, BOOT_POLICY.directory_owner_uid, LogIdentity(12, 31), 33, 96 * 1024 * 1024),
            capacity("/var/log/libvirt/qemu", 0, LogIdentity(13, 31), 34, 8 * 1024 * 1024),
            EXECUTABLE.sha256,
        )
        daemon = DirectLogProviderPolicy(pid=123, start_ticks=789, executable_sha256="2" * 64, argv_sha256="3" * 64,
                                         socket_path="/run/libvirt/virtqemud-sock", socket_identity=LogIdentity(20, 9))
        policy = NetworkSmokeDirectProviderPolicy(logs, daemon, "6" * 64)
        self.lab = control.NetworkSmokeLab("network-lab", BINDING, POLICY, DOMAIN_XML, BOOT_POLICY,
                                           ENROLLED.qemu_policy, policy, IMAGE)
        self.document = {
            "schema_version": 1, "lab_id": self.lab.lab_id, "binding": asdict(BINDING), "storage": asdict(POLICY),
            "boot": asdict(BOOT_POLICY), "qemu_uid": self.lab.qemu.uid, "logging": asdict(policy),
            "baseline_xml": f"{self.prefix}/baseline.xml", "image_receipt": f"{self.prefix}/image.json",
        }
        self.reads = []
        self._write("baseline.xml", DOMAIN_XML)
        self._json("image.json", IMAGE.to_dict())
        self._json("lab.json", self.document)

    def _write(self, name, raw):
        path = self.root / name
        path.write_bytes(raw)
        path.chmod(0o600)

    def _json(self, name, value):
        self._write(name, canonical_json(value) + b"\n")

    def _read(self, path, *, limit, label):
        self.assertIn(path.as_posix(), {f"{self.prefix}/{name}" for name in ("lab.json", "baseline.xml", "image.json")})
        self.reads.append((path.name, limit, label))
        raw = (self.root / path.name).read_bytes()
        if not 0 < len(raw) <= limit:
            raise ConfigurationError("Test input is outside the protected read bound")
        return raw

    def _load(self, *, native=False):
        with ExitStack() as stack:
            for module, name in (
                (subprocess, "Popen"), (sqlite3, "connect"), (smoke_cli, "_prepare_state"),
                (control, "inspect_network_smoke_direct_provider"),
            ):
                stack.enter_context(patch.object(module, name, side_effect=AssertionError(f"Unexpected {name} operation")))
            if not native:
                stack.enter_context(patch.object(config, "_require_linux"))
                stack.enter_context(patch.object(config.enrollment, "_read_operator_file", side_effect=self._read))
            return config.load_network_smoke_lab(Path(f"{self.prefix}/lab.json"))

    def _monolithic_document(self):
        document = deepcopy(self.document)
        document["schema_version"] = 2
        document["logging"]["daemon"].update(
            socket_path="/run/libvirt/libvirt-sock",
            argv_sha256=sha256(b"/usr/sbin/libvirtd\0--config\0/etc/libvirt/libvirtd.conf\0").hexdigest(),
            daemon_config_sha256="7" * 64,
        )
        return document

    def test_returns_the_exact_direct_policy_and_reads_only_protected_inputs(self):
        loaded = self._load()
        self.assertEqual(loaded, self.lab)
        self.assertEqual(loaded.sha256, _LEGACY_DEPLOYMENT_DIGEST)
        self.assertIsNone(loaded.console_attribution_policy_sha256)
        self.assertEqual([name for name, _, _ in self.reads], ["lab.json", "baseline.xml", "image.json"])
        self.assertEqual([limit for _, limit, _ in self.reads], [MAX_CONFIG_BYTES, 256 * 1024, 8192])

    def test_monolithic_enrollment_binds_its_own_schema_and_leaves_one_blank_domain(self):
        document = self._monolithic_document()
        self._json("lab.json", document)
        loaded = self._load()
        self.assertIs(type(loaded.log.daemon), MonolithicDirectLogProviderPolicy)
        self.assertEqual(asdict(loaded.log.daemon), document["logging"]["daemon"])
        self.assertEqual(loaded.log.uri, _MONOLITHIC_URI)
        self.assertEqual(replace(loaded, log=self.lab.log), self.lab)
        self.assertEqual(loaded.log.logs, self.lab.log.logs)
        self.assertEqual(loaded.sha256, sha256(canonical_json({
            "profile": "zero-nic-network-smoke-direct-monolithic-v1", **loaded._policy_document(),
            "image": loaded.image.to_dict(), "console_attribution_policy_sha256": None,
        })).hexdigest())
        self.assertNotEqual(loaded.sha256, _LEGACY_DEPLOYMENT_DIGEST)
        self.assertEqual([name for name, _, _ in self.reads], ["lab.json", "baseline.xml", "image.json"])

        document["logging"]["daemon"]["daemon_config_sha256"] = "8" * 64
        self._json("lab.json", document)
        changed = self._load()
        self.assertNotEqual(changed.sha256, loaded.sha256)
        self.assertNotEqual(changed.log_policy_sha256, loaded.log_policy_sha256)

    def test_rejects_monolithic_daemon_extensions_and_pins_before_sidecars(self):
        reviewed = self._monolithic_document()
        invalid = [reviewed | {"schema_version": 1}, reviewed | {"schema_version": 3},
                   self.document | {"schema_version": 2}]
        for field, replacement in (
            ("daemon_config_sha256", None), ("daemon_config_sha256", "F" * 64), ("argv_sha256", "3" * 64),
            ("socket_path", "/run/libvirt/virtqemud-sock"), ("socket_path", "/run/libvirt/libvirt-sock-ro"),
            ("kind", "monolithic"),
        ):
            document = deepcopy(reviewed)
            daemon = document["logging"]["daemon"]
            if replacement is None:
                del daemon[field]
            else:
                daemon[field] = replacement
            invalid.append(document)
        invalid.append(reviewed | {"logging": reviewed["logging"] | {"simulator_serial": reviewed["logging"]["logs"]["serial"]}})
        for index, document in enumerate(invalid):
            with self.subTest(index=index), self.assertRaises(ConfigurationError):
                self._json("lab.json", document)
                self._load()
        self.assertEqual([name for name, _, _ in self.reads], ["lab.json"] * len(invalid))

    def test_requires_linux_before_opening_an_input(self):
        with patch.object(config, "sys") as platform, patch.object(config.enrollment, "_read_operator_file") as reader:
            platform.platform = "win32"
            with self.assertRaisesRegex(ConfigurationError, "requires the Linux"):
                config.load_network_smoke_lab(Path("lab.json"))
        reader.assert_not_called()

    def test_rejects_invalid_version_duplicate_and_unknown_fields(self):
        for raw in (b"[]", b"{", _json_with_duplicate(self.document, b'"lab_id":"other"')):
            with self.subTest(raw=raw[:15]), self.assertRaises(ConfigurationError):
                self._write("lab.json", raw)
                self._load()
        for changes in (
            {"schema_version": True}, {"schema_version": 2}, {"qemu_uid": 0},
            {"console_attribution_policy_sha256": "a" * 64}, {"topology": {}},
            {"logging": self.document["logging"] | {"simulator_serial": {}}},
        ):
            with self.subTest(changes=changes.keys()), self.assertRaises(ConfigurationError):
                self._json("lab.json", self.document | changes)
                self._load()

        self._json("lab.json", self.document)
        self._write("image.json", _json_with_duplicate(IMAGE.to_dict(), b'"mode":"zero-nic"'))
        with self.assertRaisesRegex(ConfigurationError, "image receipt"):
            self._load()

    def test_rejects_paired_image_stale_initrd_and_noncanonical_references(self):
        for image in (replace(PAIRED_IMAGE, archive_sha256=IMAGE.archive_sha256), replace(IMAGE, archive_sha256="4" * 64)):
            with self.subTest(mode=image.mode), self.assertRaisesRegex(ConfigurationError, "zero-NIC image and initrd pin"):
                self._json("image.json", image.to_dict())
                self._load()
        self._json("image.json", IMAGE.to_dict())
        for key, path in (("image_receipt", "image.json"), ("baseline_xml", f"{self.prefix}/../baseline.xml"),
                          ("image_receipt", f"{self.prefix}//image.json")):
            with self.subTest(key=key, path=path), self.assertRaisesRegex(ConfigurationError, "absolute canonical Linux path"):
                self._json("lab.json", self.document | {key: path})
                self._load()

    def test_rejects_a_re_pinned_blank_baseline_with_a_network_interface(self):
        changed = DOMAIN_XML.replace(b"</devices>", b'<interface type="network" /></devices>')
        self.assertNotEqual(changed, DOMAIN_XML)
        self._write("baseline.xml", changed)
        with self.assertRaisesRegex(ConfigurationError, "digest"):
            self._load()
        binding = replace(BINDING, domain_xml_sha256=sha256(changed).hexdigest())
        self._json("lab.json", self.document | {
            "binding": asdict(binding), "storage": asdict(replace(POLICY, lab_binding_sha256=binding.sha256)),
        })
        with self.assertRaisesRegex(ConfigurationError, "outside the Blackout profile"):
            self._load()

    def test_rejects_mismatched_storage_and_provider_enrollment(self):
        for mutate, message in (
            (lambda value: value["storage"].update(lab_binding_sha256="4" * 64), "another blank baseline"),
            (lambda value: value["storage"].update(filesystem_device=12), "outside both direct log mounts"),
            (lambda value: value["logging"]["logs"]["serial"].update(directory="/private/wrong-boot"), "reviewed boot directory"),
            (lambda value: value["logging"]["daemon"].update(socket_path="/run/libvirt/virtqemud-sock-ro"), "dedicated write-capable"),
        ):
            with self.subTest(message=message):
                document = deepcopy(self.document)
                mutate(document)
                self._json("lab.json", document)
                with self.assertRaisesRegex(ConfigurationError, message):
                    self._load()

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux protected file inspection")
    def test_native_protected_inputs_reject_a_writable_or_symlinked_sidecar(self):
        self.prefix = self.root.as_posix()
        self._json("lab.json", self.document | {
            "baseline_xml": f"{self.prefix}/baseline.xml", "image_receipt": f"{self.prefix}/image.json",
        })
        self.assertEqual(self._load(native=True), self.lab)
        sidecar = self.root / "image.json"
        sidecar.chmod(0o620)
        with self.assertRaisesRegex(ConfigurationError, "protected regular file"):
            self._load(native=True)
        original = sidecar.with_suffix(".original")
        sidecar.chmod(0o600)
        sidecar.rename(original)
        sidecar.symlink_to(original.name)
        with self.assertRaisesRegex(ConfigurationError, "protected regular file"):
            self._load(native=True)


def _json_with_duplicate(value, duplicate):
    return canonical_json(value)[:-1] + b"," + duplicate + b"}\n"
