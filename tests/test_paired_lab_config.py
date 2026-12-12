# SPDX-License-Identifier: GPL-3.0-or-later
"""Load real enrollment-shaped sidecars without contacting a provider."""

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

from chameleon import network_smoke_lab_config, paired_lab_config as config, paired_state, smoke_cli
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.network_smoke_enrollment import (
    NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FILES_FIXTURE_SHA256, SimulatorNeighborEnrollment,
)
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.worlds import load_world
from test_network_smoke_store import EXAMPLES
import test_paired_idle_preflight as idle_fixture


EVIDENCE_VOLUME = {
    "directory": "/private/paired-evidence", "directory_identity": {"device": 1234, "inode": 56},
    "capacity_bytes": 2**30, "inode_capacity": 1000,
}


class PairedLabConfigTests(unittest.TestCase):
    def setUp(self):
        fixture = idle_fixture.PairedIdlePreflightTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.lab = fixture.lab
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.reads = []
        self._populate()

    def _write(self, name, raw):
        path = self.root / name
        path.write_bytes(raw)
        path.chmod(0o600)

    def _json(self, name, value):
        self._write(name, canonical_json(value) + b"\n")

    def _populate(self, lab=None, *, native=False):
        self.prefix = self.root.as_posix() if native else "/private/chameleon-pair"
        lab = self.lab if lab is None else lab
        a, s = lab.analysis, lab.simulator
        roles = {}
        for name, role in (("analysis", a), ("simulator", s)):
            self._write(f"{name}.xml", role.baseline_xml)
            self._json(f"{name}-image.json", role.image.to_dict())
            roles[name] = {
                "lab_id": role.lab_id, "binding": asdict(role.binding), "storage": asdict(role.storage),
                "baseline_xml": f"{self.prefix}/{name}.xml", "boot": asdict(role.boot), "qemu_uid": role.qemu.uid,
                "image_receipt": f"{self.prefix}/{name}-image.json",
            }
        self._write("simulator-boot.json", s.simulator_boot.canonical_json)
        roles["simulator"]["boot_enrollment"] = f"{self.prefix}/simulator-boot.json"
        view = asdict(lab.view)
        del view["namespace"]
        self.document = {
            "schema_version": 1, "lab_id": lab.lab_id, "deployment_sha256": a.deployment_sha256,
            "topology": asdict(a.topology), "sysfs_view": view, "logging": asdict(a.log), **roles,
        }
        self._json("pair.json", self.document)

    def _read(self, path, *, limit, label):
        location = path.as_posix()
        self.reads.append((location, limit, label))
        names = {"pair.json", "analysis.xml", "simulator.xml", "analysis-image.json", "simulator-image.json", "simulator-boot.json"}
        self.assertIn(location, {f"{self.prefix}/{name}" for name in names})
        raw = (self.root / path.name).read_bytes()
        if not 0 < len(raw) <= limit:
            raise ConfigurationError("Fixture file is outside the protected read bound")
        return raw

    def _load(self, *, native=False):
        with ExitStack() as stack:
            for module, name in (
                (subprocess, "Popen"), (sqlite3, "connect"),
                (paired_state, "register_paired_state"), (smoke_cli, "_prepare_state"),
            ):
                stack.enter_context(patch.object(module, name, side_effect=AssertionError(f"Unexpected {name} operation")))
            if not native:
                stack.enter_context(patch.object(config, "_require_linux"))
                stack.enter_context(patch.object(config, "_read_operator_file", side_effect=self._read))
            return config.load_paired_lab(Path(f"{self.prefix}/pair.json"))

    def test_versioned_round_trip_loads_only_enrollment_artifacts(self):
        loaded = self._load()
        self.assertEqual(loaded, self.lab)
        self.assertEqual(loaded.sha256, self.lab.sha256)
        self.assertEqual(loaded.provenance, self.lab.provenance)
        self.assertEqual(loaded.enrollment, self.lab.enrollment)
        self.assertEqual(loaded.simulator.sha256, "c7b4e660e8a3938c2aa8dfe0a8722907a08c48ebf6f7f6cb1a2f9741cf4939c9")
        self.assertEqual(loaded.sha256, "0d5482903d9375f9772a9ef6bc318a6b781130b9ed737c0795ea0e406639c306")
        self.assertEqual(loaded.enrollment.sha256, "2c7698ae05f248f0f66d2c5ec3bb034530b36efcd0de7578cf092ba082b64ee5")
        self.assertCountEqual([Path(location).name for location, _, _ in self.reads], [
            "pair.json", "analysis.xml", "simulator.xml", "analysis-image.json", "simulator-image.json", "simulator-boot.json",
        ])
        self.assertTrue(all(limit > 0 and label for _, limit, label in self.reads))
        self.assertEqual({item.name for item in self.root.iterdir()}, {
            "pair.json", "analysis.xml", "simulator.xml", "analysis-image.json", "simulator-image.json", "simulator-boot.json",
        })

    def test_link_enrollment_reuses_the_full_lab_shape_without_reading_sidecars(self):
        value = {key: self.document[key] for key in ("schema_version", "topology", "sysfs_view")}
        path = self.root / "link.json"
        with (
            patch.object(config, "_require_linux"),
            patch.object(config, "_read_operator_file", return_value=canonical_json(value)) as read,
        ):
            result = config.load_paired_link(path)
        self.assertEqual(result, (self.lab.analysis.topology, self.lab.view))
        read.assert_called_once_with(path, limit=config.MAX_CONFIG_BYTES, label="paired link enrollment")
        for invalid in (
            self.document,
            value | {"schema_version": True},
            value | {"sysfs_view": value["sysfs_view"] | {"mount_id": 0}},
        ):
            with (
                self.subTest(invalid=invalid.keys()),
                patch.object(config, "_require_linux"),
                patch.object(config, "_read_operator_file", return_value=canonical_json(invalid)),
                self.assertRaises(ConfigurationError),
            ):
                config.load_paired_link(path)

    def test_simulator_archive_member_digest_binds_only_the_simulator_role_and_pair(self):
        receipt = self.lab.simulator.image.to_dict()
        del receipt["netem_module_sha256"]
        digest = "6" * 64
        key = "common_archive_members_v1_sha256"
        self._json("simulator-image.json", receipt | {key: digest})
        loaded = self._load()
        self.assertEqual(loaded.simulator.image, replace(self.lab.simulator.image, common_archive_members_v1_sha256=digest))
        self.assertEqual(loaded.analysis.sha256, self.lab.analysis.sha256)
        self.assertNotEqual(loaded.simulator.sha256, self.lab.simulator.sha256)
        self.assertNotEqual(loaded.sha256, self.lab.sha256)
        self.assertNotEqual(loaded.enrollment.sha256, self.lab.enrollment.sha256)
        self.assertEqual(loaded.provenance.to_dict()["simulator_image"][key], digest)

        for invalid in (None, True, "f" * 63, "F" * 64):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigurationError):
                self._json("simulator-image.json", receipt | {key: invalid})
                self._load()

    def test_dns_qdisc_pair_requires_exact_analysis_peer_and_matching_fixture(self):
        a, s = self.lab.analysis, self.lab.simulator
        key = "dns_qdisc_analysis_peer_sha256"
        digest = a.peer_enrollment.sha256
        analysis = replace(a, image=replace(a.image, fixture_sha256=NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256))
        simulator = replace(s, image=replace(s.image, dns_qdisc_analysis_peer_sha256=digest))
        expected = replace(self.lab, analysis=analysis, simulator=simulator)
        self._populate(expected)
        self.assertEqual(self._load(), expected)
        self.assertTrue(expected.capture_qdisc)

        for value in (None, "A" * 64, "d" * 64):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                self._json("simulator-image.json", s.image.to_dict() | {key: value})
                self._load()
        self._json("simulator-image.json", s.image.to_dict())
        with self.assertRaisesRegex(ConfigurationError, "same analysis peer"):
            self._load()
        self._json("analysis-image.json", a.image.to_dict())
        self._json("simulator-image.json", simulator.image.to_dict())
        with self.assertRaisesRegex(ConfigurationError, "same analysis peer"):
            self._load()

    def test_reciprocal_v2_neighbors_are_pinned_in_both_lab_and_sealed_provenance(self):
        a, s = self.lab.analysis, self.lab.simulator
        peer = s.peer_enrollment
        neighbor = SimulatorNeighborEnrollment(peer.simulator_mac, peer.link_policy_sha256)
        dynamic = replace(a, image=replace(a.image, fixture_sha256=NETWORK_SMOKE_FILES_FIXTURE_SHA256))
        analysis = replace(a, image=replace(dynamic.image, simulator_neighbor_sha256=neighbor.sha256))
        simulator = replace(s, image=replace(s.image, analysis_neighbor_sha256=a.peer_enrollment.sha256))
        expected = replace(self.lab, analysis=analysis, simulator=simulator)
        self._populate(expected)
        loaded = self._load()
        self.assertEqual(loaded, expected)
        self.assertFalse(loaded.capture_qdisc)
        self.assertNotEqual(loaded.sha256, replace(self.lab, analysis=dynamic).sha256)
        retained = loaded.provenance
        self.assertEqual(type(retained).decode(retained.encoded()), retained)
        for left, right in (
            (dynamic.image, simulator.image), (analysis.image, s.image),
            (replace(analysis.image, simulator_neighbor_sha256="e" * 64), simulator.image),
            (analysis.image, replace(simulator.image, analysis_neighbor_sha256="e" * 64)),
        ):
            self._json("analysis-image.json", left.to_dict())
            self._json("simulator-image.json", right.to_dict())
            with self.subTest(layer="lab", left=left, right=right), self.assertRaisesRegex(ConfigurationError, "reciprocal"):
                self._load()
            with self.subTest(layer="provenance", left=left, right=right), self.assertRaisesRegex(ValueError, "reciprocal"):
                replace(retained, analysis_image=left, simulator_image=right)
        self._json("analysis-image.json", dynamic.image.to_dict())
        self._json("simulator-image.json", s.image.to_dict() | {"analysis_neighbor_sha256": None})
        with self.assertRaisesRegex(ConfigurationError, "omitted"):
            self._load()

    def test_dns_qdisc_permanent_neighbors_require_both_pins_and_the_exact_simulator(self):
        a, s = self.lab.analysis, self.lab.simulator
        peer = s.peer_enrollment
        neighbor = SimulatorNeighborEnrollment(peer.simulator_mac, peer.link_policy_sha256)
        analysis_image = replace(
            a.image, fixture_sha256=NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, dns_qdisc_simulator_neighbor_sha256=neighbor.sha256,
        )
        simulator_image = replace(
            s.image, dns_qdisc_analysis_peer_sha256=a.peer_enrollment.sha256, dns_qdisc_permanent_neighbors=True,
        )
        lab = replace(self.lab, analysis=replace(a, image=analysis_image), simulator=replace(s, image=simulator_image))
        self._populate(lab)
        loaded = self._load()
        self.assertEqual(loaded, lab)
        self.assertEqual(loaded.provenance.to_dict()["analysis_image"]["dns_qdisc_simulator_neighbor_sha256"], neighbor.sha256)
        for digest in (None, "f" * 64):
            with self.subTest(digest=digest), self.assertRaisesRegex(ConfigurationError, "matching permanent neighbor enrollment"):
                self._json("analysis-image.json", replace(analysis_image, dns_qdisc_simulator_neighbor_sha256=digest).to_dict())
                self._load()
        self._json("analysis-image.json", analysis_image.to_dict())
        self._json("simulator-image.json", replace(simulator_image, dns_qdisc_permanent_neighbors=None).to_dict())
        with self.assertRaisesRegex(ConfigurationError, "matching permanent neighbor enrollment"):
            self._load()

    def test_version_two_binds_independent_evidence_storage_without_opening_it(self):
        self._json("pair.json", self.document | {"schema_version": 2, "evidence_storage": EVIDENCE_VOLUME})
        loaded = self._load()
        self.assertEqual(loaded.evidence_storage, config.EvidenceStoragePolicy.from_mapping(EVIDENCE_VOLUME))
        self.assertEqual((loaded.analysis, loaded.simulator), (self.lab.analysis, self.lab.simulator))
        self.assertNotEqual(loaded.sha256, self.lab.sha256)
        self.assertNotEqual(loaded.enrollment.sha256, self.lab.enrollment.sha256)
        self.assertNotIn(EVIDENCE_VOLUME["directory"].encode(), loaded.provenance.encoded())

    def _monolithic_document(self):
        document = deepcopy(self.document)
        document["schema_version"] = 3
        daemon = document["logging"]["provider"]["daemon"]
        daemon.update(
            socket_path="/run/libvirt/libvirt-sock",
            argv_sha256=sha256(b"/usr/sbin/libvirtd\0--config\0/etc/libvirt/libvirtd.conf\0").hexdigest(),
            daemon_config_sha256="7" * 64,
        )
        return document

    def test_monolithic_lab_binds_daemon_config_to_both_roles_and_durable_provenance(self):
        from chameleon.direct_log_provider import MonolithicDirectLogProviderPolicy

        document = self._monolithic_document()
        self._json("pair.json", document)
        loaded = self._load()
        daemon = loaded.analysis.log.provider.daemon
        self.assertIs(type(daemon), MonolithicDirectLogProviderPolicy)
        self.assertEqual(asdict(daemon), document["logging"]["provider"]["daemon"])
        self.assertEqual(loaded.simulator.log.provider.daemon, daemon)
        self.assertEqual(loaded.analysis.log.provider.uri, "qemu+unix:///system?mode=legacy&socket=/run/libvirt/libvirt-sock")
        self.assertIsNone(loaded.evidence_storage)
        self.assertNotEqual(loaded.sha256, self.lab.sha256)

        document["logging"]["provider"]["daemon"]["daemon_config_sha256"] = "8" * 64
        self._json("pair.json", document)
        changed = self._load()
        self.assertNotEqual(changed.analysis.sha256, loaded.analysis.sha256)
        self.assertNotEqual(changed.simulator.sha256, loaded.simulator.sha256)
        self.assertNotEqual(changed.sha256, loaded.sha256)
        self.assertNotEqual(changed.enrollment.sha256, loaded.enrollment.sha256)
        self.assertNotEqual(changed.provenance.encoded(), loaded.provenance.encoded())
        self.assertEqual(changed.provenance.deployment_sha256, changed.sha256)
        self.assertEqual(changed.provenance.pair_enrollment_sha256, changed.enrollment.sha256)

        self._json("pair.json", document | {"evidence_storage": EVIDENCE_VOLUME})
        with_evidence = self._load()
        self.assertEqual(with_evidence.evidence_storage, config.EvidenceStoragePolicy.from_mapping(EVIDENCE_VOLUME))
        self.assertEqual(with_evidence.analysis.log.provider.daemon, changed.analysis.log.provider.daemon)
        self.assertNotEqual(with_evidence.enrollment.sha256, changed.enrollment.sha256)

    def test_rejects_mismatched_monolithic_profile_before_reading_role_sidecars(self):
        reviewed = self._monolithic_document()
        for field, replacement in (
            ("daemon_config_sha256", None),
            ("daemon_config_sha256", "F" * 64),
            ("socket_path", "/run/libvirt/libvirt-sock-ro"),
            ("socket_path", "/run/libvirt/virtqemud-sock"),
            ("argv_sha256", "1" * 64),
            ("kind", "monolithic"),
        ):
            document = deepcopy(reviewed)
            daemon = document["logging"]["provider"]["daemon"]
            if replacement is None:
                del daemon[field]
            else:
                daemon[field] = replacement
            with self.subTest(field=field, replacement=replacement), self.assertRaises(ConfigurationError):
                self._json("pair.json", document)
                self._load()
        self.assertEqual([Path(location).name for location, _, _ in self.reads], ["pair.json"] * 6)

        for mismatch in (
            reviewed | {"schema_version": 1},
            reviewed | {"schema_version": 2, "evidence_storage": EVIDENCE_VOLUME},
            self.document | {"schema_version": 3},
        ):
            with self.subTest(version=mismatch["schema_version"]), self.assertRaises(ConfigurationError):
                self._json("pair.json", mismatch)
                self._load()

    def test_zero_nic_network_smoke_keeps_modular_only_logging_profile(self):
        reviewed = self._monolithic_document()
        zero_nic = reviewed["analysis"] | {"schema_version": 1, "logging": reviewed["logging"]["provider"]}
        with (
            patch.object(network_smoke_lab_config, "_require_linux"),
            patch.object(config, "_read_operator_file", return_value=canonical_json(zero_nic)) as read,
            self.assertRaisesRegex(ConfigurationError, "network-smoke direct logging"),
        ):
            network_smoke_lab_config.load_network_smoke_lab(self.root / "zero-nic.json")
        read.assert_called_once()

    def test_loads_a_differently_enrolled_connected_world_with_its_own_receipt(self):
        world = load_world(EXAMPLES / "broken-internet.v1.json")
        old = self.lab.simulator
        boot = enroll_simulator_boot(world, old.simulator_boot.pins)
        peer = enroll_simulator_peer(boot, old.topology.link)
        archive_digest = sha256(boot.canonical_json + peer.canonical_json).hexdigest()
        image = replace(old.image, enrollment_sha256=boot.sha256, peer_enrollment_sha256=peer.sha256, archive_sha256=archive_digest)
        paths = replace(old.boot, initrd=replace(old.boot.initrd, sha256=archive_digest))
        simulator = replace(old, simulator_boot=boot, peer_enrollment=peer, image=image, boot=paths)
        expected = replace(self.lab, simulator=simulator, analysis=replace(self.lab.analysis, peer_boot=paths))
        self._populate(expected)
        self.assertEqual(self._load(), expected)
        self.assertEqual(self._load().world, world)
        self.assertNotEqual(expected.sha256, self.lab.sha256)

    def test_rejects_malformed_unknown_and_duplicate_fields(self):
        original = (self.root / "pair.json").read_bytes()
        for raw in (b"[1]\n", b"{incomplete\n", original[:-2] + b',"lab_id":"again"}\n'):
            with self.subTest(raw=raw[:14]), self.assertRaises(ConfigurationError):
                self._write("pair.json", raw)
                self._load()
        for fields in ((), ("analysis",), ("topology", "link", "simulator"), ("logging",)):
            document = deepcopy(self.document)
            target = document
            for name in fields:
                target = target[name]
            target["unexpected"] = 1
            with self.subTest(fields=fields), self.assertRaises(ConfigurationError):
                self._json("pair.json", document)
                self._load()
        for version in (True, 2, "1"):
            with self.subTest(version=version), self.assertRaises(ConfigurationError):
                self._json("pair.json", self.document | {"schema_version": version})
                self._load()
        self._json("pair.json", self.document)
        receipt = (self.root / "analysis-image.json").read_bytes()
        self._write("analysis-image.json", receipt[:-2] + b',"mode":"paired"}\n')
        with self.assertRaises(ConfigurationError):
            self._load()

    def test_rejects_receipt_link_and_boot_archive_drift(self):
        document = deepcopy(self.document)
        document["topology"]["link"]["analysis"]["mac_address"] = "02:00:00:00:77:91"
        with self.assertRaises(ConfigurationError):
            self._json("pair.json", document)
            self._load()
        for role in ("analysis", "simulator"):
            with self.subTest(role=role):
                document = deepcopy(self.document)
                document[role]["boot"]["initrd"]["sha256"] = "9" * 64
                self._json("pair.json", document)
                with self.assertRaises(ConfigurationError):
                    self._load()
        self._json("pair.json", self.document)
        altered = self.lab.analysis.image.to_dict() | {"fixture_sha256": "8" * 64}
        self._json("analysis-image.json", altered)
        with self.assertRaises(ConfigurationError):
            self._load()

    def test_rejects_swapped_world_noncanonical_boot_record_and_baseline_drift(self):
        original_boot = self.lab.simulator.simulator_boot
        broken = enroll_simulator_boot(load_world(EXAMPLES / "broken-internet.v1.json"), original_boot.pins)
        for boot in (broken.canonical_json, original_boot.canonical_json + b"\n"):
            with self.subTest(sha256=sha256(boot).hexdigest()), self.assertRaises(ConfigurationError):
                self._write("simulator-boot.json", boot)
                self._load()
        self._write("simulator-boot.json", original_boot.canonical_json)
        self._write("simulator.xml", self.lab.simulator.baseline_xml + b"\n")
        with self.assertRaises(ConfigurationError):
            self._load()

    def test_rejects_noncanonical_sidecar_and_boot_pin_paths(self):
        for role, key, path in (
            ("analysis", "baseline_xml", "analysis.xml"),
            ("analysis", "image_receipt", f"{self.prefix}/../analysis-image.json"),
            ("simulator", "boot_enrollment", f"{self.prefix}//simulator-boot.json"),
            ("simulator", "image_receipt", "C:\\other\\receipt.json"),
        ):
            with self.subTest(role=role, key=key), self.assertRaises(ConfigurationError):
                document = deepcopy(self.document)
                document[role][key] = path
                self._json("pair.json", document)
                self._load()
        document = deepcopy(self.document)
        document["analysis"]["boot"]["kernel"]["path"] = f"{self.lab.analysis.boot.directory}/./vmlinuz"
        self._json("pair.json", document)
        with self.assertRaises(ConfigurationError):
            self._load()

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux protected file inspection")
    def test_native_loader_refuses_unprotected_sidecar_and_symlink(self):
        self._populate(native=True)
        self.assertEqual(self._load(native=True), self.lab)
        baseline = self.root / "simulator.xml"
        baseline.chmod(0o620)
        with self.assertRaisesRegex(ConfigurationError, "protected regular file"):
            self._load(native=True)
        baseline.chmod(0o600)
        receipt = self.root / "analysis-image.json"
        original = receipt.with_suffix(".original")
        receipt.rename(original)
        receipt.symlink_to(original.name)
        with self.assertRaisesRegex(ConfigurationError, "protected regular file"):
            self._load(native=True)
