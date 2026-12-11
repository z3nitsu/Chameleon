# SPDX-License-Identifier: GPL-3.0-or-later
"""Protected native DNS study enrollment and read-only recipe workflow."""

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import qemu_dns_frontend_config as config, qemu_dns_frontend_lab as lab, qemu_udp_probe_lab as common_lab
from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError, read_json_object
from chameleon.console_capture import ConsoleCaptureError, LogIdentity
from chameleon.dns_frontend_probe_enrollment import compile_dns_frontend_probe
from chameleon.evidence_manifest import canonical_json
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_attribution import NetworkAttachment
from chameleon.network_environment import MAX_MACHINES, validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.probe_profile import SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchMember, QemuBatchJournal
from chameleon.qemu_dns_frontend_study import NativeDnsFrontendActiveRun
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from chameleon.scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt
from chameleon.udp_peer_probe_trace import udp_probe_port_document
from test_boot_artifacts import UID, policy as boot_policy
from test_qemu_udp_probe_config import _firmware_document


_TOPOLOGY = "/private/dns-study/topology.json"
_EXAMPLES = Path(__file__).resolve().parents[1] / "examples/networks"
_SEGMENTED_TOPOLOGY = _EXAMPLES / "shared-dns-segments.json"
_CLIENTS = ("address-client", "nxdomain-client")
_INSTANCES = ("north", "south")
_NAMESPACE = NetworkNamespaceIdentity(boot_id="2c5246d2-1e01-46a2-a1f2-89033898385c", device=8, inode=25)
_ACTIVE = "8" * 32


def dns_study_documents():
    topology = read_json_object(_EXAMPLES / "shared-dns.json")
    return topology, dns_study_document(topology)


def dns_study_document(topology):
    plan = validate_network_environment(topology)
    machines = {row["id"]: row for row in plan.settings()["machines"]}
    groups = []
    for group_index, instance in enumerate(_INSTANCES):
        clients = []
        for index, machine in enumerate(_CLIENTS, 1):
            number = group_index * 2 + index
            network = machines[machine]["network"]
            attachment = NetworkAttachment(machine, network, "native", f"{instance}-{network}", f"client-{number}", "generation-1")
            port = EthernetPort(instance, attachment, bytes((2, 0, 0, 0, 0, index)), bytes((2, 9, 0, 0, 0, index)))
            probe = compile_dns_frontend_probe(plan, machine, port.guest_mac.hex(":"), instance_id=instance)
            directory = f"/private/dns-study/{instance}/client-{number}"
            digest = f"{number:064x}"
            base = boot_policy(directory)
            boot = replace(base, initrd=replace(base.initrd, sha256=digest))
            image = ScopedDnsFrontendProbeReceipt(
                SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE, machine, plan.sha256, probe.routes_sha256,
                "c" * 64, "d" * 64, "e" * 64, digest, 8192 + number, probe.sha256,
            )
            clients.append({
                "port": udp_probe_port_document(port), "domain_uuid": f"c64d5879-d644-4384-a3f4-{number:012x}",
                "boot_artifacts": asdict(boot), "image": asdict(image), "vcpus": 1, "memory_mib": 512, "pci_slot": 5,
                "console": {"path": f"{directory}/serial", "identity": {"device": 7, "inode": 40 + number},
                            "directory_identity": {"device": 7, "inode": 50 + number}},
            })
        groups.append({"topology": _TOPOLOGY, "topology_sha256": plan.sha256, "clients": clients})
    return {
        "version": 1, "environments": groups, "namespace": asdict(_NAMESPACE),
        "state": {"root": "/private/dns-study/state", "uid": UID, "device": 7,
                  "directory_inode": 10, "journal_inode": 11, "deployment_sha256": "a" * 64},
        "policy": {"executable_sha256": "b" * 64, "uid": UID, "apparmor_profile": "chameleon-qemu",
                   "serial_limit_bytes": 128 * 1024, "max_vcpus": 4, "max_memory_mib": 2048, "qemu_version": [10, 2, 1]},
    }


class NativeDnsFrontendConfigTests(unittest.TestCase):
    def setUp(self):
        self.topology, self.document = dns_study_documents()
        self.lab_path = Path("private-dns.json")
        self.topology_path = Path(_TOPOLOGY)
        self.enterContext(patch.object(config, "sys", SimpleNamespace(platform="linux")))
        self.read = self.enterContext(patch.object(config, "_read_operator_file", side_effect=self.read_input))

    def read_input(self, path, *, limit, label):
        self.assertIn(path, (self.lab_path, self.topology_path))
        return json.dumps(self.document if path == self.lab_path else self.topology).encode()

    def load(self):
        return config.load_native_dns_frontend_config(self.lab_path)

    def test_preserves_client_and_environment_order_with_one_protected_topology_read(self):
        self.document["environments"][0]["clients"].reverse()
        loaded = self.load()
        self.assertIsInstance(loaded, config.NativeDnsFrontendConfiguration)
        self.assertEqual(tuple(group.environment.instance_id for group in loaded.groups), _INSTANCES)
        self.assertEqual(tuple(client.member.machine_id for client in loaded.groups[0].clients), _CLIENTS[::-1])
        self.assertEqual(loaded.state.members, tuple(sorted(client.member for group in loaded.groups for client in group.clients)))
        self.assertEqual(loaded.namespace, _NAMESPACE)
        self.assertEqual(tuple(probe.response for probe in loaded.groups[0].probes), ("nxdomain", "address"))
        self.assertEqual({probe.frontend_address for group in loaded.groups for probe in group.probes}, {"192.0.2.53"})
        for group in loaded.groups:
            for client in group.clients:
                self.assertEqual(client.guest.initrd_bytes, client.image.archive_bytes)
                self.assertEqual(client.guest.kernel_cmdline, SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE)
        self.assertEqual(self.read.call_args_list, [
            call(self.lab_path, limit=config._MAX_STUDY_CONFIG_BYTES, label="native DNS study enrollment"),
            call(self.topology_path, limit=MAX_CONFIG_BYTES, label="DNS study topology"),
        ])

    def test_loads_a_shared_service_with_one_frontend_per_enrolled_segment(self):
        self.topology = read_json_object(_SEGMENTED_TOPOLOGY)
        self.document = dns_study_document(self.topology)
        loaded = self.load()
        self.assertEqual(tuple(group.environment.instance_id for group in loaded.groups), _INSTANCES)
        segments = set()
        for group in loaded.groups:
            instance = group.environment.instance_id
            actual = {}
            for client, probe in zip(group.clients, group.probes, strict=True):
                port = client.guest.port
                network = port.attachment.network_id
                self.assertEqual(port.attachment.segment_id, f"{instance}-{network}")
                segments.add(port.attachment.segment_id)
                actual[client.member.machine_id] = (network, probe.frontend_address, probe.response)
                self.assertEqual(client.image.dns_probe_sha256, probe.sha256)
            self.assertEqual(actual, {
                "address-client": ("staff", "192.0.2.53", "address"),
                "nxdomain-client": ("applications", "198.51.100.53", "nxdomain"),
            })
        self.assertEqual(len(segments), 4)
        self.assertEqual(self.read.call_count, 2)

    def test_rejects_a_client_attachment_from_the_other_logical_segment(self):
        self.topology = read_json_object(_SEGMENTED_TOPOLOGY)
        self.document = dns_study_document(self.topology)
        staff = self.document["environments"][0]["clients"][0]["port"]["attachment"]
        staff.update(network_id="applications", segment_id="north-applications")
        with self.assertRaisesRegex(ConfigurationError, "machine's planned network"):
            self.load()

    def test_rejects_two_logical_services_even_with_valid_local_frontends_and_images(self):
        self.topology = read_json_object(_SEGMENTED_TOPOLOGY)
        apps = next(machine for machine in self.topology["machines"] if machine["id"] == "nxdomain-client")
        apps["dns"] = "other-dns"
        shared, = self.topology["services"]
        apps_frontend = next(row for row in shared["frontends"] if row["network"] == "applications")
        shared["frontends"].remove(apps_frontend)
        self.topology["services"].append({"id": "other-dns", "kind": "dns", "frontends": [apps_frontend]})
        self.document = dns_study_document(self.topology)
        with self.assertRaisesRegex(ConfigurationError, "same logical DNS service"):
            self.load()

    def test_bounds_and_closed_fields_are_checked_before_any_topology_read(self):
        original = self.document
        group = original["environments"][0]
        for changes in (dict(version=True), dict(extra={}), dict(environments=[]),
                        dict(environments=[group | {"clients": [group["clients"][0]]}]),
                        dict(environments=[group | {"clients": [group["clients"][0]] * (MAX_MACHINES + 1)}])):
            self.document = original | changes
            self.read.reset_mock()
            with self.subTest(changes=tuple(changes)), self.assertRaises(ConfigurationError):
                self.load()
            self.assertEqual(self.read.call_count, 1)
        self.read.side_effect = None
        self.read.return_value = b'{"version":1,"version":1}'
        with self.assertRaisesRegex(ConfigurationError, "Duplicate"):
            self.load()

    def test_refuses_noncanonical_topology_path_stale_digest_and_foreign_image(self):
        original = self.document
        for path in ("relative.json", "/private/dns-study/../topology.json", "/private//topology.json"):
            self.document = deepcopy(original)
            self.document["environments"][0]["topology"] = path
            self.read.reset_mock()
            with self.subTest(path=path), self.assertRaisesRegex(ConfigurationError, "canonical absolute Linux path"):
                self.load()
            self.assertEqual(self.read.call_count, 1)
        self.document = deepcopy(original)
        self.document["environments"][0]["topology_sha256"] = "0" * 64
        with self.assertRaisesRegex(ConfigurationError, "validated topology"):
            self.load()

        self.document = original
        first, second = (group["clients"][0] for group in self.document["environments"])
        second["image"]["dns_probe_sha256"] = first["image"]["dns_probe_sha256"]
        with self.assertRaisesRegex(ConfigurationError, "exact enrolled client"):
            self.load()

    def test_refuses_aliased_console_inodes_state_and_cross_kind_boot_paths(self):
        original = self.document
        for field in ("identity", "path"):
            self.document = deepcopy(original)
            first, second = (group["clients"][0] for group in self.document["environments"])
            second["console"][field] = first["console"][field]
            with self.subTest(field=field), self.assertRaisesRegex(ConfigurationError, "distinct enrolled.*consoles"):
                self.load()

        self.document = deepcopy(original)
        first = self.document["environments"][0]["clients"][0]
        first["console"]["path"] = self.document["state"]["root"] + "/batch.sqlite3-journal"
        with self.assertRaisesRegex(ConfigurationError, "alias its state journal"):
            self.load()

        self.document = original
        first, second = (group["clients"][0] for group in self.document["environments"])
        first["boot_artifacts"].update(directory=second["boot_artifacts"]["directory"],
                                       kernel=deepcopy(second["boot_artifacts"]["initrd"]))
        first["boot_artifacts"]["initrd"]["path"] = first["boot_artifacts"]["directory"] + "/other-initrd"
        with self.assertRaisesRegex(ConfigurationError, "outside its kernel pins"):
            self.load()


class NativeDnsFrontendLabTests(unittest.TestCase):
    def setUp(self):
        topology, self.manifest = dns_study_documents()
        self.manifest["policy"]["firmware"] = _firmware_document()
        self.recipe = deepcopy(self.manifest)
        self.recipe.pop("namespace")
        self.rows = {}
        self.consoles = {}
        for group in self.recipe["environments"]:
            group.pop("topology_sha256")
            for row in group["clients"]:
                raw = row.pop("console")
                row["console_path"] = raw["path"]
                member = BatchMember(row["port"]["instance_id"], row["port"]["attachment"]["machine_id"], row["domain_uuid"])
                self.rows[member] = row
                console = NativeUdpProbeConsole(PurePosixPath(raw["path"]), LogIdentity(**raw["identity"]),
                                                LogIdentity(**raw["directory_identity"]))
                self.consoles[console.path] = console
        self.expected_images = {member: row["image"].copy() for member, row in self.rows.items()}

        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.recipe_path = self.directory / "recipe.json"
        self.journal = QemuBatchJournal(self.directory / "batch.sqlite3",
                                        deployment_sha256=self.recipe["state"]["deployment_sha256"], members=tuple(self.rows))
        self.namespace = SimpleNamespace(identity=_NAMESPACE, recheck=Mock())
        self.lease = SimpleNamespace(journal=self.journal, recheck=Mock())
        self.events = []
        self.opened = set()
        self.source = {path: SimpleNamespace(require_empty=Mock(side_effect=self.require_all_open)) for path in self.consoles}
        self.firmware = SimpleNamespace(recheck=Mock())

        self.enterContext(patch.object(lab, "sys", SimpleNamespace(platform="linux")))
        self.read_recipe = self.enterContext(patch.object(lab, "_read_operator_file", side_effect=lambda path, **_: path.read_bytes()))
        self.read_topology = self.enterContext(patch.object(config, "_read_operator_file", return_value=json.dumps(topology).encode()))
        self.state = self.enterContext(patch.object(lab, "open_native_qemu_state", side_effect=self.state_scope))
        self.namespace_open = self.enterContext(patch.object(lab, "pin_network_namespace", side_effect=lambda: self.held("namespace", self.namespace)))
        self.loopback = Mock()
        self.enterContext(patch.object(lab, "require_loopback_only", self.loopback))
        self.enterContext(patch.object(common_lab, "require_loopback_only", self.loopback))
        self.observe = self.enterContext(patch.object(lab, "observe_empty_udp_probe_console", side_effect=self.observe_console))
        self.pin_boot = self.enterContext(patch.object(common_lab, "_open_native_launch_inputs", side_effect=self.boot_scope))
        self.enterContext(patch.object(common_lab, "open_native_udp_probe_console", side_effect=self.console_scope))

    @contextmanager
    def held(self, label, value):
        self.events.append(("open", label))
        self.opened.add(label)
        try:
            yield value
        finally:
            self.opened.remove(label)
            self.events.append(("close", label))

    def state_scope(self, state, *, operator_authorized):
        self.assertIs(operator_authorized, True)
        self.assertEqual(state.members, tuple(sorted(self.rows)))
        return self.held("state", self.lease)

    def observe_console(self, path, *, owner_uid):
        self.assertEqual(owner_uid, UID)
        self.assertEqual(self.opened, {"state", "namespace"})
        self.loopback.assert_called_once_with()
        return self.consoles[path]

    def boot_scope(self, roster, policy, budget):
        self.assertEqual(tuple(roster), tuple(self.rows))
        self.assertEqual(policy.uid, UID)
        self.assertEqual(policy.firmware.to_dict(), self.manifest["policy"]["firmware"])
        budget.check()
        for member, guest in roster.items():
            self.assertEqual((guest.initrd_bytes, guest.boot_artifacts.initrd.sha256),
                             (self.expected_images[member]["archive_bytes"], self.expected_images[member]["archive_sha256"]))
        return self.held("boot inputs", (SimpleNamespace(recheck=Mock()), self.firmware, {}))

    def console_scope(self, console, *, owner_uid, max_bytes):
        self.assertEqual((owner_uid, max_bytes), (UID, 128 * 1024))
        return self.held(console.path, self.source[console.path])

    def require_all_open(self):
        self.assertEqual(self.opened, {"state", "namespace", "boot inputs", *self.consoles})

    def enroll(self, **options):
        self.recipe_path.write_bytes(json.dumps(self.recipe).encode())
        before = {path.name: path.read_bytes() for path in self.directory.iterdir()}
        kwargs = {"recipe": self.recipe_path, "operator_authorized": True, "timeout": 15} | options
        try:
            return lab.enroll_dns_frontend_study_command(**kwargs)
        finally:
            self.assertEqual({path.name: path.read_bytes() for path in self.directory.iterdir()}, before)

    def image_manifest(self):
        return {
            "version": 1, "scope": "dns-frontend-study-images", "topology": "topology.json",
            "topology_sha256": self.manifest["environments"][0]["topology_sha256"],
            "environments": [
                {
                    "instance_id": group["clients"][0]["port"]["instance_id"],
                    "clients": [
                        {"initrd": f"dns-{row['port']['instance_id']}.{row['image']['machine_id']}.cpio.gz",
                         "guest_mac": row["port"]["guest_mac"], "image": row["image"].copy()}
                        for row in group["clients"]
                    ],
                }
                for group in self.manifest["environments"]
            ],
        }

    def save_image_manifest(self, document):
        path = self.directory / "images.json"
        payload = canonical_json(document) + b"\n"
        path.write_bytes(payload)
        return {"images": path, "images_sha256": sha256(payload).hexdigest()}

    def test_enrolls_observed_clients_once_under_lease_and_verifies_loaded_manifest(self):
        result = self.enroll()
        self.assertEqual(result, self.manifest)
        self.assertEqual(self.read_topology.call_count, 1)
        self.assertEqual(self.observe.call_args_list, [call(path, owner_uid=UID) for path in self.consoles])
        self.assertEqual(self.loopback.call_count, 2)
        self.lease.recheck.assert_called_once_with()
        self.firmware.recheck.assert_called_once_with()
        for source in self.source.values():
            source.require_empty.assert_called_once_with()
        self.assertEqual(self.events[-2:], [("close", "namespace"), ("close", "state")])
        self.assertEqual(self.opened, set())
        self.assertIsNone(self.journal.active_run_id())

        path = self.directory / "manifest.json"
        path.write_bytes(json.dumps(result).encode())
        with (patch.object(config, "sys", SimpleNamespace(platform="linux")), patch.object(config, "_read_operator_file",
              side_effect=[path.read_bytes(), self.read_topology.return_value])):
            loaded = config.load_native_dns_frontend_config(path)
        self.assertEqual(loaded.state.members, tuple(sorted(self.rows)))
        self.assertEqual(loaded.namespace, _NAMESPACE)

    def test_pinned_manifest_supplies_missing_receipts_and_digests_without_changing_the_lab(self):
        options = self.save_image_manifest(self.image_manifest())
        for row in self.rows.values():
            row.pop("image")
            row["boot_artifacts"]["initrd"].pop("sha256")
        self.assertEqual(self.enroll(**options), self.manifest)
        self.assertEqual([call.args[0] for call in self.read_recipe.call_args_list], [options["images"], self.recipe_path])
        self.pin_boot.assert_called_once()

    def test_pinned_manifest_refuses_digest_and_roster_mismatches_before_state(self):
        options = self.save_image_manifest(self.image_manifest())
        with self.assertRaisesRegex(ConfigurationError, "recorded SHA-256"):
            self.enroll(**(options | {"images_sha256": "0" * 64}))
        self.recipe["environments"].pop()
        with self.assertRaisesRegex(ConfigurationError, "does not cover the exact pinned image roster"):
            self.enroll(**options)
        self.state.assert_not_called()
        self.observe.assert_not_called()

    def test_newly_pinned_manifest_cannot_swap_instance_receipts_with_matching_archive_digests(self):
        images = self.image_manifest()
        north, south = (item["clients"][0] for item in images["environments"])
        north["image"], south["image"] = south["image"], north["image"]
        for group, image in zip(self.recipe["environments"], (north, south), strict=True):
            row = group["clients"][0]
            row["image"] = image["image"]
            row["boot_artifacts"]["initrd"]["sha256"] = image["image"]["archive_sha256"]
        with self.assertRaisesRegex(ConfigurationError, "local frontend probe differs from the pinned receipt"):
            self.enroll(**self.save_image_manifest(images))
        self.state.assert_not_called()
        self.namespace_open.assert_not_called()

    def test_recipe_cannot_override_a_pinned_archive_digest(self):
        options = self.save_image_manifest(self.image_manifest())
        row = next(iter(self.rows.values()))
        row["boot_artifacts"]["initrd"]["sha256"] = "f" * 64
        with self.assertRaisesRegex(ConfigurationError, "initrd digest differs from the pinned receipt"):
            self.enroll(**options)
        self.state.assert_not_called()

    def test_original_active_run_refuses_before_namespace_and_console_observations(self):
        self.journal.reserve(_ACTIVE, _NAMESPACE.boot_id)
        with self.assertRaises(NativeDnsFrontendActiveRun) as caught:
            self.enroll()
        self.assertEqual(caught.exception.run_id, _ACTIVE)
        self.assertEqual(self.journal.active_run_id(), _ACTIVE)
        self.assertEqual(self.events, [("open", "state"), ("close", "state")])
        self.namespace_open.assert_not_called()
        self.observe.assert_not_called()
        self.pin_boot.assert_not_called()

    def test_late_console_failure_withholds_manifest_and_releases_all_handles(self):
        last = next(reversed(self.source))
        self.source[last].require_empty.side_effect = ConsoleCaptureError("scripted late console change")
        with self.assertRaisesRegex(ConfigurationError, "late console change"):
            self.enroll()
        self.assertEqual(self.opened, set())
        self.assertEqual(self.events[-3:], [("close", "boot inputs"), ("close", "namespace"), ("close", "state")])
        self.loopback.assert_called_once_with()
        self.assertIsNone(self.journal.active_run_id())

    def test_unapproved_recipe_and_injected_observed_fields_never_open_state(self):
        with self.assertRaisesRegex(ConfigurationError, "explicit operator authorization"):
            self.enroll(operator_authorized=False)
        self.read_recipe.assert_not_called()
        self.recipe["environments"][0]["topology_sha256"] = "0" * 64
        with self.assertRaisesRegex(ConfigurationError, "exactly its enrolled fields"):
            self.enroll()
        self.state.assert_not_called()
        self.namespace_open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
