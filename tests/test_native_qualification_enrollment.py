# SPDX-License-Identifier: GPL-3.0-or-later
"""Build each guest image in the shipped examples and load the complete enrollments."""

from copy import deepcopy
import gzip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import qemu_dns_frontend_config as dns_config, qemu_udp_probe_batch_config as udp_config
from chameleon import qemu_udp_probe_config as udp_pair_config
from chameleon.config import ConfigurationError
from chameleon.dns_frontend_probe_enrollment import decode_dns_frontend_probe, require_dns_probe_routes
from chameleon.guest_route_enrollment import decode_scoped_guest_routes
from chameleon.network_attribution import NetworkAttributionError, NetworkAttributor
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_batch_journal import BatchMember
from chameleon.udp_peer_probe_enrollment import decode_udp_peer_probe, require_probe_routes
from chameleon.udp_peer_probe_trace import decode_udp_probe_port
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LIBC, LOADER, PYTHON, runtime_elf, sha256
from test_qemu_dns_frontend_config import dns_study_documents
from test_qemu_udp_probe_batch_config import batch_document
from test_scoped_route_probe import DNS_SIDECAR, IP, SIDECAR, UDP_SIDECAR
from tools.build_scoped_route_probe import build_scoped_route_probe


EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "networks"


class NativeQualificationEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.runtime = self.root / "runtime"
        interpreter = b"/" + LOADER.encode("ascii") + b"\0"
        files = {PYTHON: runtime_elf(interpreter), IP: runtime_elf(interpreter), LOADER: runtime_elf(),
                 LIBC: runtime_elf(), ENCODINGS: b"# Inert encoding fixture.\n"}
        for name, data in files.items():
            target = self.runtime / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        self.manifest = self.root / "runtime.json"
        manifest = json.dumps({"schema_version": 1, "files": {name: sha256(data) for name, data in files.items()}}).encode()
        self.manifest.write_bytes(manifest)
        self.manifest_sha256 = sha256(manifest)
        self.busybox = self.root / "busybox"
        busybox = synthetic_elf()
        self.busybox.write_bytes(busybox)
        self.busybox_sha256 = sha256(busybox)

    def build_image(self, plan, guest, peer, *, dns):
        port = decode_udp_probe_port(guest["port"])
        machine, instance = port.attachment.machine_id, port.instance_id
        options = {"dns_instance_id": instance} if dns else {
            "udp_instance_id": instance, "udp_role": machine, "peer_machine_id": peer.attachment.machine_id,
            "peer_mac": peer.guest_mac.hex(":"),
        }
        output = self.root / f"{instance}-{machine}.cpio.gz"
        image = build_scoped_route_probe(
            self.busybox, self.busybox_sha256, self.runtime, self.manifest, self.manifest_sha256,
            output, environment=plan, machine_id=machine, guest_mac=port.guest_mac.hex(":"), **options,
        )
        archive = output.read_bytes()
        entries = archive_entries(gzip.decompress(archive))
        raw_routes = entries[SIDECAR][1]
        routes = decode_scoped_guest_routes(raw_routes)
        self.assertEqual((routes.machine_id, routes.environment_sha256, routes.guest_mac),
                         (machine, plan.sha256, port.guest_mac.hex(":")))
        self.assertEqual((image.archive_sha256, image.archive_bytes, image.routes_sha256),
                         (sha256(archive), len(archive), sha256(raw_routes)))
        self.assertEqual((image.busybox_sha256, image.runtime_manifest_sha256, image.init_sha256),
                         (sha256(entries["bin/busybox"][1]), self.manifest_sha256, sha256(entries["init"][1])))
        sidecar, unused_sidecar = (DNS_SIDECAR, UDP_SIDECAR) if dns else (UDP_SIDECAR, DNS_SIDECAR)
        self.assertNotIn(unused_sidecar, entries)
        raw_probe = entries[sidecar][1]
        if dns:
            probe = decode_dns_frontend_probe(raw_probe)
            require_dns_probe_routes(probe, routes)
            self.assertEqual((probe.instance_id, image.dns_probe_sha256), (instance, sha256(raw_probe)))
        else:
            probe = decode_udp_peer_probe(raw_probe)
            require_probe_routes(probe, routes)
            self.assertEqual((probe.role, image.udp_probe_sha256), (machine, sha256(raw_probe)))
        guest["image"] = image.to_dict()
        guest["boot_artifacts"]["initrd"]["sha256"] = image.archive_sha256
        return image, routes, probe

    def check_enrollment(self, document, group_rows, example_name, *, dns):
        topology = (EXAMPLES / example_name).read_bytes()
        plan = validate_network_environment(json.loads(topology))
        builds = {}
        expected_ports = {}
        expected_members = []
        for group in group_rows:
            rows = tuple(group["clients"]) if dns else (group["sender"], group["receiver"])
            for guest, peer in zip(rows, reversed(rows), strict=True):
                port = decode_udp_probe_port(guest["port"])
                key = port.instance_id, port.attachment.machine_id
                builds[key] = self.build_image(plan, guest, decode_udp_probe_port(peer["port"]), dns=dns)
                expected_ports[key] = port
                expected_members.append(BatchMember(*key, guest["domain_uuid"]))
        self.assertEqual(len(builds), 4)
        self.assertEqual(len({image.archive_sha256 for image, _, _ in builds.values()}), 4)

        config = dns_config if dns else udp_config
        loader = config.load_native_dns_frontend_config if dns else config.load_native_udp_probe_batch_config
        lab_path = Path("qualification.json")
        topology_path = Path(group_rows[0]["topology"])
        inputs = {lab_path: json.dumps(document).encode(), topology_path: topology}

        def read_input(path, *, limit, label):
            self.assertIn(path, inputs, label)
            self.assertLessEqual(len(inputs[path]), limit)
            return inputs[path]

        with patch.object(config, "sys", SimpleNamespace(platform="linux")), patch.object(
            config, "_read_operator_file", side_effect=read_input,
        ) as read, patch.object(udp_pair_config, "_read_operator_file", side_effect=read_input) as read_udp_topology, patch(
            "os.open", side_effect=AssertionError("Static enrollment must not open native resources"),
        ), patch("subprocess.Popen", side_effect=AssertionError("Static enrollment must not launch a provider")):
            loaded = loader(lab_path)
            self.assertEqual(read.call_count + read_udp_topology.call_count, 2)

            # Keep the entire source receipt and its agreeing initrd digest so refusal exercises the instance binding.
            target = group_rows[0]["clients"][0] if dns else group_rows[0]["sender"]
            foreign = group_rows[1]["clients"][0] if dns else group_rows[1]["sender"]
            target["image"] = deepcopy(foreign["image"])
            target["boot_artifacts"]["initrd"]["sha256"] = foreign["image"]["archive_sha256"]
            inputs[lab_path] = json.dumps(document).encode()
            expected_error = "exact enrolled client and route profile" if dns else "matching fixture version and environment instance"
            with self.assertRaisesRegex(ConfigurationError, expected_error):
                loader(lab_path)
            self.assertEqual(read.call_count + read_udp_topology.call_count, 4)

        self.assertEqual(loaded.state.members, tuple(sorted(expected_members)))
        groups = loaded.groups if dns else loaded.pairs
        if dns:
            self.assertEqual(len({(probe.local_address, probe.source_port, probe.transaction_id)
                                  for group in groups for probe in group.probes}), 4)
        else:
            self.assertEqual(len({group.traffic_tag_sha256 for group in groups}), 2)
        attributor = NetworkAttributor(tuple(group.environment for group in groups))
        for group, other in zip(groups, reversed(groups), strict=True):
            instances = group.environment.instance_id, other.environment.instance_id
            self.assertEqual(group.environment.plan.sha256, plan.sha256)
            for role in group.clients if dns else (group.sender, group.receiver):
                port = role.guest.port
                attachment = port.attachment
                key = instances[0], attachment.machine_id
                image, routes, probe = builds[key]
                self.assertEqual(port, expected_ports[key])
                self.assertEqual(role.image, image)
                self.assertEqual(role.guest.boot_artifacts.initrd.sha256, image.archive_sha256)
                self.assertEqual(role.guest.kernel_cmdline, image.kernel_command_line)
                self.assertEqual(routes, builds[instances[1], attachment.machine_id][1])
                physical_port = attachment.adapter_id, attachment.segment_id, attachment.port_id, attachment.generation
                observed = attributor.attribute(instances[0], *physical_port)
                self.assertEqual((observed.machine_id, observed.address), (attachment.machine_id, routes.address))
                with self.assertRaises(NetworkAttributionError):
                    attributor.attribute(instances[1], *physical_port)
                if dns:
                    self.assertIn(probe, group.probes)
                else:
                    self.assertEqual(group.traffic_tag_sha256, probe.traffic_tag_sha256)

    def test_four_dns_clients_build_and_enroll_from_the_shipped_shared_frontend(self):
        _, document = dns_study_documents()
        self.check_enrollment(document, document["environments"], "shared-dns.json", dns=True)

    def test_four_udp_roles_build_and_enroll_from_the_shipped_peer_topology(self):
        _, document = batch_document()
        self.check_enrollment(document, document["pairs"], "udp-peer.json", dns=False)


if __name__ == "__main__":
    unittest.main()
