# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise protected native batch enrollment with scripted file reads."""

from copy import deepcopy
from dataclasses import asdict
import json
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import qemu_udp_probe_batch_config as batch_config
from chameleon import qemu_udp_probe_config as single_config
from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError
from chameleon.network_attribution import _MAX_ENVIRONMENTS
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_batch_journal import BatchMember
from chameleon.udp_peer_probe_enrollment import compile_udp_peer_probe
from test_qemu_udp_probe_config import _document


_TOPOLOGY = "/private/udp/topology.json"
_ROLES = ("sender", "receiver")
_INSTANCES = ("north", "south")


def batch_document():
    topology, original = _document()
    plan = validate_network_environment(topology)
    pairs = []
    for pair_index, instance in enumerate(_INSTANCES):
        probes = compile_udp_peer_probe(
            plan, sender="sender", receiver="receiver", sender_mac="02:00:00:00:00:01",
            receiver_mac="02:00:00:00:00:02", instance_id=instance,
        )
        pair = {"topology": _TOPOLOGY, "topology_sha256": plan.sha256}
        for role_index, (role, probe) in enumerate(zip(_ROLES, probes, strict=True), 1):
            index = 2 * pair_index + role_index
            guest = deepcopy(original[role])
            guest["port"]["instance_id"] = instance
            guest["port"]["attachment"]["segment_id"] = f"{instance}-{role}"
            guest["domain_uuid"] = f"64ad45ce-66ee-4997-9c86-{index:012x}"
            guest["console"]["path"] = f"/private/udp/{instance}/{role}/console.log"
            guest["console"]["identity"]["inode"] = 40 + index
            guest["console"]["directory_identity"]["inode"] = 50 + index
            boot = guest["boot_artifacts"]
            initrd_digest = f"{index:064x}"
            boot["initrd"].update(path=f"{boot['directory']}/{instance}-initrd", sha256=initrd_digest)
            guest["image"].update(archive_sha256=initrd_digest, udp_probe_sha256=probe.sha256)
            pair[role] = guest
        pairs.append(pair)
    document = {field: original[field] for field in ("version", "state", "policy", "namespace")}
    document["policy"].update(max_vcpus=4, max_memory_mib=2048)
    document["pairs"] = pairs
    return topology, document


class NativeUdpProbeBatchConfigTests(unittest.TestCase):
    def setUp(self):
        self.topology, self.document = batch_document()
        self.lab = Path("private-batch.json")
        self.topology_path = Path(_TOPOLOGY)
        self.reader = Mock(side_effect=self.read)
        self.enterContext(patch.object(batch_config, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(batch_config, "_read_operator_file", self.reader))
        self.enterContext(patch.object(single_config, "_read_operator_file", self.reader))

    def read(self, path, *, limit, label):
        if path == self.lab:
            return json.dumps(self.document).encode()
        self.assertEqual(path, self.topology_path)
        return json.dumps(self.topology).encode()

    def load(self):
        return batch_config.load_native_udp_probe_batch_config(self.lab)

    def test_loads_two_tagged_instances_with_one_shared_topology_read(self):
        result = self.load()

        self.assertIsInstance(result, batch_config.NativeUdpProbeBatchConfiguration)
        self.assertEqual(tuple(pair.environment.instance_id for pair in result.pairs), _INSTANCES)
        self.assertEqual(len({pair.traffic_tag_sha256 for pair in result.pairs}), 2)
        self.assertEqual(result.pairs[0].environment.plan.sha256, result.pairs[1].environment.plan.sha256)
        self.assertEqual(result.pairs[0].receiver_routes.address, result.pairs[1].receiver_routes.address)
        self.assertEqual(result.state.members, tuple(sorted(
            BatchMember(instance, role, pair[role]["domain_uuid"])
            for instance, pair in zip(_INSTANCES, self.document["pairs"], strict=True) for role in _ROLES
        )))
        self.assertEqual(result.state.root, PurePosixPath(self.document["state"]["root"]))
        self.assertEqual((result.policy.max_vcpus, result.policy.max_memory_mib), (4, 2048))
        self.assertEqual(asdict(result.namespace), self.document["namespace"])
        self.assertEqual(self.reader.call_args_list, [
            call(self.lab, limit=_MAX_ENVIRONMENTS * MAX_CONFIG_BYTES, label="native UDP probe batch enrollment"),
            call(self.topology_path, limit=MAX_CONFIG_BYTES, label="UDP probe topology"),
        ])

    def test_invalid_envelope_or_pair_bound_never_reads_topologies(self):
        valid = self.document
        for changes in ({"version": True}, {"extra": "abc"}, {"pairs": {}}, {"pairs": []},
                        {"pairs": valid["pairs"][:1]}, {"pairs": valid["pairs"] * _MAX_ENVIRONMENTS}):
            self.document = {**valid, **changes}
            self.reader.reset_mock()
            with self.subTest(changed=tuple(changes)), self.assertRaises(ConfigurationError):
                self.load()
            self.assertEqual(self.reader.call_count, 1)
        self.reader.side_effect = None
        self.reader.return_value = b'{"version":1,"version":1}'
        with self.assertRaisesRegex(ConfigurationError, "Duplicate"):
            self.load()

    def test_refuses_unprotected_topology_spelling_and_wrong_digest(self):
        first = self.document["pairs"][0]
        for path in ("relative.json", "/private/../udp/topology.json", "/private//udp/topology.json", True):
            first["topology"] = path
            self.reader.reset_mock()
            with self.subTest(path=path), self.assertRaisesRegex(ConfigurationError, "canonical absolute Linux path"):
                self.load()
            self.assertEqual(self.reader.call_count, 1)
        first.update(topology=_TOPOLOGY, topology_sha256="0" * 64)
        with self.assertRaisesRegex(ConfigurationError, "validated topology"):
            self.load()

    def test_accepts_only_reviewed_tags_for_the_same_enrolled_instance(self):
        _, original = _document()
        pairs = self.document["pairs"]
        for role in _ROLES:
            pairs[0][role]["image"]["udp_probe_sha256"] = original[role]["image"]["udp_probe_sha256"]
        with self.assertRaises(ConfigurationError):
            self.load()

        self.topology, self.document = batch_document()
        first, second = self.document["pairs"]
        for role in _ROLES:
            second[role]["image"]["udp_probe_sha256"] = first[role]["image"]["udp_probe_sha256"]
        with self.assertRaises(ConfigurationError):
            self.load()

    def test_pair_plan_requires_exactly_two_machines(self):
        extra = deepcopy(self.topology["machines"][0])
        extra.update(id="third", address="192.0.2.11")
        self.topology["machines"].append(extra)
        digest = validate_network_environment(self.topology).sha256
        for pair in self.document["pairs"]:
            pair["topology_sha256"] = digest
        with self.assertRaisesRegex(ConfigurationError, "two-machine environment"):
            self.load()

    def test_refuses_cross_pair_domains_consoles_and_adapter_segments(self):
        valid = self.document
        for keys in (("domain_uuid",), ("console", "path"), ("console", "identity"), ("port", "attachment", "segment_id")):
            self.document = deepcopy(valid)
            first, second = self.document["pairs"]
            source, target = first["sender"], second["sender"]
            for key in keys[:-1]:
                source, target = source[key], target[key]
            target[keys[-1]] = source[keys[-1]]
            with self.subTest(keys=keys), self.assertRaises(ConfigurationError):
                self.load()

    def test_refuses_conflicting_shared_boot_pin_or_console_boot_alias(self):
        first, second = self.document["pairs"]
        shared_kernel = second["sender"]["boot_artifacts"]["kernel"]
        original_digest = shared_kernel["sha256"]
        shared_kernel["sha256"] = "1" * 64
        with self.assertRaisesRegex(ConfigurationError, "conflicting shared boot inputs"):
            self.load()

        shared_kernel["sha256"] = original_digest
        second["sender"]["console"]["path"] = first["receiver"]["boot_artifacts"]["initrd"]["path"]
        with self.assertRaisesRegex(ConfigurationError, "aliased consoles"):
            self.load()

    def test_refuses_aggregate_resources_or_policy_uid_for_individually_valid_pairs(self):
        valid = self.document
        for key, value in (("max_vcpus", 3), ("max_memory_mib", 2047), ("uid", 1001)):
            self.document = deepcopy(valid)
            self.document["policy"][key] = value
            with self.subTest(key=key), self.assertRaises(ConfigurationError):
                self.load()

    def test_non_linux_and_non_path_inputs_do_not_read_files(self):
        with patch.object(batch_config.sys, "platform", "win32"), self.assertRaisesRegex(ConfigurationError, "Linux"):
            self.load()
        with self.assertRaisesRegex(ConfigurationError, "operator file path"):
            batch_config.load_native_udp_probe_batch_config("private-batch.json")
        self.reader.assert_not_called()


if __name__ == "__main__":
    unittest.main()
