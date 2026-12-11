# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only enrollment of exact tagged pairs from one native batch recipe."""

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
import json
import os
from pathlib import Path, PurePosixPath
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_udp_probe_batch_config as batch_config
from chameleon import qemu_udp_probe_batch_lab as batch_lab
from chameleon import qemu_udp_probe_config as single_config
from chameleon import qemu_udp_probe_lab as single_lab
from chameleon.boot_artifacts import BootArtifactError
from chameleon.config import ConfigurationError
from chameleon.console_capture import ConsoleCaptureError, LogIdentity
from chameleon.controller import Budget
from chameleon.evidence_manifest import canonical_json
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_batch_journal import BatchMember, QemuBatchJournal
from chameleon.qemu_launch_inputs import open_qemu_boot_inputs
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from test_blackout_probe_build import synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LIBC, LOADER, PYTHON, runtime_elf, sha256
from test_qemu_udp_probe_batch_config import batch_document
from test_qemu_udp_probe_config import _firmware_document
from tools.build_udp_probe_batch import build_udp_probe_batch


_ROLES = ("sender", "receiver")
_ACTIVE = "8" * 32


class NativeUdpProbeBatchLabTests(unittest.TestCase):
    def setUp(self):
        topology, self.manifest = batch_document()
        self.manifest["policy"]["firmware"] = _firmware_document()
        self.namespace = SimpleNamespace(
            identity=NetworkNamespaceIdentity(boot_id="3120dacf-85af-42a5-afc9-b1c01881d681", device=11, inode=12),
            recheck=Mock(),
        )
        self.manifest["namespace"] = asdict(self.namespace.identity)
        self.recipe = deepcopy(self.manifest)
        self.recipe.pop("namespace")
        self.roles = {}
        self.enrolled_consoles = {}
        self.sources = {}
        for expected, pair in zip(self.manifest["pairs"], self.recipe["pairs"], strict=True):
            pair.pop("topology_sha256")
            for role in _ROLES:
                entry = pair[role]
                member = BatchMember(entry["port"]["instance_id"], role, entry["domain_uuid"])
                pins = entry.pop("console")
                console = NativeUdpProbeConsole(PurePosixPath(pins["path"]), LogIdentity(**pins["identity"]),
                                                LogIdentity(**pins["directory_identity"]))
                entry["console_path"] = pins["path"]
                self.roles[member] = expected[role]
                self.enrolled_consoles[console.path] = console
                self.sources[console] = SimpleNamespace(require_empty=Mock(side_effect=lambda: self.require_all_open()))

        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.recipe_path = self.directory / "recipe.json"
        self.manifest_path = self.directory / "batch.json"
        self.images_path = None
        self.topology_path = Path(self.recipe["pairs"][0]["topology"])
        self.topology_bytes = json.dumps(topology).encode()
        self.journal = QemuBatchJournal(self.directory / "batch.sqlite3",
                                        deployment_sha256=self.recipe["state"]["deployment_sha256"], members=tuple(self.roles))
        self.lease = SimpleNamespace(journal=self.journal, recheck=Mock())
        self.events = []
        self.executable = SimpleNamespace(recheck=Mock())
        self.firmware = SimpleNamespace(recheck=Mock())
        self.boot = SimpleNamespace(recheck=Mock())

        for module in (batch_lab, batch_config):
            self.enterContext(patch.object(module, "sys", SimpleNamespace(platform="linux")))
        self.read_recipe = self.enterContext(patch.object(batch_lab, "_read_operator_file", side_effect=self.read_input))
        self.read_topology = self.enterContext(patch.object(single_config, "_read_operator_file", side_effect=self.read_input))
        self.enterContext(patch.object(batch_config, "_read_operator_file", side_effect=self.read_input))
        self.open_state = self.enterContext(patch.object(single_lab, "open_native_qemu_state", side_effect=self.state_scope))
        self.pin_namespace = self.enterContext(patch.object(
            batch_lab, "pin_network_namespace", side_effect=lambda: self.held("namespace", self.namespace),
        ))
        self.loopback = Mock(side_effect=lambda: self.events.append("loopback"))
        self.enterContext(patch.object(batch_lab, "require_loopback_only", self.loopback))
        self.enterContext(patch.object(single_lab, "require_loopback_only", self.loopback))
        self.observe = self.enterContext(patch.object(single_lab, "observe_empty_udp_probe_console", side_effect=self.observe_console))
        self.open_console = self.enterContext(patch.object(single_lab, "open_native_udp_probe_console", side_effect=self.console_scope))
        self.open_inputs = self.enterContext(patch.object(single_lab, "_open_native_launch_inputs", side_effect=self.inputs_scope))

    def read_input(self, path, *, limit, label):
        if path == self.topology_path:
            raw = self.topology_bytes
        else:
            self.assertIn(path, (self.recipe_path, self.manifest_path, self.images_path))
            raw = path.read_bytes()
        self.assertLessEqual(len(raw), limit, label)
        return raw

    @contextmanager
    def held(self, name, value):
        self.events.append(("open", name))
        try:
            yield value
        finally:
            self.events.append(("close", name))

    def state_scope(self, state, *, operator_authorized):
        self.assertIs(operator_authorized, True)
        self.assertEqual(state.members, tuple(sorted(self.roles)))
        self.assertEqual(state.deployment_sha256, self.recipe["state"]["deployment_sha256"])
        return self.held("state", self.lease)

    def observe_console(self, path, *, owner_uid):
        self.assertEqual(owner_uid, self.manifest["policy"]["uid"])
        self.assertIn(("open", "state"), self.events)
        self.assertIn(("open", "namespace"), self.events)
        self.assertIn("loopback", self.events)
        self.events.append(("observe", path))
        return self.enrolled_consoles[path]

    def console_scope(self, console, *, owner_uid, max_bytes):
        self.assertEqual((owner_uid, max_bytes), (self.manifest["policy"]["uid"], self.manifest["policy"]["serial_limit_bytes"]))
        return self.held(console.path, self.sources[console])

    def inputs_scope(self, roster, policy, budget):
        budget.check()
        self.assertEqual(policy.uid, self.manifest["policy"]["uid"])
        self.assertEqual(policy.firmware.to_dict(), self.manifest["policy"]["firmware"])
        self.assertEqual(set(roster), set(self.roles))
        for member, guest in roster.items():
            self.assertEqual(guest.initrd_bytes, self.roles[member]["image"]["archive_bytes"])
            self.assertEqual(guest.boot_artifacts.initrd.sha256, self.roles[member]["image"]["archive_sha256"])
        return self.held("boot inputs", (self.executable, self.firmware, {"measured": self.boot}))

    def require_all_open(self):
        for path in self.enrolled_consoles:
            self.assertIn(("open", path), self.events)
            self.assertNotIn(("close", path), self.events)

    def enroll(self, *, expect_error=None, **handoff):
        self.recipe_path.write_bytes(json.dumps(self.recipe).encode())
        before = {entry.name: entry.read_bytes() for entry in self.directory.iterdir()}
        request = {"recipe": self.recipe_path, "operator_authorized": True, "timeout": 9, **handoff}
        if expect_error is None:
            result = batch_lab.enroll_udp_probe_batch_command(**request)
        else:
            with self.assertRaisesRegex(ConfigurationError, expect_error):
                batch_lab.enroll_udp_probe_batch_command(**request)
            result = None
        self.assertEqual({entry.name: entry.read_bytes() for entry in self.directory.iterdir()}, before)
        return result

    def build_image_handoff(self, instances=("north", "south")):
        root = Path(self.enterContext(TemporaryDirectory())).resolve(strict=True)
        busybox = root / "busybox"
        busybox.write_bytes(synthetic_elf())
        runtime = root / "runtime"
        interpreter = b"/" + LOADER.encode("ascii") + b"\0"
        files = {PYTHON: runtime_elf(interpreter), "usr/sbin/ip": runtime_elf(interpreter),
                 LOADER: runtime_elf(), LIBC: runtime_elf(), ENCODINGS: b"# Inert encoding fixture.\n"}
        for name, data in files.items():
            path = runtime / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        runtime_manifest = root / "runtime.json"
        raw = canonical_json({"schema_version": 1, "files": {name: sha256(data) for name, data in files.items()}})
        runtime_manifest.write_bytes(raw)
        output = root / "images"
        first = self.recipe["pairs"][0]
        manifest = build_udp_probe_batch(
            busybox, sha256(busybox.read_bytes()), runtime, runtime_manifest, sha256(raw), output,
            environment=validate_network_environment(json.loads(self.topology_bytes)), instances=instances,
            sender="sender", receiver="receiver",
            sender_mac=bytes.fromhex(first["sender"]["port"]["guest_mac"]).hex(":"),
            receiver_mac=bytes.fromhex(first["receiver"]["port"]["guest_mac"]).hex(":"),
        )
        self.images_path = output / "complete.json"
        indexed = {pair["instance_id"]: pair for pair in manifest["pairs"]}
        for expected, original in zip(self.manifest["pairs"], self.recipe["pairs"], strict=True):
            instance = original["sender"]["port"]["instance_id"]
            for role in _ROLES:
                receipt = indexed[instance][role]["image"]
                archive = (output / indexed[instance][role]["initrd"]).read_bytes()
                self.assertEqual((receipt["archive_sha256"], receipt["archive_bytes"]), (sha256(archive), len(archive)))
                expected[role]["image"] = deepcopy(receipt)
                expected[role]["boot_artifacts"]["initrd"]["sha256"] = receipt["archive_sha256"]
                del original[role]["image"]
                del original[role]["boot_artifacts"]["initrd"]["sha256"]
        return manifest

    def handoff(self):
        return {"images": self.images_path, "images_sha256": sha256(self.images_path.read_bytes())}

    def require_no_host_observation(self):
        self.open_state.assert_not_called()
        self.pin_namespace.assert_not_called()
        self.observe.assert_not_called()
        self.open_inputs.assert_not_called()
        self.open_console.assert_not_called()
        self.assertFalse(self.events)
        self.assertIsNone(self.journal.active_run_id())

    def test_observed_manifest_round_trips_with_one_topology_read_and_a_complete_roster(self):
        result = self.enroll()
        self.assertEqual(result, self.manifest)
        self.assertEqual(self.read_topology.call_count, 1)
        self.assertEqual(tuple(item.args[0] for item in self.observe.call_args_list), tuple(self.enrolled_consoles))
        self.assertEqual(self.events[-2:], [("close", "namespace"), ("close", "state")])
        for source in self.sources.values():
            source.require_empty.assert_called_once_with()
        self.assertEqual(self.loopback.call_count, 2)
        self.executable.recheck.assert_called_once_with()
        self.firmware.recheck.assert_called_once_with()
        self.boot.recheck.assert_called_once_with()
        self.lease.recheck.assert_called_once_with()
        self.assertIsNone(self.journal.active_run_id())

        self.manifest_path.write_bytes(json.dumps(result).encode())
        loaded = batch_config.load_native_udp_probe_batch_config(self.manifest_path)
        self.assertEqual(loaded.state.members, tuple(sorted(self.roles)))
        self.assertEqual(loaded.namespace, self.namespace.identity)
        self.assertEqual(tuple(pair.environment.instance_id for pair in loaded.pairs), ("north", "south"))
        self.assertEqual(len({pair.traffic_tag_sha256 for pair in loaded.pairs}), 2)

    def test_pinned_builder_handoff_fills_only_missing_image_data_and_round_trips(self):
        self.build_image_handoff()
        north, south = self.recipe["pairs"]
        expected_north, expected_south = self.manifest["pairs"]
        # Exercise all four combinations of omitted and matching supplied fields.
        north["receiver"]["image"] = deepcopy(expected_north["receiver"]["image"])
        south["sender"]["boot_artifacts"]["initrd"]["sha256"] = expected_south["sender"]["image"]["archive_sha256"]
        south["receiver"]["image"] = deepcopy(expected_south["receiver"]["image"])
        south["receiver"]["boot_artifacts"]["initrd"]["sha256"] = expected_south["receiver"]["image"]["archive_sha256"]

        # The builder sorts its image roster. Enrollment keeps the operator's pair order.
        self.recipe["pairs"].reverse()
        self.manifest["pairs"].reverse()
        marker = self.images_path.read_bytes()
        result = self.enroll(**self.handoff())
        self.assertEqual(self.images_path.read_bytes(), marker)
        self.assertEqual(result, self.manifest)
        self.assertEqual(self.open_inputs.call_count, 1)
        self.assertEqual(self.read_topology.call_count, 1)
        self.assertIsNone(self.journal.active_run_id())

        self.manifest_path.write_bytes(canonical_json(result))
        loaded = batch_config.load_native_udp_probe_batch_config(self.manifest_path)
        self.assertIsInstance(loaded, batch_config.NativeUdpProbeBatchConfiguration)
        self.assertEqual(loaded.state.members, tuple(sorted(self.roles)))
        for pair, expected in zip(loaded.pairs, self.manifest["pairs"], strict=True):
            for role in _ROLES:
                guest = getattr(pair, role)
                self.assertEqual(guest.image.to_dict(), expected[role]["image"])
                self.assertEqual(asdict(guest.guest.boot_artifacts), expected[role]["boot_artifacts"])

    @unittest.skipUnless(sys.platform == "linux", "Anchored QEMU boot inputs require Linux")
    def test_linux_boot_holds_images_at_explicit_deployment_paths_from_the_handoff(self):
        images = self.build_image_handoff()
        installed = self.images_path.parent.parent / "installed"
        installed.mkdir(mode=0o700)
        kernel = installed / "kernel"
        kernel.write_bytes(b"inert review kernel fixture")
        kernel.chmod(0o444)
        uid = os.geteuid()
        for pair, expected, image_pair in zip(self.recipe["pairs"], self.manifest["pairs"], images["pairs"], strict=True):
            for role in _ROLES:
                initrd = installed / f"enrolled-{image_pair['instance_id']}-{role}"
                initrd.write_bytes((self.images_path.parent / image_pair[role]["initrd"]).read_bytes())
                initrd.chmod(0o444)
                boot = {"directory": str(installed), "directory_owner_uid": uid,
                        "kernel": {"path": str(kernel), "owner_uid": uid, "sha256": sha256(kernel.read_bytes())},
                        "initrd": {"path": str(initrd), "owner_uid": uid}}
                pair[role]["boot_artifacts"] = boot
                expected[role]["boot_artifacts"] = deepcopy(boot)
                expected[role]["boot_artifacts"]["initrd"]["sha256"] = image_pair[role]["image"]["archive_sha256"]

        result = self.enroll(**self.handoff())
        self.manifest_path.write_bytes(canonical_json(result))
        loaded = batch_config.load_native_udp_probe_batch_config(self.manifest_path)
        budget = Budget("native-udp-image-handoff", monotonic() + 5)
        for pair in loaded.pairs:
            for guest in (pair.sender, pair.receiver):
                with open_qemu_boot_inputs(guest.guest.boot_artifacts, budget) as held:
                    self.assertEqual(held.receipt.initrd.sha256, guest.image.archive_sha256)
                    self.assertEqual(held.receipt.initrd.file_bytes, guest.image.archive_bytes)
                    held.recheck()

        policy = loaded.pairs[0].sender.guest.boot_artifacts
        path = Path(policy.initrd.path)
        original = path.read_bytes()
        path.chmod(0o600)
        path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        path.chmod(0o444)
        with self.assertRaisesRegex(BootArtifactError, "SHA-256 differs"), open_qemu_boot_inputs(policy, budget):
            self.fail("A changed initrd reached the held boot inputs")

    def test_stale_pin_and_incomplete_handoff_options_refuse_before_live_observation(self):
        self.build_image_handoff()
        pinned = self.handoff()
        original = self.images_path.read_bytes()
        self.images_path.write_bytes(original + b"\n")
        self.enroll(expect_error="recorded SHA-256", **pinned)
        self.enroll(expect_error="canonical JSON", **self.handoff())
        self.images_path.write_bytes(original)
        self.enroll(expect_error="lowercase SHA-256", **(pinned | {"images_sha256": pinned["images_sha256"].upper()}))
        for missing in pinned:
            with self.subTest(missing=missing):
                self.enroll(expect_error="lowercase SHA-256", **{key: value for key, value in pinned.items() if key != missing})
        self.require_no_host_observation()

    def test_rehashed_wrong_role_or_tag_refuses_before_live_observation(self):
        self.build_image_handoff()
        valid = json.loads(self.images_path.read_bytes())
        changed = deepcopy(valid)
        north = changed["pairs"][0]
        north["sender"]["image"], north["receiver"]["image"] = north["receiver"]["image"], north["sender"]["image"]
        self.images_path.write_bytes(canonical_json(changed) + b"\n")
        self.enroll(expect_error="machine, MAC or tagged image", **self.handoff())

        changed = deepcopy(valid)
        changed["pairs"][0]["traffic_tag_sha256"] = "9" * 64
        self.images_path.write_bytes(canonical_json(changed) + b"\n")
        self.enroll(expect_error="traffic tag differs", **self.handoff())
        self.require_no_host_observation()

    def test_swapped_topology_or_mac_refuses_before_live_observation(self):
        self.build_image_handoff()
        original = self.topology_bytes
        changed = json.loads(original)
        changed["name"] = "foreign-topology"
        self.topology_bytes = canonical_json(changed)
        self.enroll(expect_error="topology differs", **self.handoff())

        self.topology_bytes = original
        self.recipe["pairs"][0]["sender"]["port"]["guest_mac"] = "020000000015"
        self.enroll(expect_error="machine, MAC or tagged image", **self.handoff())
        self.require_no_host_observation()

    def test_exact_handoff_roster_refuses_extra_and_foreign_instances_before_live_observation(self):
        images = self.build_image_handoff(("north", "south", "west"))
        self.enroll(expect_error="exact pinned image roster", **self.handoff())

        images["pairs"] = [pair for pair in images["pairs"] if pair["instance_id"] != "south"]
        self.images_path.write_bytes(canonical_json(images) + b"\n")
        self.enroll(expect_error="match the pinned image roster", **self.handoff())
        self.require_no_host_observation()

    def test_supplied_image_and_initrd_pin_must_individually_agree_with_handoff(self):
        self.build_image_handoff()
        sender = self.recipe["pairs"][0]["sender"]
        sender["image"] = deepcopy(self.manifest["pairs"][0]["sender"]["image"])
        sender["image"]["archive_bytes"] += 1
        self.enroll(expect_error="recipe image differs", **self.handoff())

        del sender["image"]
        sender["boot_artifacts"]["initrd"]["sha256"] = "9" * 64
        self.enroll(expect_error="initrd digest differs", **self.handoff())
        self.require_no_host_observation()

    def test_active_journal_refuses_before_any_namespace_or_console_observation(self):
        self.journal.reserve(_ACTIVE, self.namespace.identity.boot_id)
        self.enroll(expect_error=_ACTIVE)
        self.assertEqual(self.journal.active_run_id(), _ACTIVE)
        self.assertEqual(self.events, [("open", "state"), ("close", "state")])
        self.pin_namespace.assert_not_called()
        self.observe.assert_not_called()
        self.open_inputs.assert_not_called()

    def test_unauthorized_or_invalid_deadline_requests_never_read_recipe(self):
        for authorized, timeout, message in ((False, 9, "explicit operator authorization"), (True, 0, "timeout")):
            with self.subTest(authorized=authorized, timeout=timeout), self.assertRaisesRegex(ConfigurationError, message):
                batch_lab.enroll_udp_probe_batch_command(recipe=self.recipe_path, operator_authorized=authorized, timeout=timeout)
        self.read_recipe.assert_not_called()
        self.open_state.assert_not_called()

    def test_caller_cannot_supply_observed_namespace_or_topology_digest(self):
        self.recipe["namespace"] = self.manifest["namespace"]
        self.enroll(expect_error="exactly its enrolled fields")
        del self.recipe["namespace"]
        self.recipe["pairs"][0]["topology_sha256"] = self.manifest["pairs"][0]["topology_sha256"]
        self.enroll(expect_error="exactly its enrolled fields")
        self.open_state.assert_not_called()
        self.observe.assert_not_called()

    def test_foreign_tagged_image_withholds_manifest_before_boot_inputs(self):
        first, second = self.recipe["pairs"]
        second["receiver"]["image"]["udp_probe_sha256"] = first["receiver"]["image"]["udp_probe_sha256"]
        self.enroll(expect_error="fixture version|tagged|instance")
        self.open_inputs.assert_not_called()
        self.assertIsNone(self.journal.active_run_id())

    def test_late_console_change_withholds_manifest_and_releases_every_pin(self):
        last = tuple(self.sources.values())[-1]
        last.require_empty.side_effect = ConsoleCaptureError("scripted console changed while held")
        self.enroll(expect_error="console changed while held")
        self.assertEqual(self.open_console.call_count, len(self.enrolled_consoles))
        for path in self.enrolled_consoles:
            self.assertIn(("close", path), self.events)
        self.assertEqual(self.events[-3:], [("close", "boot inputs"), ("close", "namespace"), ("close", "state")])
        self.loopback.assert_called_once_with()
        self.assertIsNone(self.journal.active_run_id())


if __name__ == "__main__":
    unittest.main()
