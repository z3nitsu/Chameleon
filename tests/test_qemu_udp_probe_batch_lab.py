# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only enrollment of exact tagged pairs from one native batch recipe."""

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
import json
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_udp_probe_batch_config as batch_config
from chameleon import qemu_udp_probe_batch_lab as batch_lab
from chameleon import qemu_udp_probe_config as single_config
from chameleon import qemu_udp_probe_lab as single_lab
from chameleon.config import ConfigurationError
from chameleon.console_capture import ConsoleCaptureError, LogIdentity
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.qemu_batch_journal import BatchMember, QemuBatchJournal
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from test_qemu_udp_probe_batch_config import batch_document


_ROLES = ("sender", "receiver")
_ACTIVE = "8" * 32


class NativeUdpProbeBatchLabTests(unittest.TestCase):
    def setUp(self):
        topology, self.manifest = batch_document()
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
        self.topology_path = Path(self.recipe["pairs"][0]["topology"])
        self.topology_bytes = json.dumps(topology).encode()
        self.journal = QemuBatchJournal(self.directory / "batch.sqlite3",
                                        deployment_sha256=self.recipe["state"]["deployment_sha256"], members=tuple(self.roles))
        self.lease = SimpleNamespace(journal=self.journal, recheck=Mock())
        self.events = []
        self.executable = SimpleNamespace(recheck=Mock())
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
            self.assertIn(path, (self.recipe_path, self.manifest_path))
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
        self.assertEqual(set(roster), set(self.roles))
        for member, guest in roster.items():
            self.assertEqual(guest.initrd_bytes, self.roles[member]["image"]["archive_bytes"])
            self.assertEqual(guest.boot_artifacts.initrd.sha256, self.roles[member]["image"]["archive_sha256"])
        return self.held("boot inputs", (self.executable, {"measured": self.boot}))

    def require_all_open(self):
        for path in self.enrolled_consoles:
            self.assertIn(("open", path), self.events)
            self.assertNotIn(("close", path), self.events)

    def enroll(self, *, expect_error=None):
        self.recipe_path.write_bytes(json.dumps(self.recipe).encode())
        before = {entry.name: entry.read_bytes() for entry in self.directory.iterdir()}
        if expect_error is None:
            result = batch_lab.enroll_udp_probe_batch_command(recipe=self.recipe_path, operator_authorized=True, timeout=9)
        else:
            with self.assertRaisesRegex(ConfigurationError, expect_error):
                batch_lab.enroll_udp_probe_batch_command(recipe=self.recipe_path, operator_authorized=True, timeout=9)
            result = None
        self.assertEqual({entry.name: entry.read_bytes() for entry in self.directory.iterdir()}, before)
        return result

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
        self.boot.recheck.assert_called_once_with()
        self.lease.recheck.assert_called_once_with()
        self.assertIsNone(self.journal.active_run_id())

        self.manifest_path.write_bytes(json.dumps(result).encode())
        loaded = batch_config.load_native_udp_probe_batch_config(self.manifest_path)
        self.assertEqual(loaded.state.members, tuple(sorted(self.roles)))
        self.assertEqual(loaded.namespace, self.namespace.identity)
        self.assertEqual(tuple(pair.environment.instance_id for pair in loaded.pairs), ("north", "south"))
        self.assertEqual(len({pair.traffic_tag_sha256 for pair in loaded.pairs}), 2)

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
