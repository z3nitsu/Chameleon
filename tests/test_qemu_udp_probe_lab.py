# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise recipe enrollment with protected-reader and native observation seams."""

import copy
from contextlib import contextmanager
import json
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import qemu_native_launcher as launcher
from chameleon import qemu_udp_probe_config as config
from chameleon import qemu_udp_probe_lab as lab
from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError
from chameleon.console_capture import ConsoleCaptureError, LogIdentity
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.qemu_batch_journal import BatchMember, QemuBatchJournal
from chameleon.qemu_native_firmware import QemuNativeFirmwareError
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from chameleon.route_netlink import RouteNetlinkError
from test_qemu_udp_probe_config import _document, _firmware_document


_ROLES = ("sender", "receiver")
_ACTIVE = "8" * 32


class NativeUdpProbeLabTests(unittest.TestCase):
    def setUp(self):
        topology, self.manifest = _document()
        self.manifest["policy"]["firmware"] = _firmware_document()
        self.roles = {}
        for index, role in enumerate(_ROLES, 1):
            self.manifest[role]["image"]["archive_bytes"] += index
            entry = self.manifest[role]["console"]
            self.roles[role] = NativeUdpProbeConsole(
                PurePosixPath(entry["path"]), LogIdentity(**entry["identity"]), LogIdentity(**entry["directory_identity"]),
            )
        self.namespace = SimpleNamespace(
            identity=NetworkNamespaceIdentity(boot_id="3120dacf-85af-42a5-afc9-b1c01881d681", device=11, inode=12),
            recheck=Mock(),
        )
        self.manifest["namespace"] = {
            "boot_id": self.namespace.identity.boot_id, "device": self.namespace.identity.device,
            "inode": self.namespace.identity.inode,
        }
        self.recipe = copy.deepcopy(self.manifest)
        self.recipe.pop("topology_sha256")
        self.recipe.pop("namespace")
        for role in _ROLES:
            self.recipe[role]["console_path"] = self.recipe[role].pop("console")["path"]
        self.members = tuple(BatchMember(
            self.recipe[role]["port"]["instance_id"], role, self.recipe[role]["domain_uuid"],
        ) for role in _ROLES)
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.topology_path = self.directory / "topology.json"
        self.recipe_path = self.directory / "recipe.json"
        self.manifest_path = self.directory / "manifest.json"
        self.database = self.directory / "batch.sqlite3"
        self.topology_path.write_bytes(json.dumps(topology).encode())
        self.journal = QemuBatchJournal(
            self.database, deployment_sha256=self.recipe["state"]["deployment_sha256"], members=self.members,
        )
        self.lease = SimpleNamespace(journal=self.journal, recheck=Mock())
        self.events = []
        self.sources = {role: SimpleNamespace(require_empty=Mock()) for role in _ROLES}
        for role, source in self.sources.items():
            source.require_empty.side_effect = lambda role=role: self.require_empty(role)
        self.executable = SimpleNamespace(recheck=Mock())
        self.firmware = SimpleNamespace(recheck=Mock())
        self.boots = {
            role: SimpleNamespace(
                receipt=SimpleNamespace(initrd=SimpleNamespace(file_bytes=self.manifest[role]["image"]["archive_bytes"])),
                kernel_fd=index + 30, recheck=Mock(),
            ) for index, role in enumerate(_ROLES)
        }
        for module in (lab, config):
            self.enterContext(patch.object(module, "sys", SimpleNamespace(platform="linux")))
        self.config_read = self.enterContext(patch.object(config, "_read_operator_file", side_effect=self.read_input))
        self.recipe_read = self.enterContext(patch.object(lab, "_read_operator_file", side_effect=self.read_input))
        self.open_state = self.enterContext(patch.object(lab, "open_native_qemu_state", side_effect=self.state_scope))
        self.pin = self.enterContext(patch.object(lab, "pin_network_namespace", side_effect=self.namespace_scope))
        self.loopback = self.enterContext(patch.object(lab, "require_loopback_only", side_effect=lambda: self.events.append("loopback")))
        self.observe_console = self.enterContext(patch.object(lab, "observe_empty_udp_probe_console", side_effect=self.observe))
        self.open_console = self.enterContext(patch.object(lab, "open_native_udp_probe_console", side_effect=self.console_scope))
        self.open_executable = self.enterContext(patch.object(
            launcher, "open_qemu_launch_executable", side_effect=lambda *_, **__: self.owned("executable", self.executable),
        ))
        self.open_firmware = self.enterContext(patch.object(
            launcher, "open_native_qemu_firmware", side_effect=lambda *_: self.owned("firmware", self.firmware),
        ))
        self.enterContext(patch.object(launcher, "require_native_linux_boot_image"))
        self.open_boot = self.enterContext(patch.object(launcher, "open_qemu_boot_inputs", side_effect=self.boot_scope))

    def read_input(self, path, *, limit, label):
        self.assertIn(path, (self.topology_path, self.recipe_path, self.manifest_path))
        self.assertEqual(limit, MAX_CONFIG_BYTES)
        self.assertIn(label, ("UDP probe topology", "native UDP probe recipe", "native UDP probe enrollment"))
        data = path.read_bytes()
        self.assertLessEqual(len(data), limit)
        return data

    @contextmanager
    def owned(self, name, value):
        self.events.append(f"open {name}")
        try:
            yield value
        finally:
            self.events.append(f"close {name}")

    def state_scope(self, state, *, operator_authorized):
        self.assertIs(operator_authorized, True)
        self.assertEqual(state.members, tuple(sorted(self.members)))
        self.assertEqual(state.deployment_sha256, self.recipe["state"]["deployment_sha256"])
        return self.owned("state", self.lease)

    def namespace_scope(self):
        return self.owned("namespace", self.namespace)

    def observe(self, path, *, owner_uid):
        self.assertEqual(owner_uid, self.recipe["policy"]["uid"])
        role = next(role for role, console in self.roles.items() if console.path == path)
        self.events.append(f"observe {role}")
        return self.roles[role]

    def boot_scope(self, policy, _budget):
        role = next(role for role in _ROLES if self.manifest[role]["boot_artifacts"]["directory"] == policy.directory)
        return self.owned(f"{role} boot", self.boots[role])

    def console_scope(self, console, *, owner_uid, max_bytes):
        self.assertEqual((owner_uid, max_bytes), (1000, 128 * 1024))
        role = next(role for role, enrolled in self.roles.items() if enrolled == console)
        return self.owned(f"{role} console", self.sources[role])

    def require_empty(self, role):
        for name in _ROLES:
            self.assertIn(f"open {name} console", self.events)
            self.assertNotIn(f"close {name} console", self.events)
        self.events.append(f"recheck {role} console")

    def enroll(self, *, expect_error=None):
        self.recipe_path.write_bytes(json.dumps(self.recipe).encode())
        before = {item.name: item.read_bytes() for item in self.directory.iterdir()}
        if expect_error is None:
            result = lab.enroll_udp_probe_command(
                self.topology_path, recipe=self.recipe_path, operator_authorized=True, timeout=30,
            )
        else:
            with self.assertRaisesRegex(ConfigurationError, expect_error):
                lab.enroll_udp_probe_command(
                    self.topology_path, recipe=self.recipe_path, operator_authorized=True, timeout=30,
                )
            result = None
        self.assertEqual({item.name: item.read_bytes() for item in self.directory.iterdir()}, before)
        return result

    def test_exact_manifest_round_trips_through_the_actual_loader(self):
        result = self.enroll()
        self.assertEqual(result, self.manifest)
        self.assertEqual(self.events[:5], ["open state", "open namespace", "loopback", "observe sender", "observe receiver"])
        self.assertEqual(self.events[-2:], ["close namespace", "close state"])
        self.assertEqual(self.loopback.call_count, 2)
        for role in _ROLES:
            self.sources[role].require_empty.assert_called_once_with()
            self.assertLess(self.events.index(f"recheck {role} console"), self.events.index("close executable"))
        self.recipe_read.assert_called_once_with(
            self.recipe_path, limit=MAX_CONFIG_BYTES, label="native UDP probe recipe",
        )
        self.config_read.assert_called_once_with(self.topology_path, limit=MAX_CONFIG_BYTES, label="UDP probe topology")
        self.assertEqual(self.open_console.call_args_list, [
            call(self.roles[role], owner_uid=1000, max_bytes=128 * 1024) for role in _ROLES
        ])
        for boot in self.boots.values():
            self.assertEqual(boot.recheck.call_count, 2)
        self.assertEqual(self.executable.recheck.call_count, 2)
        self.manifest_path.write_bytes(json.dumps(result).encode())
        loaded = config.load_native_udp_probe_config(self.topology_path, self.manifest_path)
        self.assertEqual(loaded.environment.plan.sha256, self.manifest["topology_sha256"])
        self.assertEqual(loaded.namespace, self.namespace.identity)
        self.assertEqual(loaded.state.members, tuple(sorted(self.members)))
        self.assertEqual((loaded.sender.console, loaded.receiver.console), tuple(self.roles.values()))
        self.assertEqual(loaded.policy.firmware.to_dict(), self.manifest["policy"]["firmware"])
        self.assertEqual(self.firmware.recheck.call_count, 2)
        self.assertIsNone(self.journal.active_run_id())

    def test_missing_firmware_refuses_new_enrollment_before_opening_lab_resources(self):
        self.recipe["policy"].pop("firmware")
        self.enroll(expect_error="pinned firmware")
        self.open_state.assert_not_called()
        self.pin.assert_not_called()
        self.observe_console.assert_not_called()
        self.open_firmware.assert_not_called()

    def test_original_active_run_preempts_namespace_and_console_observation(self):
        self.journal.reserve(_ACTIVE, self.namespace.identity.boot_id)
        self.loopback.side_effect = AssertionError("Network observed before refusing the original active run")
        self.enroll(expect_error=_ACTIVE)
        self.assertEqual(self.journal.active_run_id(), _ACTIVE)
        self.assertEqual(self.events, ["open state", "close state"])
        self.pin.assert_not_called()
        self.loopback.assert_not_called()
        self.observe_console.assert_not_called()
        self.open_executable.assert_not_called()

    def test_network_refusal_withholds_manifest_before_opening_console_or_boot_inputs(self):
        self.loopback.side_effect = RouteNetlinkError("scripted extra interface")
        self.enroll(expect_error="scripted extra interface")
        self.assertEqual(self.events, ["open state", "open namespace", "close namespace", "close state"])
        self.observe_console.assert_not_called()
        self.open_console.assert_not_called()
        self.open_executable.assert_not_called()
        self.open_boot.assert_not_called()
        self.assertIsNone(self.journal.active_run_id())

    def test_wrong_measured_initrd_extent_withholds_manifest_and_releases_all_pins(self):
        self.boots["receiver"].receipt.initrd.file_bytes -= 1
        self.enroll(expect_error="initrd extent differs from the reviewed image")
        self.assertEqual(self.events[-6:], [
            "close receiver boot", "close sender boot", "close firmware", "close executable", "close namespace", "close state",
        ])
        self.open_console.assert_not_called()
        self.assertIsNone(self.journal.active_run_id())

    def test_late_console_change_withholds_manifest_and_releases_both_console_handles(self):
        self.sources["receiver"].require_empty.side_effect = ConsoleCaptureError("scripted console no longer empty")
        self.enroll(expect_error="scripted console no longer empty")
        self.sources["sender"].require_empty.assert_called_once_with()
        self.sources["receiver"].require_empty.assert_called_once_with()
        self.assertIn("close sender console", self.events)
        self.assertIn("close receiver console", self.events)
        self.assertEqual(self.events[-2:], ["close namespace", "close state"])
        self.loopback.assert_called_once_with()
        self.assertIsNone(self.journal.active_run_id())

    def test_late_firmware_change_withholds_the_manifest_and_releases_all_inputs(self):
        self.firmware.recheck.side_effect = (None, QemuNativeFirmwareError("scripted firmware changed"))
        self.enroll(expect_error="scripted firmware changed")
        for source in self.sources.values():
            source.require_empty.assert_called_once_with()
        self.assertEqual(self.events[-8:], [
            "close receiver console", "close sender console", "close receiver boot", "close sender boot",
            "close firmware", "close executable", "close namespace", "close state",
        ])
        self.loopback.assert_called_once_with()
        self.assertIsNone(self.journal.active_run_id())
