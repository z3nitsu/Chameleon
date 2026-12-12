# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import network_smoke_direct_logs, paired_cli, paired_provider_enrollment
from chameleon.__main__ import main
from chameleon.config import MAX_CONFIG_BYTES
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget
from chameleon.direct_log_config import DirectLogConfigFacts
from chameleon.direct_log_provider import (
    DirectLogProviderFacts, DirectLogProviderPolicy, MonolithicDirectLogProviderFacts, MonolithicDirectLogProviderPolicy,
)
from chameleon.direct_log_storage import DirectLogStorageFacts, DirectLogStoragePolicy
from chameleon.evidence_manifest import canonical_json
from chameleon.paired_lab_config import _logging
from test_paired_provider_recipe import recipe


RECIPE_PATH = Path("provider-recipe.json")
BOOT_ID = "b565f0df-d6ed-4da6-93d6-c9f6a27662d6"
PID = 4242
START_TICKS = 6144
MOUNT_NAMESPACE = LogIdentity(5, 41)
SOCKET = LogIdentity(7, 81)
CONFIG = DirectLogConfigFacts(PID, START_TICKS, BOOT_ID, "c" * 64, LogIdentity(7, 82), 27, 0o600, 11, 12)


def mount_facts(policy: DirectLogStoragePolicy) -> DirectLogStorageFacts:
    return DirectLogStorageFacts(policy.directory, policy.directory_identity, policy.host_boot_id,
                                 policy.mount_namespace_identity, policy.mount_id, policy.capacity_bytes,
                                 policy.inode_capacity)


class PairedProviderEnrollmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.selected = recipe()
        self.pin_active = False
        self.peer_missing = False
        self.platform = self.enterContext(patch.object(paired_cli, "_require_linux"))
        self.read = self.enterContext(patch.object(
            paired_cli, "_read_operator_file", side_effect=lambda *_args, **_kwargs: canonical_json(self.selected),
        ))
        self.pin = self.enterContext(patch.object(
            paired_provider_enrollment, "open_libvirt_qemu_executable", side_effect=self.hold_executable,
        ))
        self.executable = SimpleNamespace(recheck=Mock(side_effect=self.require_pin))
        self.daemon = self.enterContext(patch.object(
            paired_provider_enrollment, "observe_direct_log_daemon_policy", side_effect=self.observe_daemon,
        ))
        self.mounts = self.enterContext(patch.object(
            paired_provider_enrollment, "observe_direct_log_storage_policy", side_effect=self.observe_mount,
        ))
        self.config = self.enterContext(patch.object(
            network_smoke_direct_logs, "inspect_direct_log_config", side_effect=self.observe_config,
        ))
        self.endpoint = self.enterContext(patch.object(
            network_smoke_direct_logs, "inspect_direct_log_provider", side_effect=self.observe_endpoint,
        ))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("Unexpected subprocess")))
        self.enterContext(patch("socket.socket.connect", side_effect=AssertionError("Unexpected socket connect")))

    @contextmanager
    def hold_executable(self, _digest, _budget):
        self.assertFalse(self.pin_active)
        self.pin_active = True
        try:
            yield self.executable
        finally:
            self.pin_active = False

    def require_pin(self) -> None:
        self.assertTrue(self.pin_active)

    def observe_daemon(self, *, provider_kind, pid, executable_sha256, argv_sha256, daemon_config_sha256, budget):
        self.require_pin()
        fields = dict(pid=pid, start_ticks=START_TICKS, executable_sha256=executable_sha256, socket_identity=SOCKET)
        if provider_kind == "modular":
            return DirectLogProviderPolicy(**fields, argv_sha256=argv_sha256, socket_path="/run/libvirt/virtqemud-sock")
        launch = b"/usr/sbin/libvirtd\0--config\0/etc/libvirt/libvirtd.conf\0"
        return MonolithicDirectLogProviderPolicy(
            **fields, argv_sha256=sha256(launch).hexdigest(), socket_path="/run/libvirt/libvirt-sock",
            daemon_config_sha256=daemon_config_sha256,
        )

    def observe_mount(self, directory, *, directory_owner_uid, capacity_bytes, inode_capacity, budget):
        self.require_pin()
        paths = ("/var/log/libvirt/qemu", self.selected["analysis_serial"]["directory"],
                 self.selected["simulator_serial"]["directory"])
        index = paths.index(directory) + 1
        return DirectLogStoragePolicy(
            directory=directory, directory_owner_uid=directory_owner_uid, directory_identity=LogIdentity(20 + index, 1),
            host_boot_id=BOOT_ID, mount_namespace_identity=MOUNT_NAMESPACE, mount_id=31 + index,
            capacity_bytes=capacity_bytes, inode_capacity=inode_capacity,
        )

    def observe_config(self, **_kwargs):
        self.require_pin()
        return CONFIG

    def observe_endpoint(
        self, daemon, *, serial_storage, diagnostics_storage, budget, peer_serial_storage, expected_network_namespace,
    ):
        self.require_pin()
        self.assertIsNone(expected_network_namespace)
        fields = dict(
            uri=daemon.uri, pid=daemon.pid, start_ticks=daemon.start_ticks, root_identity=LogIdentity(7, 1),
            root_mount_id=19, mount_namespace_identity=MOUNT_NAMESPACE, executable_identity=LogIdentity(7, 83),
            socket_identity=daemon.socket_identity, listener_inode=94, serial_storage=mount_facts(serial_storage),
            diagnostics_storage=mount_facts(diagnostics_storage),
            peer_serial_storage=None if self.peer_missing else mount_facts(peer_serial_storage),
        )
        if type(daemon) is MonolithicDirectLogProviderPolicy:
            return MonolithicDirectLogProviderFacts(
                **fields, daemon_config=replace(CONFIG, config_sha256=daemon.daemon_config_sha256),
                companion_sockets=((LogIdentity(7, 85), 95), (LogIdentity(7, 86), 96)),
            )
        return DirectLogProviderFacts(**fields)

    def invoke(self, *, authorized: bool = True) -> tuple[int, str, str]:
        output, error = StringIO(), StringIO()
        args = ["paired", "prepare-provider", "--recipe", str(RECIPE_PATH)]
        if authorized:
            args.append("--operator-authorized")
        with redirect_stdout(output), redirect_stderr(error):
            code = main(args)
        return code, output.getvalue(), error.getvalue()

    def assert_refused(self, message: str, *, authorized: bool = True) -> None:
        code, output, error = self.invoke(authorized=authorized)
        self.assertEqual((code, output), (1, ""))
        problem = json.loads(error)
        self.assertIs(problem["ok"], False)
        self.assertIn(message, problem["error"])
        self.assertFalse(self.pin_active)
        self.executable.recheck.assert_not_called()

    def assert_prepared(self, kind: str) -> None:
        self.selected = recipe(kind)
        code, output, error = self.invoke()
        self.assertEqual((code, error), (0, ""))
        self.read.assert_called_once_with(RECIPE_PATH, limit=MAX_CONFIG_BYTES, label="paired provider recipe")
        report = json.loads(output)
        logging = _logging(report, monolithic=kind == "monolithic")
        self.assertEqual(report, asdict(logging))

        daemon, = self.endpoint.call_args.args
        budget = self.endpoint.call_args.kwargs["budget"]
        self.assertIsInstance(budget, Budget)
        self.assertEqual(daemon, logging.provider.daemon)
        self.endpoint.assert_called_once_with(
            daemon, serial_storage=logging.provider.logs.serial, diagnostics_storage=logging.provider.logs.diagnostics,
            peer_serial_storage=logging.simulator_serial, expected_network_namespace=None, budget=budget,
        )
        selected_daemon = self.selected["daemon"]
        self.daemon.assert_called_once_with(
            provider_kind=kind, pid=selected_daemon["pid"], executable_sha256=selected_daemon["executable_sha256"],
            argv_sha256=selected_daemon.get("argv_sha256"), daemon_config_sha256=selected_daemon.get("daemon_config_sha256"),
            budget=budget,
        )
        serials = (self.selected["analysis_serial"], self.selected["simulator_serial"])
        self.assertCountEqual(self.mounts.call_args_list, [
            *(call(mount["directory"], directory_owner_uid=mount["directory_owner_uid"],
                   capacity_bytes=mount["capacity_bytes"], inode_capacity=mount["inode_capacity"], budget=budget)
              for mount in serials),
            call("/var/log/libvirt/qemu", directory_owner_uid=0, **self.selected["diagnostics"], budget=budget),
        ])
        cfg_digest = self.selected["driver_config_sha256"]
        self.assertEqual(logging.provider.driver_config_sha256, cfg_digest)
        self.assertEqual(self.config.call_args_list, [call(
            pid=PID, start_ticks=START_TICKS, host_boot_id=BOOT_ID, config_sha256=cfg_digest,
            budget=budget, operator_authorized=True,
        )] * 2)
        self.assertEqual(logging.provider.logs.qemu_sha256, self.selected["qemu_sha256"])
        self.pin.assert_called_once_with(self.selected["qemu_sha256"], budget)
        self.executable.recheck.assert_called_once_with()
        self.assertFalse(self.pin_active)

    def test_modular_recipe_emits_compatible_logging_after_full_checks(self) -> None:
        self.assert_prepared("modular")

    def test_monolithic_recipe_emits_compatible_logging_after_full_checks(self) -> None:
        self.assert_prepared("monolithic")

    def test_requires_operator_authorization_and_valid_recipe_before_observation(self) -> None:
        self.assert_refused("explicit operator authorization", authorized=False)
        self.platform.assert_not_called()
        self.read.assert_not_called()
        self.selected["daemon"]["daemon_config_sha256"] = "d" * 64
        self.assert_refused("requires its exact recipe fields")
        self.pin.assert_not_called()
        self.daemon.assert_not_called()
        self.mounts.assert_not_called()
        self.endpoint.assert_not_called()

    def test_hides_output_when_enrolled_configuration_changes(self) -> None:
        self.config.side_effect = (CONFIG, replace(CONFIG, config_mtime_ns=CONFIG.config_mtime_ns + 1))
        self.assert_refused("launch configuration differs from enrollment")
        self.endpoint.assert_called_once()
        self.assertEqual(self.config.call_count, 2)

    def test_hides_output_when_full_inspector_has_no_simulator_cap(self) -> None:
        self.peer_missing = True
        self.assert_refused("did not verify the simulator storage cap")
        self.endpoint.assert_called_once()
        self.assertEqual(self.config.call_count, 2)


if __name__ == "__main__":
    unittest.main()
