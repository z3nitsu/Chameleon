# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from time import monotonic
from unittest.mock import call, patch

from chameleon import network_smoke_direct_logs as direct
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget
from chameleon.direct_log_config import DirectLogConfigFacts
from chameleon.direct_log_provider import DirectLogProviderFacts, DirectLogProviderPolicy, MonolithicDirectLogProviderFacts
from chameleon.direct_log_storage import DirectLogStorageFacts, DirectLogStoragePolicy
from chameleon.qemu_console_attachment import NetworkSmokeDirectConsoleAttachment
from chameleon.qemu_diagnostic_log import QemuDiagnosticLog
from test_direct_log_provider import DAEMON_CONFIG, MONOLITHIC_POLICY
from test_qemu_console_attachment import EXECUTABLE, HOST_BOOT
from test_smoke_admission import BINDING, BOOT_POLICY, ENROLLED, QEMU, RUN


_SERIAL_DIRECTORY = LogIdentity(12, 31)
_DIAGNOSTIC_DIRECTORY = LogIdentity(13, 31)
_SERIAL = LogIdentity(12, 32)
_DIAGNOSTIC = LogIdentity(13, 32)
_NAMESPACE = LogIdentity(8, 22)


def capacity(directory, owner, identity, mount, size):
    return DirectLogStoragePolicy(
        directory=directory, directory_owner_uid=owner, directory_identity=identity, host_boot_id=HOST_BOOT,
        mount_namespace_identity=_NAMESPACE, mount_id=mount, capacity_bytes=size, inode_capacity=96,
    )


def facts(policy):
    return DirectLogStorageFacts(
        policy.directory, policy.directory_identity, policy.host_boot_id, policy.mount_namespace_identity,
        policy.mount_id, policy.capacity_bytes, policy.inode_capacity,
    )


class NetworkSmokeDirectLogsTests(unittest.TestCase):
    def setUp(self):
        self.budget = Budget(RUN, monotonic() + 10)
        self.policy = direct.NetworkSmokeDirectLogPolicy(
            capacity(BOOT_POLICY.directory, BOOT_POLICY.directory_owner_uid, _SERIAL_DIRECTORY, 33, 96 * 1024 * 1024),
            capacity("/var/log/libvirt/qemu", 0, _DIAGNOSTIC_DIRECTORY, 34, 8 * 1024 * 1024),
            EXECUTABLE.sha256,
        )
        self.storage = direct.NetworkSmokeDirectLogStorage(facts(self.policy.serial), facts(self.policy.diagnostics))
        self.serial = NetworkSmokeDirectConsoleAttachment(
            RUN, HOST_BOOT, BINDING.sha256, QEMU, EXECUTABLE, _SERIAL_DIRECTORY, _SERIAL, (40, 41), 33,
        )
        self.diagnostic = QemuDiagnosticLog(RUN, HOST_BOOT, QEMU, _DIAGNOSTIC_DIRECTORY, _DIAGNOSTIC, 34)
        self.inspect_storage = self.enterContext(patch.object(direct, "inspect_direct_log_storage", side_effect=lambda p, _: facts(p)))
        self.inspect_serial = self.enterContext(patch.object(
            direct, "inspect_network_smoke_zero_nic_direct_console", return_value=self.serial,
        ))
        self.inspect_diagnostic = self.enterContext(patch.object(direct, "inspect_qemu_diagnostic_log", return_value=self.diagnostic))

    def observe(self, **options):
        return direct.inspect_network_smoke_direct_logs(self.policy, self.storage, BINDING, **({
            "boot": BOOT_POLICY, "qemu": ENROLLED.qemu_policy, "domain_name": QEMU.domain_name,
            "active_id": QEMU.active_id, "output": _SERIAL, "directory": _SERIAL_DIRECTORY,
            "budget": self.budget, "operator_authorized": True,
        } | options))

    def test_checks_storage_before_and_after_matching_both_writers(self):
        result = self.observe()
        self.assertEqual(result, direct.NetworkSmokeDirectLogs(self.storage, self.serial, self.diagnostic))
        self.assertEqual(self.inspect_storage.call_args_list, [
            call(self.policy.serial, self.budget), call(self.policy.diagnostics, self.budget),
        ] * 2)
        self.inspect_diagnostic.assert_called_once_with(
            QEMU, EXECUTABLE, host_boot_id=HOST_BOOT, directory_path=self.policy.diagnostics.directory,
            directory=_DIAGNOSTIC_DIRECTORY, mount_id=34, serial=_SERIAL, budget=self.budget, operator_authorized=True,
        )

    def test_rejects_mismatched_storage_policy_without_reading_writer_descriptors(self):
        self.inspect_storage.side_effect = lambda p, _: replace(facts(p), capacity_bytes=4096)
        with self.assertRaisesRegex(direct.NetworkSmokeDirectLogsError, "after pre-start observation"):
            self.observe()
        self.inspect_serial.assert_not_called()
        self.inspect_diagnostic.assert_not_called()

    def test_rejects_a_serial_writer_from_another_mount_and_late_storage_drift(self):
        self.inspect_serial.return_value = replace(self.serial, mount_id=34)
        with self.assertRaisesRegex(direct.NetworkSmokeDirectLogsError, "serial writer"):
            self.observe()
        self.inspect_diagnostic.assert_not_called()
        self.inspect_serial.return_value = self.serial
        self.inspect_storage.side_effect = (
            self.storage.serial, self.storage.diagnostics, self.storage.serial,
            replace(self.storage.diagnostics, mount_id=35),
        )
        with self.assertRaisesRegex(direct.NetworkSmokeDirectLogsError, "during writer attribution"):
            self.observe()

    def test_rejects_aliases_mismatched_namespaces_and_out_of_budget_enrollment(self):
        for changes in ({"mount_id": 33}, {"directory_identity": _SERIAL_DIRECTORY},
                        {"mount_namespace_identity": LogIdentity(8, 23)}, {"capacity_bytes": 16 * 1024 * 1024}):
            with self.subTest(changes=changes), self.assertRaises(direct.NetworkSmokeDirectLogsError):
                replace(self.policy, diagnostics=replace(self.policy.diagnostics, **changes))
        self.inspect_storage.assert_not_called()

    def test_provider_preflight_matches_exact_endpoint_and_brackets_protected_config(self):
        daemon = DirectLogProviderPolicy(pid=12, start_ticks=22, executable_sha256="a" * 64, argv_sha256="b" * 64,
                                         socket_path="/run/libvirt/virtqemud-sock", socket_identity=LogIdentity(1, 20))
        policy = direct.NetworkSmokeDirectProviderPolicy(self.policy, daemon, "c" * 64)
        config = DirectLogConfigFacts(daemon.pid, daemon.start_ticks, HOST_BOOT, policy.driver_config_sha256,
                                      LogIdentity(10, 70), 23, 0o644, 30, 31)
        endpoint = DirectLogProviderFacts(policy.uri, daemon.pid, daemon.start_ticks, LogIdentity(2, 10), 88,
                                          _NAMESPACE, LogIdentity(2, 11), daemon.socket_identity, 22,
                                          self.storage.serial, self.storage.diagnostics)
        with (
            patch.object(direct, "inspect_direct_log_config", return_value=config) as read_config,
            patch.object(direct, "inspect_direct_log_provider", return_value=endpoint) as read_daemon,
        ):
            result = direct.inspect_network_smoke_direct_provider(policy, BOOT_POLICY, self.budget, operator_authorized=True)
            self.assertEqual(result.storage, self.storage)
            self.assertEqual(read_config.call_count, 2)
            read_daemon.assert_called_once_with(daemon, serial_storage=self.policy.serial,
                                                diagnostics_storage=self.policy.diagnostics, budget=self.budget,
                                                peer_serial_storage=None, expected_network_namespace=None)
            read_config.side_effect = (config, replace(config, config_ctime_ns=32))
            with self.assertRaisesRegex(direct.NetworkSmokeDirectLogsError, "URI or launch configuration"):
                direct.inspect_network_smoke_direct_provider(policy, BOOT_POLICY, self.budget, operator_authorized=True)
            read_daemon.return_value = replace(endpoint, uri="qemu:///system")
            read_config.side_effect = None
            with self.assertRaisesRegex(direct.NetworkSmokeDirectLogsError, "URI or launch configuration"):
                direct.inspect_network_smoke_direct_provider(policy, BOOT_POLICY, self.budget, operator_authorized=True)

    def test_monolithic_provider_preflight_observes_driver_with_one_serial_mount(self):
        daemon = MONOLITHIC_POLICY
        policy = direct.NetworkSmokeDirectProviderPolicy(self.policy, daemon, "c" * 64)
        config = DirectLogConfigFacts(daemon.pid, daemon.start_ticks, HOST_BOOT, policy.driver_config_sha256,
                                      LogIdentity(10, 70), 23, 0o644, 30, 31)
        endpoint = MonolithicDirectLogProviderFacts(
            policy.uri, daemon.pid, daemon.start_ticks, LogIdentity(2, 10), 88, _NAMESPACE, LogIdentity(2, 11),
            daemon.socket_identity, 22, self.storage.serial, self.storage.diagnostics,
            daemon_config=replace(DAEMON_CONFIG, host_boot_id=HOST_BOOT),
            companion_sockets=((LogIdentity(8, 773), 23), (LogIdentity(8, 774), 24)),
        )
        with (
            patch.object(direct, "inspect_direct_log_config", return_value=config) as read_config,
            patch.object(direct, "inspect_direct_log_provider", return_value=endpoint) as read_daemon,
        ):
            result = direct.inspect_network_smoke_direct_provider(policy, BOOT_POLICY, self.budget, operator_authorized=True)
        self.assertEqual(result, direct.NetworkSmokeDirectProvider(endpoint, config))
        self.assertIsNone(result.endpoint.peer_serial_storage)
        self.assertEqual(read_config.call_args_list, [call(
            pid=daemon.pid, start_ticks=daemon.start_ticks, host_boot_id=HOST_BOOT, config_sha256=policy.driver_config_sha256,
            budget=self.budget, operator_authorized=True,
        )] * 2)
        read_daemon.assert_called_once_with(
            daemon, serial_storage=self.policy.serial, diagnostics_storage=self.policy.diagnostics,
            budget=self.budget, peer_serial_storage=None, expected_network_namespace=None,
        )
