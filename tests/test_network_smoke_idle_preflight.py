# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise idle zero-NIC preflight using the real loader and scripted provider reads."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import fields, replace
from functools import partial
import io
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock, call, patch

from chameleon import libvirt_control, network_smoke_cli as cli, network_smoke_direct_logs as direct
from chameleon import network_smoke_idle_preflight as preflight
from chameleon.__main__ import main
from chameleon.boot_artifacts import BootArtifactError, _open_boot_artifacts
from chameleon.config import ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget
from chameleon.direct_log_config import DirectLogConfigFacts
from chameleon.direct_log_provider import DirectLogProviderFacts, MonolithicDirectLogProviderFacts
from chameleon.network_smoke_direct_logs import NetworkSmokeDirectProvider
from chameleon.qemu_executable import QemuExecutableError
from chameleon.smoke_definition import inspect_smoke_console_directory
from chameleon.virtualization import PreflightError
from test_boot_artifacts import INITRD, KERNEL, policy as boot_policy
from test_libvirt_control import STORAGE
from test_network_smoke_direct_logs import facts
from test_smoke_admission import BOOT, RUN
from test_virtualization import DOMAIN_INFO, PAUSED_INFO, SNAPSHOT_XML
import test_network_smoke_lab_config as laboratory


class NetworkSmokeIdlePreflightTests(TestCase):
    def setUp(self):
        config = self.config = laboratory.NetworkSmokeLabConfigTests()
        self.addCleanup(config.doCleanups)
        config.setUp()
        self.lab = config._load()
        self.budget = Budget(RUN, monotonic() + 60)
        self.lab_path = Path(f"{config.prefix}/lab.json")
        log = self.lab.log
        serial, diagnostics = facts(log.logs.serial), facts(log.logs.diagnostics)
        self.serial = serial.directory_identity
        self.boot = replace(
            BOOT, directory_filesystem_device=self.serial.device, directory_inode=self.serial.inode,
            kernel=replace(BOOT.kernel, filesystem_device=self.serial.device),
            initrd=replace(BOOT.initrd, filesystem_device=self.serial.device, file_bytes=self.lab.image.archive_bytes),
        )
        daemon = log.daemon
        driver = DirectLogConfigFacts(
            daemon.pid, daemon.start_ticks, serial.host_boot_id, log.driver_config_sha256,
            LogIdentity(10, 70), 23, 0o644, 30, 31,
        )
        endpoint = DirectLogProviderFacts(
            log.uri, daemon.pid, daemon.start_ticks, LogIdentity(2, 10), 88, serial.mount_namespace_identity,
            LogIdentity(2, 11), daemon.socket_identity, 22, serial, diagnostics,
        )
        self.provider = NetworkSmokeDirectProvider(endpoint, driver)
        binding = self.lab.binding
        domain = ("--domain", binding.domain_uuid)
        self.inventory = ("list", "--all", "--uuid")
        self.current_snapshot = ("snapshot-current", *domain, "--name")
        self.responses = {
            self.inventory: binding.domain_uuid.encode() + b"\n",
            ("dominfo", *domain): DOMAIN_INFO,
            ("dumpxml", *domain, "--inactive"): self.lab.baseline_xml,
            ("snapshot-dumpxml", *domain, "--snapshotname", binding.snapshot_name): SNAPSHOT_XML,
            self.current_snapshot: binding.snapshot_name.encode() + b"\n",
        }
        self.runner = Mock(side_effect=self.query)
        self.read_provider = self.enterContext(patch.object(
            preflight, "inspect_network_smoke_direct_provider", return_value=self.provider,
        ))
        self.read_disk = self.enterContext(patch.object(libvirt_control, "inspect_storage", return_value=STORAGE))
        self.read_console_directory = self.enterContext(patch.object(preflight, "inspect_smoke_console_directory"))
        self.euid = Mock(return_value=self.lab.boot.directory_owner_uid)
        self.enterContext(patch.object(preflight, "os", SimpleNamespace(geteuid=self.euid)))
        self.recheck_boot = Mock()
        self.read_boot = self.enterContext(patch.object(preflight, "_open_boot_artifacts", side_effect=self.open_boot))
        self.recheck_executable = Mock()
        self.close_executable = Mock()
        self.executable_held = False
        self.read_executable = self.enterContext(patch.object(
            preflight, "open_libvirt_qemu_executable", side_effect=self.open_executable,
        ))
        for target in (
            "chameleon.network_smoke_cli.NetworkSmokeSession", "chameleon.smoke_cli._register_domain_state",
            "chameleon.smoke_definition._reserve_smoke_console", "sqlite3.connect", "subprocess.Popen",
        ):
            self.enterContext(patch(target, side_effect=AssertionError(f"Unexpected preflight operation: {target}")))

    @contextmanager
    def open_boot(self, policy, qemu_uid, *, check_budget):
        self.assertEqual(policy, self.lab.boot)
        self.assertIsNone(qemu_uid)
        check_budget()
        yield SimpleNamespace(receipt=self.boot, recheck=self.recheck_boot)

    @contextmanager
    def open_executable(self, digest, budget):
        self.assertEqual(digest, self.lab.log.logs.qemu_sha256)
        budget.check()
        self.executable_held = True
        try:
            yield SimpleNamespace(recheck=self.recheck_executable)
        finally:
            self.executable_held = False
            self.close_executable()

    def query(self, argv, limit, budget):
        self.assertTrue(self.executable_held)
        self.assertEqual(argv[:6], (
            "/usr/bin/virsh", "--connect", self.lab.log.uri, "--readonly", "--no-pkttyagent", "--quiet",
        ))
        self.assertIn(argv[6:], self.responses)
        self.assertIs(type(budget), Budget)
        raw = self.responses[argv[6:]]
        self.assertLessEqual(len(raw), limit)
        self.assertLessEqual(limit, 256 * 1024)
        return raw

    def inspect(self, *, authorized=True, budget=None, include_storage=False):
        return preflight.inspect_idle_network_smoke_lab(
            self.lab, self.budget if budget is None else budget, operator_authorized=authorized, runner=self.runner,
            include_storage=include_storage,
        )

    def test_brackets_original_idle_domain_provider_disk_and_boot(self):
        self.read_disk.side_effect = (STORAGE, replace(STORAGE, checked_at_utc="2026-12-08T15:00:01+00:00"))
        observed = self.inspect()
        self.assertEqual(observed, preflight.NetworkSmokeIdlePreflight(
            self.lab.sha256, self.lab.image.fixture_sha256, self.provider, STORAGE, self.boot,
        ))
        self.assertEqual(self.read_provider.call_args_list, [
            call(self.lab.log, self.lab.boot, self.budget, operator_authorized=True),
        ] * 2)
        self.assertEqual(self.read_console_directory.call_args_list, [call(self.lab.boot, self.serial)] * 2)
        self.assertEqual(self.read_disk.call_args_list, [call(self.lab.binding, self.lab.storage)] * 2)
        calls = [args[0][6:] for args, _ in self.runner.call_args_list]
        self.assertEqual((calls[0], calls[-1]), (self.inventory, self.inventory))
        self.assertEqual(calls.count(self.inventory), 2)
        self.recheck_boot.assert_called_once_with()
        self.read_executable.assert_called_once_with(self.lab.log.logs.qemu_sha256, self.budget)
        self.recheck_executable.assert_called_once_with()
        self.close_executable.assert_called_once_with()

    def test_monolithic_preflight_observes_only_its_two_mounts_and_enrolled_domain(self):
        self.config._json("lab.json", self.config._monolithic_document())
        self.lab = self.config._load()
        log = self.lab.log
        config = self.provider.config
        endpoint = MonolithicDirectLogProviderFacts(**({
            field.name: getattr(self.provider.endpoint, field.name) for field in fields(DirectLogProviderFacts)
        } | {"uri": laboratory._MONOLITHIC_URI}),
            daemon_config=replace(config, config_sha256=log.daemon.daemon_config_sha256),
            companion_sockets=((LogIdentity(20, 10), 42), (LogIdentity(20, 11), 43)),
        )
        self.read_provider.side_effect = direct.inspect_network_smoke_direct_provider
        with (
            patch.object(direct, "inspect_direct_log_config", return_value=config),
            patch.object(direct, "inspect_direct_log_provider", return_value=endpoint) as observe,
        ):
            admitted = self.inspect()
            self.assertEqual(admitted.deployment_sha256, self.lab.sha256)
            self.assertEqual(admitted.provider.endpoint, endpoint)
            self.assertIsNone(admitted.provider.endpoint.peer_serial_storage)
            self.assertEqual(observe.call_args_list, [call(
                log.daemon, serial_storage=log.logs.serial, diagnostics_storage=log.logs.diagnostics,
                budget=self.budget, peer_serial_storage=None, expected_network_namespace=None,
            )] * 2)
            queries = [args[0] for args, _ in self.runner.call_args_list]
            self.assertTrue(all(argv[2:4] == (laboratory._MONOLITHIC_URI, "--readonly") for argv in queries))
            self.assertEqual([argv[6:] for argv in queries].count(self.inventory), 2)

            observe.side_effect = (endpoint, replace(endpoint, mount_namespace_identity=LogIdentity(8, 73)))
            with self.assertRaisesRegex(PreflightError, "logging provider changed"):
                self.inspect()

    def test_refuses_unauthorized_or_unowned_scope_before_opening_inputs(self):
        with self.assertRaisesRegex(PreflightError, "authorized zero-NIC"):
            self.inspect(authorized=False)
        self.euid.assert_not_called()
        self.euid.return_value += 1
        with self.assertRaisesRegex(PreflightError, "controller account must own"):
            self.inspect()
        self.read_console_directory.assert_not_called()
        self.read_boot.assert_not_called()
        self.read_executable.assert_not_called()
        self.read_provider.assert_not_called()
        self.runner.assert_not_called()

    def test_refuses_executable_digest_mismatch_before_provider_observation(self):
        self.read_executable.side_effect = QemuExecutableError("The enrolled QEMU executable digest differs from its enrollment.")
        with self.assertRaisesRegex(QemuExecutableError, "executable digest differs"):
            self.inspect()
        self.read_provider.assert_not_called()
        self.runner.assert_not_called()
        self.read_disk.assert_not_called()

    def test_refuses_executable_path_drift_after_the_final_provider_observation(self):
        def verify_held_pin():
            self.assertTrue(self.executable_held)
            self.assertEqual(self.read_provider.call_count, 2)
            self.assertEqual(self.runner.call_args.args[0][6:], self.inventory)
            raise QemuExecutableError("The enrolled QEMU executable changed during inspection.")

        self.recheck_executable.side_effect = verify_held_pin
        with self.assertRaisesRegex(QemuExecutableError, "executable changed"):
            self.inspect()
        self.close_executable.assert_called_once_with()

    def test_refuses_wrong_original_boot_extent_or_serial_identity_before_provider(self):
        original = self.boot
        for altered in (
            replace(original, initrd=replace(original.initrd, file_bytes=original.initrd.file_bytes + 1)),
            replace(original, initrd=replace(original.initrd, sha256="0" * 64)),
            replace(original, directory_inode=original.directory_inode + 1),
        ):
            with self.subTest(altered=altered), self.assertRaisesRegex(PreflightError, "image or serial directory"):
                self.boot = altered
                self.inspect()
        self.read_provider.assert_not_called()
        self.runner.assert_not_called()

    def test_refuses_other_domains_and_noncurrent_snapshot_before_disk_read(self):
        inventory = self.responses[self.inventory]
        self.responses[self.inventory] += b"a" * 8 + b"-aaaa-aaaa-aaaa-" + b"a" * 12 + b"\n"
        with self.assertRaisesRegex(PreflightError, "only the enrolled domain"):
            self.inspect()
        self.runner.assert_called_once()
        self.responses[self.inventory] = inventory
        self.responses[self.current_snapshot] = b"foreign-snapshot\n"
        with self.assertRaisesRegex(PreflightError, "bound snapshot as current"):
            self.inspect()
        self.read_disk.assert_not_called()

    def test_refuses_active_domain_and_unusable_deadlines(self):
        with self.assertRaisesRegex(PreflightError, "finite monotonic deadline"):
            self.inspect(budget=Budget(RUN, float("inf")))
        with self.assertRaises(TimeoutError):
            self.inspect(budget=Budget(RUN, monotonic() - 1))
        self.read_provider.assert_not_called()
        domain_info = ("dominfo", "--domain", self.lab.binding.domain_uuid)
        self.responses[domain_info] = PAUSED_INFO
        with self.assertRaises(PreflightError):
            self.inspect()
        self.read_disk.assert_not_called()

    def test_refuses_disk_change_time_drift_even_when_modification_time_matches(self):
        changed = replace(STORAGE.revision, changed_ns=STORAGE.revision.changed_ns + 1)
        self.read_disk.side_effect = (STORAGE, replace(STORAGE, revision=changed))
        with self.assertRaisesRegex(PreflightError, "enrolled disk changed"):
            self.inspect()

    def test_refuses_disk_provider_or_boot_drift_in_final_bracket(self):
        self.read_disk.side_effect = (STORAGE, replace(STORAGE, file_bytes=STORAGE.file_bytes + 1))
        with self.assertRaisesRegex(PreflightError, "enrolled disk changed"):
            self.inspect()
        self.read_disk.side_effect = None
        self.read_provider.side_effect = (self.provider, replace(
            self.provider, config=replace(self.provider.config, config_ctime_ns=50),
        ))
        with self.assertRaisesRegex(PreflightError, "logging provider changed"):
            self.inspect()
        self.read_provider.side_effect = None
        self.recheck_boot.side_effect = BootArtifactError("An enrolled boot artifact changed")
        with self.assertRaisesRegex(PreflightError, "boot artifact changed"):
            self.inspect()

    def test_storage_option_rechecks_held_inputs_and_refuses_a_different_allocation(self):
        with patch.object(preflight, "observe_idle_storage", side_effect=[object(), object()]) as observation:
            with self.assertRaisesRegex(PreflightError, "allocation changed"):
                self.inspect(include_storage=True)
            self.assertEqual(observation.call_count, 2)
            for item in observation.call_args_list:
                self.assertEqual(set(item.args[0]), {"analysis"})
                disk, pinned = item.args[0]["analysis"]
                self.assertEqual((disk, pinned.receipt), (STORAGE, self.boot))
        self.close_executable.assert_called_once()

    @skipUnless(sys.platform == "linux", "requires Linux boot file descriptors")
    def test_holds_native_boot_file_identity_across_provider_reads(self):
        directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        kernel, initrd = directory / "kernel", directory / "initrd"
        for path, data in ((kernel, KERNEL), (initrd, INITRD)):
            path.write_bytes(data)
            path.chmod(0o444)
        info = directory.stat()
        boot = boot_policy(directory.as_posix(), os.geteuid())
        log = self.lab.log
        serial = replace(
            log.logs.serial, directory=boot.directory, directory_owner_uid=boot.directory_owner_uid,
            directory_identity=LogIdentity(info.st_dev, info.st_ino),
        )
        self.lab = replace(
            self.lab, boot=boot, log=replace(log, logs=replace(log.logs, serial=serial)),
            image=replace(self.lab.image, archive_sha256=boot.initrd.sha256, archive_bytes=len(INITRD)),
        )
        provider = replace(self.provider, endpoint=replace(self.provider.endpoint, serial_storage=facts(serial)))
        self.read_provider.return_value = provider
        self.euid.return_value = os.geteuid()
        with (
            patch.object(preflight, "_open_boot_artifacts", _open_boot_artifacts),
            patch.object(preflight, "inspect_smoke_console_directory", inspect_smoke_console_directory),
        ):
            original = self.inspect()
            self.assertEqual((original.boot.initrd.inode, original.boot.initrd.sha256), (initrd.stat().st_ino, boot.initrd.sha256))
            self.assertEqual({path.name for path in directory.iterdir()}, {"kernel", "initrd"})
            with (
                patch.object(cli, "load_network_smoke_lab", return_value=self.lab),
                patch.object(cli, "inspect_idle_network_smoke_lab", partial(preflight.inspect_idle_network_smoke_lab, runner=self.runner)),
                redirect_stdout(io.StringIO()) as stdout,
            ):
                code = main(["network-smoke", "preflight", "--lab", str(self.lab_path), "--operator-authorized", "--include-storage"])
            self.assertEqual(code, 0)
            report = json.loads(stdout.getvalue())
            self.assertNotIn(str(directory), stdout.getvalue())
            self.assertEqual(set(report["storage"]["roles"]), {"analysis"})
            self.assertEqual(
                report["storage"]["total_allocated_bytes"],
                STORAGE.allocated_bytes + (kernel.stat().st_blocks + initrd.stat().st_blocks) * 512,
            )

            def replace_before_final_observation(*args, **kwargs):
                if self.read_provider.call_count == 2:
                    alternative = directory / "replacement"
                    alternative.write_bytes(INITRD)
                    alternative.chmod(0o444)
                    alternative.replace(initrd)
                return provider

            self.read_provider.reset_mock()
            self.read_provider.side_effect = replace_before_final_observation
            with self.assertRaisesRegex(BootArtifactError, "boot artifact path or file changed"):
                self.inspect()

    def test_cli_reports_only_idle_scope_and_exact_immutable_pins(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.object(laboratory.config, "_require_linux"),
            patch.object(laboratory.config.enrollment, "_read_operator_file", side_effect=self.config._read),
            patch.object(cli, "inspect_idle_network_smoke_lab", partial(preflight.inspect_idle_network_smoke_lab, runner=self.runner)),
            redirect_stdout(stdout), redirect_stderr(stderr),
        ):
            code = main(["network-smoke", "preflight", "--lab", str(self.lab_path), "--operator-authorized"])
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(json.loads(stdout.getvalue()), {
            "ok": True, "scope": "idle-zero-nic-network-smoke-preflight", "deployment_sha256": self.lab.sha256,
            "fixture_sha256": self.lab.image.fixture_sha256, "initrd_sha256": self.lab.image.archive_sha256,
            "live_containment_verified": False,
        })

    def test_cli_refuses_managed_arguments_before_loading_a_lab(self):
        with patch.object(cli, "load_network_smoke_lab") as load:
            for action, flag in (("preflight", 1), ("run", True), ("recover", True), ("replay", True)):
                with self.subTest(action=action), self.assertRaisesRegex(ConfigurationError, "idle preflight"):
                    cli.run_network_smoke_command(action, lab_path=self.lab_path, operator_authorized=True, include_storage=flag)
            for extra in ({"state_path": Path("supplied-state")}, {"world_path": Path("supplied-world")}):
                with self.subTest(extra=extra), self.assertRaisesRegex(ConfigurationError, "only the authorized lab"):
                    cli.run_network_smoke_command("preflight", lab_path=self.lab_path, operator_authorized=True, **extra)
            with self.assertRaisesRegex(ConfigurationError, "explicit operator authorization"):
                cli.run_network_smoke_command("preflight", lab_path=self.lab_path, operator_authorized=False)
        load.assert_not_called()
