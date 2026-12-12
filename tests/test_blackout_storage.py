# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the read-only storage measurement against a scripted idle provider."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import boot_artifacts, idle_storage, libvirt_control
from chameleon.__main__ import main
from chameleon.blackout_profile import BLACKOUT_QUIET_FIXTURE_ID
from chameleon.blackout_storage import measure_blackout_storage
from chameleon.controller import Budget, RunCancelled
from chameleon.smoke_control import SmokeLab
from chameleon.storage import observe_storage_policy
from chameleon.virtualization import LabBinding, PreflightError
import test_boot_artifacts as files
import test_libvirt_control as provider
from test_smoke_admission import ENROLLED, RUN
from test_storage import VIRTUAL, image, snapshot
from test_virtualization import DISK_PATH, DOMAIN_XML, PAUSED_INFO, SNAPSHOT_NAME, SNAPSHOT_XML, binding_data


def _lab():
    return SmokeLab(
        "blackout-lab", provider.BINDING, provider.POLICY, DOMAIN_XML,
        files.policy(), ENROLLED.qemu_policy, ENROLLED.log_policy,
    )


class BlackoutStorageTests(unittest.TestCase):
    def setUp(self):
        self.lab = _lab()
        self.cancel = Event()
        self.budget = Budget(RUN, monotonic() + 20, self.cancel)
        fs = self.fs = files._Filesystem()
        fs.states[20].st_blocks, fs.states[21].st_blocks = 8, 16
        fs.get_inheritable = lambda fd: False
        fs.SEEK_SET = os.SEEK_SET
        fs.lseek = lambda fd, offset, origin: 0
        self.enterContext(patch.object(boot_artifacts, "os", fs))
        self.enterContext(patch.object(boot_artifacts, "_linux_flags", return_value=(1, 2)))
        self.enterContext(patch.object(idle_storage, "os", fs))
        self.disk = self.enterContext(patch.object(libvirt_control, "inspect_storage", return_value=provider.STORAGE))
        self.responses = dict(provider.current_domain(provider.static()))
        self.runner = Mock(side_effect=self.query)
        for operation in ("sqlite3.connect", "subprocess.Popen"):
            self.enterContext(patch(operation, side_effect=AssertionError(f"Unexpected operation {operation}")))

    def query(self, argv, limit, budget):
        self.assertIs(budget, self.budget)
        self.assertIn(argv, self.responses)
        self.assertLessEqual(len(self.responses[argv]), limit)
        return self.responses[argv]

    def measure(self):
        return measure_blackout_storage(self.lab, self.budget, runner=self.runner)

    def test_cli_dispatches_only_the_bounded_read_only_observation(self):
        def check(lab, budget):
            self.assertIs(lab, self.lab)
            self.assertLessEqual(budget.deadline, monotonic() + 60)
            self.budget = budget
            return self.measure()

        with (
            patch("chameleon.smoke_cli.load_smoke_lab", return_value=self.lab) as load,
            patch("chameleon.smoke_cli.run_blackout_command", side_effect=AssertionError("No lifecycle actions")),
            patch("chameleon.blackout_storage.measure_blackout_storage", side_effect=check),
            redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors,
        ):
            code = main(["blackout", "measure-storage", "--lab", "lab.json"])
        self.assertEqual((code, errors.getvalue()), (0, ""))
        load.assert_called_once_with(Path("lab.json"))
        report = json.loads(output.getvalue())
        self.assertIs(report["ok"], True)
        self.assertEqual(report["deployment_sha256"], self.lab.sha256)
        self.assertEqual(report["storage"]["total_allocated_bytes"], provider.STORAGE.allocated_bytes + 24 * 512)

    def test_cli_cannot_start_a_guest_or_report_files_on_error(self):
        command = ["blackout", "measure-storage", "--lab", "lab.json"]
        with patch("chameleon.smoke_cli.load_smoke_lab", return_value=self.lab) as load:
            for extra in ("--state", "--world"):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    main([*command, extra, "unexpected"])
            load.assert_not_called()
            for error in (TimeoutError(), PreflightError("invalid storage"), OSError("private file details")):
                with (
                    self.subTest(error=error),
                    patch("chameleon.blackout_storage.measure_blackout_storage", side_effect=error),
                    redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors,
                ):
                    code = main(command)
                self.assertEqual((code, output.getvalue()), (1, ""))
                self.assertIs(json.loads(errors.getvalue())["ok"], False)
                self.assertNotIn("private file details", errors.getvalue())

    def test_reports_only_verified_file_allocations_after_two_read_only_checks(self):
        self.disk.side_effect = (provider.STORAGE, replace(provider.STORAGE, checked_at_utc="2026-12-08T15:00:01+00:00"))
        report = self.measure()
        self.assertEqual(report["scope"], "idle-blackout-storage")
        self.assertEqual((report["deployment_sha256"], report["fixture_id"]), (self.lab.sha256, self.lab.fixture_id))
        self.assertIs(report["live_containment_verified"], False)
        allocation = report["storage"]
        self.assertEqual(set(allocation["roles"]), {"analysis"})
        self.assertEqual(allocation["total_allocated_bytes"], provider.STORAGE.allocated_bytes + 24 * 512)
        self.assertEqual(allocation["roles"]["analysis"]["lab_binding_sha256"], self.lab.binding.sha256)
        self.assertNotIn(self.lab.boot.directory, json.dumps(report))
        self.assertEqual(self.disk.call_count, 2)
        expected = [argv for argv, _ in provider.offline() if argv is not None]
        self.assertEqual([call.args[0] for call in self.runner.call_args_list], expected * 2)
        self.assertTrue({20, 21}.issubset(self.fs.closed))

    def test_quiet_deployment_uses_its_own_identity(self):
        self.lab = replace(self.lab, fixture_id=BLACKOUT_QUIET_FIXTURE_ID)
        report = self.measure()
        self.assertEqual(report["fixture_id"], BLACKOUT_QUIET_FIXTURE_ID)
        self.assertEqual(report["deployment_sha256"], self.lab.sha256)
        self.assertNotEqual(report["deployment_sha256"], _lab().sha256)

    def test_refuses_active_domain_before_disk_read(self):
        self.responses[provider.INFO] = PAUSED_INFO
        with self.assertRaises(PreflightError):
            self.measure()
        self.disk.assert_not_called()

    def test_refuses_disk_allocation_drift(self):
        first = provider.STORAGE
        self.disk.side_effect = (first, replace(first, allocated_bytes=first.allocated_bytes + 512))
        with self.assertRaisesRegex(PreflightError, "disk changed"):
            self.measure()

    def test_refuses_boot_allocation_drift_with_the_same_descriptor(self):
        def disk_read(*args):
            if self.disk.call_count == 2:
                self.fs.states[21].st_blocks += 8
            return provider.STORAGE

        self.disk.side_effect = disk_read
        with self.assertRaisesRegex(PreflightError, "boot allocation changed"):
            self.measure()

    def test_detects_replaced_boot_path_even_with_original_descriptors_open(self):
        def disk_read(*args):
            if self.disk.call_count == 2:
                self.fs.paths[(13, "kernel")] = 21
            return provider.STORAGE

        self.disk.side_effect = disk_read
        with self.assertRaisesRegex(PreflightError, "boot artifact path"):
            self.measure()
        self.assertTrue({20, 21}.issubset(self.fs.closed))

    def test_rejects_mutation_or_unrelated_read_before_dispatch(self):
        for argv in (provider.START, (*provider._READ, "list", "--all"), (*provider.INFO[:-1], "other")):
            def unexpected(control, budget):
                return control._invoke(argv, 1024, budget)

            with (
                self.subTest(argv=argv),
                patch.object(libvirt_control.BoundLibvirtControl, "inspect_idle", unexpected),
                self.assertRaisesRegex(PreflightError, "enrolled read-only"),
            ):
                self.fs.contents.update({20: files.KERNEL, 21: files.INITRD})
                self.measure()
        self.runner.assert_not_called()
        self.disk.assert_not_called()

    def test_invalid_inputs_and_deadline_fail_before_file_or_provider_access(self):
        for lab, budget, error in (
            (object(), self.budget, PreflightError), (self.lab, object(), PreflightError),
            (self.lab, Budget(RUN, float("inf")), PreflightError), (self.lab, Budget(RUN, monotonic() - 1), TimeoutError),
        ):
            with self.subTest(error=error), self.assertRaises(error):
                measure_blackout_storage(lab, budget, runner=self.runner)
        self.assertEqual(self.fs.opens, [])
        self.runner.assert_not_called()

    def test_cancellation_in_second_observation_releases_the_boot_files(self):
        def disk_read(*args):
            if self.disk.call_count == 2:
                self.cancel.set()
            return provider.STORAGE

        self.disk.side_effect = disk_read
        with self.assertRaises(RunCancelled):
            self.measure()
        self.assertTrue({20, 21}.issubset(self.fs.closed))


@unittest.skipUnless(sys.platform == "linux", "Requires Linux filesystem allocation counters")
class LinuxBlackoutStorageTests(unittest.TestCase):
    def _enrollment(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        disk = root / "offline.qcow2"
        disk.write_bytes(image(snapshot(SNAPSHOT_NAME)))
        for name, content in (("kernel", files.KERNEL), ("initrd", files.INITRD)):
            (root / name).write_bytes(content)
            (root / name).chmod(0o444)
        domain = DOMAIN_XML.replace(DISK_PATH.encode(), os.fsencode(disk))
        saved = SNAPSHOT_XML.replace(DOMAIN_XML, domain)
        binding = LabBinding.from_mapping({**binding_data(domain, saved), "disk_path": str(disk)})
        policy = observe_storage_policy(binding, owner_uid=os.geteuid(), max_file_bytes=1 << 20, max_virtual_bytes=VIRTUAL)
        lab = replace(
            _lab(), binding=binding, storage=policy, baseline_xml=domain, boot=files.policy(str(root), os.geteuid()),
        )
        responses = dict(provider.current_domain(provider.static()))
        responses.update({provider.INACTIVE: domain, provider.SNAPSHOT: saved})
        return disk, lab, responses

    def test_refuses_a_timestamp_change_without_a_new_inode_length_or_allocation(self):
        disk, lab, responses = self._enrollment()
        initial = disk.stat()
        observations = 0

        def touch_disk(argv, *_):
            nonlocal observations
            if argv == provider.CURRENT:
                observations += 1
                if observations == 3:
                    os.utime(disk, ns=(initial.st_atime_ns, initial.st_mtime_ns - 2_000_000_000))
            return responses[argv]

        with self.assertRaisesRegex(PreflightError, "disk changed"):
            measure_blackout_storage(lab, Budget(RUN, monotonic() + 20), runner=touch_disk)
        observed = disk.stat()
        self.assertNotEqual(observed.st_mtime_ns, initial.st_mtime_ns)
        self.assertEqual((initial.st_ino, initial.st_size, initial.st_blocks),
                         (observed.st_ino, observed.st_size, observed.st_blocks))

    def test_readback_and_disk_growth_between_actual_filesystem_observations(self):
        disk, lab, responses = self._enrollment()
        root = disk.parent
        budget = Budget(RUN, monotonic() + 20)
        report = measure_blackout_storage(lab, budget, runner=lambda argv, *_: responses[argv])
        self.assertEqual(report["storage"]["total_allocated_bytes"], sum(p.stat().st_blocks * 512 for p in root.iterdir()))
        self.assertNotIn(str(root), json.dumps(report))

        observations = 0

        def grow_disk(argv, *_):
            nonlocal observations
            if argv == provider.CURRENT:
                observations += 1
                if observations == 3:
                    with disk.open("ab") as stream:
                        stream.write(bytes(4096))
            return responses[argv]

        with self.assertRaisesRegex(PreflightError, "disk changed"):
            measure_blackout_storage(lab, budget, runner=grow_disk)
        self.assertEqual(observations, 4)
