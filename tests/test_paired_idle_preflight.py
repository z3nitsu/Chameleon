# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only paired checks against scripted observations or an enrolled idle lab."""

import os
import sys
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock, call, patch
from uuid import uuid4

from chameleon import libvirt_control, paired_idle_preflight as preflight, paired_network_smoke_backend as backend
from chameleon.boot_artifacts import BootArtifactError, _open_boot_artifacts
from chameleon.controller import Budget
from chameleon.direct_log_provider import DirectLogProviderError
from chameleon.link_topology import LinkTopologyError
from chameleon.paired_admission import PairedAdmissionError, _require_host_continuity
from chameleon.paired_domain_control import PairedAnalysisLab, PairedSimulatorLab
from chameleon.paired_lab_config import load_paired_lab
from chameleon.paired_network_smoke_backend import PairedNetworkSmokeLab
from chameleon.qemu_executable import QemuExecutableError
from chameleon.smoke_definition import SmokeDefinitionError
from chameleon.storage import StorageError
from chameleon.virtualization import PreflightError
from test_boot_artifacts import INITRD, KERNEL, policy as boot_policy
from test_libvirt_control import POLICY as DISK_POLICY, STORAGE
import test_paired_admission as fixture
from test_simulator_link import DEDICATED_PORT
from test_virtualization import DOMAIN_INFO, DOMAIN_UUID


def _repin_role(lab, name, *, baseline=None, **changes):
    role = getattr(lab, name)
    xml = role.baseline_xml if baseline is None else baseline
    pinned = replace(role.binding, domain_xml_sha256=sha256(xml).hexdigest(), **changes)
    disk = replace(role.storage, lab_binding_sha256=pinned.sha256)
    return replace(lab, **{name: replace(role, binding=pinned, baseline_xml=xml, storage=disk)})


def _idle_controls(case, lab, budget, query):
    """Bracket incorrect pins and in-memory response faults with full idle checks."""
    prefix = ("/usr/bin/virsh", "--connect", lab.analysis.log.provider.uri, "--readonly", "--no-pkttyagent", "--quiet")
    allowed = {("list", "--all", "--uuid")}
    for role in (lab.analysis, lab.simulator):
        domain = ("--domain", role.binding.domain_uuid)
        allowed.update({
            ("dominfo", *domain), ("dumpxml", *domain, "--inactive"),
            ("snapshot-current", *domain, "--name"),
            ("snapshot-dumpxml", *domain, "--snapshotname", role.binding.snapshot_name),
        })

    def inspect(candidate, *, fault_role=None, response=None):
        def read(argv, limit, current):
            case.assertTrue(argv[:6] == prefix and argv[6:] in allowed, "Unexpected paired provider request")
            raw = query(argv, limit, current)
            if fault_role is not None and argv[6:] == ("dumpxml", "--domain", fault_role.binding.domain_uuid, "--inactive"):
                case.assertTrue(raw == fault_role.baseline_xml, "Provider baseline changed before response injection")
                return response
            return raw

        return preflight.inspect_idle_paired_lab(candidate, budget, operator_authorized=True, runner=read)

    before = inspect(lab)
    inodes = {lab.analysis.storage.inode, lab.simulator.storage.inode}
    wrong_inode = next(n for n in (1, 2, 3) if n not in inodes)
    for name in ("analysis", "simulator"):
        target = getattr(lab, name)
        binding = target.binding
        other = "other" if binding.snapshot_name != "other" else "unselected"
        digest = "0" * 64 if binding.snapshot_xml_sha256 != "0" * 64 else "1" * 64
        bad_disk = replace(target, storage=replace(target.storage, inode=wrong_inode))
        wrong_current = _repin_role(lab, name, snapshot_name=other)
        wrong_snapshot = _repin_role(lab, name, snapshot_xml_sha256=digest)
        wrong_domain = _repin_role(lab, name, baseline=target.baseline_xml + b"\n")
        for check, candidate, error, message in (
            ("current", wrong_current, libvirt_control.LibvirtControlError, "bound snapshot as current"),
            ("snapshot", wrong_snapshot, PreflightError, "snapshot XML differs from the reviewed digest"),
            ("domain", wrong_domain, PreflightError, "domain XML differs from the reviewed digest"),
            ("disk", replace(lab, **{name: bad_disk}), StorageError, "Disk identity differs from the enrolled"),
        ):
            with case.subTest(role=name, check=check), case.assertRaisesRegex(error, message):
                inspect(candidate)

        with case.subTest(role=name, fault="unavailable"), case.assertRaisesRegex(PairedAdmissionError, "response was empty"):
            inspect(lab, fault_role=target, response=b"")
        for device in (b"<interface type='user'/>", b"<filesystem type='mount'/>"):
            # Pin the changed bytes too, so the device policy must reject them independently of the digest.
            altered = target.baseline_xml.replace(b"</devices>", device + b"</devices>", 1)
            case.assertTrue(altered != target.baseline_xml, "Expected a libvirt device list")
            candidate = _repin_role(lab, name, baseline=altered)
            with case.subTest(role=name, device=device), case.assertRaisesRegex(PreflightError, "element outside the Blackout profile"):
                inspect(candidate, fault_role=target, response=altered)

    after = inspect(lab)
    case.assertEqual(before.deployment_sha256, after.deployment_sha256)
    case.assertTrue(before.provider == after.provider, "Paired provider changed")
    for name in ("analysis", "simulator"):
        case.assertTrue(getattr(before, name + "_boot") == getattr(after, name + "_boot"), "Enrolled boot files changed")
        first, last = getattr(before, name + "_storage"), getattr(after, name + "_storage")
        case.assertTrue(first == replace(last, checked_at_utc=first.checked_at_utc), "Enrolled storage changed")
    return before.link, after.link


@skipUnless(
    sys.platform == "linux" and os.environ.get("CHAMELEON_NATIVE_PAIRED_PREFLIGHT_LAB"),
    "set CHAMELEON_NATIVE_PAIRED_PREFLIGHT_LAB for an authorized idle Linux pair",
)
class NativePairedIdleControlTests(TestCase):
    def test_both_roles_refuse_changed_pins_and_injected_responses(self):
        lab = load_paired_lab(Path(os.environ["CHAMELEON_NATIVE_PAIRED_PREFLIGHT_LAB"]))
        before, after = _idle_controls(self, lab, Budget(uuid4().hex, monotonic() + 120), libvirt_control._run_virsh)
        _require_host_continuity(before, after)


class PairedIdlePreflightTests(TestCase):
    def setUp(self):
        pair = self.pair = fixture.PairedAdmissionTests()
        self.addCleanup(pair.doCleanups)
        pair.setUp()
        a, s = pair.analysis, pair.simulator
        roles = dict(topology=a.topology, log=pair.policy, deployment_sha256="e" * 64)
        analysis = PairedAnalysisLab(
            **roles, lab_id="analysis", binding=a.binding, storage=self.disk_policy(a, 41), baseline_xml=a.baseline_xml,
            boot=a.boot_policy, qemu=a.qemu_policy, peer_boot=s.boot_policy, image=a.image, peer_enrollment=a.peer_enrollment,
        )
        simulator = PairedSimulatorLab(
            **roles, lab_id="simulator", binding=s.binding, storage=self.disk_policy(s, 42), baseline_xml=s.baseline_xml,
            boot=s.boot_policy, qemu=s.qemu_policy, peer_boot=a.boot_policy, image=s.image, peer_enrollment=s.peer_enrollment,
            simulator_boot=s.simulator_boot,
        )
        self.lab = PairedNetworkSmokeLab(lab_id="paired-idle", analysis=analysis, simulator=simulator, view=fixture._VIEW)
        self.controller_uid = analysis.boot.directory_owner_uid
        self.enterContext(patch.object(preflight, "os", SimpleNamespace(geteuid=lambda: self.controller_uid)))
        self.serial_directories = self.enterContext(patch.object(backend, "inspect_smoke_console_directory"))
        self.budget = pair.budget
        self.responses = {("list", "--all", "--uuid"): pair.inventory}
        self.storage, self.boot = {}, {}
        for role, enrolled, snapshot, name, cap in (
            (analysis, a, fixture.a._ARGUMENTS["snapshot_xml"], b"chameleon-analysis", pair.policy.provider.logs.serial),
            (simulator, s, fixture.s.SNAPSHOT, b"chameleon-simulator", pair.policy.simulator_serial),
        ):
            binding, disk = role.binding, role.storage
            domain = ("--domain", binding.domain_uuid)
            self.responses.update({
                ("dominfo", *domain): DOMAIN_INFO.replace(DOMAIN_UUID.encode(), binding.domain_uuid.encode()).replace(
                    b"chameleon-analysis", name,
                ),
                ("dumpxml", *domain, "--inactive"): role.baseline_xml,
                ("snapshot-dumpxml", *domain, "--snapshotname", binding.snapshot_name): snapshot,
                ("snapshot-current", *domain, "--name"): binding.snapshot_name.encode() + b"\n",
            })
            self.storage[binding] = replace(
                STORAGE, lab_binding_sha256=binding.sha256, disk_path=binding.disk_path, filesystem_device=disk.filesystem_device,
                inode=disk.inode, owner_uid=disk.owner_uid,
            )
            device = cap.directory_identity.device
            self.boot[role.boot] = replace(
                enrolled.boot, directory_filesystem_device=device, directory_inode=cap.directory_identity.inode,
                kernel=replace(enrolled.boot.kernel, filesystem_device=device),
                initrd=replace(enrolled.boot.initrd, filesystem_device=device),
            )
        self.effects = Mock()
        self.runner = Mock(side_effect=self.query)
        self.provider = self.enterContext(patch.object(preflight, "inspect_paired_direct_provider", return_value=pair.provider))
        self.link = self.enterContext(patch.object(preflight, "inspect_connected_link_before_capture", return_value=pair.before))
        self.disks = self.enterContext(patch.object(libvirt_control, "inspect_storage", side_effect=lambda binding, _: self.storage[binding]))
        self.files = self.enterContext(patch.object(preflight, "_open_boot_artifacts", side_effect=self.open_boot))
        self.recheck_boot = Mock()
        self.held = set()
        self.recheck_executable = Mock()
        self.close_executable = Mock()
        self.read_executable = self.enterContext(patch.object(
            preflight, "open_libvirt_qemu_executable", side_effect=self.open_executable,
        ))
        for name in (
            "runner", "provider", "link", "disks", "files", "recheck_boot", "serial_directories",
            "read_executable", "recheck_executable", "close_executable",
        ):
            self.effects.attach_mock(getattr(self, name), name)

    @contextmanager
    def open_boot(self, policy, qemu_uid, *, check_budget):
        self.assertIsNone(qemu_uid)
        self.assertEqual(check_budget, self.budget.check)
        check_budget()
        initial = self.boot[policy]

        def recheck():
            self.assertEqual(self.held, set(self.boot))
            self.recheck_boot(policy)
            if self.boot[policy] != initial:
                raise BootArtifactError("A boot artifact changed during inspection")

        self.held.add(policy)
        try:
            yield SimpleNamespace(receipt=initial, recheck=recheck)
        finally:
            self.held.remove(policy)

    @contextmanager
    def open_executable(self, digest, budget):
        self.assertEqual(digest, self.lab.analysis.log.provider.logs.qemu_sha256)
        self.assertIs(budget, self.budget)
        try:
            yield SimpleNamespace(recheck=self.recheck_executable)
        finally:
            self.close_executable()

    @staticmethod
    def disk_policy(enrolled, inode):
        return replace(DISK_POLICY, lab_binding_sha256=enrolled.binding.sha256, filesystem_device=14, inode=inode)

    def query(self, argv, limit, budget):
        self.assertIs(budget, self.budget)
        self.assertEqual(argv[:6], (
            "/usr/bin/virsh", "--connect", self.lab.analysis.log.provider.uri, "--readonly", "--no-pkttyagent", "--quiet",
        ))
        self.assertIn(argv[6:], self.responses)
        output = self.responses[argv[6:]]
        self.assertLessEqual(len(output), limit)
        self.assertLessEqual(limit, 256 * 1024)
        return output

    def inspect(self, *, authorized=True, include_storage=False):
        return preflight.inspect_idle_paired_lab(
            self.lab, self.budget, operator_authorized=authorized, runner=self.runner, include_storage=include_storage,
        )

    def test_storage_measurements_surround_the_link_check_and_use_both_enrolled_roles(self):
        allocation = object()

        def measure(files):
            self.assertEqual(set(files), {"analysis", "simulator"})
            self.assertEqual(self.held, set(self.boot))
            for name, (disk, pins) in files.items():
                role = getattr(self.lab, name)
                self.assertEqual((disk, pins.receipt), (self.storage[role.binding], self.boot[role.boot]))
            return allocation

        with patch.object(preflight, "observe_idle_storage", side_effect=measure) as observe:
            self.effects.attach_mock(observe, "measure")
            self.assertIsNone(self.inspect().allocation)
            observe.assert_not_called()
            self.effects.reset_mock()
            self.assertIs(self.inspect(include_storage=True).allocation, allocation)
            order = [item[0] for item in self.effects.mock_calls if item[0] in ("measure", "link", "provider")]
            self.assertEqual(order, ["provider", "measure", "link", "provider", "measure"])
            observe.side_effect = (allocation, object())
            with self.assertRaisesRegex(PreflightError, "allocation changed"):
                self.inspect(include_storage=True)
            self.assertFalse(self.held)

    def test_denied_authorization_starts_no_observations(self):
        for authorization in (False, 1):
            with self.subTest(authorization=authorization), self.assertRaises(ValueError):
                self.inspect(authorized=authorization)
        self.assertEqual(self.effects.mock_calls, [])

    def test_paired_idle_controls_use_only_read_queries_and_recheck_both_baselines(self):
        def disk(binding, policy):
            receipt = self.storage[binding]
            if receipt.inode != policy.inode:
                raise StorageError("Disk identity differs from the enrolled filesystem device, inode, or owner")
            return receipt

        self.disks.side_effect = disk
        _idle_controls(self, self.lab, self.budget, self.runner)
        self.assertEqual(self.link.call_count, 2)

    def test_refuses_unowned_serial_directories_before_provider_observation(self):
        analysis, simulator = self.lab.analysis, self.lab.simulator
        foreign_boot = replace(simulator.boot, directory_owner_uid=self.controller_uid + 1)
        foreign_log = replace(simulator.log, simulator_serial=replace(
            simulator.log.simulator_serial, directory_owner_uid=foreign_boot.directory_owner_uid,
        ))
        self.lab = replace(self.lab, analysis=replace(analysis, peer_boot=foreign_boot, log=foreign_log),
                           simulator=replace(simulator, boot=foreign_boot, log=foreign_log))
        with self.assertRaisesRegex(PreflightError, "controller must own both enrolled serial output directories"):
            self.inspect()
        self.assertEqual(self.effects.mock_calls, [])

    def test_refuses_an_unsuitable_serial_parent_before_provider_observation(self):
        self.serial_directories.side_effect = (None, SmokeDefinitionError("The smoke console directory is listable by other accounts"))
        with self.assertRaisesRegex(PreflightError, "listable by other accounts"):
            self.inspect()
        self.provider.assert_not_called()
        self.runner.assert_not_called()

    def test_brackets_both_offline_baselines_using_only_the_enrolled_provider(self):
        lab, pair = self.lab, self.pair
        checked = self.inspect()
        self.assertEqual((checked.deployment_sha256, checked.provider, checked.link), (lab.sha256, pair.provider, pair.before))
        self.assertEqual((checked.analysis_storage, checked.simulator_storage),
                         (self.storage[lab.analysis.binding], self.storage[lab.simulator.binding]))
        self.assertEqual((checked.analysis_boot, checked.simulator_boot), (self.boot[lab.analysis.boot], self.boot[lab.simulator.boot]))
        self.assertEqual([call.args for call in self.serial_directories.call_args_list], [
            (lab.analysis.boot, lab.analysis.log.provider.logs.serial.directory_identity),
            (lab.simulator.boot, lab.analysis.log.simulator_serial.directory_identity),
        ] * 2)
        self.assertEqual(self.provider.call_args_list, [call(
            lab.analysis.log, lab.analysis.boot, lab.simulator.boot, self.budget,
            expected_network_namespace=lab.analysis.topology.namespace, operator_authorized=True,
        )] * 2)
        self.link.assert_called_once_with(
            lab.analysis.topology, lab.view, self.budget, taps_attached=False, operator_authorized=True,
        )
        calls = [call.args[0][6:] for call in self.runner.call_args_list]
        self.assertEqual(set(calls), set(self.responses))
        self.assertGreaterEqual(calls.count(("list", "--all", "--uuid")), 2)
        order = [call[0] for call in self.effects.mock_calls]
        providers = [index for index, operation in enumerate(order) if operation == "provider"]
        link = order.index("link")
        self.assertLess(providers[0], link)
        self.assertGreater(providers[1], link)
        self.assertEqual(order[:link].count("disks"), 2)
        self.assertEqual(order[link:].count("disks"), 2)
        self.assertEqual(order[:link].count("files"), 2)
        self.assertEqual(order[providers[1]:].count("serial_directories"), 2)
        self.assertGreater(order.index("recheck_boot"), providers[1])
        self.assertEqual(self.recheck_boot.call_args_list, [call(lab.analysis.boot), call(lab.simulator.boot)])
        self.assertFalse(self.held)
        self.assertLess(order.index("read_executable"), providers[0])
        self.assertEqual(order[-2:], ["recheck_executable", "close_executable"])
        self.read_executable.assert_called_once_with(lab.analysis.log.provider.logs.qemu_sha256, self.budget)

    def test_refuses_executable_digest_mismatch_before_provider_observation(self):
        self.read_executable.side_effect = QemuExecutableError("The enrolled QEMU executable digest differs from its enrollment.")
        with self.assertRaisesRegex(QemuExecutableError, "executable digest differs"):
            self.inspect()
        self.provider.assert_not_called()
        self.runner.assert_not_called()
        self.link.assert_not_called()

    def test_refuses_provider_network_mismatch_before_any_libvirt_query(self):
        self.provider.side_effect = DirectLogProviderError("The paired daemon network namespace differs from the enrolled link")
        with self.assertRaisesRegex(DirectLogProviderError, "network namespace differs"):
            self.inspect()
        self.runner.assert_not_called()
        self.link.assert_not_called()
        self.close_executable.assert_called_once()

    def test_refuses_executable_path_drift_after_the_final_provider_observation(self):
        self.recheck_executable.side_effect = QemuExecutableError("The enrolled QEMU executable changed during inspection.")
        with self.assertRaisesRegex(QemuExecutableError, "executable changed"):
            self.inspect()
        self.assertEqual(self.provider.call_count, 2)
        self.assertEqual([item[0] for item in self.effects.mock_calls][-2:], ["recheck_executable", "close_executable"])

    def test_wall_clock_of_disk_receipt_can_change_between_samples(self):
        reads = iter(("2026-12-08T15:00:00+00:00",) * 2 + ("2026-12-08T15:00:01+00:00",) * 2)
        self.disks.side_effect = lambda binding, _: replace(self.storage[binding], checked_at_utc=next(reads))
        checked = self.inspect()
        self.assertEqual((checked.analysis_storage.inode, checked.simulator_storage.inode), (41, 42))
        self.assertEqual(self.disks.call_count, 4)

    def test_rejects_repinned_blank_xml_with_hotplug_enabled_for_either_launch_template(self):
        original_lab = self.lab
        original_responses = self.responses.copy()
        for name in ("analysis", "simulator"):
            with self.subTest(role=name):
                role = getattr(original_lab, name)
                binding = role.binding
                domain = ("--domain", binding.domain_uuid)
                snapshot_key = ("snapshot-dumpxml", *domain, "--snapshotname", binding.snapshot_name)
                baseline = role.baseline_xml.replace(b" hotplug='off'", b" hotplug='on'")
                snapshot = original_responses[snapshot_key].replace(role.baseline_xml, baseline)
                self.assertNotEqual(baseline, role.baseline_xml)
                self.assertNotEqual(snapshot, original_responses[snapshot_key])
                repinned = replace(binding, domain_xml_sha256=sha256(baseline).hexdigest(),
                                   snapshot_xml_sha256=sha256(snapshot).hexdigest())
                disk = replace(role.storage, lab_binding_sha256=repinned.sha256)
                self.storage[repinned] = replace(self.storage[binding], lab_binding_sha256=repinned.sha256)
                self.responses = original_responses | {("dumpxml", *domain, "--inactive"): baseline, snapshot_key: snapshot}
                self.lab = replace(original_lab, **{name: replace(role, binding=repinned, baseline_xml=baseline, storage=disk)})

                control = libvirt_control.BoundLibvirtControl(
                    repinned, disk, runner=preflight._read_only_provider(role.log.provider.uri, self.runner),
                )
                self.assertEqual(control.inspect_idle(self.budget), self.storage[repinned])
                with self.assertRaisesRegex(PreflightError, f"{name} PCIe root port must explicitly disable hotplug"):
                    self.inspect()
                self.link.assert_not_called()

    def test_rejects_a_repinned_snapshot_with_only_its_dedicated_port_changed(self):
        lab = self.lab
        for name in ("analysis", "simulator"):
            binding = getattr(lab, name).binding
            key = ("snapshot-dumpxml", "--domain", binding.domain_uuid, "--snapshotname", binding.snapshot_name)
            original = self.responses[key]
            self.assertEqual(original.count(DEDICATED_PORT), 1)
            for fault, port in (("absent", b""), ("hotplug", DEDICATED_PORT.replace(b"hotplug='off'", b"hotplug='on'"))):
                with self.subTest(role=name, fault=fault):
                    snapshot = original.replace(DEDICATED_PORT, port)
                    self.lab = _repin_role(lab, name, snapshot_xml_sha256=sha256(snapshot).hexdigest())
                    repinned = getattr(self.lab, name).binding
                    self.storage[repinned] = replace(self.storage[binding], lab_binding_sha256=repinned.sha256)
                    self.runner.reset_mock()
                    with patch.dict(self.responses, {key: snapshot}), self.assertRaises(PreflightError) as raised:
                        self.inspect()
                    self.assertIn(key, [call.args[0][6:] for call in self.runner.call_args_list])
                    self.assertNotIn("differs from the reviewed digest", str(raised.exception))
                    self.link.assert_not_called()

    def test_extra_provider_domain_stops_before_role_or_link_inspection(self):
        self.responses[("list", "--all", "--uuid")] += b"cccccccc-cccc-4ccc-8ccc-cccccccccccc\n"
        with self.assertRaises(PreflightError):
            self.inspect()
        self.runner.assert_called_once()
        self.disks.assert_not_called()
        self.files.assert_not_called()
        self.link.assert_not_called()

    def test_refuses_drift_in_current_snapshot_after_a_complete_initial_bracket(self):
        self.link.side_effect = self.change_current_snapshot
        with self.assertRaisesRegex(PreflightError, "snapshot as current"):
            self.inspect()
        self.link.assert_called_once()

    def change_current_snapshot(self, *_args, **_kwargs):
        uuid = self.lab.analysis.binding.domain_uuid
        self.responses[("snapshot-current", "--domain", uuid, "--name")] = b"unexpected-snapshot\n"
        return self.pair.before

    def test_refuses_provider_listener_drift_during_idle_bracket(self):
        first = self.pair.provider
        later = replace(first, endpoint=replace(first.endpoint, listener_inode=first.endpoint.listener_inode + 1))
        self.provider.side_effect = (first, later)
        with self.assertRaises(PreflightError):
            self.inspect()
        self.assertEqual(self.provider.call_count, 2)

    def test_refuses_archive_extent_different_from_reviewed_image(self):
        policy = self.lab.simulator.boot
        reviewed = self.boot[policy]
        self.boot[policy] = replace(reviewed, initrd=replace(reviewed.initrd, file_bytes=reviewed.initrd.file_bytes + 1))
        with self.assertRaises(PreflightError):
            self.inspect()

    def test_refuses_boot_directory_outside_enrolled_serial_inode(self):
        policy = self.lab.analysis.boot
        reviewed = self.boot[policy]
        self.boot[policy] = replace(reviewed, directory_inode=reviewed.directory_inode + 1)
        with self.assertRaises(PreflightError):
            self.inspect()

    def test_refuses_replaced_boot_inputs_during_link_and_final_provider_reads(self):
        for role in (self.lab.analysis, self.lab.simulator):
            policy = role.boot
            original = self.boot[policy]
            for field in ("kernel", "initrd", "directory"):
                if field == "directory":
                    altered = replace(original, directory_inode=original.directory_inode + 1)
                else:
                    before = getattr(original, field)
                    altered = replace(original, **{field: replace(before, inode=before.inode + 1)})

                def change_at_final_provider(*args, **kwargs):
                    if self.provider.call_count == 2:
                        self.boot[policy] = altered
                    return self.pair.provider

                def change_at_link(*args, **kwargs):
                    self.boot[policy] = altered
                    return self.pair.before

                for stage in ("link", "provider"):
                    with self.subTest(role=role.lab_id, field=field, stage=stage):
                        self.provider.reset_mock()
                        self.boot[policy] = original
                        self.link.side_effect = change_at_link if stage == "link" else None
                        self.provider.side_effect = change_at_final_provider if stage == "provider" else None
                        with self.assertRaisesRegex(PreflightError, "boot artifact"):
                            self.inspect()
                        self.assertEqual(self.provider.call_count, 2)
                        self.assertFalse(self.held)
                self.boot[policy] = original

    @skipUnless(sys.platform == "linux", "requires Linux boot file descriptors")
    def test_rechecks_linux_file_and_directory_pins_after_the_final_provider_read(self):
        # The provider's two serial mounts are scripted. Each role holds real
        # descriptors for a separate private directory throughout inspection.
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        directories = {role.boot: root / role.lab_id for role in (self.lab.analysis, self.lab.simulator)}
        contents = {"kernel": KERNEL, "initrd": INITRD}
        for directory in directories.values():
            directory.mkdir(mode=0o700)
            for name, data in contents.items():
                (directory / name).write_bytes(data)
                (directory / name).chmod(0o444)

        @contextmanager
        def open_local(policy, qemu_uid, *, check_budget):
            local = boot_policy(directories[policy].as_posix(), os.geteuid())
            with _open_boot_artifacts(local, qemu_uid, check_budget=check_budget) as pins:
                yield replace(pins, receipt=self.boot[policy])

        self.files.side_effect = open_local
        self.inspect()
        for directory in directories.values():
            for entry in ("kernel", "initrd", "directory"):
                with self.subTest(role=directory.name, entry=entry):
                    def substitute(*args, **kwargs):
                        if self.provider.call_count == 2:
                            if entry == "directory":
                                directory.rename(root / (directory.name + "-retained"))
                                directory.mkdir(mode=0o700)
                            else:
                                replacement = directory / "replacement"
                                replacement.write_bytes(contents[entry])
                                replacement.chmod(0o444)
                                replacement.replace(directory / entry)
                        return self.pair.provider

                    self.provider.reset_mock()
                    self.provider.side_effect = substitute
                    with self.assertRaisesRegex(BootArtifactError, "boot artifact .*changed during inspection"):
                        self.inspect()
                    self.assertEqual(self.provider.call_count, 2)
                    if entry == "directory":
                        directory.rmdir()
                        (root / (directory.name + "-retained")).rename(directory)

    def test_unavailable_final_serial_directory_releases_both_boot_pins(self):
        self.serial_directories.side_effect = (None, None, None, SmokeDefinitionError("Changed serial directory"))
        with self.assertRaisesRegex(PreflightError, "Changed serial directory"):
            self.inspect()
        self.assertEqual(self.provider.call_count, 2)
        self.assertFalse(self.held)
        self.close_executable.assert_called_once()

    def test_both_roles_refuse_disk_revision_changes_after_the_link_check(self):
        for role in (self.lab.analysis, self.lab.simulator):
            for field in ("group_gid", "mode", "modified_ns", "changed_ns"):
                first = self.storage[role.binding]
                revision = replace(first.revision, **{field: getattr(first.revision, field) ^ 1})
                self.link.reset_mock()

                def inspect_disk(binding, _policy):
                    if binding == role.binding and self.link.called:
                        return replace(first, revision=revision)
                    return self.storage[binding]

                self.disks.side_effect = inspect_disk
                with self.subTest(role=role.lab_id, field=field), self.assertRaisesRegex(PreflightError, "paired disk changed"):
                    self.inspect()
                self.assertFalse(self.held)

    def test_refuses_disk_extent_change_after_first_valid_offline_sample(self):
        target = self.lab.simulator.binding
        read_once = False

        def read_disk(binding, _policy):
            nonlocal read_once
            reviewed = self.storage[binding]
            if binding == target:
                if read_once:
                    return replace(reviewed, file_bytes=reviewed.file_bytes + 4096)
                read_once = True
            return reviewed

        self.disks.side_effect = read_disk
        with self.assertRaises(PreflightError):
            self.inspect()
        self.assertEqual(self.disks.call_count, 4)

    def test_link_collector_refusal_leaves_no_successful_receipt(self):
        self.link.side_effect = LinkTopologyError("scripted classic qdisc observation unavailable")
        with self.assertRaisesRegex(LinkTopologyError, "qdisc observation unavailable"):
            self.inspect()
        self.link.assert_called_once()
