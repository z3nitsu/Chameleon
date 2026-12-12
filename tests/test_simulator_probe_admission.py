# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from time import monotonic
import unittest
from unittest.mock import Mock, call, patch

from chameleon import simulator_probe_admission as admission, smoke_admission
from chameleon.console_capture import ConsoleCaptureError, LogIdentity
from chameleon.controller import Budget
from chameleon.probe_profile import PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_runtime import QemuProcessPolicy
from chameleon.simulator_boot import SimulatorImageReceipt, enroll_simulator_boot
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.virtlogd import VirtlogdPolicy
from chameleon.virtualization import LabBinding, PreflightError
from chameleon.worlds import load_world
from test_probe_profile import INITRD, KERNEL, OUTPUT, SIMULATOR_INACTIVE, SIMULATOR_PAUSED, change
from test_smoke_admission import BOOT, BOOT_POLICY, DIRECTORY, LOGGER, QEMU, UID
from test_virtualization import DOMAIN_XML, PAUSED_INFO, SNAPSHOT_XML, binding_data


RUN = "e" * 32
NAME = "chameleon-simulator-test"
CONSOLE = f"{DIRECTORY}/simulator-{RUN}.log"
CONSOLE_IDENTITY = LogIdentity(1, 5)
BASELINE = DOMAIN_XML.replace(b"chameleon-analysis", NAME.encode())
SNAPSHOT = SNAPSHOT_XML.replace(DOMAIN_XML, BASELINE)
BINDING = LabBinding.from_mapping(binding_data(BASELINE, SNAPSHOT))
INFO = PAUSED_INFO.replace(b"chameleon-analysis", NAME.encode())
RUNTIME = replace(QEMU, domain_name=NAME)
PAUSE_REASON = b"paused (user)\n"


def simulator_xml(xml):
    return xml.replace(b"chameleon-analysis", NAME.encode()).replace(OUTPUT.encode(), CONSOLE.encode())


INACTIVE = simulator_xml(SIMULATOR_INACTIVE)
PAUSED = simulator_xml(SIMULATOR_PAUSED)


class PausedSimulatorProbeAdmissionTests(unittest.TestCase):
    def setUp(self):
        world = load_world(Path(__file__).resolve().parents[1] / "examples" / "ghost-internet.v1.json")
        self.simulator_boot = enroll_simulator_boot(world, SimulatorProviderPins("a" * 64, "b" * 64))
        self.image = SimulatorImageReceipt(
            busybox_sha256="3" * 64, runtime_manifest_sha256="4" * 64,
            enrollment_sha256=self.simulator_boot.sha256, init_sha256="5" * 64,
            runtime_files=5, runtime_bytes=100, archive_sha256=BOOT.initrd.sha256,
            archive_bytes=BOOT.initrd.file_bytes,
        )
        self.enrolled = admission.SimulatorProbeEnrollment(
            run_id=RUN, binding=BINDING, baseline_xml=BASELINE, inactive_sha256=sha256(INACTIVE).hexdigest(),
            boot_policy=BOOT_POLICY, boot=BOOT, qemu_policy=QemuProcessPolicy(UID),
            log_policy=VirtlogdPolicy(LOGGER.binary_sha256), log=LOGGER,
            output_path=CONSOLE, output_identity=CONSOLE_IDENTITY, simulator_boot=self.simulator_boot, image=self.image,
        )
        self.runner = Mock()
        probes = (
            (admission, "inspect_simulator_probe_runtime", "runtime"),
            (smoke_admission, "inspect_virtlogd", "logger"),
            (smoke_admission, "verify_empty_console", "console"),
        )
        for module, function, attribute in probes:
            observer = patch.object(module, function, autospec=True)
            setattr(self, attribute, observer.start())
            self.addCleanup(observer.stop)
        boot_reader = patch("chameleon.boot_artifacts._inspect_boot_artifacts", autospec=True)
        self.boot_reader = boot_reader.start()
        self.addCleanup(boot_reader.stop)
        self.boot_reader.return_value = BOOT
        self.logger.return_value = LOGGER

    def observe(self, *, inactive=INACTIVE, active=PAUSED, last_active=None, last_runtime=RUNTIME,
                last_pause=PAUSE_REASON):
        current = BINDING.snapshot_name.encode()
        self.runner.side_effect = (
            INFO, PAUSE_REASON, current, inactive, SNAPSHOT, active,
            INFO, last_pause, current + b"\n", inactive, SNAPSHOT, active if last_active is None else last_active,
        )
        self.runtime.side_effect = (RUNTIME, last_runtime)
        enrolled = replace(self.enrolled, inactive_sha256=sha256(inactive).hexdigest())
        return admission.PausedSimulatorProbeAdmission(self.runner).check(enrolled, Budget(RUN, monotonic() + 5))

    def test_read_only_bracket_and_receipt_bind_role_world_and_physical_identities(self):
        facts = self.observe()
        self.assertIsInstance(facts, admission.PausedSimulatorProbeFacts)
        self.assertEqual(facts.run_id, RUN)
        self.assertEqual(facts.binding_sha256, BINDING.sha256)
        self.assertEqual(facts.enrollment_sha256, self.simulator_boot.sha256)
        self.assertEqual(facts.world_sha256, self.simulator_boot.world.sha256)
        self.assertEqual(facts.configuration_sha256, self.simulator_boot.configuration_sha256)
        self.assertEqual(facts.active_xml_sha256, sha256(PAUSED).hexdigest())
        self.assertEqual(facts.qemu, RUNTIME)
        self.assertEqual(facts.boot, BOOT)
        self.assertEqual(facts.log, LOGGER)
        self.assertEqual(facts.output_identity, CONSOLE_IDENTITY)

        prefix = ("/usr/bin/virsh", "--connect", "qemu:///system", "--readonly", "--no-pkttyagent", "--quiet")
        queries = (
            ("dominfo", (), 8192),
            ("domstate", ("--reason",), 8192),
            ("snapshot-current", ("--name",), 8192),
            ("dumpxml", ("--inactive",), 256 * 1024),
            ("snapshot-dumpxml", ("--snapshotname", BINDING.snapshot_name), 256 * 1024),
            ("dumpxml", (), 256 * 1024),
        )
        self.assertEqual(self.runner.call_args_list, [
            call((*prefix, command, "--domain", BINDING.domain_uuid, *options), limit)
            for command, options, limit in (*queries, *queries)
        ])
        runtime_call = call(
            BINDING, domain_name=NAME, active_id=RUNTIME.active_id, kernel_path=KERNEL, initrd_path=INITRD,
            policy=self.enrolled.qemu_policy,
        )
        self.assertEqual(self.runtime.call_args_list, [runtime_call, runtime_call])
        self.boot_reader.assert_called_once_with(BOOT_POLICY, RUNTIME.uid)
        self.logger.assert_called_once_with(self.enrolled.log_policy)
        self.console.assert_called_once_with(
            Path(CONSOLE), expected_identity=CONSOLE_IDENTITY, directory_identity=LogIdentity(1, 2), owner_uid=UID,
            qemu_uid=None,
        )

    def test_rejects_wrong_run_console_or_boot_enrollment_before_queries(self):
        future = monotonic() + 5
        examples = (
            (self.enrolled, Budget("f" * 32, future)),
            (replace(self.enrolled, run_id="short"), Budget("short", future)),
            (self.enrolled, Budget(RUN, float("inf"))),
            (replace(self.enrolled, output_path=f"{DIRECTORY}/blackout-{RUN}.log"), Budget(RUN, future)),
            (replace(self.enrolled, output_path=f"{DIRECTORY}/simulator-{'f' * 32}.log"), Budget(RUN, future)),
            (replace(self.enrolled, output_path=f"/elsewhere/simulator-{RUN}.log"), Budget(RUN, future)),
            (replace(self.enrolled, simulator_boot=self.simulator_boot.canonical_json), Budget(RUN, future)),
        )
        gate = admission.PausedSimulatorProbeAdmission(self.runner)
        for enrolled, budget in examples:
            with self.subTest(enrolled_path=enrolled.output_path, run=budget.run_id), self.assertRaises(PreflightError):
                gate.check(enrolled, budget)
        self.runner.assert_not_called()
        self.runtime.assert_not_called()

    def test_rejects_missing_or_mismatched_image_receipt_before_queries(self):
        alternate = enroll_simulator_boot(self.simulator_boot.world, SimulatorProviderPins("c" * 64, "b" * 64))
        self.assertEqual(alternate.world.sha256, self.simulator_boot.world.sha256)
        self.assertNotEqual(alternate.sha256, self.simulator_boot.sha256)
        images = {
            "different provider pins for the same world": replace(self.image, enrollment_sha256=alternate.sha256),
            "kernel digest used in place of initrd digest": replace(self.image, archive_sha256=BOOT.kernel.sha256),
            "different archive extent": replace(self.image, archive_bytes=BOOT.initrd.file_bytes + 1),
            "missing receipt": None,
            "untyped receipt": asdict(self.image),
        }
        wrong_measured_initrd = replace(BOOT, initrd=replace(BOOT.initrd, sha256=BOOT.kernel.sha256))
        enrollments = {reason: replace(self.enrolled, image=image) for reason, image in images.items()}
        enrollments["measured digest differs from the verified pin"] = replace(self.enrolled, boot=wrong_measured_initrd)
        gate = admission.PausedSimulatorProbeAdmission(self.runner)
        for reason, enrolled in enrollments.items():
            with self.subTest(reason=reason), self.assertRaises(PreflightError):
                gate.check(enrolled, Budget(RUN, monotonic() + 5))
        self.runner.assert_not_called()
        self.runtime.assert_not_called()
        self.boot_reader.assert_not_called()

    def test_rejects_wrong_role_cmdline_even_when_inactive_bytes_are_pinned(self):
        blackout = PROBE_KERNEL_COMMAND_LINE.encode()
        simulator = blackout + b" chameleon.simulator=probe-v1"
        for invalid in (blackout, simulator + b" extra=1"):
            with self.subTest(command_line=invalid), self.assertRaisesRegex(PreflightError, "cmdline differs"):
                self.observe(inactive=INACTIVE.replace(simulator, invalid))
        self.runtime.assert_not_called()

    def test_rejects_an_active_nic_or_console_outside_the_enrolled_sink(self):
        changed_console = change(
            PAUSED, "devices/console/source", lambda node: node.set("path", "/unreviewed/console.log"),
        )
        added_nic = PAUSED.replace(b"</devices>", b'<interface type="user"/></devices>')
        for active in (changed_console, added_nic):
            with self.assertRaises(PreflightError):
                self.observe(active=active)
        self.runtime.assert_not_called()
        self.console.assert_not_called()

    def test_rejects_changed_kernel_bytes_or_boot_directory_identity(self):
        for observed in (replace(BOOT, kernel=replace(BOOT.kernel, sha256="f" * 64)),
                         replace(BOOT, directory_inode=20)):
            self.boot_reader.return_value = observed
            with self.subTest(boot=observed), self.assertRaises(PreflightError):
                self.observe()
        self.console.assert_not_called()

    def test_rejects_changed_virtlogd_or_unavailable_empty_console(self):
        self.logger.return_value = replace(LOGGER, pid=LOGGER.pid + 1)
        with self.assertRaises(PreflightError):
            self.observe()
        self.console.assert_not_called()

        self.logger.return_value = LOGGER
        self.console.side_effect = ConsoleCaptureError("Console is not empty")
        with self.assertRaises(PreflightError):
            self.observe()

    def test_rejects_changed_qemu_generation_xml_or_pause_state_after_observation(self):
        for observations in (
            {"last_runtime": replace(RUNTIME, start_ticks=RUNTIME.start_ticks + 1)},
            {"last_active": PAUSED + b"\n"},
            {"last_pause": b"paused (migration)\n"},
        ):
            with self.subTest(observations=tuple(observations)), self.assertRaises(PreflightError):
                self.observe(**observations)
