# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import PurePosixPath
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import smoke_admission as admission
from chameleon.boot_artifacts import BootArtifactPin, BootArtifactReceipt, BootArtifactsPolicy, BootArtifactsReceipt
from chameleon.console_capture import ConsoleCaptureError, LogIdentity
from chameleon.controller import Budget
from chameleon.probe_profile import validate_probe_from_baseline
from chameleon.qemu_runtime import QemuProcessPolicy, QemuRuntimeFacts
from chameleon.virtlogd import VirtlogdFacts, VirtlogdPolicy
from chameleon.virtualization import LabBinding, PreflightError
from test_probe_profile import INACTIVE, INITRD, KERNEL, OUTPUT, PAUSED
from test_virtualization import DOMAIN_XML, PAUSED_INFO, SNAPSHOT_XML, binding_data


RUN = "a" * 32
UID = 100
BINDING = LabBinding.from_mapping(binding_data(DOMAIN_XML, SNAPSHOT_XML))
DIRECTORY = str(PurePosixPath(KERNEL).parent)
KERNEL_PIN = BootArtifactPin(KERNEL, UID, "1" * 64)
INITRD_PIN = BootArtifactPin(INITRD, UID, "2" * 64)
BOOT_POLICY = BootArtifactsPolicy(DIRECTORY, UID, KERNEL_PIN, INITRD_PIN)
BOOT = BootArtifactsReceipt(
    DIRECTORY, 1, 2, UID, UID, 0o711,
    BootArtifactReceipt(KERNEL, 1, 3, UID, UID, 0o444, 100, KERNEL_PIN.sha256, 134, 134),
    BootArtifactReceipt(INITRD, 1, 4, UID, UID, 0o444, 150, INITRD_PIN.sha256, 134, 134),
)
LOGGER = VirtlogdFacts(333, 1234, 1, 2, "3" * 64, "4" * 64)
QEMU = QemuRuntimeFacts(
    BINDING.domain_uuid, "chameleon-analysis", 7, 777, 4321, UID, f"libvirt-{BINDING.domain_uuid} (enforce)",
    "/usr/bin/qemu-system-x86_64", "5" * 64, 0, 41,
)
ENROLLED = admission.SmokeEnrollment(
    RUN, BINDING, DOMAIN_XML, sha256(INACTIVE).hexdigest(), BOOT_POLICY,
    BOOT, QemuProcessPolicy(UID), VirtlogdPolicy(LOGGER.binary_sha256), LOGGER, OUTPUT, LogIdentity(1, 5),
)


@dataclass(frozen=True)
class _AlternateLogFacts:
    mount_id: int


class PausedSmokeAdmissionTests(unittest.TestCase):
    def run_gate(
        self, *, enrolled=ENROLLED, run=RUN, active=PAUSED, final=PAUSED,
        snapshot_name=BINDING.snapshot_name, boot=BOOT, log=LOGGER, last_qemu=QEMU, console_error=None,
        inspect_log=None,
    ):
        argv = []
        snapshot_name = snapshot_name.encode("ascii")
        replies = iter((
            PAUSED_INFO, b"paused (user)\n", snapshot_name, INACTIVE, SNAPSHOT_XML, active,
            PAUSED_INFO, b"paused (user)\n", snapshot_name + b"\n", INACTIVE, SNAPSHOT_XML, final,
        ))

        def runner(arguments, _limit):
            argv.append(arguments)
            self.assertIn("--readonly", arguments)
            self.assertIn(BINDING.domain_uuid, arguments)
            return next(replies)

        with (
            patch.object(admission, "inspect_qemu_runtime", side_effect=(QEMU, last_qemu)) as runtime,
            patch("chameleon.boot_artifacts._inspect_boot_artifacts", return_value=boot),
            patch.object(admission, "inspect_virtlogd", return_value=log) as default_log,
            patch.object(admission, "verify_empty_console", side_effect=console_error) as console,
        ):
            budget = Budget(run, monotonic() + 5)
            observer = admission.PausedSmokeAdmission(runner)
            if inspect_log is None:
                actual = observer.check(enrolled, budget)
                default_log.assert_called_once_with(enrolled.log_policy)
            else:
                actual = observer._check(enrolled, budget, validate_profile=validate_probe_from_baseline,
                                         inspect_runtime=runtime, inspect_log=inspect_log)
                inspect_log.assert_called_once_with(budget)
                default_log.assert_not_called()
            self.assertEqual(len(argv), 12)
            self.assertEqual(runtime.call_count, 2)
            self.assertEqual(runtime.call_args.kwargs["active_id"], QEMU.active_id)
            self.assertEqual(console.call_args.kwargs["directory_identity"], LogIdentity(1, 2))
            return actual

    def test_check_binds_same_run_and_brackets_with_read_only_queries(self):
        receipt = self.run_gate()
        self.assertEqual((receipt.run_id, receipt.binding_sha256, receipt.qemu),
                         (RUN, BINDING.sha256, QEMU))
        self.assertEqual(receipt.active_xml_sha256, sha256(PAUSED).hexdigest())
        self.assertEqual(receipt.output_identity, ENROLLED.output_identity)

    def test_alternate_logging_observation_matches_its_typed_enrollment_under_the_stage_budget(self):
        expected = _AlternateLogFacts(31)
        enrolled = replace(ENROLLED, log_policy="alternate-policy", log=expected)
        log_observer = Mock(return_value=expected)
        self.assertEqual(self.run_gate(enrolled=enrolled, inspect_log=log_observer).log, expected)
        for changed in (_AlternateLogFacts(32), LOGGER, None):
            with self.subTest(changed=changed), self.assertRaisesRegex(PreflightError, "Logging identity or bounds changed"):
                self.run_gate(enrolled=enrolled, inspect_log=Mock(return_value=changed))
        with self.assertRaisesRegex(PreflightError, "requires an observer"):
            self.run_gate(enrolled=enrolled)

    def test_rejects_another_run_or_directory_and_stale_provider_facts(self):
        for args, detail in (
            ({"run": "b" * 32}, "current durable run"),
            ({"enrolled": replace(ENROLLED, output_path="/elsewhere/console.log")}, "artifact directory"),
            ({"snapshot_name": "another-snapshot"}, "not the current snapshot"),
            ({"boot": replace(BOOT, directory_inode=30)}, "Boot file identities"),
            ({"log": replace(LOGGER, pid=999)}, "Virtlogd identity"),
            ({"last_qemu": replace(QEMU, start_ticks=9876)}, "changed during admission"),
            ({"final": PAUSED + b"\n"}, "changed during admission"),
            ({"console_error": ConsoleCaptureError("rotated")}, "output-only console"),
        ):
            with self.subTest(args=args), self.assertRaisesRegex(PreflightError, detail):
                self.run_gate(**args)

    def test_rejects_missing_time_bound_before_querying_provider(self):
        def runner(*_args):
            self.fail("Unbounded check reached the provider")

        with self.assertRaisesRegex(PreflightError, "finite stage deadline"):
            admission.PausedSmokeAdmission(runner).check(ENROLLED, Budget(RUN, float("inf")))
