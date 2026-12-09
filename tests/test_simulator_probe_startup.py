# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from time import monotonic
import unittest
from unittest.mock import Mock, call, patch

from chameleon import simulator_probe_admission as admission
from chameleon.console_capture import ActiveConsolePrefix, LogIdentity
from chameleon.controller import Budget, RunCancelled
from chameleon.qemu_runtime import QemuProcessPolicy
from chameleon.simulator_boot import SimulatorImageReceipt, enroll_simulator_boot
from chameleon.simulator_console import SimulatorConsoleError, SimulatorConsolePoll, find_simulator_readiness
from chameleon.simulator_readiness import encode_simulator_readiness
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.virtlogd import VirtlogdPolicy
from chameleon.virtualization import PreflightError
from chameleon.worlds import load_world
from test_simulator_probe_admission import (
    BASELINE, BINDING, BOOT, BOOT_POLICY, CONSOLE, CONSOLE_IDENTITY, INFO, INITRD, INACTIVE, KERNEL,
    LOGGER, NAME, PAUSED, RUN, RUNTIME, SNAPSHOT, UID,
)
from test_simulator_readiness import TCP_TRANSACTION, UDP_TRANSACTION, dns_reply, http_reply


RUNNING_INFO = INFO.replace(b"paused", b"running")
RUNNING_REASON = b"running (unpaused)\n"


def running_replies(*, info=RUNNING_INFO, reason=RUNNING_REASON, inactive=INACTIVE, snapshot=SNAPSHOT,
                    active=PAUSED, current=None):
    name = BINDING.snapshot_name.encode() + b"\n" if current is None else current
    return info, reason, name, inactive, snapshot, active


class SimulatorProbeStartupTests(unittest.TestCase):
    def setUp(self):
        world = load_world(Path(__file__).resolve().parents[1] / "examples" / "ghost-internet.v1.json")
        boot = enroll_simulator_boot(world, SimulatorProviderPins("a" * 64, "b" * 64))
        image = SimulatorImageReceipt(
            busybox_sha256="3" * 64, runtime_manifest_sha256="4" * 64, enrollment_sha256=boot.sha256,
            init_sha256="5" * 64, runtime_files=5, runtime_bytes=100,
            archive_sha256=BOOT.initrd.sha256, archive_bytes=BOOT.initrd.file_bytes,
        )
        self.enrolled = admission.SimulatorProbeEnrollment(
            run_id=RUN, binding=BINDING, baseline_xml=BASELINE, inactive_sha256=sha256(INACTIVE).hexdigest(),
            boot_policy=BOOT_POLICY, boot=BOOT, qemu_policy=QemuProcessPolicy(UID),
            log_policy=VirtlogdPolicy(LOGGER.binary_sha256), log=LOGGER, output_path=CONSOLE,
            output_identity=CONSOLE_IDENTITY, simulator_boot=boot, image=image,
        )
        self.paused = admission.PausedSimulatorProbeFacts(
            run_id=RUN, binding_sha256=BINDING.sha256, active_xml_sha256=sha256(PAUSED).hexdigest(),
            qemu=RUNTIME, boot=BOOT, log=LOGGER, output_identity=CONSOLE_IDENTITY,
            enrollment_sha256=boot.sha256, world_sha256=world.sha256, configuration_sha256=boot.configuration_sha256,
            inactive_xml_sha256=self.enrolled.inactive_sha256,
        )
        self.budget = Budget(RUN, monotonic() + 5)
        self.pending = self.console_observation(b"simulator startup\n")
        self.calls = Mock()
        self.runner = Mock()
        self.calls.attach_mock(self.runner, "provider")
        self.startup = admission.SimulatorProbeStartup(self.runner)
        for name, function in (
            ("runtime", "inspect_simulator_probe_runtime"),
            ("logger", "inspect_virtlogd"),
            ("console", "poll_simulator_readiness"),
        ):
            observer = patch.object(admission, function, autospec=True)
            mocked = observer.start()
            self.addCleanup(observer.stop)
            setattr(self, name, mocked)
            self.calls.attach_mock(mocked.mock, name)

    def console_observation(self, data):
        world = self.enrolled.simulator_boot.world
        return SimulatorConsolePoll(
            RUN, world.sha256, ActiveConsolePrefix(CONSOLE_IDENTITY, len(data), data),
            find_simulator_readiness(data, world=world),
        )

    def arrange(self, *, first=None, second=None, runtime=(RUNTIME, RUNTIME), logger=(LOGGER, LOGGER)):
        self.calls.reset_mock()
        self.runner.side_effect = (first or running_replies()) + (second or running_replies())
        self.runtime.side_effect = runtime
        self.logger.side_effect = logger
        self.console.return_value = self.pending

    def test_poll_brackets_console_with_exact_read_only_provider_and_process_checks(self):
        self.arrange()
        result = self.startup.poll(self.enrolled, self.paused, self.budget)
        self.assertEqual(result, admission.SimulatorProbeStartupPoll(self.paused, self.pending))
        self.assertIsNone(result.console.ready)
        self.console.assert_called_once_with(
            Path(CONSOLE), run_id=RUN, world=self.enrolled.simulator_boot.world, expected_identity=CONSOLE_IDENTITY,
            directory_identity=LogIdentity(1, 2), owner_uid=UID, budget=self.budget, previous=None,
        )
        runtime = call(BINDING, domain_name=NAME, active_id=RUNTIME.active_id, kernel_path=KERNEL, initrd_path=INITRD,
                       policy=self.enrolled.qemu_policy)
        self.assertEqual(self.runtime.call_args_list, [runtime, runtime])
        self.assertEqual(self.logger.call_args_list, [call(self.enrolled.log_policy)] * 2)
        prefix = ("/usr/bin/virsh", "--connect", "qemu:///system", "--readonly", "--no-pkttyagent", "--quiet")
        commands = (
            ("dominfo", ()), ("domstate", ("--reason",)), ("snapshot-current", ("--name",)),
            ("dumpxml", ("--inactive",)), ("snapshot-dumpxml", ("--snapshotname", BINDING.snapshot_name)),
            ("dumpxml", ()),
        )
        self.assertEqual([observed.args[0] for observed in self.runner.call_args_list], [
            (*prefix, command, "--domain", BINDING.domain_uuid, *options)
            for command, options in (*commands, *commands)
        ])
        ordered = [entry[0] for entry in self.calls.mock_calls]
        midpoint = ordered.index("console")
        for half in (ordered[:midpoint], ordered[midpoint + 1:]):
            self.assertCountEqual(half, ["provider"] * 6 + ["runtime", "logger"])

    def test_propagates_previous_console_from_same_paused_receipt_and_preserves_ready_result(self):
        self.arrange()
        first = self.startup.poll(self.enrolled, self.paused, self.budget)
        self.arrange()
        frame = encode_simulator_readiness(
            self.enrolled.simulator_boot.world, dns_udp=dns_reply(UDP_TRANSACTION), dns_tcp=dns_reply(TCP_TRANSACTION),
            http=http_reply(200),
        )
        ready = self.console_observation(self.pending.prefix.data + frame)
        self.console.return_value = ready
        second = self.startup.poll(self.enrolled, self.paused, self.budget, previous=first)
        self.assertIs(self.console.call_args.kwargs["previous"], first.console)
        self.assertIs(second.console, ready)
        self.assertEqual(second.console.ready.readiness.world_sha256, self.paused.world_sha256)

    def test_rejects_wrong_previous_receipt_and_mismatched_enrollment_before_provider_reads(self):
        other = replace(self.paused, qemu=replace(RUNTIME, start_ticks=RUNTIME.start_ticks + 1))
        examples = {
            "stale previous receipt": (self.enrolled, self.budget, admission.SimulatorProbeStartupPoll(other, self.pending)),
            "wrong run budget": (self.enrolled, Budget("f" * 32, self.budget.deadline), None),
            "infinite deadline": (self.enrolled, Budget(RUN, float("inf")), None),
            "wrong console identity": (replace(self.enrolled, output_identity=LogIdentity(1, 999)), self.budget, None),
            "wrong console pathname": (replace(self.enrolled, output_path=f"/elsewhere/simulator-{RUN}.log"), self.budget, None),
            "wrong image extent": (replace(self.enrolled, image=replace(self.enrolled.image, archive_bytes=1)), self.budget, None),
            "repinned inactive XML": (replace(self.enrolled, inactive_sha256="f" * 64), self.budget, None),
        }
        for detail, (enrolled, budget, previous) in examples.items():
            with self.subTest(detail=detail), self.assertRaises(PreflightError):
                self.startup.poll(enrolled, self.paused, budget, previous=previous)
        self.runner.assert_not_called()
        self.runtime.assert_not_called()
        self.console.assert_not_called()

    def test_refuses_nonrunning_or_changed_provider_definition_before_reading_console(self):
        for first in (
            running_replies(info=INFO),
            running_replies(reason=b"running (booted)\n"),
            running_replies(info=RUNNING_INFO.replace(b"Id:             7", b"Id:             8")),
            running_replies(current=b"other-snapshot\n"),
            running_replies(active=PAUSED + b"\n"),
            running_replies(inactive=INACTIVE + b"\n"),
            running_replies(snapshot=SNAPSHOT + b"\n"),
        ):
            with self.subTest(first=first[0:3]), self.assertRaises(PreflightError):
                self.arrange(first=first)
                self.startup.poll(self.enrolled, self.paused, self.budget)
            self.console.assert_not_called()

    def test_refuses_runtime_or_logger_drift_on_either_side_of_the_read(self):
        runtime = replace(RUNTIME, start_ticks=RUNTIME.start_ticks + 1)
        logger = replace(LOGGER, pid=LOGGER.pid + 1)
        cases = (
            (0, {"runtime": (runtime, RUNTIME)}), (0, {"logger": (logger, LOGGER)}),
            (1, {"runtime": (RUNTIME, runtime)}), (1, {"logger": (LOGGER, logger)}),
        )
        for console_calls, observers in cases:
            with self.subTest(console_calls=console_calls, observer=tuple(observers)), self.assertRaises(PreflightError):
                self.arrange(**observers)
                self.startup.poll(self.enrolled, self.paused, self.budget)
            self.assertEqual(self.console.call_count, console_calls)

    def test_rejects_provider_drift_after_reading_console(self):
        for final in (running_replies(reason=b"paused (user)\n"), running_replies(active=PAUSED + b"\n")):
            with self.subTest(reason=final[1]), self.assertRaises(PreflightError):
                self.arrange(second=final)
                self.startup.poll(self.enrolled, self.paused, self.budget)
            self.console.assert_called_once()

    def test_maps_console_read_error_and_preserves_cancellation(self):
        for problem, expected in ((SimulatorConsoleError("rewritten prefix"), PreflightError),
                                  (RunCancelled("cancelled"), RunCancelled)):
            self.arrange()
            self.console.side_effect = problem
            with self.subTest(error=type(problem)), self.assertRaises(expected):
                self.startup.poll(self.enrolled, self.paused, self.budget)
            self.console.assert_called_once()
            self.assertEqual(self.runner.call_count, 6)
