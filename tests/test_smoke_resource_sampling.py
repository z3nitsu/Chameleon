# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from pathlib import Path
import subprocess
import sys
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import smoke_resource_sampling as sampling
from chameleon.controller import Budget, ContainmentRejected, RunCancelled
from chameleon.qemu_resource_capture import (
    MAX_QEMU_RESOURCE_SAMPLES, MAX_QEMU_RESOURCE_STAT_BYTES, QEMU_RESOURCE_COLLECTOR, normalize_qemu_resource_capture,
)
from chameleon.qemu_runtime import _start_ticks
from chameleon.smoke_evidence import SmokeResourceWriteError
from chameleon.smoke_journal import ProcessGeneration
from test_qemu_resource_capture import PID, RUN, START, observation


PROCESS = ProcessGeneration(7, PID, START)


class SmokeResourceSamplingTests(unittest.TestCase):
    def setUp(self):
        self.cancelled = Event()
        self.budget = Budget(RUN, monotonic() + 30, self.cancelled)
        self.stage = Mock()
        self.sample = sampling.resource_sampler(self.budget, self.stage, expected=PROCESS)

    def test_requires_a_paused_process_pin(self):
        with self.assertRaises(ContainmentRejected):
            sampling.resource_sampler(self.budget, self.stage, expected=None)

    def test_rejects_foreign_generation_before_first_read_and_while_throttled(self):
        with (
            patch.object(sampling, "inspect_qemu_resources", return_value=observation()) as reader,
            patch.object(sampling, "monotonic_ns", side_effect=(10, 11, 12)),
        ):
            with self.assertRaises(ContainmentRejected):
                self.sample(replace(PROCESS, pid=PID + 1))
            reader.assert_not_called()
            self.sample(PROCESS)
            self.sample(PROCESS)
            for changed in (replace(PROCESS, active_id=8), replace(PROCESS, start_ticks=START + 1)):
                with self.subTest(changed=changed), self.assertRaises(ContainmentRejected):
                    self.sample(changed)
            reader.assert_called_once_with(pid=PID, start_ticks=START)
            self.stage.assert_called_once()

    def test_cap_stops_reads_but_keeps_checking_the_admitted_generation(self):
        ticks = (n * 1_000_000_000 for n in range(2 * MAX_QEMU_RESOURCE_SAMPLES))
        with (
            patch.object(sampling, "inspect_qemu_resources", return_value=observation()) as reader,
            patch.object(sampling, "monotonic_ns", side_effect=ticks),
        ):
            for _ in range(MAX_QEMU_RESOURCE_SAMPLES + 1):
                self.sample(PROCESS)
            with self.assertRaises(ContainmentRejected):
                self.sample(replace(PROCESS, start_ticks=START + 1))
        self.assertEqual(reader.call_count, MAX_QEMU_RESOURCE_SAMPLES)
        self.assertEqual(self.stage.call_count, MAX_QEMU_RESOURCE_SAMPLES)
        run, raw = self.stage.call_args.args
        self.assertEqual(run, RUN)
        events = normalize_qemu_resource_capture(raw, experiment_id=RUN, artifact_id=QEMU_RESOURCE_COLLECTOR.id)
        self.assertEqual(len(events), MAX_QEMU_RESOURCE_SAMPLES)

    def test_lost_stage_acknowledgement_never_disables_the_generation_check(self):
        self.stage.side_effect = SmokeResourceWriteError("write acknowledgement unavailable")
        with patch.object(sampling, "inspect_qemu_resources", return_value=observation()) as reader:
            self.sample(PROCESS)
            self.sample(PROCESS)
            with self.assertRaises(ContainmentRejected):
                self.sample(replace(PROCESS, pid=PID + 1))
            reader.assert_called_once()
            self.stage.assert_called_once()

    def test_cancellation_after_observation_prevents_staging(self):
        def cancel(**kwargs):
            self.cancelled.set()
            return observation()

        with patch.object(sampling, "inspect_qemu_resources", side_effect=cancel), self.assertRaises(RunCancelled):
            self.sample(PROCESS)
        self.stage.assert_not_called()

    def test_never_stages_an_observation_from_a_reused_pid(self):
        with patch.object(sampling, "inspect_qemu_resources", return_value=observation(start=START + 1)):
            self.sample(PROCESS)
        self.stage.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux" and sys.maxsize > 2**32, "requires local 64-bit Linux procfs")
    def test_samples_a_live_child_and_rejects_stale_start_ticks(self):
        # The child exits when the pipe closes, with a deadline if the parent stops responding.
        command = [sys.executable, "-I", "-B", "-S", "-c", "import select, sys; select.select([sys.stdin], [], [], 10)"]
        with subprocess.Popen(command, stdin=subprocess.PIPE) as child:
            with Path(f"/proc/{child.pid}/stat").open("rb") as stream:
                started = _start_ticks(stream.read(MAX_QEMU_RESOURCE_STAT_BYTES + 1), child.pid)
            admitted = ProcessGeneration(1, child.pid, started)
            stale = replace(admitted, start_ticks=started + 1)
            sampling.resource_sampler(self.budget, self.stage, expected=stale)(stale)
            self.stage.assert_not_called()
            sampling.resource_sampler(self.budget, self.stage, expected=admitted)(admitted)
            self.stage.assert_called_once()
            run, raw = self.stage.call_args.args
            self.assertEqual(run, RUN)
            event, = normalize_qemu_resource_capture(raw, experiment_id=RUN, artifact_id=QEMU_RESOURCE_COLLECTOR.id)
            ref = event.raw_ref
            self.assertIn(f"{child.pid} (".encode("ascii"), raw[ref.offset:ref.offset + ref.length])
        self.assertEqual(child.returncode, 0)


if __name__ == "__main__":
    unittest.main()
