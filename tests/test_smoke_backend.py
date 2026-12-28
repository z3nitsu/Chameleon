# SPDX-License-Identifier: GPL-3.0-or-later

from base64 import b64encode
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon.blackout_profile import (
    BLACKOUT_QUIET_FIXTURE_ID, BLACKOUT_QUIET_FIXTURE_SHA256, BLACKOUT_SMOKE_FIXTURE_ID, QUIET_RECEIPT,
)
from chameleon.controller import CleanupStatus, ContainmentRejected, Controller, EvidenceStatus, Outcome, RunCancelled
from chameleon.events import EventType
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import CoverageStatus
from chameleon.qemu_resource_capture import QEMU_RESOURCE_COLLECTOR
from chameleon.qemu_resources import QemuResourceError
from chameleon.replay import ReplayError, prepare_replay
from chameleon.smoke_admission import PausedSmokeFacts
from chameleon.smoke_backend import SmokeBackend, smoke_replay_resources, smoke_replay_spec, smoke_run_spec
from chameleon.smoke_evidence import SmokeEvidenceStore, SmokeResourceWriteError
from chameleon.smoke_journal import ProcessGeneration
from chameleon.worlds import load_world
from test_qemu_resource_capture import observation as qemu_sample
from test_smoke_admission import BINDING, BOOT, ENROLLED, LOGGER, QEMU
from test_smoke_evidence import PREFIX, WORLD, capture, console


PROCESS = ProcessGeneration(QEMU.active_id, QEMU.pid, QEMU.start_ticks)


class SmokeBackendTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve(strict=True)
        evidence_root = directory / "evidence"
        evidence_root.mkdir()
        self.evidence_root = evidence_root
        self.evidence = SmokeEvidenceStore(evidence_root)
        self.world = load_world(WORLD)
        self.control = Mock()
        self.control.lab = SimpleNamespace(
            lab_id="test-lab", sha256="7" * 64, binding=BINDING, evidence_storage=None, fixture_id=BLACKOUT_SMOKE_FIXTURE_ID,
        )
        self.control.verify_idle.return_value = True
        self.control.prepare_start.side_effect = lambda budget: PausedSmokeFacts(
            budget.run_id, BINDING.sha256, "9" * 64, QEMU, BOOT, LOGGER, ENROLLED.output_identity,
        )
        self.control.wait_for_shutdown.return_value = True
        self.control.capture.return_value = capture(console())
        self.publisher = Mock(wraps=self._after_cleanup)
        self.backend = SmokeBackend(self.control, self.evidence, self.world)
        self.journal = directory / "controller.sqlite3"
        self.controller = Controller(
            self.journal, self.control.lab.lab_id, self.backend,
            lab_binding_sha256=self.control.lab.sha256, publisher=SimpleNamespace(publish_terminal=self.publisher),
        )

    def _after_cleanup(self, record, budget):
        self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
        self.assertTrue(record.publication_pending)
        self.control.reset.assert_called_once()
        return self.evidence.publish_terminal(record, budget)

    def _resource_controller(self, *, world=None, replay_of=None):
        backend = SmokeBackend(self.control, self.evidence, world or self.world,
                               replay_of=replay_of, resource_capture=True)
        return Controller(
            self.journal, self.control.lab.lab_id, backend, lab_binding_sha256=self.control.lab.sha256,
            publisher=SimpleNamespace(publish_terminal=self.publisher),
        )

    def _running_polls(self, count, *, interruption=None):
        def wait(_budget, *, on_running):
            self.control.resume.assert_called_once()
            for _ in range(count):
                on_running(PROCESS)
            if interruption is not None:
                raise interruption
            return True

        self.control.wait_for_shutdown.side_effect = wait

    def test_fixed_smoke_passes_observed_exit_and_publishes_only_after_reset(self):
        record = self.controller.run(smoke_run_spec(self.world))
        self.assertEqual((record.outcome, record.exit_code, record.evidence, record.cleanup, record.pending),
                         (Outcome.COMPLETED, 0, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, False))
        self.publisher.assert_called_once()
        self.control.resume.assert_called_once()
        self.control.capture.assert_called_once()
        self.assertEqual(self.control.capture.call_args.kwargs, {"expected_log": LOGGER})
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        self.assertEqual(bundle.manifest.ended_at, record.end_utc)
        self.assertEqual(len(bundle.verify()), 8)
        self.assertFalse(self.control.wait_for_shutdown.call_args.kwargs.get("on_running"))
        self.assertNotIn((QEMU_RESOURCE_COLLECTOR.id, QEMU_RESOURCE_COLLECTOR.version), bundle.manifest.run.collectors)

    def test_conflicting_guest_exit_is_published_as_partial_after_reset(self):
        self.control.capture.return_value = capture(console(wrapper_exit=1))
        record = self.controller.run(smoke_run_spec(self.world))
        self.assertEqual((record.outcome, record.exit_code, record.evidence, record.pending),
                         (Outcome.FAILED, None, EvidenceStatus.PARTIAL, False))
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        self.assertEqual((bundle.manifest.outcome, bundle.manifest.exit_code), (Outcome.FAILED, None))
        self.assertEqual(len(bundle.verify()), 8)

    def test_world_and_fixture_mismatch_are_rejected_before_libvirt(self):
        for field in ("world_sha256", "fixture_sha256"):
            with self.subTest(field=field):
                spec = replace(smoke_run_spec(self.world), **{field: "0" * 64})
                self.assertEqual(self.controller.run(spec).outcome, Outcome.REJECTED)
        self.assertEqual(self.control.mock_calls, [])
        with self.assertRaises(ContainmentRejected):
            smoke_run_spec(load_world(WORLD.with_name("ghost-internet.v1.json")))

    def test_verified_replay_allocates_distinct_run_and_preserves_source_bytes(self):
        source = self.controller.run(smoke_run_spec(self.world))
        source_path = self.evidence_root / source.run_id
        originals = {path.name: path.read_bytes() for path in source_path.iterdir()}
        original = EvidenceBundle.open(self.evidence_root, source.run_id)
        self.assertNotIn("replay_source_manifest_sha256", original.manifest.run.to_dict())
        plan = prepare_replay(self.evidence_root, source.run_id)
        self.assertEqual(plan.source_manifest_sha256, original.manifest.sha256)
        spec = smoke_replay_spec(plan, self.control.lab)
        self.assertFalse(smoke_replay_resources(plan))
        self.control.reset.reset_mock()
        reopened = Controller(
            self.journal, self.control.lab.lab_id,
            SmokeBackend(self.control, self.evidence, plan.world, replay_of=source.run_id,
                         replay_source_manifest_sha256=plan.source_manifest_sha256),
            lab_binding_sha256=self.control.lab.sha256, publisher=SimpleNamespace(publish_terminal=self.publisher),
        )
        replay = reopened.run(spec)
        self.assertEqual((replay.outcome, replay.evidence, replay.pending),
                         (Outcome.COMPLETED, EvidenceStatus.COMPLETE, False))
        self.assertNotEqual(replay.run_id, source.run_id)
        bundle = EvidenceBundle.open(self.evidence_root, replay.run_id)
        self.assertEqual(bundle.manifest.run.to_dict()["replay_of"], source.run_id)
        self.assertEqual(bundle.manifest.run.replay_source_manifest_sha256, original.manifest.sha256)
        self.assertEqual(json.loads((self.evidence_root / replay.run_id / "run.json").read_bytes())["replay_source_manifest_sha256"],
                         original.manifest.sha256)
        self.assertEqual(len(bundle.verify()), 8)
        self.assertEqual({path.name: path.read_bytes() for path in source_path.iterdir()}, originals)

    def test_replay_requires_the_recorded_lab_fixture_collectors_and_coverage(self):
        source = self.controller.run(smoke_run_spec(self.world))
        plan = prepare_replay(self.evidence_root, source.run_id)
        for candidate, reason in (
            (replace(plan, lab=replace(plan.lab, snapshot_name="unexpected")), "deployment or baseline"),
            (replace(plan, fixture_sha256="f" * 64), "source fixture"),
            (replace(plan, collectors=plan.collectors[1:]), "collector versions or coverage"),
            (replace(plan, required_coverage=plan.required_coverage[1:]), "collector versions or coverage"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ReplayError, reason):
                smoke_replay_spec(candidate, self.control.lab)

    def test_quiet_enrollment_dispatches_exact_fixture_and_preserves_replay_identity(self):
        self.control.lab.fixture_id = BLACKOUT_QUIET_FIXTURE_ID
        controller = Controller(
            self.journal, self.control.lab.lab_id, SmokeBackend(self.control, self.evidence, self.world),
            lab_binding_sha256=self.control.lab.sha256, publisher=SimpleNamespace(publish_terminal=self.publisher),
        )
        self.assertIs(controller.run(smoke_run_spec(self.world)).outcome, Outcome.REJECTED)
        self.assertEqual(self.control.mock_calls, [])

        rows = (
            'execve("/usr/bin/python3.14", ["/usr/bin/python3.14", "-I", "-S", "-B", "/fixture/blackout_quiet.py"], '
            '0xabc /* 1 var */) = 0',
            f"write(1<pipe:[111]>, {json.dumps(QUIET_RECEIPT.decode('ascii'))}, {len(QUIET_RECEIPT)}) = {len(QUIET_RECEIPT)}",
            "exit_group(0) = ?",
            "+++ exited with 0 +++",
        )
        trace = b"".join(f"10 1796742000.{index:06} {row}\n".encode("ascii") for index, row in enumerate(rows))
        wait = b'{"schema_version":1,"wrapper":"strace","outcome":"exited","returncode":0,"stderr_base64":"","stderr_omission":null}'
        streams = {b"STDOUT": QUIET_RECEIPT, b"TRACE": trace, b"WAIT": wait}
        raw = PREFIX + b"BEGIN\n" + b"".join(
            PREFIX + name + b" " + sha256(payload).hexdigest().encode("ascii") + b" " + b64encode(payload) + b"\n"
            for name, payload in streams.items()
        ) + PREFIX + b"END\n"
        self.control.capture.return_value = capture(raw)
        spec = smoke_run_spec(self.world, fixture_id=BLACKOUT_QUIET_FIXTURE_ID)
        self.assertEqual(spec.fixture_sha256, BLACKOUT_QUIET_FIXTURE_SHA256)
        record = controller.run(spec)
        self.assertEqual((record.outcome, record.exit_code, record.evidence), (Outcome.COMPLETED, 0, EvidenceStatus.COMPLETE))
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        self.assertEqual([event.event_type for event in bundle.verify()], [EventType.PROCESS_START, EventType.PROCESS_EXIT])
        self.assertEqual(bundle.manifest.run.fixture_id, BLACKOUT_QUIET_FIXTURE_ID)

        plan = prepare_replay(self.evidence_root, record.run_id)
        self.assertEqual(smoke_replay_spec(plan, self.control.lab), spec)
        self.assertFalse(smoke_replay_resources(plan))
        other_fixture = SimpleNamespace(**(vars(self.control.lab) | {"fixture_id": BLACKOUT_SMOKE_FIXTURE_ID}))
        with self.assertRaisesRegex(ReplayError, "source fixture"):
            smoke_replay_spec(plan, other_fixture)
        with self.assertRaisesRegex(ReplayError, "deployment or baseline"):
            smoke_replay_spec(replace(plan, lab=replace(plan.lab, binding_sha256="0" * 64)), self.control.lab)

        self.control.reset.reset_mock()
        replay_backend = SmokeBackend(self.control, self.evidence, plan.world, replay_of=record.run_id)
        replay_controller = Controller(
            self.journal, self.control.lab.lab_id, replay_backend,
            lab_binding_sha256=self.control.lab.sha256, publisher=SimpleNamespace(publish_terminal=self.publisher),
        )
        replay = replay_controller.run(smoke_replay_spec(plan, self.control.lab))
        self.assertIs(replay.outcome, Outcome.COMPLETED)
        self.assertNotEqual(replay.run_id, record.run_id)
        replay_bundle = EvidenceBundle.open(self.evidence_root, replay.run_id)
        self.assertEqual(replay_bundle.manifest.run.fixture_id, BLACKOUT_QUIET_FIXTURE_ID)
        self.assertEqual(replay_bundle.manifest.run.to_dict()["replay_of"], record.run_id)

    def test_managed_host_samples_record_finish_time_and_are_published_after_cleanup(self):
        first = qemu_sample(pid=PROCESS.pid, start=PROCESS.start_ticks)
        second = qemu_sample(pid=PROCESS.pid, start=PROCESS.start_ticks, user=34, rss=352)
        self._running_polls(3)
        with (
            patch("chameleon.smoke_resource_sampling.inspect_qemu_resources", side_effect=(first, second)) as reader,
            patch("chameleon.smoke_resource_sampling.monotonic_ns", side_effect=(
                1_000_000_000, 1_000_000_110, 1_250_000_000, 2_250_000_000, 2_250_000_110,
            )),
        ):
            record = self._resource_controller().run(smoke_run_spec(self.world))
        wanted = call(pid=PROCESS.pid, start_ticks=PROCESS.start_ticks)
        self.assertEqual(reader.call_args_list, [wanted, wanted])
        self.assertEqual((record.outcome, record.evidence, record.pending), (Outcome.COMPLETED, EvidenceStatus.COMPLETE, False))
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        host = [event for event in bundle.verify() if event.event_type is EventType.RESOURCE_SAMPLE]
        self.assertEqual([event.observed_at.timestamp for event in host], [1_000_000_110, 2_250_000_110])
        self.assertEqual([event.payload.memory_bytes for event in host], [first.rss_bytes, second.rss_bytes])
        for event, source in zip(host, (first, second)):
            self.assertTrue(bundle.inspect(event.raw_ref).endswith(source.raw_stat))
        self.publisher.assert_called_once()

    def test_running_pid_must_match_paused_admission_before_the_first_sample(self):
        def poll(_budget, *, on_running):
            on_running(replace(PROCESS, pid=PROCESS.pid + 1))
            return True

        self.control.wait_for_shutdown.side_effect = poll
        with patch("chameleon.smoke_resource_sampling.inspect_qemu_resources") as reader:
            record = self._resource_controller().run(smoke_run_spec(self.world))
        reader.assert_not_called()
        self.assertEqual((record.outcome, record.exit_code, record.cleanup, record.pending),
                         (Outcome.REJECTED, None, CleanupStatus.VERIFIED, False))
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        self.assertNotIn(EventType.RESOURCE_SAMPLE, {event.event_type for event in bundle.verify()})

    def test_changed_start_ticks_reject_even_a_poll_before_the_next_sample(self):
        def poll(_budget, *, on_running):
            on_running(PROCESS)
            on_running(replace(PROCESS, start_ticks=PROCESS.start_ticks + 1))
            return True

        self.control.wait_for_shutdown.side_effect = poll
        first = qemu_sample(pid=PROCESS.pid, start=PROCESS.start_ticks)
        with (
            patch("chameleon.smoke_resource_sampling.inspect_qemu_resources", return_value=first) as reader,
            patch("chameleon.smoke_resource_sampling.monotonic_ns", side_effect=(1_000_000_000, 1_000_000_110, 1_250_000_000)),
        ):
            record = self._resource_controller().run(smoke_run_spec(self.world))
        reader.assert_called_once_with(pid=PROCESS.pid, start_ticks=PROCESS.start_ticks)
        self.assertEqual((record.outcome, record.exit_code, record.cleanup, record.pending),
                         (Outcome.REJECTED, None, CleanupStatus.VERIFIED, False))
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        sample, = [event for event in bundle.verify() if event.event_type is EventType.RESOURCE_SAMPLE]
        self.assertTrue(bundle.inspect(sample.raw_ref).endswith(first.raw_stat))

    def test_optional_host_sample_failure_retains_prior_sample_and_complete_guest_trace(self):
        first = qemu_sample(pid=PROCESS.pid, start=PROCESS.start_ticks)
        self._running_polls(2)
        with (
            patch("chameleon.smoke_resource_sampling.inspect_qemu_resources", side_effect=(first, QemuResourceError("proc unavailable"))),
            patch("chameleon.smoke_resource_sampling.monotonic_ns", side_effect=(1_000_000_000, 1_000_000_110, 2_250_000_000)),
        ):
            record = self._resource_controller().run(smoke_run_spec(self.world))
        self.assertEqual((record.outcome, record.evidence, record.pending), (Outcome.COMPLETED, EvidenceStatus.COMPLETE, False))
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        events = bundle.verify()
        self.assertEqual(len(events), 9)
        sample, = [event for event in events if event.event_type is EventType.RESOURCE_SAMPLE]
        self.assertEqual(sample.payload.memory_bytes, first.rss_bytes)
        optional, = [scope for scope in bundle.manifest.coverage if scope.collector_id == QEMU_RESOURCE_COLLECTOR.id]
        self.assertIs(optional.status, CoverageStatus.PARTIAL)

    def test_optional_host_stage_write_failure_stops_sampling_without_failing_guest_trace(self):
        self._running_polls(3)
        first = qemu_sample(pid=PROCESS.pid, start=PROCESS.start_ticks)
        commit = self.evidence.stage_resources
        retained = False

        def write_once(run_id, raw):
            nonlocal retained
            if retained:
                raise SmokeResourceWriteError("synthetic optional sample write failure")
            commit(run_id, raw)
            retained = True

        with (
            patch.object(self.evidence, "stage_resources", side_effect=write_once) as stage,
            patch("chameleon.smoke_resource_sampling.inspect_qemu_resources", return_value=first) as reader,
            patch("chameleon.smoke_resource_sampling.monotonic_ns", side_effect=(
                1_000_000_000, 1_000_000_110, 2_250_000_000, 2_250_000_110, 3_500_000_000, 3_500_000_110,
            )),
        ):
            record = self._resource_controller().run(smoke_run_spec(self.world))
        self.assertEqual((reader.call_count, stage.call_count), (2, 2))
        self.assertEqual((record.outcome, record.evidence, record.cleanup, record.pending),
                         (Outcome.COMPLETED, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, False))
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        samples = [event for event in bundle.verify() if event.event_type is EventType.RESOURCE_SAMPLE]
        sample, = samples
        self.assertEqual(sample.observed_at.timestamp, 1_000_000_110)
        self.assertTrue(bundle.inspect(sample.raw_ref).endswith(first.raw_stat))

    def test_cancelled_managed_run_can_publish_host_only_evidence(self):
        self._running_polls(1, interruption=RunCancelled("synthetic run cancellation"))
        self.control.capture.return_value = None
        first = qemu_sample(pid=PROCESS.pid, start=PROCESS.start_ticks)
        with (
            patch("chameleon.smoke_resource_sampling.inspect_qemu_resources", return_value=first) as reader,
            patch("chameleon.smoke_resource_sampling.monotonic_ns", side_effect=(1_000_000_000, 1_000_000_110)),
        ):
            record = self._resource_controller().run(smoke_run_spec(self.world))
        reader.assert_called_once_with(pid=PROCESS.pid, start_ticks=PROCESS.start_ticks)
        self.assertEqual((record.outcome, record.evidence, record.cleanup, record.pending),
                         (Outcome.CANCELLED, EvidenceStatus.PARTIAL, CleanupStatus.VERIFIED, False))
        bundle = EvidenceBundle.open(self.evidence_root, record.run_id)
        event, = bundle.verify()
        self.assertIs(event.event_type, EventType.RESOURCE_SAMPLE)
        self.assertTrue(bundle.inspect(event.raw_ref).endswith(first.raw_stat))
        self.assertIsNone(bundle.manifest.exit_code)

    def test_replay_keeps_the_exact_resource_profile_available_after_sampling_failure(self):
        self._running_polls(1)
        with (
            patch("chameleon.smoke_resource_sampling.inspect_qemu_resources", side_effect=QemuResourceError("proc unavailable")) as reader,
            patch("chameleon.smoke_resource_sampling.monotonic_ns", side_effect=(1_000_000_000, 2_000_000_000)),
        ):
            source = self._resource_controller().run(smoke_run_spec(self.world))
            self.assertIs(source.outcome, Outcome.COMPLETED)
            plan = prepare_replay(self.evidence_root, source.run_id)
            self.assertTrue(smoke_replay_resources(plan))
            source_path = self.evidence_root / source.run_id
            original = {path.name: path.read_bytes() for path in source_path.iterdir()}
            self.control.resume.reset_mock()
            self.control.reset.reset_mock()
            replay = self._resource_controller(world=plan.world, replay_of=source.run_id).run(smoke_replay_spec(plan, self.control.lab))
        self.assertEqual(reader.call_count, 2)
        self.assertIs(replay.outcome, Outcome.COMPLETED)
        self.assertNotEqual(replay.run_id, source.run_id)
        bundle = EvidenceBundle.open(self.evidence_root, replay.run_id)
        self.assertEqual(bundle.manifest.run.collectors, plan.collectors)
        self.assertEqual(bundle.manifest.run.to_dict()["replay_of"], source.run_id)
        self.assertEqual(len(bundle.verify()), 8)
        self.assertEqual({path.name: path.read_bytes() for path in source_path.iterdir()}, original)
        invalid = replace(plan, collectors=tuple((identifier, "2" if identifier == QEMU_RESOURCE_COLLECTOR.id else version)
                                                for identifier, version in plan.collectors))
        with self.assertRaises(ReplayError):
            smoke_replay_spec(invalid, self.control.lab)
