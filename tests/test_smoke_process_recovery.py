# SPDX-License-Identifier: GPL-3.0-or-later

import multiprocessing
from contextlib import ExitStack, closing, contextmanager
from dataclasses import replace
from hashlib import sha256
from multiprocessing.connection import Connection
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from chameleon import libvirt_control, smoke_admission, smoke_backend, smoke_control, smoke_resource_sampling
from chameleon.blackout_observation_evidence import verify_blackout_observations
from chameleon.controller import (
    CleanupStatus, Controller, EvidenceStatus, LabBusy, Outcome, Phase, RecoveryRequired, TerminalLifecycleRow,
)
from chameleon.controller_lifecycle_evidence import CONTROLLER_LIFECYCLE_COLLECTOR, encode_controller_lifecycle
from chameleon.events import EventType
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import CoverageStatus
from chameleon.qemu_resource_capture import QEMU_RESOURCE_COLLECTOR
from chameleon.qemu_resources import QemuResourceError
from chameleon.smoke_definition import PreparedSmokeDefinition, build_smoke_definition, smoke_console_path
from chameleon.smoke_evidence import SmokeEvidenceStore
from chameleon.smoke_journal import Mutation, SmokeJournal
from chameleon.worlds import load_world
from test_libvirt_control import REASON, STORAGE
from test_qemu_resource_capture import observation
from test_smoke_control import (
    BINDING, BOOT, BOOT_POLICY, DOMAIN_XML, ENROLLED, GENERATION, LOGGER, OUTPUT_ID, POLICY, _ScriptedProvider,
)
from test_smoke_evidence import WORLD, capture, console


STARTUP = (Mutation.RESTORE, Mutation.DEFINE_SMOKE, Mutation.START_PAUSED, Mutation.RESUME)
RECOVERY = (Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET)
RUNNING = b"running (unpaused)"
HOST_BOOT = "11111111-2222-4333-8444-555555555555"
CHANGED_BOOT = "66666666-7777-4888-8999-aaaaaaaaaaaa"


def _prepare_definition(binding, **fields):
    raw = build_smoke_definition(binding, **fields)
    run_id = fields["run_id"]
    return PreparedSmokeDefinition(
        run_id, smoke_console_path(BOOT_POLICY, run_id), OUTPUT_ID, BOOT, raw, sha256(raw).hexdigest(),
    )


def _sample():
    return observation(pid=GENERATION.pid, start=GENERATION.start_ticks)


def _journal_rows(root: Path, run_id: str) -> tuple[TerminalLifecycleRow, ...]:
    uri = (root / "controller.sqlite3").resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        rows = db.execute(
            "SELECT sequence, phase, timestamp_utc, error FROM events WHERE run_id = ? ORDER BY sequence", (run_id,),
        )
        return tuple(TerminalLifecycleRow(seq, Phase(phase), stamp, error) for seq, phase, stamp, error in rows)


@contextmanager
def _scripted_controller(
    root: Path, *, barrier: Connection | None = None, resource_available: bool = False, host_boot: str = HOST_BOOT,
    lifecycle_capture: bool = False,
):
    lab = smoke_control.SmokeLab(
        "blackout-lab", BINDING, POLICY, DOMAIN_XML, BOOT_POLICY, ENROLLED.qemu_policy, ENROLLED.log_policy,
    )
    journal = SmokeJournal(root / "mutations.sqlite3", deployment_sha256=lab.sha256)
    provider = _ScriptedProvider(unittest.TestCase(), journal)
    world = load_world(WORLD)
    evidence = SmokeEvidenceStore(
        root / "evidence", lifecycle_reader=lambda record, check: controller.terminal_lifecycle(record, check),
    )

    running_polls = 0

    def run(argv, limit, budget):
        nonlocal running_polls
        result = provider.run(argv, limit, budget)
        if barrier is not None and argv == REASON and result == RUNNING + b"\n":
            running_polls += 1
            if running_polls == 2:
                # The first running poll returned after the real resume acknowledgement.
                # Its optional resource sample has reached the actual evidence spool.
                barrier.send((budget.run_id, provider.inactive, provider.reason))
                Event().wait(30)
                raise AssertionError("controller was not killed at the running barrier")
        return result

    control = smoke_control.SmokeLibvirtControl(lab, journal, runner=run, define=provider.define)
    # Like the CLI, reopen recovery with the collector choices from the durable reservation.
    backend = smoke_backend.SmokeBackend(
        control, evidence, world, resource_capture=barrier is not None, lifecycle_capture=lifecycle_capture,
    )
    controller = Controller(
        root / "controller.sqlite3", lab.lab_id, backend, lab_binding_sha256=lab.sha256, publisher=evidence,
    )
    with ExitStack() as stack:
        stack.enter_context(patch.object(libvirt_control, "inspect_storage", return_value=STORAGE))
        stack.enter_context(patch.object(smoke_control, "prepare_smoke_definition", side_effect=_prepare_definition))
        stack.enter_context(patch.object(smoke_control, "read_host_boot_id", return_value=host_boot))
        for module in (smoke_control, smoke_admission):
            stack.enter_context(patch.object(module, "inspect_virtlogd", return_value=LOGGER))
            stack.enter_context(patch.object(module, "inspect_qemu_runtime", side_effect=provider.runtime))
        stack.enter_context(patch.object(smoke_admission, "inspect_paused_boot_artifacts", return_value=BOOT))
        stack.enter_context(patch.object(smoke_admission, "verify_empty_console"))
        stack.enter_context(patch.object(
            smoke_resource_sampling, "inspect_qemu_resources", return_value=_sample(),
            side_effect=None if resource_available else QemuResourceError("sample unavailable"),
        ))
        # Supply a parseable transcript so an unauthorized re-read would create positive evidence.
        console_read = stack.enter_context(patch.object(
            smoke_control, "recover_smoke_console", return_value=replace(capture(console()), identity=OUTPUT_ID),
        ))
        yield controller, provider, smoke_backend.smoke_run_spec(world), console_read


def _start_until_running(root: Path, barrier: Connection, resource_available: bool, lifecycle_capture: bool) -> None:
    with barrier, _scripted_controller(
        root, barrier=barrier, resource_available=resource_available, lifecycle_capture=lifecycle_capture,
    ) as (controller, _, spec, _):
        controller.run(spec)
    raise AssertionError("the subprocess returned from a run that should have been killed")


class SmokeProcessRecoveryTests(unittest.TestCase):
    def test_real_process_death_after_resume_recovers_without_new_console_attribution(self):
        for resource_available in (False, True):
            with self.subTest(resource_available=resource_available), TemporaryDirectory() as directory:
                self._recover_interrupted_run(Path(directory), resource_available)

    def test_changed_host_boot_keeps_interrupted_run_quarantined_until_original_boot_is_observed(self):
        with TemporaryDirectory() as directory:
            self._recover_interrupted_run(Path(directory), resource_available=False, check_changed_boot=True)

    def test_process_death_preserves_execution_and_recovery_rows_with_or_without_samples(self):
        for available in (False, True):
            with self.subTest(resource_available=available), TemporaryDirectory() as directory:
                self._recover_interrupted_run(Path(directory), resource_available=available, lifecycle_capture=True)

    def test_recovered_lifecycle_includes_failed_cleanup_and_original_finish_after_boot_mismatch(self):
        with TemporaryDirectory() as directory:
            self._recover_interrupted_run(
                Path(directory), resource_available=False, check_changed_boot=True, lifecycle_capture=True,
            )

    def _recover_interrupted_run(
        self, root: Path, resource_available: bool, *, check_changed_boot: bool = False, lifecycle_capture: bool = False,
    ) -> None:
        evidence_root = root / "evidence"
        evidence_root.mkdir()
        context = multiprocessing.get_context("spawn")
        receiver, sender = context.Pipe(duplex=False)
        with receiver, sender:
            child = context.Process(target=_start_until_running, args=(root, sender, resource_available, lifecycle_capture))
            child.start()
            sender.close()
            try:
                self.assertTrue(receiver.poll(15), "controller did not reach the acknowledged running barrier")
                run_id, inactive_xml, reason = receiver.recv()
                self.assertEqual(reason, RUNNING)
                self.assertNotEqual(inactive_xml, DOMAIN_XML)
                stage = evidence_root / ".blackout-smoke" / run_id
                self.assertFalse((stage / "console.stage").exists())
                sampled = stage / "resources.stage"
                before_death = sampled.read_bytes() if resource_available else None
                if before_death is None:
                    self.assertFalse(sampled.exists())

                with _scripted_controller(root) as (controller, provider, spec, _):
                    self.assertEqual(provider.journal.acknowledged_operations(run_id), STARTUP)
                    self.assertEqual(provider.journal.identity(run_id).process, GENERATION)
                    self.assertIsNone(provider.journal.pending())
                    provider.journal.require_host_boot(run_id, HOST_BOOT)
                    self.assertEqual(controller.events(run_id)[-1].phase, Phase.EXECUTE)
                    execution = _journal_rows(root, run_id)
                    active = controller.get(run_id)
                    self.assertIsNotNone(active)
                    self.assertTrue(active.pending)
                    self.assertIsNone(active.outcome)
                    self.assertIsNone(active.exit_code)
                    with self.assertRaises(LabBusy):
                        controller.run(spec)
                    child.kill()
                    child.join(10)
                    self.assertFalse(child.is_alive())
                    self.assertNotIn(child.exitcode, (None, 0))

                if check_changed_boot:
                    self._assert_recovery_fenced(root, run_id, inactive_xml, reason)

                with _scripted_controller(root) as (controller, provider, spec, console_read):
                    # Resume the independent provider's view at the last observed effect.
                    provider.inactive, provider.reason = inactive_xml, reason
                    with self.assertRaises(RecoveryRequired):
                        controller.run(spec)
                    self.assertEqual(provider.writes, [])
                    record = controller.recover(expected_spec=spec)
                    self.assertIsNotNone(record)
                    self.assertEqual((record.run_id, record.outcome, record.exit_code, record.cleanup),
                                     (run_id, Outcome.INTERRUPTED, None, CleanupStatus.VERIFIED))
                    self.assertFalse(record.pending or record.publication_pending)
                    expected = EvidenceStatus.PARTIAL if resource_available or lifecycle_capture else EvidenceStatus.UNAVAILABLE
                    self.assertEqual(record.evidence, expected)
                    self.assertEqual(provider.writes, [(operation, run_id) for operation in RECOVERY])
                    self.assertEqual(provider.journal.acknowledged_operations(run_id), STARTUP + RECOVERY)
                    self.assertIsNone(provider.journal.pending())
                    self.assertEqual((provider.inactive, provider.reason), (DOMAIN_XML, b"shut off (from snapshot)"))
                    self.assertIsNone(controller.recover(expected_spec=spec))
                    self.assertEqual(provider.writes, [(operation, run_id) for operation in RECOVERY])
                    console_read.assert_not_called()
                    self.assertFalse((stage / "console.stage").exists())
                    rows = _journal_rows(root, run_id)
                    self.assertEqual(rows[:len(execution)], execution)
                    self.assertEqual(rows[-1].phase, Phase.PUBLISH)
                    self.assertEqual(rows[-2].phase, Phase.FINISH)
                    if check_changed_boot:
                        self.assertEqual([row.phase for row in rows if row.error], [Phase.STOP])
                        self.assertEqual(sum(row.phase is Phase.FINISH for row in rows), 2)
                    else:
                        self.assertFalse(any(row.error for row in rows))
                    self.assertEqual(record.end_utc, next(row.timestamp_utc for row in rows if row.phase is Phase.FINISH))
                    self._verify_evidence(evidence_root, run_id, before_death, rows[:-1] if lifecycle_capture else ())
            finally:
                if child.is_alive():
                    child.kill()
                    child.join(10)
                child.close()

    def _assert_recovery_fenced(self, root: Path, run_id: str, inactive_xml: bytes, reason: bytes) -> None:
        with _scripted_controller(root, host_boot=CHANGED_BOOT) as (controller, provider, spec, console_read):
            provider.inactive, provider.reason = inactive_xml, reason
            record = controller.recover(expected_spec=spec)
            self.assertIsNotNone(record)
            self.assertEqual((record.run_id, record.outcome, record.cleanup),
                             (run_id, Outcome.INTERRUPTED, CleanupStatus.FAILED))
            self.assertTrue(record.recovery_required)
            self.assertEqual(provider.writes, [])
            self.assertEqual(provider.journal.acknowledged_operations(run_id), STARTUP)
            self.assertIsNone(provider.journal.pending())
            provider.journal.require_host_boot(run_id, HOST_BOOT)
            self.assertEqual((provider.inactive, provider.reason), (inactive_xml, reason))
            self.assertFalse((root / "evidence" / run_id).exists())
            console_read.assert_not_called()
            with self.assertRaises(RecoveryRequired):
                controller.run(spec)

    def _verify_evidence(
        self, root: Path, run_id: str, resource_capture: bytes | None, lifecycle: tuple[TerminalLifecycleRow, ...],
    ) -> None:
        bundle = EvidenceBundle.open(root, run_id)
        self.assertEqual((bundle.manifest.outcome, bundle.manifest.exit_code, bundle.manifest.cleanup),
                         (Outcome.INTERRUPTED, None, CleanupStatus.VERIFIED))
        self.assertTrue(all(scope.status is CoverageStatus.UNAVAILABLE for scope in bundle.manifest.coverage
                            if scope.collector_id != QEMU_RESOURCE_COLLECTOR.id))
        report = verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256)
        expected_counts = {}
        expected_artifacts = set()
        if lifecycle:
            expected_artifacts.add(CONTROLLER_LIFECYCLE_COLLECTOR.id)
            expected_counts[EventType.LIFECYCLE.value] = len(lifecycle)
            with bundle.open_artifact(CONTROLLER_LIFECYCLE_COLLECTOR.id) as stream:
                self.assertEqual(stream.read(), encode_controller_lifecycle(lifecycle, run_id=run_id))
        if resource_capture is not None:
            expected_artifacts.add(QEMU_RESOURCE_COLLECTOR.id)
            expected_counts[EventType.RESOURCE_SAMPLE.value] = 1
            event, = (event for event in bundle.verify() if event.event_type is EventType.RESOURCE_SAMPLE)
            self.assertEqual(event.raw_ref.artifact_id, QEMU_RESOURCE_COLLECTOR.id)
            self.assertEqual(report["sources"][QEMU_RESOURCE_COLLECTOR.id]["sha256"], sha256(resource_capture).hexdigest())
            original = resource_capture[event.raw_ref.offset:event.raw_ref.offset + event.raw_ref.length]
            self.assertEqual(bundle.inspect(event.raw_ref), original)
            self.assertTrue(original.endswith(_sample().raw_stat))
        self.assertEqual(report["event_counts"], expected_counts)
        self.assertCountEqual((artifact.artifact_id for artifact in bundle.manifest.artifacts), expected_artifacts)


if __name__ == "__main__":
    unittest.main()
