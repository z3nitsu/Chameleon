# SPDX-License-Identifier: GPL-3.0-or-later
"""Publish synthetic captures through the real local evidence format."""

import json
import multiprocessing
import os
import tempfile
import unittest
from base64 import b64encode
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Event
from time import monotonic
from unittest.mock import Mock, patch

from chameleon.config import ConfigurationError
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunCancelled, RunRecord, RunSpec
from chameleon.events import EventType
from chameleon.evidence import EvidenceBundle, EvidenceError, _sync_directory
from chameleon.evidence_manifest import CoverageStatus, canonical_json
from chameleon.qemu_resource_capture import QEMU_RESOURCE_COLLECTOR, encode_qemu_resource_capture
from chameleon.smoke_evidence import (
    FIXTURE_SHA256, SMOKE_RESOURCE_COLLECTORS, SmokeEvidenceError, SmokeEvidenceStore, SmokeResourceWriteError,
)
from chameleon.worlds import load_world
from test_qemu_resource_capture import observation as qemu_sample


RUN = "a" * 32
DEPLOYMENT = "1" * 64
VM = "12345678-1234-4234-8234-123456789abc"
BASELINE = "2" * 64
PREFIX = b"CHAMELEON_BLACKOUT_SMOKE_V1 "
FIXTURE = "blackout-smoke"
WORLD = Path(__file__).resolve().parents[1] / "examples" / "blackout.v1.json"


def stdout() -> bytes:
    records = (
        ("file_created", {"name": "activity.txt"}), ("file_modified", {"name": "activity.txt"}),
        ("child_completed", {}), ("child_exited", {"exit_code": 0}), ("file_deleted", {"name": "activity.txt"}),
        ("parent_completed", {"exit_code": 0}),
    )
    return b"".join(json.dumps({
        "schema_version": 1, "source": "fixture", "fixture_id": FIXTURE, "event": event, **details,
    }).encode("ascii") + b"\n" for event, details in records)


def trace() -> bytes:
    path = "/tmp/chameleon-blackout-abcd1234/activity.txt"
    command = '"/usr/bin/python3.14", ["/usr/bin/python3.14", "-I", "-S", "-B", "/fixture/blackout_smoke.py"'
    records = (
        (10, f"execve({command}], NULL) = 0"),
        (10, f'openat(AT_FDCWD, "{path}", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0666) = 3<{path}>'),
        (10, f'write(3<{path}>, "created\\n", 8) = 8'),
        (10, f'write(3<{path}>, "updated\\n", 8) = 8'),
        (10, "vfork( <unfinished ...>"),
        (11, f'execve({command}, "--child"], NULL) = 0'),
        (10, "<... vfork resumed>) = 11"),
        (11, "+++ exited with 0 +++"),
        (10, f'unlink("{path}") = 0'),
        (10, "+++ exited with 0 +++"),
    )
    return b"".join(f"{pid:<5} 1796742000.{index:06} {body}\n".encode("ascii")
                    for index, (pid, body) in enumerate(records))


def console(*, wrapper_exit: int = 0, wait_bytes: bytes | None = None) -> bytes:
    if wait_bytes is None:
        wait_bytes = json.dumps({
            "schema_version": 1, "wrapper": "strace", "outcome": "exited", "returncode": wrapper_exit,
            "stderr_base64": "", "stderr_omission": None,
        }).encode("ascii")
    data = {b"STDOUT": stdout(), b"TRACE": trace(), b"WAIT": wait_bytes}
    return PREFIX + b"BEGIN\n" + b"".join(
        PREFIX + stream + b" " + sha256(raw).hexdigest().encode("ascii") + b" " + b64encode(raw) + b"\n"
        for stream, raw in data.items()
    ) + PREFIX + b"END\n"


def capture(raw: bytes, *, overflow: bool = False) -> ConsoleCaptureResult:
    return ConsoleCaptureResult(raw, CaptureEnd.OVERFLOW if overflow else CaptureEnd.EOF,
                                len(raw) + int(overflow), LogIdentity(1, 9))


def _exit_before_syncing_published_bundle(root: Path, record: RunRecord) -> None:
    def sync_or_exit(path: Path) -> None:
        if path == root:
            os._exit(37)
        _sync_directory(path)

    with patch("chameleon.smoke_evidence._sync_directory", side_effect=sync_or_exit):
        SmokeEvidenceStore(root).publish_terminal(record, Budget(record.run_id, monotonic() + 10))


class SmokeEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        # Keep fault injection paths identical to the store's even with a Windows short TEMP path.
        self.root = Path(directory.name).resolve(strict=True)
        self.store = SmokeEvidenceStore(self.root)
        self.world = load_world(WORLD)
        self.spec = RunSpec(FIXTURE, FIXTURE_SHA256, self.world.sha256, self.world.timeout_seconds)
        self.args = {
            "spec": self.spec, "world": self.world, "lab_binding_sha256": DEPLOYMENT,
            "vm_uuid": VM, "snapshot_name": "synthetic-baseline", "baseline_sha256": BASELINE,
        }

    def test_dedicated_evidence_guard_blocks_new_or_existing_spool_access(self) -> None:
        verify = Mock(side_effect=ConfigurationError("evidence root changed"))
        with self.assertRaisesRegex(ConfigurationError, "root changed"):
            SmokeEvidenceStore(self.root, verify_root=verify)
        verify.side_effect = None
        store = SmokeEvidenceStore(self.root, verify_root=verify)
        verify.side_effect = ConfigurationError("evidence root changed")
        with self.assertRaisesRegex(ConfigurationError, "root changed"):
            store.reserve(RUN, **self.args)
        self.assertFalse((self.root / ".blackout-smoke").exists())

        verify.side_effect = None
        store.reserve(RUN, **self.args)
        verify.side_effect = ConfigurationError("evidence root changed")
        for operation in (lambda: store.stage_capture(RUN, capture(console())), lambda: store.has_capture(RUN)):
            with self.assertRaisesRegex(ConfigurationError, "root changed"):
                operation()
        self.assertFalse((self.root / ".blackout-smoke" / RUN / "console.stage").exists())

    def test_dedicated_evidence_refuses_spool_or_run_directories_on_other_devices(self) -> None:
        store = SmokeEvidenceStore(self.root, verify_root=lambda: None)
        spool = self.root.resolve() / ".blackout-smoke"
        run = spool / RUN
        run.mkdir(parents=True)
        real_lstat = Path.lstat
        for foreign in (spool, run):
            def foreign_device(path):
                info = real_lstat(path)
                if path != foreign:
                    return info
                fields, extra = info.__reduce__()[1]
                return os.stat_result((*fields[:2], fields[2] + 1, *fields[3:]), extra)

            with self.subTest(foreign=foreign.name), patch.object(Path, "lstat", foreign_device):
                with self.assertRaisesRegex(SmokeEvidenceError, "enrolled evidence filesystem"):
                    store.reserve(RUN, **self.args)
                self.assertFalse((run / "reservation.json").exists())

    def test_dedicated_evidence_rechecks_root_before_acknowledging_publication(self) -> None:
        verify = Mock()
        store = SmokeEvidenceStore(self.root, verify_root=verify)
        store.reserve(RUN, **self.args)
        store.stage_capture(RUN, capture(console()))
        publish = store._publish_bundle

        def publish_before_recheck(*args):
            bundle = publish(*args)
            verify.side_effect = ConfigurationError("evidence root changed")
            return bundle

        with patch.object(store, "_publish_bundle", side_effect=publish_before_recheck):
            with self.assertRaisesRegex(ConfigurationError, "root changed"):
                store.publish_terminal(self.terminal(), Budget(RUN, monotonic() + 10))
        verify.side_effect = None
        self.assertIsNone(store.publish_terminal(self.terminal(), Budget(RUN, monotonic() + 10)))
        self.assertIsNotNone(EvidenceBundle.open(self.root, RUN).verify())

    def terminal(self, **changes: object) -> RunRecord:
        record = RunRecord(
            run_id=RUN, lab_id="test-lab", lab_binding_sha256=DEPLOYMENT, spec=self.spec,
            start_utc="2026-12-08T15:00:00Z", end_utc="2026-12-08T15:00:03Z", outcome=Outcome.COMPLETED,
            exit_code=0, evidence=EvidenceStatus.COMPLETE, cleanup=CleanupStatus.VERIFIED, pending=False,
        )
        return replace(record, **changes)

    def test_reopen_publish_and_idempotently_verify_original_artifacts(self) -> None:
        self.store.reserve(RUN, **self.args)
        self.assertFalse(self.store.has_capture(RUN))
        self.store.reserve(RUN, **self.args)
        raw = console()
        observed = self.store.stage_capture(RUN, capture(raw))
        self.assertEqual((observed.exit_code, observed.evidence_status), (0, EvidenceStatus.COMPLETE))
        reopened = SmokeEvidenceStore(self.root)
        self.assertTrue(reopened.has_capture(RUN))
        self.assertEqual(reopened.stage_capture(RUN, capture(raw)), observed)
        self.assertFalse((self.root / RUN).exists())

        reopened.publish_terminal(self.terminal(), Budget(RUN, monotonic() + 5))
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertEqual(bundle.manifest.run.started_at, "2026-12-08T15:00:00Z")
        self.assertEqual(bundle.manifest.evidence_status, EvidenceStatus.COMPLETE)
        self.assertEqual(bundle.manifest.run.to_dict()["lab"]["baseline_sha256"], BASELINE)
        self.assertEqual(len(bundle.verify()), 8)
        self.assertEqual((self.root / RUN / "artifact-smoke-console.raw").read_bytes(), raw)
        self.assertEqual((self.root / RUN / "artifact-smoke-trace.raw").read_bytes(), trace())
        self.assertEqual(reopened.publish(self.terminal()).manifest, bundle.manifest)

    def test_failed_staging_verification_leaves_no_published_bundle(self) -> None:
        self.store.reserve(RUN, **self.args)
        self.store.stage_capture(RUN, capture(console()))
        with patch.object(EvidenceBundle, "verify", side_effect=EvidenceError("staged verification failed")):
            with self.assertRaisesRegex(EvidenceError, "staged verification failed"):
                self.store.publish(self.terminal())
        self.assertFalse((self.root / RUN).exists())
        self.assertTrue(self.store.has_capture(RUN))
        self.assertEqual(len(self.store.publish(self.terminal()).verify()), 8)

    def test_outcome_conflicts_leave_raw_capture_without_a_completed_bundle(self) -> None:
        self.store.reserve(RUN, **self.args)
        raw = console(wrapper_exit=1)
        observed = self.store.stage_capture(RUN, capture(raw))
        self.assertIsNone(observed.exit_code)
        self.assertIs(observed.evidence_status, EvidenceStatus.PARTIAL)
        with self.assertRaisesRegex(SmokeEvidenceError, "terminal controller record disagree"):
            self.store.publish(self.terminal())
        self.assertFalse((self.root / RUN).exists())
        record = self.terminal(outcome=Outcome.FAILED, evidence=EvidenceStatus.PARTIAL, exit_code=None)
        bundle = self.store.publish(record)
        self.assertEqual(bundle.manifest.outcome, Outcome.FAILED)
        self.assertEqual((self.root / RUN / "artifact-smoke-console.raw").read_bytes(), raw)

    def test_interrupted_capture_preserves_positive_evidence_but_no_complete_scope(self) -> None:
        self.store.reserve(RUN, **self.args)
        observed = self.store.stage_capture(RUN, capture(console()), interrupted=True)
        self.assertIs(observed.evidence_status, EvidenceStatus.PARTIAL)
        self.assertIs(self.store.observation(RUN).evidence_status, EvidenceStatus.PARTIAL)
        self.assertTrue(all(scope.status is CoverageStatus.PARTIAL for scope in observed.coverage))
        record = self.terminal(outcome=Outcome.CANCELLED, evidence=EvidenceStatus.PARTIAL, exit_code=None)
        bundle = self.store.publish(record)
        self.assertIsNone(bundle.manifest.exit_code)
        self.assertEqual(len(bundle.verify()), 8)

    def test_missing_capture_never_becomes_an_empty_success(self) -> None:
        self.store.reserve(RUN, **self.args)
        observed = self.store.observation(RUN)
        self.assertEqual((observed.exit_code, observed.evidence_status), (None, EvidenceStatus.UNAVAILABLE))
        record = self.terminal(outcome=Outcome.INTERRUPTED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        bundle = self.store.publish(record)
        self.assertIs(bundle.manifest.outcome, Outcome.INTERRUPTED)
        self.assertEqual(bundle.manifest.artifacts, ())
        self.assertTrue(all(scope.status is CoverageStatus.UNAVAILABLE for scope in bundle.manifest.coverage))

    def test_capture_overflow_and_invalid_wait_retain_raw_without_terminal_exit(self) -> None:
        self.store.reserve(RUN, **self.args)
        raw = console(wait_bytes=b"invalid wait bytes")
        observed = self.store.stage_capture(RUN, capture(raw, overflow=True))
        self.assertEqual((observed.exit_code, observed.evidence_status), (None, EvidenceStatus.PARTIAL))
        record = self.terminal(outcome=Outcome.FAILED, exit_code=None, evidence=EvidenceStatus.PARTIAL)
        bundle = self.store.publish(record)
        self.assertEqual(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
        self.assertEqual((self.root / RUN / "artifact-smoke-wait.raw").read_bytes(), b"invalid wait bytes")

    def test_failed_publish_keeps_spool_and_can_rebuild_under_a_new_store_instance(self) -> None:
        self.store.reserve(RUN, **self.args)
        raw = console()
        self.store.stage_capture(RUN, capture(raw))
        with patch("chameleon.smoke_evidence.os.rename", side_effect=OSError("synthetic publish failure")):
            with self.assertRaisesRegex(SmokeEvidenceError, "Could not publish"):
                self.store.publish(self.terminal())
        self.assertFalse((self.root / RUN).exists())
        reopened = SmokeEvidenceStore(self.root)
        self.assertEqual(reopened.observation(RUN).exit_code, 0)
        reopened.publish(self.terminal())
        self.assertEqual((self.root / RUN / "artifact-smoke-console.raw").read_bytes(), raw)
        with self.assertRaisesRegex(SmokeEvidenceError, "Existing sealed bundle does not match"):
            reopened.publish(self.terminal(end_utc="2026-12-08T15:00:04Z"))

    def test_missing_terminal_reservation_is_a_noop_but_corrupt_reservation_is_an_error(self) -> None:
        terminal_budget = Budget(RUN, monotonic() + 5)
        unavailable = self.terminal(outcome=Outcome.FAILED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(self.store.publish_terminal(unavailable, terminal_budget))
        self.assertEqual(list(self.root.iterdir()), [])
        with self.assertRaisesRegex(EvidenceError, "no durable reservation"):
            self.store.publish_terminal(self.terminal(), terminal_budget)
        self.store.reserve(RUN, **self.args)
        (self.root / ".blackout-smoke" / RUN / "reservation.json").write_bytes(b"corrupt")
        with self.assertRaises(EvidenceError):
            self.store.publish_terminal(self.terminal(), terminal_budget)

    def test_cancellation_leaves_raw_staged_without_publication(self) -> None:
        self.store.reserve(RUN, **self.args)
        self.store.stage_capture(RUN, capture(console()))
        cancelled = Event()
        cancelled.set()
        with self.assertRaises(RunCancelled):
            self.store.publish_terminal(self.terminal(), Budget(RUN, monotonic() + 5, cancelled))
        self.assertFalse((self.root / RUN).exists())
        self.assertEqual(self.store.observation(RUN).evidence_status, EvidenceStatus.COMPLETE)

    def test_capture_replacement_and_corruption_are_rejected(self) -> None:
        self.store.reserve(RUN, **self.args)
        original = capture(console())
        self.store.stage_capture(RUN, original)
        with self.assertRaisesRegex(SmokeEvidenceError, "staging data differs"):
            self.store.stage_capture(RUN, capture(console(wrapper_exit=1)))
        path = self.root / ".blackout-smoke" / RUN / "console.stage"
        saved = path.read_bytes()
        path.write_bytes(saved[:-1] + b"!")
        with self.assertRaisesRegex(SmokeEvidenceError, "staging header and digest"):
            self.store.has_capture(RUN)

    def test_legacy_reservation_preserves_exact_metadata_and_refuses_host_capture(self) -> None:
        self.store.reserve(RUN, **self.args)
        expected = {
            "schema_version": 1,
            "experiment_id": RUN,
            "fixture": {"id": FIXTURE, "sha256": FIXTURE_SHA256},
            "world": self.world.settings(),
            "world_sha256": self.world.sha256,
            "lab": {"binding_sha256": DEPLOYMENT, "vm_uuid": VM, "snapshot_name": "synthetic-baseline",
                    "baseline_sha256": BASELINE},
            "collectors": [{"id": identifier, "version": "1"} for identifier in (
                "blackout-smoke-console", "fixture-stdout", "blackout-smoke-strace", "blackout-smoke-wait",
            )],
            "required_coverage": [{"collector_id": "blackout-smoke-strace", "event_type": kind} for kind in (
                "process-start", "process-exit", "file-create", "file-modify", "file-delete",
            )],
            "replay_of": None,
        }
        reservation = self.root / ".blackout-smoke" / RUN / "reservation.json"
        self.assertEqual(reservation.read_bytes(), canonical_json(expected) + b"\n")
        with self.assertRaises(EvidenceError):
            self.store.reserve(RUN, **self.args, resource_capture=True)
        with self.assertRaises(EvidenceError):
            self.store.stage_resources(RUN, encode_qemu_resource_capture(((25, qemu_sample()),), experiment_id=RUN))
        self.assertEqual(reservation.read_bytes(), canonical_json(expected) + b"\n")
        self.store.stage_capture(RUN, capture(console()))
        bundle = self.store.publish(self.terminal())
        self.assertEqual(len(bundle.verify()), 8)
        self.assertNotIn((QEMU_RESOURCE_COLLECTOR.id, QEMU_RESOURCE_COLLECTOR.version), bundle.manifest.run.collectors)
        self.assertNotIn("replay_source_manifest_sha256", bundle.manifest.run.to_dict())

    def test_reopened_replay_reservation_keeps_the_original_source_pin(self) -> None:
        source, digest = "b" * 32, "9" * 64
        self.store.reserve(RUN, **self.args, replay_of=source, replay_source_manifest_sha256=digest)
        path = self.root / ".blackout-smoke" / RUN / "reservation.json"
        original = path.read_bytes()
        saved = json.loads(original)
        self.assertEqual((saved["replay_of"], saved["replay_source_manifest_sha256"]), (source, digest))
        self.assertEqual(original, canonical_json(saved) + b"\n")

        restarted = SmokeEvidenceStore(self.root)
        with self.assertRaises(SmokeEvidenceError):
            restarted.reserve(RUN, **self.args, replay_of=source, replay_source_manifest_sha256="8" * 64)
        self.assertEqual(path.read_bytes(), original)
        restarted.stage_capture(RUN, capture(console()))
        bundle = restarted.publish(self.terminal())
        self.assertEqual(bundle.manifest.run.to_dict()["replay_of"], source)
        self.assertEqual(bundle.manifest.run.replay_source_manifest_sha256, digest)
        self.assertEqual(len(bundle.verify()), 8)

    def test_legacy_replay_without_a_pin_stays_readable_but_explicit_null_is_not_a_canonical_pin(self) -> None:
        source = "b" * 32
        self.store.reserve(RUN, **self.args, replay_of=source)
        path = self.root / ".blackout-smoke" / RUN / "reservation.json"
        original = path.read_bytes()
        saved = json.loads(original)
        self.assertEqual(saved["replay_of"], source)
        self.assertNotIn("replay_source_manifest_sha256", saved)
        path.write_bytes(canonical_json(saved | {"replay_source_manifest_sha256": None}) + b"\n")
        with self.assertRaisesRegex(SmokeEvidenceError, "canonical enrollment"):
            self.store.has_capture(RUN)

        path.write_bytes(original)
        self.store.stage_capture(RUN, capture(console()))
        bundle = self.store.publish(self.terminal())
        self.assertEqual(bundle.manifest.run.to_dict()["replay_of"], source)
        self.assertNotIn("replay_source_manifest_sha256", bundle.manifest.run.to_dict())

    def test_unavailable_host_samples_preserve_complete_guest_trace(self) -> None:
        self.store.reserve(RUN, **self.args, resource_capture=True)
        self.store.stage_capture(RUN, capture(console()))
        observed = self.store.observation(RUN)
        self.assertIs(observed.evidence_status, EvidenceStatus.COMPLETE)
        self.assertEqual(observed.exit_code, 0)
        record = self.terminal()
        self.assertIsNone(self.store.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        bundle = EvidenceBundle.open(self.root, RUN)
        expected = tuple(sorted((item.id, item.version) for item in SMOKE_RESOURCE_COLLECTORS))
        self.assertEqual(bundle.manifest.run.collectors, expected)
        status = {scope.collector_id: scope.status for scope in bundle.manifest.coverage}
        self.assertIs(status[QEMU_RESOURCE_COLLECTOR.id], CoverageStatus.UNAVAILABLE)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.COMPLETE)
        self.assertEqual(len(bundle.verify()), 8)

    def test_resource_only_publish_promotes_durable_terminal_status_and_retries(self) -> None:
        self.store.reserve(RUN, **self.args, resource_capture=True)
        first, second = qemu_sample(), qemu_sample(user=32, system=12, rss=450)
        prefix = encode_qemu_resource_capture(((25, first),), experiment_id=RUN)
        extended = encode_qemu_resource_capture(((25, first), (41, second)), experiment_id=RUN)
        self.store.stage_resources(RUN, prefix)
        self.store.stage_resources(RUN, extended)
        self.store.stage_resources(RUN, extended)
        self.assertFalse((self.root / RUN).exists())

        reopened = SmokeEvidenceStore(self.root)
        observed = reopened.observation(RUN, interrupted=True)
        self.assertEqual((observed.exit_code, observed.evidence_status), (None, EvidenceStatus.PARTIAL))
        record = self.terminal(outcome=Outcome.INTERRUPTED, evidence=EvidenceStatus.UNAVAILABLE, exit_code=None)
        for _ in range(2):
            result = reopened.publish_terminal(record, Budget(RUN, monotonic() + 5))
            self.assertIs(result, EvidenceStatus.PARTIAL)
        bundle = EvidenceBundle.open(self.root, RUN)
        events = bundle.verify()
        self.assertEqual(len(events), 2)
        self.assertEqual([event.event_type for event in events], [EventType.RESOURCE_SAMPLE] * 2)
        self.assertEqual([event.observed_at.timestamp for event in events], [25, 41])
        self.assertEqual(bundle.manifest.outcome, Outcome.INTERRUPTED)
        self.assertEqual(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
        self.assertIsNone(bundle.manifest.exit_code)
        self.assertEqual(len(bundle.manifest.artifacts), 1)
        artifact = bundle.manifest.artifacts[0]
        self.assertEqual((artifact.size_bytes, artifact.sha256), (len(extended), sha256(extended).hexdigest()))
        host, = [scope for scope in bundle.manifest.coverage if scope.collector_id == QEMU_RESOURCE_COLLECTOR.id]
        self.assertIs(host.status, CoverageStatus.PARTIAL)
        self.assertEqual((host.window_start.timestamp, host.window_end.timestamp), (25, 42))
        self.assertEqual(host.artifact_id, artifact.artifact_id)
        for event, sample in zip(events, (first, second)):
            returned = bundle.inspect(event.raw_ref)
            self.assertEqual(returned, extended[event.raw_ref.offset:event.raw_ref.offset + event.raw_ref.length])
            self.assertTrue(returned.endswith(sample.raw_stat))
        advanced = encode_qemu_resource_capture(((25, first), (41, second), (51, second)), experiment_id=RUN)
        with self.assertRaises(EvidenceError):
            reopened.stage_resources(RUN, advanced)
        self.assertIsNone(reopened.publish_terminal(replace(record, evidence=EvidenceStatus.PARTIAL),
                                                   Budget(RUN, monotonic() + 5)))

    def test_resource_stage_rejects_altered_prefix_and_wrong_capture_identity(self) -> None:
        self.store.reserve(RUN, **self.args, resource_capture=True)
        first = qemu_sample()
        original = encode_qemu_resource_capture(((25, first),), experiment_id=RUN)
        self.store.stage_resources(RUN, original)
        altered = encode_qemu_resource_capture(((25, qemu_sample(rss=400)), (41, first)), experiment_id=RUN)
        misattributed = encode_qemu_resource_capture(((25, first),), experiment_id="b" * 32)
        for invalid in (altered, misattributed, original[:-1]):
            with self.subTest(raw_bytes=len(invalid)), self.assertRaises(EvidenceError):
                self.store.stage_resources(RUN, invalid)
        bundle = self.store.publish(self.terminal(outcome=Outcome.CANCELLED, evidence=EvidenceStatus.PARTIAL, exit_code=None))
        event, = bundle.verify()
        self.assertEqual(event.payload.memory_bytes, first.rss_bytes)
        self.assertEqual(bundle.manifest.artifacts[0].sha256, sha256(original).hexdigest())

    def test_recovery_confirms_resource_bundle_after_publisher_exits_before_acknowledgement(self) -> None:
        self.store.reserve(RUN, **self.args, resource_capture=True)
        sample = qemu_sample()
        encoded = encode_qemu_resource_capture(((25, sample),), experiment_id=RUN)
        self.store.stage_resources(RUN, encoded)
        pending = self.terminal(
            outcome=Outcome.INTERRUPTED, evidence=EvidenceStatus.UNAVAILABLE, exit_code=None,
            pending=True, publication_pending=True,
        )
        process = multiprocessing.get_context("spawn").Process(
            target=_exit_before_syncing_published_bundle, args=(self.root, pending),
        )
        process.start()
        self.addCleanup(process.close)
        process.join(15)
        if process.is_alive():
            process.terminate()
            process.join(5)
            self.fail("test publisher process did not exit")
        self.assertEqual(process.exitcode, 37)

        published = self.root / RUN
        original = {path.name: path.read_bytes() for path in published.iterdir()}
        reopened = SmokeEvidenceStore(self.root)
        with patch("chameleon.smoke_evidence._sync_directory", wraps=_sync_directory) as synced:
            self.assertIs(reopened.publish_terminal(pending, Budget(RUN, monotonic() + 5)), EvidenceStatus.PARTIAL)
            synced.assert_any_call(self.root)
        self.assertEqual({path.name: path.read_bytes() for path in published.iterdir()}, original)
        bundle = EvidenceBundle.open(self.root, RUN)
        event, = bundle.verify()
        self.assertTrue(bundle.inspect(event.raw_ref).endswith(sample.raw_stat))

    def test_resource_stage_keeps_previous_capture_when_growth_fails_and_refuses_shrinking(self) -> None:
        self.store.reserve(RUN, **self.args, resource_capture=True)
        sample = qemu_sample()
        original = encode_qemu_resource_capture(((25, sample),), experiment_id=RUN)
        extended = encode_qemu_resource_capture(((25, sample), (41, sample)), experiment_id=RUN)
        self.store.stage_resources(RUN, original)
        path = self.root / ".blackout-smoke" / RUN / "resources.stage"
        with patch("chameleon.smoke_evidence.os.replace", side_effect=OSError("synthetic resource replacement failure")):
            with self.assertRaises(SmokeResourceWriteError):
                self.store.stage_resources(RUN, extended)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(list(path.parent.glob("*.pending")), [])
        reopened = SmokeEvidenceStore(self.root)
        reopened.stage_resources(RUN, extended)
        with self.assertRaises(EvidenceError):
            reopened.stage_resources(RUN, original)
        self.assertEqual(path.read_bytes(), extended)

    def test_corrupt_optional_capture_does_not_prevent_staging_guest_console_bytes(self) -> None:
        self.store.reserve(RUN, **self.args, resource_capture=True)
        resources = encode_qemu_resource_capture(((25, qemu_sample()),), experiment_id=RUN)
        self.store.stage_resources(RUN, resources)
        directory = self.root / ".blackout-smoke" / RUN
        (directory / "resources.stage").write_bytes(resources[:-1] + b"!")
        guest_bytes = console()
        with self.assertRaises(SmokeEvidenceError):
            self.store.stage_capture(RUN, capture(guest_bytes))
        self.assertTrue(SmokeEvidenceStore(self.root).has_capture(RUN))
        self.assertTrue((directory / "console.stage").read_bytes().endswith(guest_bytes))
        self.assertFalse((self.root / RUN).exists())
