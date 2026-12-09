# SPDX-License-Identifier: GPL-3.0-or-later
"""Publish synthetic captures through the real local evidence format."""

import json
import tempfile
import unittest
from base64 import b64encode
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Event
from time import monotonic
from unittest.mock import patch

from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunCancelled, RunRecord, RunSpec
from chameleon.evidence import EvidenceBundle, EvidenceError
from chameleon.evidence_manifest import CoverageStatus
from chameleon.smoke_evidence import FIXTURE_SHA256, SmokeEvidenceError, SmokeEvidenceStore
from chameleon.worlds import load_world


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


class SmokeEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = SmokeEvidenceStore(self.root)
        self.world = load_world(WORLD)
        self.spec = RunSpec(FIXTURE, FIXTURE_SHA256, self.world.sha256, self.world.timeout_seconds)
        self.args = {
            "spec": self.spec, "world": self.world, "lab_binding_sha256": DEPLOYMENT,
            "vm_uuid": VM, "snapshot_name": "synthetic-baseline", "baseline_sha256": BASELINE,
        }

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
        self.store.publish_terminal(self.terminal(), terminal_budget)
        self.assertEqual(list(self.root.iterdir()), [])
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
