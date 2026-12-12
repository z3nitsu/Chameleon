# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the real local spool and evidence bundles with synthetic captures."""

from dataclasses import replace
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import network_smoke_store as storage, smoke_evidence
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunCancelled, RunRecord, RunSpec
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, EvidenceError
from chameleon.events import EventType
from chameleon.fixture_receipts import FixtureId
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.observation_verification import read_verified_timeline
from chameleon.worlds import load_world
from test_network_smoke_evidence import result, transcript


RUN = "c" * 32
DEPLOYMENT = "1" * 64
BASELINE = "2" * 64
VM = "12345678-1234-4234-8234-123456789abc"
SNAPSHOT = "approved-network-baseline"
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class NetworkSmokeStoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store = storage.NetworkSmokeEvidenceStore(self.root)
        self.world = load_world(EXAMPLES / "blackout.v1.json")
        self.spec = RunSpec(FixtureId.NETWORK, NETWORK_SMOKE_FIXTURE_SHA256, self.world.sha256, self.world.timeout_seconds)
        self.reservation = {
            "spec": self.spec, "world": self.world, "lab_binding_sha256": DEPLOYMENT,
            "vm_uuid": VM, "snapshot_name": SNAPSHOT, "baseline_sha256": BASELINE,
        }
        self.stage = self.root / ".network-smoke" / RUN
        self.raw, self.trace, self.stdout = transcript(1)

    def terminal(self, **changes):
        item = RunRecord(
            RUN, "analysis-lab", DEPLOYMENT, self.spec, "2026-12-08T00:00:00Z", "2026-12-08T00:00:02Z",
            Outcome.COMPLETED, 1, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, True, True,
        )
        return replace(item, **changes)

    def prepare(self, *, interrupted=False):
        self.store.reserve(RUN, **self.reservation)
        return self.store.stage_capture(RUN, result(self.raw), interrupted=interrupted)

    def test_immutable_reservation_and_capture_reopen_into_verified_idempotent_bundle(self):
        self.store.reserve(RUN, **self.reservation)
        self.assertFalse(self.store.has_capture(RUN))
        observed = self.store.stage_capture(RUN, result(self.raw))
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        self.assertTrue(reopened.has_capture(RUN))
        self.assertEqual(reopened.observation(RUN), observed)
        self.assertEqual(reopened.stage_capture(RUN, result(self.raw)), observed)
        self.assertEqual((observed.exit_code, observed.evidence_status), (1, EvidenceStatus.COMPLETE))
        self.assertFalse((self.root / RUN).exists())

        record = self.terminal()
        self.assertIsNone(reopened.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertEqual(bundle.manifest.run.to_dict()["lab"], {
            "binding_sha256": DEPLOYMENT, "vm_uuid": VM, "snapshot_name": SNAPSHOT, "baseline_sha256": BASELINE,
        })
        self.assertEqual(bundle.manifest.run.started_at, record.start_utc)
        self.assertEqual(bundle.manifest.exit_code, 1)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.COMPLETE)
        events = bundle.verify()
        self.assertEqual([event.event_type for event in events],
                         [EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT])
        self.assertEqual(bundle.inspect(events[-1].raw_ref), self.trace.splitlines(keepends=True)[-1])
        self.assertEqual(events[-1].raw_ref, events[-2].raw_ref)
        for artifact, data in (("network-smoke-console", self.raw), ("network-smoke-trace", self.trace),
                               ("fixture-stdout", self.stdout)):
            self.assertEqual((self.root / RUN / f"artifact-{artifact}.raw").read_bytes(), data)
        self.assertEqual(reopened.publish(record).manifest, bundle.manifest)

    def test_reservation_rejects_unpinned_world_fixture_or_replaced_identity(self):
        connected = load_world(EXAMPLES / "ghost-internet.v1.json")
        wrongs = (
            {"world": connected, "spec": replace(self.spec, world_sha256=connected.sha256)},
            {"spec": replace(self.spec, fixture_sha256="f" * 64)},
            {"spec": replace(self.spec, timeout_seconds=self.spec.timeout_seconds + 1)},
            {"replay_of": RUN}, {"vm_uuid": "00000000-0000-0000-0000-000000000000"},
        )
        for fields in wrongs:
            with self.subTest(fields=tuple(fields)), self.assertRaises(EvidenceError):
                self.store.reserve(RUN, **(self.reservation | fields))
        self.assertFalse(self.stage.exists())
        self.store.reserve(RUN, **self.reservation)
        self.store.reserve(RUN, **self.reservation)
        for change in ({"lab_binding_sha256": "9" * 64}, {"baseline_sha256": "8" * 64},
                       {"vm_uuid": "23456789-1234-4234-8234-123456789abc"}, {"snapshot_name": "other"}):
            with self.subTest(change=change), self.assertRaisesRegex(EvidenceError, "differs"):
                self.store.reserve(RUN, **(self.reservation | change))

    def test_capture_identity_bytes_and_interruption_cannot_be_replaced(self):
        self.prepare()
        for capture, interrupted in ((replace(result(self.raw), identity=LogIdentity(1, 33)), False),
                                     (result(self.raw + b"appended"), False), (result(self.raw), True)):
            with self.subTest(identity=capture.identity, interrupted=interrupted), self.assertRaisesRegex(EvidenceError, "differs"):
                self.store.stage_capture(RUN, capture, interrupted=interrupted)
        self.assertEqual(self.store.observation(RUN).evidence_status, EvidenceStatus.COMPLETE)

    def test_interrupted_capture_never_upgrades_and_publishes_only_partial_coverage(self):
        observed = self.prepare(interrupted=True)
        self.assertIs(observed.evidence_status, EvidenceStatus.PARTIAL)
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        self.assertIs(reopened.observation(RUN).evidence_status, EvidenceStatus.PARTIAL)
        with self.assertRaisesRegex(EvidenceError, "observations and terminal controller record disagree"):
            reopened.publish(self.terminal())
        record = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.PARTIAL)
        bundle = reopened.publish(record)
        self.assertIs(bundle.manifest.outcome, Outcome.CANCELLED)
        self.assertIsNone(bundle.manifest.exit_code)
        self.assertTrue(all(item.status is CoverageStatus.PARTIAL for item in bundle.manifest.coverage))
        self.assertEqual(bundle.inspect(bundle.verify()[-1].raw_ref), self.trace.splitlines(keepends=True)[-1])

    def test_lost_finalizer_status_reconciles_valid_retained_evidence_only_to_partial(self):
        self.prepare()
        record = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        for _ in range(2):
            self.assertIs(reopened.publish_terminal(record, Budget(RUN, monotonic() + 5)), EvidenceStatus.PARTIAL)
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
        self.assertTrue(all(scope.status is CoverageStatus.PARTIAL for scope in bundle.manifest.coverage))
        self.assertIsNone(bundle.manifest.exit_code)
        self.assertEqual(len(bundle.verify()), 3)

    def test_verified_cleanup_and_matching_terminal_provenance_are_required(self):
        self.prepare()
        for changes in ({"lab_binding_sha256": "f" * 64}, {"spec": replace(self.spec, fixture_sha256="f" * 64)},
                        {"exit_code": 0}, {"cleanup": CleanupStatus.FAILED}, {"end_utc": None}):
            with self.subTest(changes=changes), self.assertRaises(EvidenceError):
                self.store.publish(self.terminal(**changes))
            self.assertFalse((self.root / RUN).exists())
        bundle = self.store.publish(self.terminal())
        with self.assertRaisesRegex(EvidenceError, "Existing sealed bundle differs"):
            self.store.publish(self.terminal(end_utc="2026-12-08T00:00:04Z"))
        self.assertEqual(EvidenceBundle.open(self.root, RUN).manifest, bundle.manifest)

    def test_lost_capture_sync_acknowledgement_is_confirmed_on_identical_retry(self):
        self.store.reserve(RUN, **self.reservation)
        with patch.object(smoke_evidence, "_sync_directory", side_effect=OSError("interrupted sync")):
            with self.assertRaisesRegex(EvidenceError, "durably stage"):
                self.store.stage_capture(RUN, result(self.raw))
        self.assertTrue((self.stage / "console.stage").is_file())
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        with patch.object(storage, "_sync_directory", wraps=storage._sync_directory) as sync:
            reopened.stage_capture(RUN, result(self.raw))
        sync.assert_called_once_with(self.stage)

    def test_lost_publication_sync_acknowledgement_reverifies_the_original_bundle(self):
        self.prepare()
        real_sync = storage._sync_directory

        def interrupt_after_rename(path):
            if path == self.root and (self.root / RUN).exists():
                raise OSError("directory sync acknowledgement lost")
            real_sync(path)

        record = self.terminal()
        with patch.object(storage, "_sync_directory", side_effect=interrupt_after_rename):
            with self.assertRaisesRegex(EvidenceError, "confirm durable"):
                self.store.publish_terminal(record, Budget(RUN, monotonic() + 5))
        published = {item.name: item.read_bytes() for item in (self.root / RUN).iterdir()}
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        with patch.object(storage, "_sync_directory", wraps=real_sync) as sync:
            self.assertIsNone(reopened.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        sync.assert_any_call(self.root)
        self.assertEqual({item.name: item.read_bytes() for item in (self.root / RUN).iterdir()}, published)

    def test_missing_capture_is_unavailable_and_missing_reservation_is_not_published(self):
        cancelled = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(self.store.publish_terminal(cancelled, Budget(RUN, monotonic() + 5)))
        self.stage.mkdir(parents=True)
        pending = self.stage / ".reservation.json.pending"
        pending.write_bytes(b"interrupted reservation")
        pending.chmod(0o600)
        self.assertIsNone(self.store.publish_terminal(cancelled, Budget(RUN, monotonic() + 5)))
        self.assertFalse(pending.exists())
        self.assertFalse((self.root / RUN).exists())
        for changes in ({"exit_code": 1}, {"evidence": EvidenceStatus.PARTIAL}, {"evidence": EvidenceStatus.COMPLETE}):
            with self.subTest(changes=changes), self.assertRaisesRegex(EvidenceError, "no durable reservation"):
                self.store.publish_terminal(replace(cancelled, **changes), Budget(RUN, monotonic() + 5))
        self.store.reserve(RUN, **self.reservation)
        self.assertIs(self.store.observation(RUN).evidence_status, EvidenceStatus.UNAVAILABLE)
        bundle = self.store.publish(cancelled)
        self.assertEqual(bundle.verify(), ())
        self.assertEqual(bundle.manifest.artifacts, ())
        self.assertTrue(all(scope.status is CoverageStatus.UNAVAILABLE for scope in bundle.manifest.coverage))
        with self.assertRaisesRegex(EvidenceError, "after network smoke publication"):
            self.store.stage_capture(RUN, result(self.raw))

    def test_no_console_keeps_unavailable_scopes_and_cannot_supply_guest_streams(self):
        self.store.reserve(RUN, **self.reservation)
        bundle = self.store.publish(self.terminal(
            outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE,
        ))
        self.assertEqual(read_verified_timeline(bundle).events, ())
        manifest = bundle.manifest
        for changed in ("extra-stdout", "missing-scope", "missing-limitation"):
            with self.subTest(change=changed):
                root = Path(self.enterContext(TemporaryDirectory())).resolve()
                writer = EvidenceWriter(root, manifest.run.to_dict())
                if changed == "extra-stdout":
                    writer.add_artifact("fixture-stdout", "fixture-stdout", BytesIO(self.stdout))
                coverage = [item.to_dict() for item in manifest.coverage]
                limitations = list(manifest.limitations)
                if changed == "missing-scope":
                    coverage.pop()
                if changed == "missing-limitation":
                    limitations.remove("No console capture was committed for this experiment.")
                writer.seal(
                    ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=None,
                    cleanup=manifest.cleanup.value, coverage=coverage, limitations=limitations,
                )
                altered = EvidenceBundle.open(root, RUN)
                self.assertEqual(altered.verify(), ())
                with self.assertRaises(EvidenceError):
                    read_verified_timeline(altered)

    def test_tampered_staged_data_and_cancelled_publish_do_not_create_a_bundle(self):
        self.prepare()
        cancelled = Event()
        cancelled.set()
        with self.assertRaises(RunCancelled):
            self.store.publish_terminal(self.terminal(), Budget(RUN, monotonic() + 5, cancelled))
        source = self.stage / "console.stage"
        source.write_bytes(source.read_bytes()[:-1] + b"x")
        with self.assertRaisesRegex(EvidenceError, "header and digest"):
            self.store.publish(self.terminal())
        self.assertFalse((self.root / RUN).exists())
