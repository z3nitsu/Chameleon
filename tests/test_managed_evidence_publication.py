# SPDX-License-Identifier: GPL-3.0-or-later

import errno
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import test_network_smoke_store as network_fixture
import test_paired_network_smoke_backend as paired_fixture
import test_smoke_evidence as blackout_fixture
from chameleon import evidence, managed_evidence
from chameleon.controller import CleanupStatus, Outcome
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import EvidenceError


_OLD_RUN = "a" * 32
_NEW_RUN = "b" * 32
_PROFILES = (
    (".blackout-smoke", blackout_fixture.SmokeEvidenceTests, "args",
     lambda _: blackout_fixture.capture(blackout_fixture.console())),
    (".network-smoke", network_fixture.NetworkSmokeStoreTests, "reservation", lambda f: network_fixture.result(f.raw)),
)


def _snapshot(root: Path) -> dict[Path, bytes | None]:
    return {path.relative_to(root): path.read_bytes() if path.is_file() else None for path in root.rglob("*")}


@contextmanager
def _store_case(profile):
    spool, fixture_type, reservation, capture = profile
    fixture = fixture_type()
    try:
        fixture.setUp()
        for run_id in (_OLD_RUN, _NEW_RUN):
            fixture.store.reserve(run_id, **getattr(fixture, reservation))
            fixture.store.stage_capture(run_id, capture(fixture))
        prior = fixture.store.publish(fixture.terminal(run_id=_OLD_RUN))
        yield fixture, fixture.root / spool, prior
    finally:
        fixture.doCleanups()


@contextmanager
def _manifest_capacity_error(candidate: Path) -> Iterator[list[Path]]:
    write_new = evidence._write_new
    attempts = []

    def fail_at_manifest(path, payload):
        if path != candidate / "manifest.pending":
            return write_new(path, payload)
        attempts.append(path)
        with path.open("xb") as stream:
            stream.write(payload[:32])
        raise OSError(errno.ENOSPC, "scripted candidate manifest capacity failure")

    with patch.object(evidence, "_write_new", side_effect=fail_at_manifest):
        yield attempts


class ManagedEvidencePublicationTests(unittest.TestCase):
    def assert_preserved(self, root, before, earlier_events):
        self.assertEqual(_snapshot(root / _OLD_RUN), before)
        bundle = EvidenceBundle.open(root, _OLD_RUN)
        self.assertEqual(bundle.verify(), earlier_events)
        for event in earlier_events:
            self.assertTrue(bundle.inspect(event.raw_ref))

    def test_repeated_capacity_failure_uses_one_candidate_and_preserves_prior_sealed_evidence(self):
        for profile in _PROFILES:
            with self.subTest(spool=profile[0]), _store_case(profile) as (fixture, spool, prior):
                root = fixture.root
                old_files = _snapshot(root / _OLD_RUN)
                older_events = prior.verify()
                record = fixture.terminal(run_id=_NEW_RUN)
                authoritative = spool / _NEW_RUN / "console.stage"
                captured = authoritative.read_bytes()
                publication = spool / managed_evidence.PUBLICATION_DIRECTORY
                candidate = publication / _NEW_RUN
                with _manifest_capacity_error(candidate) as attempts:
                    for _ in range(3):
                        reopened = type(fixture.store)(root)
                        with self.assertRaises(EvidenceError):
                            reopened.publish(record)
                        self.assertFalse((root / _NEW_RUN).exists())
                        self.assertLessEqual({path.name for path in publication.iterdir()}, {_NEW_RUN})
                        self.assertEqual(list(spool.glob("publication-*")), [])
                        self.assertEqual(authoritative.read_bytes(), captured)
                        self.assert_preserved(root, old_files, older_events)
                self.assertEqual(attempts, [candidate / "manifest.pending"] * 3)
                bundle = type(fixture.store)(root).publish(record)
                self.assertEqual(bundle.manifest.run.experiment_id, _NEW_RUN)
                self.assertTrue(bundle.verify())
                self.assertFalse(candidate.exists())
                self.assert_preserved(root, old_files, older_events)

    def test_sealed_candidate_and_promoted_bundle_are_reused_after_lost_rename_acknowledgements(self):
        for profile in _PROFILES:
            with self.subTest(spool=profile[0]), _store_case(profile) as (fixture, spool, prior):
                record = fixture.terminal(run_id=_NEW_RUN)
                publication = spool / managed_evidence.PUBLICATION_DIRECTORY
                candidate = publication / _NEW_RUN
                target = fixture.root / _NEW_RUN
                old_files = _snapshot(fixture.root / _OLD_RUN)
                earlier_events = prior.verify()
                move = managed_evidence._promote

                with patch.object(managed_evidence, "_promote", side_effect=OSError(errno.ENOSPC, "before rename")):
                    with self.assertRaises(EvidenceError):
                        fixture.store.publish(record)
                self.assertFalse(target.exists())
                ready = EvidenceBundle.open(publication, _NEW_RUN)
                candidate_events = ready.verify()
                candidate_files = _snapshot(candidate)

                def lose_acknowledgement(*args, **kwargs):
                    move(*args, **kwargs)
                    raise OSError(errno.ENOSPC, "after rename")

                with patch.object(evidence.EvidenceWriter, "__init__", side_effect=AssertionError("attempted rebuild")):
                    with patch.object(managed_evidence, "_promote", side_effect=lose_acknowledgement):
                        with self.assertRaises(EvidenceError):
                            type(fixture.store)(fixture.root).publish(record)
                    self.assertFalse(candidate.exists())
                    self.assertEqual(_snapshot(target), candidate_files)
                    final = type(fixture.store)(fixture.root).publish(record)
                self.assertEqual(final.verify(), candidate_events)
                self.assertEqual(_snapshot(target), candidate_files)
                self.assertFalse(candidate.exists())
                self.assert_preserved(fixture.root, old_files, earlier_events)

    def test_unexpected_publication_paths_are_refused_and_preserved(self):
        for profile in _PROFILES:
            for entry in (Path(_NEW_RUN), Path(_NEW_RUN, "unexpected")):
                with self.subTest(spool=profile[0], entry=entry), _store_case(profile) as (fixture, spool, prior):
                    publication = spool / managed_evidence.PUBLICATION_DIRECTORY
                    path = publication / entry
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b"unfamiliar evidence")
                    before = _snapshot(publication)
                    with self.assertRaises(EvidenceError):
                        fixture.store.publish(fixture.terminal(run_id=_NEW_RUN))
                    self.assertFalse((fixture.root / _NEW_RUN).exists())
                    self.assertEqual(_snapshot(publication), before)
                    self.assertEqual(EvidenceBundle.open(fixture.root, _OLD_RUN).verify(), prior.verify())

    def test_changed_artifact_in_sealed_candidate_is_not_promoted_or_rebuilt(self):
        with _store_case(_PROFILES[1]) as (fixture, spool, prior):
            record = fixture.terminal(run_id=_NEW_RUN)
            candidate = spool / managed_evidence.PUBLICATION_DIRECTORY / _NEW_RUN
            with patch.object(managed_evidence, "_promote", side_effect=OSError(errno.ENOSPC, "before rename")):
                with self.assertRaises(EvidenceError):
                    fixture.store.publish(record)
            artifact = candidate / "artifact-network-smoke-console.raw"
            original = artifact.read_bytes()
            artifact.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            damaged = _snapshot(candidate)
            original_prior = prior.verify()

            with patch.object(evidence.EvidenceWriter, "__init__", side_effect=AssertionError("attempted rebuild")):
                with self.assertRaises(EvidenceError):
                    type(fixture.store)(fixture.root).publish(record)
            self.assertEqual(_snapshot(candidate), damaged)
            self.assertFalse((fixture.root / _NEW_RUN).exists())
            self.assertEqual(EvidenceBundle.open(fixture.root, _OLD_RUN).verify(), original_prior)

    def test_paired_controller_retries_the_same_publication_without_repeating_cleanup(self):
        scenario = paired_fixture.PairedNetworkSmokeBackendTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        run_spool = scenario.evidence / ".network-smoke" / scenario.run_id
        candidate = run_spool.parent / managed_evidence.PUBLICATION_DIRECTORY / scenario.run_id
        with _manifest_capacity_error(candidate) as attempts:
            blocked = scenario.session().run()
            self.assertEqual((blocked.outcome, blocked.cleanup), (Outcome.COMPLETED, CleanupStatus.VERIFIED))
            self.assertTrue(blocked.pending)
            self.assertTrue(blocked.publication_pending)
            self.assertFalse((scenario.evidence / blocked.run_id).exists())
            mutations = tuple(scenario.mutations)
            captured = (run_spool / "console.stage").read_bytes()
            retried = scenario.session().recover()
            self.assertEqual(retried, blocked)
            self.assertEqual(tuple(scenario.mutations), mutations)
            self.assertEqual((run_spool / "console.stage").read_bytes(), captured)
        recovered = scenario.session().recover()
        self.assertEqual((recovered.run_id, recovered.outcome, recovered.cleanup),
                         (blocked.run_id, blocked.outcome, blocked.cleanup))
        self.assertFalse(recovered.pending)
        self.assertFalse(recovered.publication_pending)
        self.assertEqual(tuple(scenario.mutations), mutations)
        self.assertEqual(attempts, [candidate / "manifest.pending"] * 2)
        self.assertTrue(scenario.bundle().verify())


if __name__ == "__main__":
    unittest.main()
