# SPDX-License-Identifier: GPL-3.0-or-later
"""Check managed allocation against the files retained by the local publishers."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from chameleon import evidence_allocation
from chameleon.__main__ import main
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceError
from chameleon.managed_evidence import PUBLICATION_DIRECTORY
from chameleon.network_smoke_resources import ZERO_NIC_ADMISSION
from chameleon.qemu_resource_capture import encode_qemu_resource_capture
from chameleon.spool_evidence import verify_spool
import test_blackout_lifecycle_publication as lifecycle
import test_network_smoke_resources as network
import test_quiet_blackout_evidence as quiet
from test_qemu_resource_capture import observation
import test_smoke_evidence as blackout


def _measure(spool: Path, digest: str, *, include_spool: bool = True) -> tuple[int, str, str]:
    args = ["evidence", "measure-storage", str(spool.parent.parent), spool.name, "--manifest-sha256", digest]
    if include_spool:
        args.append("--include-spool")
    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
        code = main(args)
    return code, stdout.getvalue(), stderr.getvalue()


def _allocated(path: Path) -> int:
    return path.stat().st_blocks * 512


class SpoolVerificationTests(unittest.TestCase):
    def test_journal_export_is_an_independent_input_to_the_published_observations(self):
        case = lifecycle.BlackoutLifecyclePublicationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        record = case.run_fixture(case.controller())
        bundle = case.bundle(record.run_id)
        source = case.lifecycle_bytes(bundle)
        spool = case.fixture.evidence_root / ".blackout-smoke" / record.run_id
        files = {path.name: path.read_bytes() for path in spool.iterdir()}
        events = bundle.verify()
        verify_spool(bundle.manifest, events, files, lifecycle=source)
        for changed in (None, source[:-1]):
            with self.subTest(missing=changed is None), self.assertRaises(EvidenceError):
                verify_spool(bundle.manifest, events, files, lifecycle=changed)
        with self.assertRaises(EvidenceError):
            verify_spool(bundle.manifest, events[:-1], files, lifecycle=source)

    def test_missing_optional_samples_still_require_the_recorded_capture_policy(self):
        case = quiet.QuietBlackoutEvidenceTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        bundle = case.seal()
        run_id = bundle.manifest.run.experiment_id
        spool = case.fixture.root / ".blackout-smoke" / run_id
        files = {path.name: path.read_bytes() for path in spool.iterdir()}
        verify_spool(bundle.manifest, bundle.verify(), files, lifecycle=None)
        capture = encode_qemu_resource_capture(((25, observation()),), experiment_id=run_id)
        with self.assertRaises(EvidenceError):
            verify_spool(bundle.manifest, bundle.verify(), files | {"resources.stage": capture}, lifecycle=None)


@unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation metadata")
class SpoolAllocationTests(unittest.TestCase):
    def _blackout(self, *, resources=False, console=True):
        fixture = blackout.SmokeEvidenceTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.store.reserve(blackout.RUN, **fixture.args, resource_capture=resources)
        if resources:
            capture = encode_qemu_resource_capture(((25, observation()),), experiment_id=blackout.RUN)
            fixture.store.stage_resources(blackout.RUN, capture)
        if console:
            fixture.store.stage_capture(blackout.RUN, blackout.capture(blackout.console()))
            record = fixture.terminal()
        else:
            record = fixture.terminal(outcome=Outcome.INTERRUPTED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        bundle = fixture.store.publish(record)
        return fixture.root / ".blackout-smoke" / blackout.RUN, bundle.manifest.sha256

    def _network(self):
        fixture = network.ZeroNicResourceTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.prepare()
        fixture.store.stage_capture(network.RUN, network.result(fixture.lab.raw))
        bundle = fixture.store.publish(fixture.lab.terminal())
        return fixture.lab.stage, bundle.manifest.sha256

    def _assert_measured(self, spool, digest, kind, names):
        directory = spool.parent.parent / spool.name
        self.assertEqual({path.name for path in spool.iterdir()}, names)
        files = {path.name: {
            "logical_bytes": path.stat().st_size, "allocated_bytes": _allocated(path),
            "sha256": sha256(path.read_bytes()).hexdigest(),
        } for path in spool.iterdir()}
        code, stdout, stderr = _measure(spool, digest, include_spool=False)
        self.assertEqual((code, stderr), (0, ""))
        sealed = json.loads(stdout)
        self.assertEqual(sealed["schema_version"], 1)
        self.assertNotIn("spool", sealed)
        code, stdout, stderr = _measure(spool, digest)
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertIs(report["ok"], True)
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["scope"], "managed-evidence-filesystem-allocation")
        for key in ("experiment_id", "manifest_sha256", "manifest_file_sha256", "stat_block_bytes"):
            self.assertEqual(report[key], sealed[key])
        self.assertEqual(report["spool"], {
            "kind": kind, "directory_allocated_bytes": _allocated(spool), "files": files,
        })
        self.assertEqual(report["components"], {**sealed["components"], "spool": {
            "files": len(files), "logical_bytes": sum(item["logical_bytes"] for item in files.values()),
            "allocated_bytes": sum(item["allocated_bytes"] for item in files.values()),
        }})
        directories = _allocated(directory) + _allocated(spool)
        self.assertEqual(report["directory_allocated_bytes"], directories)
        self.assertEqual(report["total_allocated_bytes"], directories + sum(
            _allocated(member) for parent in (directory, spool) for member in parent.iterdir()
        ))

    def _assert_refused(self, spool, digest):
        code, stdout, stderr = _measure(spool, digest)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)
        code, _, stderr = _measure(spool, digest, include_spool=False)
        self.assertEqual((code, stderr), (0, ""))

    def test_quiet_and_journal_backed_captures_count_only_actual_staged_inputs(self):
        case = quiet.QuietBlackoutEvidenceTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        bundle = case.seal(resources=True)
        spool = case.fixture.root / ".blackout-smoke" / bundle.manifest.run.experiment_id
        self._assert_measured(spool, bundle.manifest.sha256, "blackout-smoke", {
            "reservation.json", "console.stage", "resources.stage",
        })
        journal = lifecycle.BlackoutLifecyclePublicationTests()
        self.addCleanup(journal.doCleanups)
        journal.setUp()
        record = journal.run_fixture(journal.controller())
        bundle = journal.bundle(record.run_id)
        self.assertTrue(journal.assert_lifecycle(bundle))
        spool = journal.fixture.evidence_root / ".blackout-smoke" / record.run_id
        self._assert_measured(spool, bundle.manifest.sha256, "blackout-smoke", {"reservation.json", "console.stage"})

    def test_stale_digest_refuses_before_opening_any_spool_directory(self):
        spool, digest = self._blackout()
        with patch.object(evidence_allocation, "_open_spool", side_effect=AssertionError("stale pin opened spool")):
            code, out, err = _measure(spool, "a" * 64)
        self.assertEqual((code, out), (1, ""))
        self.assertIs(json.loads(err)["ok"], False)
        with self.assertRaises(evidence_allocation.EvidenceAllocationError):
            evidence_allocation.measure_evidence_allocation(
                spool.parent.parent, spool.name, manifest_sha256=digest, include_spool=1,
            )

    def test_refuses_readable_by_others_and_changed_after_decoding(self):
        spool, digest = self._blackout()
        console = spool / "console.stage"
        console.chmod(0o644)
        self._assert_refused(spool, digest)
        console.chmod(0o600)
        spool.chmod(0o755)
        self._assert_refused(spool, digest)
        spool.chmod(0o700)
        original = evidence_allocation.verify_spool

        def verify_then_retime(*args, **kwargs):
            original(*args, **kwargs)
            before = console.stat()
            os.utime(console, ns=(before.st_atime_ns, before.st_mtime_ns - 2_000_000_000))

        with patch.object(evidence_allocation, "verify_spool", side_effect=verify_then_retime) as checked:
            self._assert_refused(spool, digest)
            checked.assert_called_once()

    def test_blackout_counts_only_selected_run_and_its_retained_inputs(self):
        spool, digest = self._blackout(resources=True)
        other = spool.parent / ("d" * 32)
        other.mkdir(mode=0o700)
        (other / "console.stage").write_bytes(b"another experiment")
        self._assert_measured(spool, digest, "blackout-smoke", {"reservation.json", "console.stage", "resources.stage"})

    def test_zero_nic_counts_its_own_admission_and_resources_in_the_blackout_world(self):
        spool, digest = self._network()
        self._assert_measured(spool, digest, "network-smoke", {
            "reservation.json", "console.stage", f"{ZERO_NIC_ADMISSION}.stage", "resources.stage",
        })

    def test_unavailable_console_counts_only_the_reservation(self):
        spool, digest = self._blackout(console=False)
        self._assert_measured(spool, digest, "blackout-smoke", {"reservation.json"})
        self.assertFalse((spool / "console.stage").exists())

    def test_missing_sealed_inputs_cannot_be_reported_as_zero(self):
        for name in ("reservation.json", "console.stage", "resources.stage", f"{ZERO_NIC_ADMISSION}.stage"):
            with self.subTest(name=name):
                spool, digest = self._network()
                (spool / name).unlink()
                self._assert_refused(spool, digest)
                self.assertFalse((spool / name).exists())

    def test_missing_or_redirected_spool_cannot_fall_back_to_bundle_only_measurement(self):
        spool, digest = self._blackout()
        detached = spool.parent.rename(spool.parent.parent / "detached")
        self._assert_refused(spool, digest)
        self.assertFalse(spool.parent.exists())
        spool.parent.symlink_to(detached, target_is_directory=True)
        self._assert_refused(spool, digest)
        self.assertTrue(spool.parent.is_symlink())

    def test_valid_zero_nic_capture_with_a_different_sample_is_refused(self):
        spool, digest = self._network()
        resources = spool / "resources.stage"
        replacement = network.capture((network.FIRST[0], observation(rss=284)))
        self.assertNotEqual(resources.read_bytes(), replacement)
        self.assertEqual(resources.stat().st_size, len(replacement))
        resources.write_bytes(replacement)
        self._assert_refused(spool, digest)

    def test_valid_same_run_reservation_or_console_from_another_execution_is_refused(self):
        other = blackout.SmokeEvidenceTests()
        self.addCleanup(other.doCleanups)
        other.setUp()
        other.store.reserve(blackout.RUN, **(other.args | {"baseline_sha256": "8" * 64}))
        other.store.stage_capture(blackout.RUN, blackout.capture(blackout.console(wrapper_exit=1)))
        for name in ("reservation.json", "console.stage"):
            with self.subTest(name=name):
                spool, digest = self._blackout()
                replacement = (other.root / ".blackout-smoke" / blackout.RUN / name).read_bytes()
                self.assertNotEqual((spool / name).read_bytes(), replacement)
                (spool / name).write_bytes(replacement)
                self._assert_refused(spool, digest)
                self.assertEqual((spool / name).read_bytes(), replacement)

    def test_linked_stage_is_refused_even_when_the_bytes_match(self):
        for link in ("hard", "symbolic"):
            with self.subTest(link=link):
                spool, digest = self._blackout()
                console = spool / "console.stage"
                external = console.rename(spool.parent.parent / "original")
                if link == "hard":
                    console.hardlink_to(external)
                else:
                    console.symlink_to(external)
                self._assert_refused(spool, digest)
                self.assertTrue(console.samefile(external))

    def test_unexpected_or_pending_input_and_publication_candidate_are_preserved(self):
        spool, digest = self._blackout()
        candidate = spool.parent / PUBLICATION_DIRECTORY / spool.name
        for path in (spool / "extra", spool / ".console.stage.pending", candidate / "manifest.pending"):
            with self.subTest(name=path.name):
                path.parent.mkdir(mode=0o700, exist_ok=True)
                path.write_bytes(b"unfinished")
                path.chmod(0o600)
                self._assert_refused(spool, digest)
                self.assertEqual(path.read_bytes(), b"unfinished")
                path.unlink()


if __name__ == "__main__":
    unittest.main()
